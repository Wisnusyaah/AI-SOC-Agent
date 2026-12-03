"""
TriageRunner: run the agent on one detection and turn its answer into a scored finding.

One job: load the persona and the skills, fetch the alert and its host through the guard, pick the skill from the
alert's rule, let the model investigate with the four read tools, then check its quotes against what it was given
(see ``scoring``). The prompt is assembled in ``prompt``.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from ..core.logging import get_logger
from .guard import TRIAGE_TOOLS, GuardedToolClient
from .intel import enrich, with_intel_check
from .prompt import alert_for_prompt, build_prompt, build_system_prompt, output_instructions
from .redact import Redactor
from .scoring import Score, score
from .skills import Skill, SkillError, agent_dir, load_skills, load_soul, select_skill
from .verdict import Verdict, VerdictError, parse_verdict

logger = get_logger("sami.triage.runner")

MAX_TRACE_ENTRIES = 60
MAX_TRACE_ARG_CHARS = 300
MIN_TOOL_RESULT_CHARS = 20000  # a whole Falcon alert is often longer than the chat's 8,000

REPAIR_TEMPLATE = """\
Your previous answer could not be used: {problem}

Your previous answer was:
<previous_answer>
{previous}
</previous_answer>

Reply with ONLY the corrected fenced JSON block. Do not call any tools.

{output_instructions}
"""


class TriageError(RuntimeError):
    """The run failed (files, Falcon, provider, or no usable verdict after the repair attempt)."""


@dataclass
class RunOutcome:
    verdict: Verdict  # what the model said
    score: Score  # what is stored: the checked quotes, the percentage and the verdict that can stand
    answer: str
    provider: Optional[str]
    model: Optional[str]
    usage: Dict[str, Any] = field(default_factory=dict)
    tool_trace: List[Dict[str, Any]] = field(default_factory=list)
    tool_calls: int = 0
    repaired: bool = False
    duration_seconds: float = 0.0
    blind: bool = True  # the model could not see what an analyst did with the alert
    redaction: Dict[str, Any] = field(default_factory=dict)  # emails_masked, fields_hidden, blocked_tools
    skill: str = ""
    skill_hash: str = ""
    intel: Optional[List[Dict[str, Any]]] = None  # what the intel sources said, as the model was shown it; None = no lookup

    def finding(self) -> Dict[str, Any]:
        return {
            "verdict": self.score.verdict,
            "confidence": self.score.confidence,
            "summary": self.verdict.summary,
            "evidence": [c["quote"] for c in self.score.checks if c["status"] == "counted"],
            "assessment": self.verdict.assessment,
            "checks": self.score.checks,
            "extra_findings": self.score.extra_findings,
            "checks_answered": self.score.answered,
            "checks_total": self.score.total,
            "model_verdict": self.score.model_verdict,
            "verdict_note": self.score.note,
            "skill": self.skill,
            "skill_hash": self.skill_hash,
            "intel": self.intel,
            "tool_trace": self.tool_trace,
            "provider": self.provider,
            "model": self.model,
            "usage": self.usage,
            "answer": self.answer,
            "duration_seconds": self.duration_seconds,
            "blind": self.blind,
            "redaction": self.redaction,
        }


def compact_trace(trace: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep what an auditor needs: which tools were called with what, not the model's free text."""
    out: List[Dict[str, Any]] = []
    for entry in trace or []:
        if not isinstance(entry, dict) or entry.get("kind") != "tool":
            continue
        arguments = entry.get("arguments")
        text = json.dumps(arguments, default=str) if not isinstance(arguments, str) else arguments
        out.append(
            {
                "name": entry.get("name"),
                "arguments": text[:MAX_TRACE_ARG_CHARS],
                "phase": entry.get("phase"),
            }
        )
        if len(out) >= MAX_TRACE_ENTRIES:
            break
    return out


class TriageRunner:
    def __init__(
        self,
        provider: Any,
        mcp_client: Any,
        *,
        agent_directory: Optional[Path] = None,
        max_tool_iterations: int = 12,
        tool_result_chars: int = MIN_TOOL_RESULT_CHARS,
        trace_chars: int = 6000,
        request_timeout_seconds: float = 180,
        repair_attempts: int = 1,
        allowed_tools: FrozenSet[str] = TRIAGE_TOOLS,
        hide_analyst_decisions: bool = True,
        mask_emails: bool = True,
        intel: Any = None,
    ) -> None:
        self.provider = provider
        self.mcp_client = mcp_client
        self.agent_directory = agent_directory
        self.allowed_tools = allowed_tools
        self.hide_analyst_decisions = hide_analyst_decisions
        self.mask_emails = mask_emails
        self.intel = intel  # an IntelService, or None when enrichment is off
        self.max_tool_iterations = max_tool_iterations
        self.tool_result_chars = max(int(tool_result_chars), MIN_TOOL_RESULT_CHARS)
        self.trace_chars = trace_chars
        self.request_timeout_seconds = request_timeout_seconds
        self.repair_attempts = repair_attempts

    def _options(self, system_prompt: str, client: Any = None) -> Dict[str, Any]:
        return {
            "mcp_client": client,
            "system_prompt": system_prompt,
            "max_tool_iterations": self.max_tool_iterations,
            "tool_result_chars": self.tool_result_chars,
            "trace_chars": self.trace_chars,
            "request_timeout_seconds": self.request_timeout_seconds,
        }

    def _load_files(self) -> Tuple[str, List[Skill]]:
        """Read at every job, so an edit to a soul or skill file applies to the next one."""
        directory = self.agent_directory or agent_dir()
        try:
            return load_soul(directory), load_skills(directory)
        except SkillError as exc:
            raise TriageError(str(exc)) from exc

    @staticmethod
    async def _fetch(client: Any, name: str, arguments: Dict[str, Any], expected: str) -> Tuple[str, Dict[str, Any]]:
        """One read before the model runs. Returns the text the model will be given and the part that was asked for."""
        try:
            text = await client.call_tool(name, arguments)
        except Exception as exc:
            raise TriageError(f"Could not read the alert from Falcon: {exc}") from exc
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            data = None
        if not isinstance(data, dict) or not isinstance(data.get(expected), dict):
            message = (data.get("message") or data.get("error")) if isinstance(data, dict) else text
            raise TriageError(f"Could not read the alert from Falcon: {name}: {str(message)[:300]}")
        return text, data[expected]

    async def run(self, detection: Dict[str, Any]) -> RunOutcome:
        """Triage one detection. Raises TriageError."""
        started = time.monotonic()
        soul, skills = self._load_files()
        # One redactor and one guarded client per job: <email-1> means the same address everywhere in it.
        redactor = Redactor(self.hide_analyst_decisions, self.mask_emails)
        client = GuardedToolClient(self.mcp_client, self.allowed_tools, redactor) if self.mcp_client is not None else None

        detail_text = host_text = ""
        alert: Dict[str, Any] = {}
        prefetched: List[Dict[str, Any]] = []
        if client is not None:
            reads = [("get_detection_details", {"detection_id": detection.get("id")}, "detection")]
            if detection.get("endpoint_id"):
                reads.append(("get_endpoint_summary", {"endpoint_id": detection["endpoint_id"]}, "endpoint"))
            for name, arguments, expected in reads:
                text, found = await self._fetch(client, name, arguments, expected)
                prefetched.append({"kind": "tool", "name": name, "arguments": arguments, "phase": "prefetch"})
                if name == "get_detection_details":
                    detail_text, alert = text, found.get("falcon_alert") or {}
                else:
                    host_text = text

        skill = select_skill(skills, alert)
        # Plain code, before the model: it gets no tool for this, so an alert cannot make it send anything out.
        enrichment = await enrich(self.intel, alert, detection)
        skill = with_intel_check(skill, enrichment.hit)
        system_prompt = build_system_prompt(soul, skill)
        prompt = redactor.text(build_prompt(detection, detail_text, host_text, enrichment.block))
        result = await self.provider.complete(prompt, **self._options(system_prompt, client))
        if not result.success:
            raise TriageError(f"LLM run failed: {result.error or 'unknown error'}")

        usage = dict(result.usage or {})
        answer = result.text or ""
        repaired = False
        verdict: Optional[Verdict] = None
        problem = ""
        for attempt in range(self.repair_attempts + 1):
            try:
                verdict = parse_verdict(answer)
                break
            except VerdictError as exc:
                problem = str(exc)
                if attempt >= self.repair_attempts:
                    break
                logger.info("Verdict not usable (%s); asking the model to fix it", problem)
                repair = await self.provider.complete(
                    REPAIR_TEMPLATE.format(
                        problem=problem, previous=answer[-6000:], output_instructions=output_instructions(skill)
                    ),
                    **self._options(system_prompt),
                )
                if not repair.success:
                    raise TriageError(f"LLM repair call failed: {repair.error or 'unknown error'}")
                repaired = True
                answer = repair.text or ""
                usage["repair_usage"] = dict(repair.usage or {})
        if verdict is None:
            raise TriageError(f"No usable verdict: {problem}")

        # Quotes are looked up in what the model was given: the stored alert fields and every tool result.
        seen = [redactor.text(alert_for_prompt(detection)), *client.seen] if client is not None else []
        if enrichment.seen:
            seen.append(redactor.text(enrichment.seen))
        return RunOutcome(
            verdict=verdict,
            score=score(verdict.verdict, verdict.checks, verdict.extra_findings, skill, seen),
            answer=answer,
            provider=result.provider,
            model=result.model,
            usage=usage,
            tool_trace=compact_trace(prefetched + list(result.trace or [])),
            tool_calls=int(result.tool_calls or 0),
            repaired=repaired,
            duration_seconds=round(time.monotonic() - started, 2),
            blind=redactor.blind,
            redaction={**redactor.report(), "blocked_tools": list(client.blocked) if client is not None else []},
            skill=skill.name,
            skill_hash=skill.digest,
            intel=enrichment.record,
        )
