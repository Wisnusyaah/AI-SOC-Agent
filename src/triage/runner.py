"""
TriageRunner: run the agent on one detection and turn its answer into a scored finding.

One job: load the persona and the skills, fetch the alert and its host through the guard, ask the model to propose
a bounded NGSIEM query, execute it in the backend, then let the model investigate and check its quotes against
what it was given (see ``scoring``). The prompt is assembled in ``prompt``.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from ..core.logging import get_logger
from ..integrations.edr.falcon.ngsiem_query import validate_ngsiem_query
from .guard import TRIAGE_TOOLS, GuardedToolClient
from .intel import enrich, with_intel_check
from .ngsiem import (
    MAX_NGSIEM_WINDOW_HOURS,
    build_ngsiem_query_repair_prompt,
    NGSIEM_QUERY_PLANNER_SYSTEM_PROMPT,
    build_ngsiem_query_prompt,
    build_ngsiem_window,
    parse_ngsiem_query_plan,
    validate_ngsiem_max_window_hours,
)
from .prompt import alert_for_prompt, build_prompt, build_system_prompt, output_instructions
from .redact import Redactor
from .scoring import Score, score
from .skills import Skill, SkillError, agent_dir, load_skills, load_soul, select_skill
from .verdict import Verdict, VerdictError, parse_verdict

logger = get_logger("sami.triage.runner")

MAX_TRACE_ENTRIES = 60
MAX_TRACE_ARG_CHARS = 300
MIN_TOOL_RESULT_CHARS = 20000  # a whole Falcon alert is often longer than the chat's 8,000
MAX_NGSIEM_CONTEXT_CHARS = 20000
NGSIEM_QUERY_REPAIR_ATTEMPTS = 1
_USAGE_TOKEN_FIELDS = (
    "input_tokens", "cached_input_tokens", "cache_write_tokens", "output_tokens",
    "total_tokens", "prompt_tokens", "completion_tokens",
)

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
    ngsiem: Optional[Dict[str, Any]] = None  # bounded NGSIEM search and the telemetry shown to the model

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
            "ngsiem": self.ngsiem,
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


def _combined_usage(main: Dict[str, Any], query_planner: Dict[str, Any]) -> Dict[str, Any]:
    """Include query-planning tokens in the triage run's aggregate usage."""
    combined = _merge_usage_counts(query_planner, main)
    if not query_planner:
        return combined
    combined["ngsiem_query_planner"] = dict(query_planner)
    return combined


def _merge_usage_counts(main: Dict[str, Any], additional: Dict[str, Any]) -> Dict[str, Any]:
    combined = dict(main or {})
    additional = dict(additional or {})
    for key in _USAGE_TOKEN_FIELDS:
        values = [value for value in (combined.get(key), additional.get(key)) if isinstance(value, (int, float))]
        if values:
            combined[key] = sum(values)
    if "rounds" in combined or "rounds" in additional:
        combined["rounds"] = list(combined.get("rounds") or []) + list(additional.get("rounds") or [])
    return combined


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
        ngsiem_max_window_hours: int = MAX_NGSIEM_WINDOW_HOURS,
    ) -> None:
        validate_ngsiem_max_window_hours(ngsiem_max_window_hours)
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
        self.ngsiem_max_window_hours = ngsiem_max_window_hours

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

    async def _search_ngsiem(
        self,
        detection: Dict[str, Any],
        alert: Dict[str, Any],
        detail_text: str,
        host_text: str,
        redactor: Redactor,
    ) -> Tuple[Optional[Dict[str, Any]], str, Optional[Dict[str, Any]], Dict[str, Any]]:
        """Ask the model for bounded CQL, then let the backend validate and execute it."""
        if self.mcp_client is None:
            return None, "", None, {}
        try:
            tools = await self.mcp_client.list_tools()
        except Exception as exc:
            logger.warning("Could not list MCP tools for NGSIEM triage search: %s", exc)
            unavailable = {"status": "error", "error": str(exc)[:300]}
            text = json.dumps(redactor.tool_result(unavailable), ensure_ascii=False)
            return unavailable, text, None, {}
        if not any(tool.get("name") == "search_ngsiem" for tool in tools):
            unavailable = {
                "status": "unavailable",
                "error": "The configured MCP server does not expose the NGSIEM search tool",
            }
            text = json.dumps(redactor.tool_result(unavailable), ensure_ascii=False)
            return unavailable, text, None, {}

        base: Dict[str, Any] = {"status": "skipped"}
        try:
            alert_device = alert.get("device")
            endpoint_id = detection.get("endpoint_id") or (
                alert_device.get("device_id") if isinstance(alert_device, dict) else ""
            )
            endpoint_id = str(endpoint_id or "")
            validate_ngsiem_query(f'aid="{endpoint_id}"', expected_endpoint_id=endpoint_id)
        except ValueError as exc:
            base["reason"] = str(exc)
            return base, json.dumps(base, ensure_ascii=False), None, {}

        planner_prompt = build_ngsiem_query_prompt(
            endpoint_id,
            redactor.text(alert_for_prompt(detection)),
            detail_text,
            host_text,
            self.ngsiem_max_window_hours,
        )
        try:
            plan = await self.provider.complete(
                planner_prompt,
                **self._options(NGSIEM_QUERY_PLANNER_SYSTEM_PROMPT),
            )
        except Exception as exc:
            logger.warning("NGSIEM query planning failed for detection %s: %s", detection.get("id"), exc)
            failed = {**base, "status": "error", "error": f"LLM query planning failed: {str(exc)[:300]}"}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, None, {}
        planner_usage = dict(plan.usage or {})
        if not plan.success:
            error = plan.error or "LLM query planner returned an unsuccessful response"
            logger.warning("NGSIEM query planning failed for detection %s: %s", detection.get("id"), error)
            failed = {**base, "status": "error", "error": str(error)[:300]}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, None, planner_usage
        proposed_plan_text = redactor.text(plan.text or "")
        repair_attempts = 0
        while True:
            try:
                proposed_query, window_hours = parse_ngsiem_query_plan(
                    proposed_plan_text,
                    max_window_hours=self.ngsiem_max_window_hours,
                )
                query = validate_ngsiem_query(proposed_query, expected_endpoint_id=endpoint_id)
                break
            except ValueError as exc:
                validation_error = str(exc)
                if repair_attempts >= NGSIEM_QUERY_REPAIR_ATTEMPTS:
                    logger.warning(
                        "LLM NGSIEM plan remains invalid after repair for detection %s: %s",
                        detection.get("id"),
                        validation_error,
                    )
                    failed = {
                        **base,
                        "status": "error",
                        "error": f"LLM plan remains invalid after repair: {validation_error[:240]}",
                        "query_repair_attempts": repair_attempts,
                    }
                    text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
                    return failed, text, None, planner_usage

                repair_attempts += 1
                repair_prompt = build_ngsiem_query_repair_prompt(
                    planner_prompt,
                    proposed_plan_text,
                    validation_error,
                )
                try:
                    repair = await self.provider.complete(
                        repair_prompt,
                        **self._options(NGSIEM_QUERY_PLANNER_SYSTEM_PROMPT),
                    )
                except Exception as repair_error:
                    logger.warning(
                        "LLM NGSIEM query repair failed for detection %s: %s",
                        detection.get("id"),
                        repair_error,
                    )
                    failed = {
                        **base,
                        "status": "error",
                        "error": f"LLM query repair failed: {str(repair_error)[:240]}",
                        "query_repair_attempts": repair_attempts,
                    }
                    text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
                    return failed, text, None, planner_usage

                planner_usage = _merge_usage_counts(planner_usage, dict(repair.usage or {}))
                if not repair.success:
                    error = repair.error or "LLM query repair returned an unsuccessful response"
                    logger.warning(
                        "LLM NGSIEM query repair failed for detection %s: %s",
                        detection.get("id"),
                        error,
                    )
                    failed = {
                        **base,
                        "status": "error",
                        "error": f"LLM query repair failed: {str(error)[:240]}",
                        "query_repair_attempts": repair_attempts,
                    }
                    text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
                    return failed, text, None, planner_usage
                proposed_plan_text = redactor.text(repair.text or "")

        if repair_attempts:
            base["query_repair_attempts"] = repair_attempts
        try:
            start, end = build_ngsiem_window(
                detection.get("created_at"),
                window_hours=window_hours,
                max_window_hours=self.ngsiem_max_window_hours,
            )
        except ValueError as exc:
            base["reason"] = str(exc)
            return base, json.dumps(base, ensure_ascii=False), None, planner_usage

        base["query_source"] = "llm"
        arguments = {"query_string": query, "start": start, "end": end}
        base.update({"query": query, "start": start, "end": end, "window_hours": window_hours})
        trace = {"kind": "tool", "name": "search_ngsiem", "arguments": arguments, "phase": "backend_execute"}
        try:
            raw = await self.mcp_client.call_tool("search_ngsiem", arguments)
        except Exception as exc:
            logger.warning("Falcon NGSIEM search failed for detection %s: %s", detection.get("id"), exc)
            failed = {**base, "status": "error", "error": str(exc)[:300]}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, trace, planner_usage

        try:
            result = json.loads(raw)
        except (TypeError, ValueError):
            result = {"error": str(raw)[:300]}
        if not isinstance(result, dict) or result.get("success") is not True:
            error = result.get("message") or result.get("error") if isinstance(result, dict) else str(result)
            logger.warning("Falcon NGSIEM search failed for detection %s: %s", detection.get("id"), error)
            failed = {**base, "status": "error", "error": str(error or "Invalid NGSIEM response")[:300]}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, trace, planner_usage

        events = result.get("events")
        if not isinstance(events, list):
            failed = {**base, "status": "error", "error": "Invalid NGSIEM events response"}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, trace, planner_usage

        record: Dict[str, Any] = {
            **base,
            "status": "complete",
            "repository": result.get("repository"),
            "search_id": result.get("search_id"),
            "event_count": result.get("event_count", len(events)),
            "costs": result.get("costs") or {},
            "warnings": result.get("warnings") or [],
            "events": [],
            "events_truncated": False,
        }
        redacted = redactor.tool_result(record)
        for event in events[:100]:
            candidate = {**redacted, "events": [*redacted["events"], redactor.tool_result(event)]}
            if len(json.dumps(candidate, ensure_ascii=False, default=str)) > MAX_NGSIEM_CONTEXT_CHARS:
                record["events_truncated"] = True
                break
            redacted = candidate
        returned_count = redacted.get("event_count")
        try:
            more_events = int(returned_count) > len(redacted["events"])
        except (TypeError, ValueError):
            more_events = False
        if len(events) >= 100 or len(events) > len(redacted["events"]) or more_events:
            redacted["events_truncated"] = True
        text = json.dumps(redacted, ensure_ascii=False, default=str)
        return redacted, text, trace, planner_usage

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
        client = (
            GuardedToolClient(
                self.mcp_client,
                self.allowed_tools,
                redactor,
                detection_id=str(detection.get("id") or "") or None,
            )
            if self.mcp_client is not None
            else None
        )

        detail_text = host_text = ""
        alert: Dict[str, Any] = {}
        prefetched: List[Dict[str, Any]] = []
        ngsiem: Optional[Dict[str, Any]] = None
        ngsiem_text = ""
        ngsiem_planner_usage: Dict[str, Any] = {}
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

            ngsiem, ngsiem_text, ngsiem_trace, ngsiem_planner_usage = await self._search_ngsiem(
                detection, alert, detail_text, host_text, redactor
            )
            if ngsiem_trace is not None:
                prefetched.append(ngsiem_trace)

        skill = select_skill(skills, alert)
        # Plain code, before the model: it gets no tool for this, so an alert cannot make it send anything out.
        enrichment = await enrich(self.intel, alert, detection)
        skill = with_intel_check(skill, enrichment.hit)
        system_prompt = build_system_prompt(soul, skill)
        prompt = redactor.text(build_prompt(
            detection, detail_text, host_text, enrichment.block, ngsiem_text=ngsiem_text
        ))
        result = await self.provider.complete(prompt, **self._options(system_prompt, client))
        if not result.success:
            raise TriageError(f"LLM run failed: {result.error or 'unknown error'}")

        usage = _combined_usage(dict(result.usage or {}), ngsiem_planner_usage)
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
        if ngsiem_text:
            seen.append(ngsiem_text)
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
            ngsiem=ngsiem,
        )
