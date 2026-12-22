"""
TriageRunner: run the agent on one detection and turn its answer into a scored finding.

One job: load the persona and the skills, fetch the alert and its host through the guard, ask the model to propose
a bounded NGSIEM query, execute it in the backend, then let the model investigate and check its quotes against
what it was given (see ``scoring``). The prompt is assembled in ``prompt``.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from ..core.logging import get_logger
from ..integrations.edr.falcon.ngsiem_query import validate_ngsiem_query
from .decoder import decode_commands, decoded_seen_json, render_decoded_block
from .fleet import fleet_blast_radius, render_fleet_block
from .guard import TRIAGE_TOOLS, GuardedToolClient
from .intel import enrich, hit_source_quotes, with_intel_check
from .ngsiem import (
    MAX_NGSIEM_WINDOW_HOURS,
    NGSIEM_QUERY_PLANNER_SYSTEM_PROMPT,
    build_ngsiem_query_prompt,
    build_ngsiem_query_repair_prompt,
    build_ngsiem_window,
    distill_ngsiem_events,
    format_ngsiem_for_prompt,
    parse_ngsiem_query_plan,
    prioritize_ngsiem_events,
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
    cti: Optional[Dict[str, Any]] = None  # multi-IOC and D3FEND context from Vareon CTI; None = did not run
    ngsiem: Optional[Dict[str, Any]] = None  # bounded NGSIEM search and the telemetry shown to the model
    decoded: Optional[List[Dict[str, Any]]] = None  # decoded command-line payloads shown to the model
    fleet: Optional[Dict[str, Any]] = None  # local cross-host prevalence context shown to the model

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
            "cti": self.cti,
            "ngsiem": self.ngsiem,
            "decoded": self.decoded,
            "fleet": self.fleet,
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


def _merge_ngsiem_costs(primary: Any, fallback: Any) -> Dict[str, Any]:
    """Sum numeric cost fields from two searches while retaining other metadata."""
    combined = dict(primary) if isinstance(primary, dict) else {}
    if not isinstance(fallback, dict):
        return combined
    for key, value in fallback.items():
        previous = combined.get(key)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and isinstance(previous, (int, float))
            and not isinstance(previous, bool)
        ):
            combined[key] = previous + value
        elif key not in combined:
            combined[key] = value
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
        fleet_engine: Any = None,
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
        self.fleet_engine = fleet_engine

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
    ) -> Tuple[Optional[Dict[str, Any]], str, List[Dict[str, Any]], Dict[str, Any]]:
        """Ask the model for bounded CQL, then let the backend validate and execute it."""
        if self.mcp_client is None:
            return None, "", [], {}
        try:
            tools = await self.mcp_client.list_tools()
        except Exception as exc:
            logger.warning("Could not list MCP tools for NGSIEM triage search: %s", exc)
            unavailable = {"status": "error", "error": str(exc)[:300]}
            text = json.dumps(redactor.tool_result(unavailable), ensure_ascii=False)
            return unavailable, text, [], {}
        if not any(tool.get("name") == "search_ngsiem" for tool in tools):
            unavailable = {
                "status": "unavailable",
                "error": "The configured MCP server does not expose the NGSIEM search tool",
            }
            text = json.dumps(redactor.tool_result(unavailable), ensure_ascii=False)
            return unavailable, text, [], {}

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
            return base, json.dumps(base, ensure_ascii=False), [], {}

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
            return failed, text, [], {}
        planner_usage = dict(plan.usage or {})
        if not plan.success:
            error = plan.error or "LLM query planner returned an unsuccessful response"
            logger.warning("NGSIEM query planning failed for detection %s: %s", detection.get("id"), error)
            failed = {**base, "status": "error", "error": str(error)[:300]}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, [], planner_usage
        proposed_plan_text = redactor.text(plan.text or "")
        repair_attempts = 0
        while True:
            try:
                proposed_query = parse_ngsiem_query_plan(proposed_plan_text)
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
                    return failed, text, [], planner_usage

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
                    return failed, text, [], planner_usage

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
                    return failed, text, [], planner_usage
                proposed_plan_text = redactor.text(repair.text or "")

        if repair_attempts:
            base["query_repair_attempts"] = repair_attempts
        try:
            start, end = build_ngsiem_window(
                detection.get("created_at"),
                window_hours=self.ngsiem_max_window_hours,
                max_window_hours=self.ngsiem_max_window_hours,
            )
        except ValueError as exc:
            base["reason"] = str(exc)
            return base, json.dumps(base, ensure_ascii=False), [], planner_usage

        base["query_source"] = "llm"
        arguments = {"query_string": query, "start": start, "end": end}
        base.update({
            "query": query,
            "start": start,
            "end": end,
            "window_hours": self.ngsiem_max_window_hours,
        })
        traces: List[Dict[str, Any]] = []

        async def execute_search(
            search_query: str, phase: str
        ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            search_arguments = {"query_string": search_query, "start": start, "end": end}
            traces.append({
                "kind": "tool",
                "name": "search_ngsiem",
                "arguments": search_arguments,
                "phase": phase,
            })
            try:
                raw_result = await self.mcp_client.call_tool("search_ngsiem", search_arguments)
            except Exception as exc:
                logger.warning(
                    "Falcon NGSIEM search failed for detection %s (%s): %s",
                    detection.get("id"),
                    phase,
                    exc,
                )
                return None, str(exc)[:300] or "Falcon NGSIEM search failed"

            try:
                parsed = json.loads(raw_result)
            except (TypeError, ValueError):
                parsed = {"error": str(raw_result)[:300]}
            if not isinstance(parsed, dict) or parsed.get("success") is not True:
                error = (
                    parsed.get("message") or parsed.get("error")
                    if isinstance(parsed, dict)
                    else str(parsed)
                )
                logger.warning(
                    "Falcon NGSIEM search failed for detection %s (%s): %s",
                    detection.get("id"),
                    phase,
                    error,
                )
                return None, str(error or "Invalid NGSIEM response")[:300]
            if not isinstance(parsed.get("events"), list):
                return None, "Invalid NGSIEM events response"
            return parsed, None

        def result_event_count(search_result: Dict[str, Any]) -> int:
            count = search_result.get("event_count")
            if isinstance(count, int) and not isinstance(count, bool):
                return count
            if isinstance(count, str) and count.strip().isdigit():
                return int(count.strip())
            return len(search_result["events"])

        def attempt_record(
            source: str, search_query: str, search_result: Dict[str, Any]
        ) -> Dict[str, Any]:
            return {
                "query_source": source,
                "query": search_query,
                "search_id": search_result.get("search_id"),
                "event_count": result_event_count(search_result),
                "costs": search_result.get("costs") or {},
            }

        result, search_error = await execute_search(query, "backend_execute")
        if search_error:
            failed = {**base, "status": "error", "error": search_error}
            text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
            return failed, text, traces, planner_usage
        assert result is not None
        events = result["events"]
        search_costs = result.get("costs") or {}
        search_warnings = result.get("warnings") or []

        endpoint_only_query = validate_ngsiem_query("", expected_endpoint_id=endpoint_id)
        if not events and result_event_count(result) == 0 and query != endpoint_only_query:
            attempts = [attempt_record("llm", query, result)]
            base.update({
                "query_fallback": True,
                "query_fallback_status": "running",
                "costs": search_costs,
            })
            fallback_result, fallback_error = await execute_search(
                endpoint_only_query,
                "backend_fallback",
            )
            if fallback_error:
                attempts.append({
                    "query_source": "endpoint_fallback",
                    "query": endpoint_only_query,
                    "status": "error",
                    "error": fallback_error,
                })
                base.update({
                    "query_fallback_status": "error",
                    "query_attempts": attempts,
                })
                failed = {
                    **base,
                    "status": "error",
                    "error": f"Endpoint-only NGSIEM retry failed: {fallback_error}",
                }
                text = json.dumps(redactor.tool_result(failed), ensure_ascii=False, default=str)
                return failed, text, traces, planner_usage

            assert fallback_result is not None
            attempts.append(attempt_record("endpoint_fallback", endpoint_only_query, fallback_result))
            base.update({
                "query_source": "endpoint_fallback",
                "query": endpoint_only_query,
                "query_fallback_status": "complete",
                "query_attempts": attempts,
            })
            search_costs = _merge_ngsiem_costs(search_costs, fallback_result.get("costs"))
            first_warnings = result.get("warnings")
            fallback_warnings = fallback_result.get("warnings")
            search_warnings = [
                *(first_warnings if isinstance(first_warnings, list) else []),
                *(fallback_warnings if isinstance(fallback_warnings, list) else []),
            ]
            result = fallback_result
            events = result["events"]

        record: Dict[str, Any] = {
            **base,
            "status": "complete",
            "repository": result.get("repository"),
            "search_id": result.get("search_id"),
            "event_count": result.get("event_count", len(events)),
            "costs": search_costs,
            "warnings": search_warnings,
            "events": [],
            "events_truncated": False,
        }
        redacted = redactor.tool_result(record)
        prioritized = prioritize_ngsiem_events(events[:100])
        redacted_pool = [redactor.tool_result(event) for event in prioritized]
        for event in redacted_pool:
            candidate = {**redacted, "events": [*redacted["events"], event]}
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
        distilled = distill_ngsiem_events(redacted_pool)
        text = format_ngsiem_for_prompt(redacted, distilled, max_chars=MAX_NGSIEM_CONTEXT_CHARS)
        return redacted, text, traces, planner_usage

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
            prefetched.extend(ngsiem_trace)

        skill = select_skill(skills, alert)
        decoded_artifacts = decode_commands(alert, detection, ngsiem)
        decoded_block = render_decoded_block(decoded_artifacts)
        fleet_ctx: Optional[Dict[str, Any]] = None
        if self.fleet_engine is not None:
            try:
                engine = self.fleet_engine() if callable(self.fleet_engine) else self.fleet_engine
                fleet_ctx = await asyncio.to_thread(fleet_blast_radius, engine, detection, alert)
            except Exception as exc:  # noqa: BLE001 - optional enrichment never fails triage
                logger.debug("Fleet context lookup skipped: %s", type(exc).__name__)
        fleet_block = render_fleet_block(fleet_ctx)
        # Plain code, before the model: it gets no tool for this, so an alert cannot make it send anything out.
        enrichment = await enrich(
            self.intel,
            alert,
            detection,
            ngsiem=ngsiem,
            decoded_artifacts=decoded_artifacts,
        )
        skill = with_intel_check(skill, enrichment.hit)
        system_prompt = build_system_prompt(soul, skill)
        prompt = redactor.text(build_prompt(
            detection,
            detail_text,
            host_text,
            enrichment.block,
            ngsiem_text=ngsiem_text,
            cti_text=enrichment.cti_block,
            decoded_text=decoded_block,
            fleet_text=fleet_block,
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
            seen.extend(redactor.text(entry) for entry in hit_source_quotes(enrichment.seen))
        if enrichment.cti_seen:
            seen.append(redactor.text(enrichment.cti_seen))
            seen.extend(redactor.text(entry) for entry in hit_source_quotes(enrichment.cti_seen))
        if ngsiem:
            seen.append(json.dumps(ngsiem, ensure_ascii=False, default=str))
        if ngsiem_text:
            first_line = ngsiem_text.splitlines()[0].strip()
            if first_line.startswith('{"distilled_telemetry"'):
                seen.append(first_line)
        if decoded_artifacts:
            seen.append(redactor.text(decoded_seen_json(decoded_artifacts)))
        if fleet_ctx:
            seen.append(redactor.text(json.dumps(fleet_ctx, ensure_ascii=False)))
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
            cti=enrichment.cti_record,
            ngsiem=ngsiem,
            decoded=redactor.tool_result(decoded_artifacts) if decoded_artifacts else None,
            fleet=redactor.tool_result(fleet_ctx) if fleet_ctx else None,
        )
