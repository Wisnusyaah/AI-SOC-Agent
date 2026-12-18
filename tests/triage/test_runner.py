from datetime import datetime, timezone
import json
import shutil
from pathlib import Path

import pytest

from src.llm.base import LLMResult
from src.triage.guard import TRIAGE_TOOLS, GuardedToolClient
from src.triage.prompt import alert_for_prompt
from src.triage.runner import TriageError, TriageRunner, compact_trace

DETECTION = {
    "id": "cid:ind:aid:1001",
    "endpoint_id": "dev-001",
    "created_at": "2026-11-19T02:14:09+00:00",
    "severity": "High",
    "description": "Suspicious PowerShell",
    "file_hash": "abc123",
    "process": {"pid": 4242, "name": "powershell.exe", "command_line": "powershell -enc AAAA", "user": "jdoe"},
    "duplicate_count": 2,
    "raw": {"huge": "x" * 50000},
}

GOOD = {
    "verdict": "suspicious", "summary": "Perintah ter-encode.",
    "assessment": {
        "what_happened": "PowerShell ter-encode",
        "rule_fit": {"status": "matches", "reason": "Rule cocok dengan perintah yang teramati."},
        "authorization": "belum diketahui",
        "impact": "belum jelas",
        "unknowns": [],
    },
    "checks": [], "extra_findings": [],
    "recommendations": [{"kind": "investigate", "detail": "Decode isinya"}],
}

ALERT_DETAIL = {"success": True, "detection": {"id": "cid:ind:aid:1001", "falcon_alert": {
    "name": "MacCustomTemplateCriticalPattern", "rule_group_name": "Example DLP Rule Group",
    "cmdline": "uninstall.sh", "user_name": "root", "pattern_disposition_description": "Detection, standard detection.",
    "status": "closed", "resolution": "false_positive", "user_principal": "jane@corp.id",
}}}
HOST = {"success": True, "endpoint": {"id": "dev-001", "hostname": "FIN-WS-042", "is_isolated": False}}


def answer(obj=GOOD, before="Reasoning.\n"):
    return f"{before}```json\n{json.dumps(obj)}\n```"


class FakeProvider:
    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    async def complete(self, prompt, **kwargs):
        self.calls.append({"prompt": prompt, **kwargs})
        return self.results.pop(0)


def ok(text, **kwargs):
    return LLMResult(success=True, text=text, provider="fake", model="m1", tool_calls=3,
                     usage={"total_tokens": 100}, trace=kwargs.get("trace", []))


@pytest.mark.asyncio
async def test_a_good_answer_becomes_a_verdict():
    provider = FakeProvider(ok(answer(), trace=[
        {"kind": "think", "text": "hmm"},
        {"kind": "tool", "name": "get_detection_details", "arguments": {"detection_id": "x"}, "phase": "call"},
    ]))
    outcome = await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)
    assert outcome.verdict.verdict == "suspicious" and not outcome.repaired
    assert outcome.finding()["model"] == "m1" and outcome.finding()["usage"] == {"total_tokens": 100}
    assert [(t["name"], t["phase"]) for t in outcome.tool_trace] == [
        ("get_detection_details", "prefetch"), ("get_endpoint_summary", "prefetch"), ("get_detection_details", "call")]
    assert isinstance(provider.calls[0]["mcp_client"], GuardedToolClient)  # tools go through the guard


def test_only_a_few_alert_fields_start_the_prompt():
    start = alert_for_prompt(DETECTION)
    assert "powershell -enc AAAA" in start and "xxxxx" not in start
    assert json.loads(start)["duplicate_count"] == 2


@pytest.mark.asyncio
async def test_a_bad_answer_gets_one_repair_without_tools():
    provider = FakeProvider(ok("I think it is bad."), ok(answer(before="")))
    outcome = await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)
    assert outcome.repaired and outcome.verdict.verdict == "suspicious"
    repair_call = provider.calls[1]
    assert repair_call["mcp_client"] is None
    assert "No JSON verdict" in repair_call["prompt"] and "I think it is bad." in repair_call["prompt"]
    assert "repair_usage" in outcome.usage


@pytest.mark.asyncio
async def test_still_no_verdict_after_the_repair_fails_the_run():
    provider = FakeProvider(ok("nope"), ok("still nope"))
    with pytest.raises(TriageError, match="No usable verdict"):
        await TriageRunner(provider, mcp_client=None).run(DETECTION)


@pytest.mark.asyncio
async def test_a_provider_error_fails_the_run():
    provider = FakeProvider(LLMResult(success=False, text="", error="401 unauthorized"))
    with pytest.raises(TriageError, match="401 unauthorized"):
        await TriageRunner(provider, mcp_client=None).run(DETECTION)


@pytest.mark.asyncio
async def test_a_provider_error_during_repair_fails_the_run():
    provider = FakeProvider(ok("nope"), LLMResult(success=False, text="", error="timeout"))
    with pytest.raises(TriageError, match="repair call failed"):
        await TriageRunner(provider, mcp_client=None).run(DETECTION)


def test_compact_trace_keeps_only_tool_calls_and_trims_arguments():
    trace = [{"kind": "tool", "name": "t", "arguments": "a" * 1000, "phase": "call"}] * 100
    out = compact_trace(trace + [{"kind": "status", "text": "x"}])
    assert len(out) == 60 and len(out[0]["arguments"]) == 300


# -- what the model may see and do ---------------------------------------------------------
class ToolListingProvider(FakeProvider):
    """Asks the client it is given what tools it offers, like a real provider does."""

    def __init__(self, *results, inner):
        super().__init__(*results)
        self.inner = inner
        self.offered = None

    async def complete(self, prompt, **kwargs):
        client = kwargs.get("mcp_client")
        if client is not None:
            self.offered = sorted(t["name"] for t in await client.list_tools())
        return await super().complete(prompt, **kwargs)


class InnerClient:
    def __init__(self, detail=ALERT_DETAIL, host=HOST):
        self.results = {"get_detection_details": detail, "get_endpoint_summary": host}
        self.calls = []

    async def list_tools(self):
        return [{"name": n} for n in sorted(TRIAGE_TOOLS | {"save_case_runbook", "execute_rule"})]

    async def call_tool(self, name, arguments=None):
        self.calls.append(name)
        result = self.results.get(name, {})
        return result if isinstance(result, str) else json.dumps(result)


class NgsiemInnerClient(InnerClient):
    def __init__(self, search_result=None):
        super().__init__()
        self.search_result = search_result or {
            "success": True,
            "search_id": "job-123",
            "event_count": 1,
            "events": [{"aid": "dev-001", "CommandLine": "powershell.exe -enc AAAA"}],
            "costs": {"staticCost": 1.5},
            "warnings": [],
        }
        self.search_arguments = None

    async def list_tools(self):
        return [{"name": n} for n in sorted(TRIAGE_TOOLS | {"search_ngsiem"})]

    async def call_tool(self, name, arguments=None):
        if name == "search_ngsiem":
            self.search_arguments = arguments
            return json.dumps(self.search_result)
        return await super().call_tool(name, arguments)


class SequencedNgsiemInnerClient(NgsiemInnerClient):
    def __init__(self, search_results):
        super().__init__(search_results[0])
        self.search_results = list(search_results)
        self.search_calls = []

    async def call_tool(self, name, arguments=None):
        if name == "search_ngsiem":
            self.search_calls.append(arguments)
            return json.dumps(self.search_results.pop(0))
        return await super().call_tool(name, arguments)


@pytest.mark.asyncio
async def test_the_prompt_has_no_email_addresses():
    provider = FakeProvider(ok(answer()))
    detection = {**DETECTION, "process": {**DETECTION["process"], "user": "jane@corp.id"}}
    await TriageRunner(provider, mcp_client=None).run(detection)
    prompt = provider.calls[0]["prompt"]
    assert "@" not in prompt and "<email-1>" in prompt


@pytest.mark.asyncio
async def test_the_provider_is_offered_only_the_triage_tools():
    provider = ToolListingProvider(ok(answer()), inner=None)
    await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)
    assert provider.offered == sorted(TRIAGE_TOOLS)


@pytest.mark.asyncio
async def test_the_outcome_reports_what_was_done():
    provider = FakeProvider(ok(answer()))
    detection = {**DETECTION, "process": {**DETECTION["process"], "user": "jane@corp.id"}}
    finding = (await TriageRunner(provider, mcp_client=None).run(detection)).finding()
    assert finding["blind"] is True
    assert finding["redaction"] == {"emails_masked": 1, "fields_hidden": 0, "masking": True, "blocked_tools": []}


@pytest.mark.asyncio
async def test_switches_off_are_recorded():
    provider = FakeProvider(ok(answer()))
    detection = {**DETECTION, "process": {**DETECTION["process"], "user": "jane@corp.id"}}
    runner = TriageRunner(provider, mcp_client=None, hide_analyst_decisions=False, mask_emails=False)
    finding = (await runner.run(detection)).finding()
    assert finding["blind"] is False
    assert "jane@corp.id" in provider.calls[0]["prompt"]
    assert finding["redaction"]["emails_masked"] == 0
    assert finding["redaction"]["masking"] is False  # not just "none found": it was switched off


@pytest.mark.asyncio
async def test_a_non_ascii_address_in_the_prompt_is_masked_whole_and_not_json_escaped():
    provider = FakeProvider(ok(answer()))
    detection = {**DETECTION, "process": {**DETECTION["process"], "user": "josé.garcía@corp.id"}}
    await TriageRunner(provider, mcp_client=None).run(detection)
    prompt = provider.calls[0]["prompt"]
    assert "@" not in prompt and "\\u00" not in prompt and "josé" not in prompt and "garcía" not in prompt
    assert "<email-1>" in prompt


# -- assessment, skills and evidence -----------------------------------------------
def quoted(*pairs, verdict="benign"):
    checks = [{"id": i, "status": "answered", "answer": "jawaban", "quote": q} for i, q in pairs]
    return answer({**GOOD, "verdict": verdict, "checks": checks})


@pytest.mark.asyncio
async def test_the_alert_is_fetched_before_the_model_runs_and_goes_through_the_redactor():
    inner = InnerClient()
    provider = FakeProvider(ok(answer()))
    await TriageRunner(provider, mcp_client=inner).run(DETECTION)
    assert inner.calls == ["get_detection_details", "get_endpoint_summary"]
    prompt = provider.calls[0]["prompt"]
    assert "uninstall.sh" in prompt and "FIN-WS-042" in prompt
    assert "false_positive" not in prompt and "@" not in prompt  # blind and masked, before the model sees it


@pytest.mark.asyncio
async def test_the_skill_is_chosen_from_the_alert_rule():
    provider = FakeProvider(ok(answer()))
    outcome = await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)
    assert outcome.skill == "dlp-removal" and len(outcome.skill_hash) == 12
    assert "## Skill: dlp-removal" in provider.calls[0]["system_prompt"]
    assert [c["id"] for c in outcome.score.checks] == ["aktor", "aksi", "izin", "pasang_ulang", "terkait"]


@pytest.mark.asyncio
async def test_counted_quotes_give_the_percentage_and_become_the_evidence():
    provider = FakeProvider(ok(quoted(
        ("aktor", "user_name: root"), ("aksi", "uninstall.sh"), ("izin", "Detection, standard detection."),
        ("terkait", "this text is not in the data"), verdict="suspicious")))
    finding = (await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)).finding()
    assert (finding["checks_answered"], finding["checks_total"], finding["confidence"]) == (3, 5, "medium")
    assert finding["evidence"] == ["user_name: root", "uninstall.sh", "Detection, standard detection."]
    assert [c["status"] for c in finding["checks"]] == ["counted", "counted", "counted", "unknown", "unverified"]
    assert finding["assessment"]["what_happened"] == "PowerShell ter-encode"


@pytest.mark.asyncio
async def test_a_missing_mandatory_check_downgrades_the_verdict():
    provider = FakeProvider(ok(quoted(("aktor", "root"), verdict="true_positive")))
    finding = (await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)).finding()
    assert (finding["verdict"], finding["model_verdict"]) == ("suspicious", "true_positive")
    assert "aksi" in finding["verdict_note"]
    assert "izin" not in finding["verdict_note"]


@pytest.mark.asyncio
async def test_a_value_the_analyst_wrote_cannot_be_quoted():
    provider = FakeProvider(ok(quoted(("izin", "false_positive"))))
    finding = (await TriageRunner(provider, mcp_client=InnerClient()).run(DETECTION)).finding()
    assert finding["checks"][2]["status"] == "unverified"


@pytest.mark.parametrize("detail, host", [
    ({"code": -32603, "message": "Tool execution failed: 401"}, HOST),
    ("Traceback: boom", HOST),
    (ALERT_DETAIL, {"code": -32603, "message": "Tool execution failed: 404"}),
])
@pytest.mark.asyncio
async def test_a_falcon_error_in_the_prefetch_fails_the_run(detail, host):
    provider = FakeProvider(ok(answer()))
    with pytest.raises(TriageError, match="Could not read the alert from Falcon"):
        await TriageRunner(provider, mcp_client=InnerClient(detail, host)).run(DETECTION)
    assert provider.calls == []  # no model run, so no tokens spent and no finding without data


@pytest.mark.asyncio
async def test_a_broken_skill_fails_the_run_naming_the_file(tmp_path):
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "default.md").write_text("broken", encoding="utf-8")
    (tmp_path / "soul.md").write_text("x", encoding="utf-8")
    provider = FakeProvider(ok(answer()))
    with pytest.raises(TriageError, match="default.md"):
        await TriageRunner(provider, mcp_client=InnerClient(), agent_directory=tmp_path).run(DETECTION)
    assert provider.calls == []


@pytest.mark.asyncio
async def test_edits_to_a_skill_apply_to_the_next_job(tmp_path):
    shutil.copytree(Path(__file__).resolve().parents[2] / "agent", tmp_path / "agent")
    runner = TriageRunner(FakeProvider(ok(answer()), ok(answer())), mcp_client=InnerClient(), agent_directory=tmp_path / "agent")
    first = await runner.run(DETECTION)
    skill = tmp_path / "agent" / "skills" / "10-dlp-removal.md"
    skill.write_text(skill.read_text(encoding="utf-8") + "- tambahan: Apa lagi?\n", encoding="utf-8")
    second = await runner.run(DETECTION)
    assert second.skill_hash != first.skill_hash and second.score.total == first.score.total + 1


@pytest.mark.asyncio
async def test_triage_uses_deterministic_sampling_and_the_configured_tool_limit():
    provider = FakeProvider(ok(answer()))
    await TriageRunner(provider, mcp_client=InnerClient(), tool_result_chars=8000).run(DETECTION)
    assert provider.calls[0]["tool_result_chars"] == 20000
    assert provider.calls[0]["temperature"] == 0.0


@pytest.mark.asyncio
async def test_ngsiem_is_searched_before_the_model_and_saved_as_untrusted_evidence():
    inner = NgsiemInnerClient()
    provider = ToolListingProvider(
        ok('{"query":"event_simpleName=\\"ProcessRollup2\\""}'),
        ok(answer()),
        inner=inner,
    )
    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert inner.search_arguments == {
        "query_string": 'aid="dev-001" AND event_simpleName="ProcessRollup2" | head(100)',
        "start": "2026-11-15T14:14:09Z",
        "end": "2026-11-22T14:14:09Z",
    }
    assert provider.calls[0]["mcp_client"] is None
    assert "Backend-validated endpoint ID" in provider.calls[0]["prompt"]
    assert "<ngsiem_data>" in provider.calls[1]["prompt"]
    assert "powershell.exe -enc AAAA" in provider.calls[1]["prompt"]
    assert "search_ngsiem" not in provider.offered
    assert outcome.ngsiem["status"] == "complete"
    assert outcome.ngsiem["event_count"] == 1
    assert outcome.finding()["ngsiem"]["costs"] == {"staticCost": 1.5}
    assert any(trace["name"] == "search_ngsiem" for trace in outcome.tool_trace)
    assert outcome.usage["total_tokens"] == 200
    assert "ngsiem_query_planner" in outcome.usage


@pytest.mark.asyncio
async def test_ngsiem_plan_without_filters_searches_only_the_endpoint():
    inner = NgsiemInnerClient()
    provider = FakeProvider(ok('{"query":""}'), ok(answer()))

    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert inner.search_arguments["query_string"] == 'aid="dev-001" | head(100)'
    assert outcome.ngsiem["status"] == "complete"


@pytest.mark.asyncio
async def test_ngsiem_retries_endpoint_only_once_when_filtered_query_has_no_events():
    inner = SequencedNgsiemInnerClient([
        {
            "success": True,
            "search_id": "filtered-empty",
            "event_count": 0,
            "events": [],
            "costs": {"staticCost": 1.5},
            "warnings": [],
        },
        {
            "success": True,
            "search_id": "endpoint-results",
            "event_count": 1,
            "events": [{"aid": "dev-001", "CommandLine": "powershell.exe -enc AAAA"}],
            "costs": {"staticCost": 2.5},
            "warnings": [],
        },
    ])
    provider = FakeProvider(
        ok('{"query":"event_simpleName=\\"ProcessRollup2\\""}'),
        ok(answer()),
    )

    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert len(inner.search_calls) == 2
    assert inner.search_calls[0]["query_string"] == (
        'aid="dev-001" AND event_simpleName="ProcessRollup2" | head(100)'
    )
    assert inner.search_calls[1]["query_string"] == 'aid="dev-001" | head(100)'
    assert (inner.search_calls[0]["start"], inner.search_calls[0]["end"]) == (
        inner.search_calls[1]["start"],
        inner.search_calls[1]["end"],
    )
    assert outcome.ngsiem["status"] == "complete"
    assert outcome.ngsiem["query_source"] == "endpoint_fallback"
    assert outcome.ngsiem["query_fallback"] is True
    assert outcome.ngsiem["query_fallback_status"] == "complete"
    assert outcome.ngsiem["event_count"] == 1
    assert outcome.ngsiem["costs"] == {"staticCost": 4.0}
    assert [attempt["search_id"] for attempt in outcome.ngsiem["query_attempts"]] == [
        "filtered-empty",
        "endpoint-results",
    ]
    assert "powershell.exe -enc AAAA" in provider.calls[1]["prompt"]
    assert [
        trace["phase"] for trace in outcome.tool_trace if trace.get("name") == "search_ngsiem"
    ] == ["backend_execute", "backend_fallback"]


@pytest.mark.asyncio
async def test_ngsiem_does_not_repeat_an_endpoint_only_query_with_no_events():
    inner = SequencedNgsiemInnerClient([{
        "success": True,
        "search_id": "endpoint-empty",
        "event_count": 0,
        "events": [],
        "costs": {},
        "warnings": [],
    }])
    provider = FakeProvider(ok('{"query":""}'), ok(answer()))

    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert len(inner.search_calls) == 1
    assert outcome.ngsiem["event_count"] == 0
    assert outcome.ngsiem.get("query_fallback") is None


@pytest.mark.asyncio
async def test_ngsiem_fallback_errors_are_recorded_instead_of_hidden():
    inner = SequencedNgsiemInnerClient([
        {"success": True, "search_id": "filtered-empty", "event_count": 0, "events": []},
        {"success": False, "error": "scope unavailable"},
    ])
    provider = FakeProvider(
        ok('{"query":"event_simpleName=\\"ProcessRollup2\\""}'),
        ok(answer()),
    )

    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert outcome.ngsiem["status"] == "error"
    assert outcome.ngsiem["query_fallback"] is True
    assert outcome.ngsiem["query_fallback_status"] == "error"
    assert "scope unavailable" in outcome.ngsiem["error"]
    assert outcome.ngsiem["query_attempts"][-1]["status"] == "error"


@pytest.mark.asyncio
async def test_configured_seven_day_window_is_used_for_ngsiem_search(monkeypatch):
    from src.triage import runner as runner_module
    from src.triage.ngsiem import build_ngsiem_window as real_build_ngsiem_window

    fixed_now = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def build_window(created_at, now=None, window_hours=24, max_window_hours=168):
        return real_build_ngsiem_window(
            created_at,
            now=fixed_now,
            window_hours=window_hours,
            max_window_hours=max_window_hours,
        )

    monkeypatch.setattr(runner_module, "build_ngsiem_window", build_window)
    inner = NgsiemInnerClient()
    provider = FakeProvider(
        ok('{"query":"aid=\\"dev-001\\""}'),
        ok(answer()),
    )

    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert inner.search_arguments == {
        "query_string": 'aid="dev-001" | head(100)',
        "start": "2026-11-15T14:14:09Z",
        "end": "2026-11-22T14:14:09Z",
    }
    assert outcome.ngsiem["window_hours"] == 168
    assert "fixed 168-hour window" in provider.calls[0]["prompt"]


@pytest.mark.asyncio
async def test_ngsiem_permission_errors_are_recorded_without_aborting_triage():
    inner = NgsiemInnerClient({"code": -32603, "message": "NGSIEM scope missing"})
    provider = FakeProvider(ok('{"query":"aid=\\"dev-001\\""}'), ok(answer()))
    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert outcome.verdict.verdict == "suspicious"
    assert outcome.finding()["ngsiem"]["status"] == "error"
    assert "NGSIEM scope missing" in provider.calls[1]["prompt"]


@pytest.mark.asyncio
async def test_invalid_llm_cql_is_sent_back_for_one_repair_before_search():
    inner = NgsiemInnerClient()
    provider = FakeProvider(
        ok('{"query":"event_simpleName=\\"ProcessRollup2\\" OR FileName=\\"powershell.exe\\""}'),
        ok('{"query":"event_simpleName=\\"ProcessRollup2\\""}'),
        ok(answer()),
    )
    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert inner.search_arguments["query_string"] == (
        'aid="dev-001" AND event_simpleName="ProcessRollup2" | head(100)'
    )
    assert "AND-connected field equality filters" in provider.calls[1]["prompt"]
    assert 'FieldName="literal" AND OtherField="literal"' in provider.calls[1]["system_prompt"]
    assert "<previous_plan>" in provider.calls[1]["prompt"]
    assert provider.calls[1]["mcp_client"] is None
    assert outcome.ngsiem["query_repair_attempts"] == 1
    assert outcome.usage["total_tokens"] == 300
    assert outcome.verdict.verdict == "suspicious"


@pytest.mark.asyncio
async def test_invalid_plan_after_one_repair_is_rejected_without_search():
    inner = NgsiemInnerClient()
    provider = FakeProvider(
        ok('{"query":7}'),
        ok('{"query":7}'),
        ok(answer()),
    )
    outcome = await TriageRunner(provider, mcp_client=inner).run(DETECTION)

    assert inner.search_arguments is None
    assert outcome.ngsiem["status"] == "error"
    assert outcome.ngsiem["query_repair_attempts"] == 1
    assert "query must be a string" in outcome.ngsiem["error"]
    assert "query must be a string" in provider.calls[1]["prompt"]
    assert outcome.verdict.verdict == "suspicious"


@pytest.mark.asyncio
async def test_triage_runner_uses_configured_ngsiem_window_for_every_search():
    inner = NgsiemInnerClient()
    provider = FakeProvider(
        ok('{"query":"aid=\\"dev-001\\""}'),
        ok(answer()),
    )
    outcome = await TriageRunner(
        provider,
        mcp_client=inner,
        ngsiem_max_window_hours=24,
    ).run(DETECTION)

    assert inner.search_arguments["query_string"] == 'aid="dev-001" | head(100)'
    assert outcome.ngsiem["status"] == "complete"
    assert outcome.ngsiem["window_hours"] == 24
    start = datetime.fromisoformat(inner.search_arguments["start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(inner.search_arguments["end"].replace("Z", "+00:00"))
    assert (end - start).total_seconds() == 24 * 60 * 60
    assert "fixed 24-hour window" in provider.calls[0]["prompt"]


@pytest.mark.asyncio
async def test_without_a_tool_client_nothing_can_be_counted():
    provider = FakeProvider(ok(quoted(("aktor", "jdoe"), verdict="suspicious")))
    outcome = await TriageRunner(provider, mcp_client=None).run(DETECTION)
    assert outcome.skill == "default" and outcome.score.answered == 0
