"""GuardedToolClient: the model gets four read tools, nothing else, and what they return is redacted."""

import json

import pytest

from src.triage.guard import TRIAGE_TOOLS, GuardedToolClient
from src.triage.redact import Redactor
from src.db.engine import get_engine, session_scope
from src.db.models import ToolPermissionAudit

ALL_TOOLS = [
    "list_detections", "get_detection_details", "list_endpoints", "get_endpoint_summary",
    "isolate_endpoint", "release_endpoint_isolation", "kill_process_on_endpoint", "collect_forensic_artifacts",
]


class FakeInner:
    def __init__(self, results=None):
        self.calls = []
        self.results = results or {}

    async def list_tools(self):
        return [{"name": name, "description": name} for name in ALL_TOOLS]

    async def call_tool(self, name, arguments=None):
        self.calls.append((name, arguments))
        return self.results.get(name, "{}")


def guarded(inner, **redactor_kwargs):
    return GuardedToolClient(inner, TRIAGE_TOOLS, Redactor(**redactor_kwargs))


def test_the_triage_tools_are_exactly_the_four_read_tools():
    assert TRIAGE_TOOLS == frozenset(
        {"get_detection_details", "get_endpoint_summary", "list_detections", "list_endpoints"}
    )


@pytest.mark.asyncio
async def test_only_the_allowed_tools_are_listed():
    tools = await guarded(FakeInner()).list_tools()
    assert sorted(t["name"] for t in tools) == sorted(TRIAGE_TOOLS)


@pytest.mark.asyncio
async def test_a_tool_outside_the_list_is_refused_and_not_executed():
    inner = FakeInner()
    guard = guarded(inner)
    result = await guard.call_tool("isolate_endpoint", {"endpoint_id": "x"})
    assert "not available in triage" in json.loads(result)["error"]["message"]
    assert inner.calls == []
    assert guard.blocked == ["isolate_endpoint"]


@pytest.mark.asyncio
async def test_allow_and_deny_decisions_are_persisted_without_tool_arguments():
    inner = FakeInner()
    guard = GuardedToolClient(inner, TRIAGE_TOOLS, Redactor(), detection_id="det-1")

    await guard.call_tool("list_endpoints", {})
    await guard.call_tool("isolate_endpoint", {"endpoint_id": "sensitive-host"})

    with session_scope(get_engine()) as session:
        rows = session.query(ToolPermissionAudit).order_by(ToolPermissionAudit.decision).all()
        decisions = [(row.detection_id, row.tool_name, row.decision, row.reason) for row in rows]
    assert ("det-1", "list_endpoints", "allow", "Tool is in the triage read-only allowlist") in decisions
    assert ("det-1", "isolate_endpoint", "deny", "Tool is not in the triage read-only allowlist") in decisions
    assert all("sensitive-host" not in row.reason for row in rows)


@pytest.mark.asyncio
async def test_an_allowed_tool_is_passed_through():
    inner = FakeInner({"get_endpoint_summary": json.dumps({"endpoint": {"hostname": "H"}})})
    guard = guarded(inner)
    result = await guard.call_tool("get_endpoint_summary", {"endpoint_id": "e1"})
    assert json.loads(result) == {"endpoint": {"hostname": "H"}}
    assert inner.calls == [("get_endpoint_summary", {"endpoint_id": "e1"})] and guard.blocked == []


@pytest.mark.asyncio
async def test_json_results_are_redacted():
    payload = {"detection": {"status": "closed", "severity": "High"}, "owner": "a@x.com"}
    guard = guarded(FakeInner({"get_detection_details": json.dumps(payload)}))
    out = json.loads(await guard.call_tool("get_detection_details", {"detection_id": "d"}))
    assert out == {"detection": {"severity": "High"}, "owner": "<email-1>"}


@pytest.mark.asyncio
async def test_a_non_json_result_still_has_its_emails_masked():
    guard = guarded(FakeInner({"list_detections": "Falcon error for jane@corp.id: 403"}))
    out = await guard.call_tool("list_detections", {})
    assert "@" not in out and "<email-1>" in out


@pytest.mark.asyncio
async def test_the_same_address_gets_the_same_token_across_calls():
    guard = guarded(FakeInner({
        "get_detection_details": json.dumps({"user": "a@x.com"}),
        "list_detections": json.dumps({"detections": [{"id": "1", "user": "a@x.com"}, {"id": "2", "user": "b@x.com"}]}),
    }))
    first = json.loads(await guard.call_tool("get_detection_details", {}))
    second = json.loads(await guard.call_tool("list_detections", {}))
    assert first["user"] == "<email-1>"
    assert [d["user"] for d in second["detections"]] == ["<email-1>", "<email-2>"]


# -- review fix #1: a status filter would tell the model what the analyst did ---------------------
class SchemaInner(FakeInner):
    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            if tool["name"] == "list_detections":
                tool["inputSchema"] = {"type": "object", "properties": {
                    "endpoint_id": {"type": "string"},
                    "only_open": {"type": "boolean", "description": "Only alerts not closed by an analyst"},
                }}
        return tools


@pytest.mark.asyncio
async def test_only_open_is_removed_from_the_arguments_when_blind():
    """Asking for open alerts only and comparing with the full list shows which alert an analyst handled."""
    inner = SchemaInner()
    await guarded(inner).call_tool("list_detections", {"endpoint_id": "e1", "only_open": True})
    assert inner.calls == [("list_detections", {"endpoint_id": "e1"})]


@pytest.mark.asyncio
async def test_only_open_is_not_offered_to_a_blind_model_and_the_original_schema_is_untouched():
    inner = SchemaInner()
    tools = {t["name"]: t for t in await guarded(inner).list_tools()}
    assert list(tools["list_detections"]["inputSchema"]["properties"]) == ["endpoint_id"]
    fresh = {t["name"]: t for t in await inner.list_tools()}
    assert "only_open" in fresh["list_detections"]["inputSchema"]["properties"]


@pytest.mark.asyncio
async def test_a_run_that_is_not_blind_keeps_only_open():
    inner = SchemaInner()
    guard = guarded(inner, hide_analyst_decisions=False)
    await guard.call_tool("list_detections", {"only_open": True})
    assert inner.calls == [("list_detections", {"only_open": True})]
    tools = {t["name"]: t for t in await guard.list_tools()}
    assert "only_open" in tools["list_detections"]["inputSchema"]["properties"]
