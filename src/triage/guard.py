"""
The tool client the triage model gets: four read tools, and everything they return is redacted.

The server offers only these four today; the list is still checked on every call. Alert text is controlled
by the endpoint, so a model that has been talked into calling some other tool must not be able to. A call to
anything outside the allowed set is answered with an error, never executed, and remembered in ``blocked`` so
the finding can show it.
"""

from __future__ import annotations

import json
from typing import Any, Dict, FrozenSet, List, Optional

from .audit import record_tool_permission_decision
from .redact import Redactor

TRIAGE_TOOLS: FrozenSet[str] = frozenset({
    "get_detection_details", "get_endpoint_summary", "list_detections", "list_endpoints",
})


# Arguments that filter by what an analyst did. A model that asks for "open alerts only" and compares with the
# full list learns which alert was handled, which is what blind mode exists to prevent.
_STATUS_FILTER_ARGS = frozenset({"only_open"})


def _without_status_filters(tool: Dict[str, Any]) -> Dict[str, Any]:
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not (props.keys() & _STATUS_FILTER_ARGS):
        return tool
    cleaned = {**schema, "properties": {k: v for k, v in props.items() if k not in _STATUS_FILTER_ARGS}}
    if isinstance(schema.get("required"), list):
        cleaned["required"] = [k for k in schema["required"] if k not in _STATUS_FILTER_ARGS]
    return {**tool, "inputSchema": cleaned}  # a copy: the server's own schema is not changed


class GuardedToolClient:
    def __init__(
        self,
        inner: Any,
        allowed: FrozenSet[str],
        redactor: Redactor,
        detection_id: Optional[str] = None,
    ) -> None:
        self._inner = inner
        self._allowed = allowed
        self._redactor = redactor
        self._detection_id = detection_id
        self.blocked: List[str] = []
        self.seen: List[str] = []  # what the tools gave the model: the data its quotes are checked against

    async def list_tools(self) -> List[Dict[str, Any]]:
        tools = [tool for tool in await self._inner.list_tools() if tool.get("name") in self._allowed]
        return [_without_status_filters(tool) for tool in tools] if self._redactor.blind else tools

    async def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> str:
        if name not in self._allowed:
            self.blocked.append(name)
            record_tool_permission_decision(
                self._detection_id,
                name,
                "deny",
                "Tool is not in the triage read-only allowlist",
            )
            return json.dumps({"error": {"code": -32601, "message": f"Tool not available in triage: {name}"}})
        record_tool_permission_decision(
            self._detection_id,
            name,
            "allow",
            "Tool is in the triage read-only allowlist",
        )
        if self._redactor.blind and arguments:
            arguments = {k: v for k, v in arguments.items() if k not in _STATUS_FILTER_ARGS}
        result = await self._inner.call_tool(name, arguments)
        try:
            data = json.loads(result)
        except (TypeError, ValueError):
            given = self._redactor.text(result if isinstance(result, str) else str(result))
        else:
            given = json.dumps(self._redactor.tool_result(data), default=str)
        self.seen.append(given)
        return given
