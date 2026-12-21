"""
MCP (Model Context Protocol) server for SamiGPT.

Falcon read tools (alerts, hosts, and NGSIEM telemetry) over JSON-RPC 2.0: through ``handle_request`` (in-process, which
is how the triage worker uses it), over HTTP (``http_server.py``) or over stdio (``python -m src.mcp.mcp_server``).
Nothing here changes an endpoint.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import warnings
from typing import Any, Callable, Dict, Optional

# urllib3 warnings go to stderr, which confuses stdio MCP clients.
warnings.filterwarnings("ignore", category=UserWarning, module="urllib3")

from ..api.edr import EDRClient
from ..core.logging import configure_logging, get_logger
from ..integrations.intel.vareon import VareonClient
from ..orchestrator import tools_cti, tools_edr

logger = get_logger(__name__)

_TOOL_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "list_detections": {
        "description": "List recent Falcon detections (alerts), newest first. Optionally filter to one endpoint.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint_id": {"type": "string", "description": "Only detections for this Falcon device id"},
                "limit": {"type": "integer", "description": "Max detections to return (default 50)"},
                "only_open": {
                    "type": "boolean",
                    "description": "Only alerts that are still new, not already closed by an analyst",
                },
            },
        },
    },
    "list_endpoints": {
        "description": "List Falcon-managed endpoints (hosts), most recently seen first.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "description": "Max endpoints to return (default 50)"}},
        },
    },
    "get_endpoint_summary": {
        "description": (
            "Retrieve summary information about an endpoint including hostname, platform, last seen time, "
            "primary user, and isolation status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"endpoint_id": {"type": "string", "description": "The endpoint ID"}},
            "required": ["endpoint_id"],
        },
    },
    "get_detection_details": {
        "description": (
            "Retrieve detailed information about a specific detection including type, severity, description, "
            "associated file hash, and process."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"detection_id": {"type": "string", "description": "The detection ID"}},
            "required": ["detection_id"],
        },
    },
    "search_ngsiem": {
        "description": (
            "Run a bounded CrowdStrike NGSIEM CQL search. CQL must start with an aid equality and may contain "
            "up to five AND-connected field equality filters in the form FieldName=\"literal\". Do not use "
            "OR, wildcards, pipes, functions, comments, or semicolons. The backend appends head(100), limits "
            "the time range to 7 days, and returns at most 100 events."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query_string": {
                    "type": "string",
                    "description": (
                        "CQL beginning with aid=\"<device_id>\" and optional filters in the form "
                        "FieldName=\"literal\" AND OtherField=\"literal\""
                    ),
                },
                "start": {"type": "string", "description": "ISO-8601 UTC search start"},
                "end": {"type": "string", "description": "ISO-8601 UTC search end"},
            },
            "required": ["query_string", "start", "end"],
        },
    },
}


_CTI_TOOL_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "vareon_lookup_ioc": {
        "description": (
            "Look up an indicator of compromise (sha256, sha1, md5, ip, domain, or url) in Vareon Intelligence. "
            "Returns confidence score, actionability, tags, linked threat actors, Vareon's cached VirusTotal/AbuseIPDB/OTX "
            "verdicts, and source CTI articles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ioc_type": {
                    "type": "string",
                    "enum": ["sha256", "sha1", "md5", "ip", "domain", "url"],
                    "description": "Indicator type",
                },
                "value": {"type": "string", "description": "Indicator value (hash, IP, domain, or URL)"},
            },
            "required": ["ioc_type", "value"],
        },
    },
    "vareon_search_entities": {
        "description": (
            "Search Vareon Intelligence entities such as threat actors (intrusion-set), malware, tools, "
            "MITRE ATT&CK techniques (attack-pattern), campaigns, or CVEs (vulnerability)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query (name, alias, technique ID, or CVE ID)"},
                "entity_type": {
                    "type": "string",
                    "description": "Optional comma-separated entity type filter (e.g. intrusion-set, malware, tool, attack-pattern, vulnerability)",
                },
                "limit": {"type": "integer", "description": "Max results (default 10, max 50)"},
            },
            "required": ["query"],
        },
    },
    "vareon_get_entity_profile": {
        "description": (
            "Retrieve a Vareon entity's full profile, associated MITRE ATT&CK techniques, and linked indicators "
            "using its numeric entity_id (from vareon_search_entities)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_id": {"type": "integer", "description": "Numeric Vareon entity ID"},
            },
            "required": ["entity_id"],
        },
    },
    "vareon_get_hunt_pack": {
        "description": (
            "Fetch a Vareon hunting pack (ATT&CK techniques, SigmaHQ rules, Splunk SPL templates, and active IOCs) "
            "for an entity or story ID so you can help analysts hunt or craft Falcon NGSIEM queries."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "anchor_type": {"type": "string", "enum": ["entity", "story"], "description": "Anchor type"},
                "anchor_id": {"type": "integer", "description": "Numeric entity or story ID"},
                "days": {"type": "integer", "description": "Lookback days for active IOCs (default 90, max 365)"},
            },
            "required": ["anchor_type", "anchor_id"],
        },
    },
    "vareon_lookup_cve": {
        "description": "Look up CVE details, CVSS score, affected products, and solutions in Vareon Intelligence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier (e.g. CVE-2025-12345)"},
            },
            "required": ["cve_id"],
        },
    },
    "vareon_get_d3fend": {
        "description": "Get MITRE D3FEND defensive countermeasures for a MITRE ATT&CK technique ID (e.g. T1059.001).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "technique_id": {"type": "string", "description": "ATT&CK technique ID (e.g. T1059.001)"},
            },
            "required": ["technique_id"],
        },
    },
    "vareon_search_articles": {
        "description": "Search curated threat intelligence articles in Vareon by keyword, actor, malware, or CVE.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search text"},
                "limit": {"type": "integer", "description": "Max articles to return (default 5, max 20)"},
            },
            "required": ["query"],
        },
    },
    "vareon_ransomware_victims": {
        "description": "Query ransomware leak-site victims tracked in Vareon by group, country, industry, or date range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": "string", "description": "Optional ransomware group name (e.g. LockBit, Akira, RansomHub)"},
                "country": {"type": "string", "description": "Optional country code or name (e.g. ID, SG, AU, Indonesia)"},
                "industry": {"type": "string", "description": "Optional industry sector (e.g. Finance, Healthcare, Manufacturing)"},
                "date_start": {"type": "string", "description": "Optional start date (YYYY-MM-DD)"},
                "date_end": {"type": "string", "description": "Optional end date (YYYY-MM-DD)"},
                "limit": {"type": "integer", "description": "Max victims to return (default 15, max 50)"},
            },
            "required": [],
        },
    },
    "vareon_threat_briefing": {
        "description": "Get active threat mention spikes (early warning z-score anomalies) and recent campaign clusters from Vareon for SOC briefings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "description": "Campaign cluster lookback window in days (1-90, default 14)"},
                "lookback_days": {"type": "integer", "description": "Spike baseline lookback window in days (14-90, default 30)"},
                "z_threshold": {"type": "number", "description": "Z-score threshold for spike detection (1.5-4.0, default 2.0)"},
                "min_cluster_size": {"type": "integer", "description": "Minimum articles per campaign cluster (2-50, default 2)"},
            },
            "required": [],
        },
    },
    "vareon_crossref": {
        "description": "Cross-reference a CVE ID or Threat Actor against client PIRs, curated articles, and linked entities in Vareon.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["cve", "threat_actor"],
                    "description": "Whether to cross-reference a CVE ('cve') or a Threat Actor ('threat_actor')",
                },
                "target": {"type": "string", "description": "CVE identifier (e.g. CVE-2024-3400) or Threat Actor name (e.g. APT28)"},
            },
            "required": ["kind", "target"],
        },
    },
}


def configure_mcp_logging(log_dir: str = "logs") -> None:
    """Write MCP activity to ``<log_dir>/mcp/``: everything in ``mcp_all.log``, errors also in ``mcp_errors.log``."""
    mcp_logger = logging.getLogger("sami.mcp")
    mcp_logger.setLevel(logging.DEBUG)
    if getattr(mcp_logger, "_mcp_logging_configured", False):
        return
    mcp_log_dir = os.path.join(log_dir, "mcp")
    os.makedirs(mcp_log_dir, exist_ok=True)
    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s [%(funcName)s:%(lineno)d] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    for filename, level in (("mcp_all.log", logging.DEBUG), ("mcp_errors.log", logging.ERROR)):
        handler = logging.FileHandler(os.path.join(mcp_log_dir, filename))
        handler.setLevel(level)
        handler.setFormatter(formatter)
        mcp_logger.addHandler(handler)
    mcp_logger._mcp_logging_configured = True  # type: ignore[attr-defined]
    logger.info("MCP logging configured in: %s", mcp_log_dir)


class SamiGPTMCPServer:
    """MCP server exposing the Falcon read tools."""

    PROTOCOL_VERSION = "2024-11-05"
    SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-06-18"]
    SERVER_NAME = "sami-gpt"
    SERVER_VERSION = "1.0.0"

    def __init__(
        self,
        edr_client: Optional[EDRClient] = None,
        cti_client: Optional[VareonClient] = None,
    ):
        self.edr_client = edr_client
        self.cti_client = cti_client
        self._initialized = False
        self._mcp_logger = logging.getLogger("sami.mcp")
        self.tools: Dict[str, Dict[str, Any]] = {}
        self._register_tools()

    def replace_edr_client(self, edr_client: Optional[EDRClient]) -> None:
        """Hot-swap the Falcon client after its settings change."""
        self.edr_client = edr_client
        self._register_tools()

    def replace_cti_client(self, cti_client: Optional[VareonClient]) -> None:
        """Hot-swap the Vareon CTI client after its settings change."""
        self.cti_client = cti_client
        self._register_tools()

    def health_snapshot(self) -> Dict[str, Any]:
        """A JSON-serializable health view for the HTTP and UI health checks."""
        return {
            "status": "healthy",
            "server": self.SERVER_NAME,
            "version": self.SERVER_VERSION,
            "protocol_versions": list(self.SUPPORTED_PROTOCOL_VERSIONS),
            "initialized": self._initialized,
            "tools_count": len(self.tools),
            "tools": sorted(self.tools.keys()),
            "integrations": {
                "edr": self.edr_client is not None,
                "cti": self.cti_client is not None,
            },
        }

    def _register_tools(self) -> None:
        self.tools = {}
        edr_count = 0
        cti_count = 0
        if self.edr_client:
            for name, schema in _TOOL_SCHEMAS.items():
                if name == "search_ngsiem" and not callable(getattr(self.edr_client, name, None)):
                    continue
                self.tools[name] = {"name": name, **schema}
                edr_count += 1
        if self.cti_client:
            for name, schema in _CTI_TOOL_SCHEMAS.items():
                self.tools[name] = {"name": name, **schema}
                cti_count += 1
        if not self.tools:
            self._mcp_logger.warning("No tools registered: neither Falcon EDR nor Vareon CTI is configured.")
        else:
            self._mcp_logger.info("Registered %s Falcon tool(s) and %s Vareon CTI tool(s)", edr_count, cti_count)

    # -- JSON-RPC plumbing -----------------------------------------------------
    def _create_response(
        self, request_id: Optional[Any], result: Optional[Any] = None, error: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        response: Dict[str, Any] = {"jsonrpc": "2.0"}
        if error:
            response["error"] = error
        elif result is not None:
            response["result"] = result
        if request_id is not None:  # some clients reject a null id
            response["id"] = request_id if isinstance(request_id, (str, int, float)) else str(request_id)
        return response

    def _create_error_response(
        self, request_id: Optional[Any], code: int, message: str, data: Optional[Any] = None
    ) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return self._create_response(request_id, error=error)

    async def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Handle one request. Returns None for a notification (no response is sent)."""
        method = request.get("method")
        params = request.get("params", {})
        request_id = request.get("id")

        if request_id is None:  # notification
            if method != "notifications/initialized":
                self._mcp_logger.warning("Unknown notification method: %s", method)
            return None

        self._mcp_logger.info("REQUEST [id=%s] method=%s, params=%s", request_id, method, json.dumps(params)[:500])
        try:
            if method == "initialize":
                return self._handle_initialize(request_id, params)
            if method == "tools/list":
                return self._handle_tools_list(request_id)
            if method == "tools/call":
                return await self._handle_tools_call(request_id, params)
            self._mcp_logger.warning("Unknown method: %s", method)
            return self._create_error_response(request_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            self._mcp_logger.error("RESPONSE [id=%s] Error handling request: %s", request_id, exc, exc_info=True)
            return self._create_error_response(request_id, -32603, f"Internal error: {exc}")

    def _handle_initialize(self, request_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        client_protocol = params.get("protocolVersion", "unknown")
        self._mcp_logger.info("Initialize: client protocol=%s, client_info=%s", client_protocol, params.get("clientInfo", {}))
        protocol_version = client_protocol if client_protocol in self.SUPPORTED_PROTOCOL_VERSIONS else self.PROTOCOL_VERSION
        self._initialized = True
        return self._create_response(
            request_id,
            result={
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.SERVER_NAME, "version": self.SERVER_VERSION},
            },
        )

    def _handle_tools_list(self, request_id: Any) -> Dict[str, Any]:
        if not self._initialized:  # some clients list tools without initializing first
            self._mcp_logger.warning("tools/list called before initialization complete (id=%s)", request_id)
        tools = list(self.tools.values())
        self._mcp_logger.info("RESPONSE [id=%s] tools/list: %s tools", request_id, len(tools))
        return self._create_response(request_id, result={"tools": tools})

    async def _handle_tools_call(self, request_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        tool_name = params.get("name")
        if not tool_name:
            return self._create_error_response(request_id, -32602, "Invalid params: 'name' is required")
        if tool_name not in self.tools:
            self._mcp_logger.error("RESPONSE [id=%s] Tool not found: %s", request_id, tool_name)
            return self._create_error_response(request_id, -32601, f"Tool not found: {tool_name}")

        tool_args = params.get("arguments", {})
        self._mcp_logger.info("EXECUTING [id=%s] tool=%s, args=%s", request_id, tool_name, json.dumps(tool_args)[:500])
        try:
            result = await asyncio.to_thread(self._execute_tool_sync, tool_name, tool_args)
        except Exception as exc:
            self._mcp_logger.error("Tool %s execution failed: %s", tool_name, exc, exc_info=True)
            return self._create_error_response(request_id, -32603, f"Tool execution failed: {exc}")
        result_text = json.dumps(result, indent=2)
        self._mcp_logger.info("RESPONSE [id=%s] tool=%s completed: %s", request_id, tool_name, result_text[:500])
        return self._create_response(request_id, result={"content": [{"type": "text", "text": result_text}]})

    def _execute_tool_sync(self, tool_name: str, args: Dict[str, Any]) -> Any:
        handlers: Dict[str, Callable[[], Any]] = {}
        client = self.edr_client
        if client is not None:
            handlers.update({
                "list_detections": lambda: tools_edr.list_detections(
                    endpoint_id=args.get("endpoint_id"),
                    limit=int(args.get("limit") or 50),
                    client=client,
                    only_open=bool(args.get("only_open")),
                ),
                "list_endpoints": lambda: tools_edr.list_endpoints(limit=int(args.get("limit") or 50), client=client),
                "get_endpoint_summary": lambda: tools_edr.get_endpoint_summary(endpoint_id=args["endpoint_id"], client=client),
                "get_detection_details": lambda: tools_edr.get_detection_details(detection_id=args["detection_id"], client=client),
            })
            search_ngsiem = getattr(client, "search_ngsiem", None)
            if callable(search_ngsiem):
                handlers["search_ngsiem"] = lambda: search_ngsiem(
                    query_string=args.get("query_string"),
                    start=args.get("start"),
                    end=args.get("end"),
                )
        cti = self.cti_client
        if cti is not None:
            handlers.update({
                "vareon_lookup_ioc": lambda: tools_cti.vareon_lookup_ioc(
                    ioc_type=args["ioc_type"],
                    value=args["value"],
                    client=cti,
                ),
                "vareon_search_entities": lambda: tools_cti.vareon_search_entities(
                    query=args["query"],
                    entity_type=args.get("entity_type"),
                    limit=int(args.get("limit") or 10),
                    client=cti,
                ),
                "vareon_get_entity_profile": lambda: tools_cti.vareon_get_entity_profile(
                    entity_id=int(args["entity_id"]),
                    client=cti,
                ),
                "vareon_get_hunt_pack": lambda: tools_cti.vareon_get_hunt_pack(
                    anchor_type=args["anchor_type"],
                    anchor_id=int(args["anchor_id"]),
                    days=int(args.get("days") or 90),
                    client=cti,
                ),
                "vareon_lookup_cve": lambda: tools_cti.vareon_lookup_cve(
                    cve_id=args["cve_id"],
                    client=cti,
                ),
                "vareon_get_d3fend": lambda: tools_cti.vareon_get_d3fend(
                    technique_id=args["technique_id"],
                    client=cti,
                ),
                "vareon_search_articles": lambda: tools_cti.vareon_search_articles(
                    query=args["query"],
                    limit=int(args.get("limit") or 5),
                    client=cti,
                ),
                "vareon_ransomware_victims": lambda: tools_cti.vareon_ransomware_victims(
                    group=args.get("group"),
                    country=args.get("country"),
                    industry=args.get("industry"),
                    date_start=args.get("date_start"),
                    date_end=args.get("date_end"),
                    limit=int(args.get("limit") or 15),
                    client=cti,
                ),
                "vareon_threat_briefing": lambda: tools_cti.vareon_threat_briefing(
                    days=int(args.get("days") or 14),
                    lookback_days=int(args.get("lookback_days") or 30),
                    z_threshold=float(args.get("z_threshold") or 2.0),
                    min_cluster_size=int(args.get("min_cluster_size") or 2),
                    client=cti,
                ),
                "vareon_crossref": lambda: tools_cti.vareon_crossref(
                    kind=args["kind"],
                    target=args["target"],
                    client=cti,
                ),
            })
        handler = handlers.get(tool_name)
        if handler is None:
            raise ValueError(f"Tool not available: {tool_name}")
        return handler()


# -- stdio transport -------------------------------------------------------------
def _write(message: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


async def main() -> None:
    """Run the server over stdio (one JSON-RPC message per line)."""
    from .factory import build_mcp_server, load_runtime_config

    config = load_runtime_config()
    configure_logging(config.logging)
    configure_mcp_logging(config.logging.log_dir if config.logging else "logs")
    server = build_mcp_server(config).server
    logger.info("Starting SamiGPT MCP server (stdio) with %s tools", len(server.tools))

    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)  # works for pipes and a TTY
        if not line:
            break  # EOF
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            _write({"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}})
            continue
        try:
            response = await server.handle_request(request)
        except Exception as exc:  # handle_request already answers errors; this is a last resort
            logger.error("Error processing request: %s", exc, exc_info=True)
            response = server._create_error_response(request.get("id"), -32603, f"Internal error: {exc}")
        if response is None:
            continue
        _write(response)
        if request.get("method") == "initialize":
            _write({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})  # compat with some clients


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("MCP server shutting down")
