"""The MCP factory only ever builds a Falcon EDR client, and never from placeholder credentials."""

import asyncio
import logging
import threading

from src.core.config import EDRConfig, LoggingConfig, SamiConfig
from src.mcp.factory import _init_edr_client, build_mcp_server
from src.mcp.mcp_server import SamiGPTMCPServer

LOG = logging.getLogger("test.factory")


def _config(edr_type="falcon", api_key="real-client-id", secret="real-client-secret", **extra):
    params = {"client_secret": secret, **extra} if secret is not None else None
    return SamiConfig(
        edr=EDRConfig(
            edr_type=edr_type,
            base_url="https://api.crowdstrike.com",
            api_key=api_key,
            additional_params=params,
        ),
        logging=LoggingConfig(),
    )


def test_builds_a_falcon_client_from_real_credentials():
    client = _init_edr_client(_config(), LOG)
    assert client is not None
    assert client.__class__.__name__ == "FalconEDRClient"


def test_crowdstrike_is_accepted_as_an_alias():
    assert _init_edr_client(_config(edr_type="crowdstrike"), LOG) is not None


def test_example_placeholders_never_build_a_client():
    # The shipped config.json.example values must not trigger real API calls.
    assert _init_edr_client(_config(api_key="your-falcon-client-id-here"), LOG) is None
    assert _init_edr_client(_config(secret="your-falcon-client-secret-here"), LOG) is None
    assert _init_edr_client(_config(secret=None), LOG) is None
    assert _init_edr_client(_config(api_key=""), LOG) is None


def test_other_edr_types_are_not_supported():
    for edr_type in ("velociraptor", "elastic_defend"):
        assert _init_edr_client(_config(edr_type=edr_type), LOG) is None


def test_no_edr_block_gives_no_client():
    assert _init_edr_client(SamiConfig(logging=LoggingConfig()), LOG) is None


READ_TOOLS = (
    "list_detections", "get_detection_details", "list_endpoints", "get_endpoint_summary", "search_ngsiem"
)


def test_server_builds_without_falcon_and_has_no_tools():
    built = build_mcp_server(SamiConfig(logging=LoggingConfig()))
    assert built.integrations["edr"] is False
    assert built.server.tools == {}


def test_server_with_falcon_offers_the_four_edr_tools_and_ngsiem_search():
    built = build_mcp_server(_config())
    assert built.integrations["edr"] is True
    assert sorted(built.server.tools) == sorted(READ_TOOLS)


def test_a_call_to_an_action_tool_says_tool_not_found():
    server = build_mcp_server(_config()).server
    response = asyncio.run(server.handle_request({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "isolate_endpoint", "arguments": {"endpoint_id": "dev-001"}},
    }))
    assert response["error"]["code"] == -32601


def test_tools_run_off_the_event_loop_thread():
    seen = {}

    class _Edr:
        def list_endpoints(self, limit=50):
            seen["thread"] = threading.current_thread().name
            return []

    server = SamiGPTMCPServer(edr_client=_Edr())

    async def call():
        main = threading.current_thread().name
        response = await server.handle_request({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "list_endpoints", "arguments": {}},
        })
        return main, response

    main, response = asyncio.run(call())
    assert "error" not in response
    assert seen["thread"] != main


def test_swapping_the_client_to_none_removes_every_tool():
    server = build_mcp_server(_config()).server
    server.replace_edr_client(None)
    assert server.tools == {}
