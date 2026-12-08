# SamiGPT MCP Server

The Model Context Protocol (MCP) server of SamiGPT. It exposes four CrowdStrike alert/host read tools and a bounded NGSIEM search tool: `list_detections`, `get_detection_details`, `list_endpoints`, `get_endpoint_summary`, `search_ngsiem`. Parameters and return values are in [TOOLS.md](TOOLS.md).

Any MCP-compatible client can use it, for example Open WebUI or Claude Desktop. The triage worker and the chat sessions of the web UI use it too, in the same process.

## Files

| File | What it does |
| --- | --- |
| `mcp_server.py` | The server: tool schemas, JSON-RPC 2.0 handling, and the stdio transport (`python -m src.mcp.mcp_server`) |
| `http_server.py` | The HTTP(S) listener: `/mcp` (JSON-RPC), `/rpc`, `/tools`, `/health`, bearer-token check |
| `supervisor.py` | Starts, stops and health-checks the listener inside the web app |
| `factory.py` | Builds the server from `config.json`, including the Falcon client |
| `client.py` | A small client for the server, in process or over HTTP, used by the worker and the chat |
| `TOOLS.md` | Tool reference |

## Running it

```bash
python app.py                      # web UI on :8081 and the MCP listener on :8082
python -m src.mcp.mcp_server       # stdio, one JSON-RPC message per line
```

Health check: `http://127.0.0.1:8082/health` (send `Authorization: Bearer <MCP token>`). The token and the port come from the setup wizard or the **MCP** page.

Test by hand:

```bash
echo '{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}' | python -m src.mcp.mcp_server
```

## Tool availability

The four alert/host tools and NGSIEM search are registered only when a compatible Falcon client is configured (`edr` block in `config.json` with real credentials). Without one the server starts with no tools and says so in the log.

## Protocol

Versions `2024-11-05` (default) and `2025-06-18` are supported, and negotiated with the client.

## Claude Desktop

```json
{
  "mcpServers": {
    "sami-gpt": {
      "command": "python",
      "args": ["-m", "src.mcp.mcp_server"],
      "cwd": "/path/to/AI-SOC-Agent"
    }
  }
}
```

## Logs

MCP traffic is written to `logs/mcp/`: `mcp_all.log` (everything), `mcp_requests.log`, `mcp_responses.log`, `mcp_errors.log`.
