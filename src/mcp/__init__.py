"""
MCP (Model Context Protocol) server for SamiGPT.

- mcp_server.py: the server (Falcon alert/host tools and bounded NGSIEM search), also runnable over stdio
- http_server.py: HTTP JSON-RPC transport and health endpoints
- supervisor.py: start, stop and health of the HTTP listener
- factory.py: builds a configured server from config.json
- client.py: the client the LLM providers use to list and call tools
"""

from .mcp_server import SamiGPTMCPServer, configure_mcp_logging

__all__ = ["SamiGPTMCPServer", "configure_mcp_logging"]
