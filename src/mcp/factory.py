"""
Build a configured SamiGPTMCPServer from SamiConfig / config.json.

Shared by the stdio MCP entry point and the HTTP MCP supervisor so both
transports expose the same tools and integrations.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from ..core.config import LoggingConfig, SamiConfig
from ..core.config_storage import _dict_to_config, read_config_file
from ..core.logging import get_logger
from ..integrations.edr.falcon.falcon_client import FalconEDRClient
from ..integrations.intel.service import build_vareon_client
from .mcp_server import SamiGPTMCPServer

logger = get_logger(__name__)


@dataclass
class MCPBuildResult:
    """Configured MCP server plus a summary of which integrations bound."""

    server: SamiGPTMCPServer
    integrations: Dict[str, Any]


def project_root() -> Path:
    """Return the repository root (parent of `src/`)."""
    return Path(__file__).resolve().parent.parent.parent


def config_file_path() -> Path:
    """Config path for MCP. ``SAMIGPT_CONFIG_FILE`` wins so an isolated instance cannot read the host file."""
    override = os.getenv("SAMIGPT_CONFIG_FILE")
    if override:
        return Path(override)
    return project_root() / "config.json"


def load_runtime_config() -> SamiConfig:
    """Load config.json, falling back to empty defaults."""
    config_file = config_file_path()
    try:
        if config_file.exists():
            data = read_config_file(config_file)
            config = _dict_to_config(data)
            logger.info("Configuration loaded from %s", config_file)
            return config
        logger.warning("config.json not found at %s, using defaults", config_file)
    except json.JSONDecodeError as e:
        logger.error("Invalid JSON in %s: %s", config_file, e, exc_info=True)
    except Exception as e:
        logger.error("Failed to load %s: %s", config_file, e, exc_info=True)

    return SamiConfig(logging=LoggingConfig())


def _is_placeholder(value: Any) -> bool:
    """True for empty values and the starting values from config.json.example."""
    text = str(value or "").strip().lower()
    return not text or text.startswith("your-") or "example.com" in text or text == "changeme"


def _init_edr_client(config: SamiConfig, mcp_logger: logging.Logger):
    """Build the CrowdStrike Falcon EDR client (the only supported EDR)."""
    if not config.edr:
        mcp_logger.warning("No EDR configured (set the `edr` block in config.json)")
        return None
    secret = (config.edr.additional_params or {}).get("client_secret")
    if _is_placeholder(config.edr.api_key) or _is_placeholder(secret):
        # Never call Falcon with the example credentials.
        mcp_logger.warning("Falcon credentials are still the placeholders; EDR is not configured")
        return None
    if config.edr.edr_type not in ("falcon", "crowdstrike"):
        mcp_logger.warning(
            "EDR type '%s' is not supported. Only 'falcon' is supported.", config.edr.edr_type
        )
        return None
    try:
        client = FalconEDRClient.from_config(config)
        mcp_logger.info("CrowdStrike Falcon EDR client initialized")
        return client
    except Exception as e:
        mcp_logger.error("Failed to initialize Falcon EDR client: %s", e, exc_info=True)
        return None


build_edr_client = _init_edr_client  # for callers outside this module that need only the client


def _init_cti_client(config: SamiConfig, mcp_logger: logging.Logger):
    """Build the read-only Vareon Intelligence CTI client when configured in ``config.intel``."""
    client = build_vareon_client(config.intel)
    if client is not None:
        mcp_logger.info("Vareon Intelligence CTI client initialized")
    return client


build_cti_client = _init_cti_client


def build_mcp_server(config: Optional[SamiConfig] = None) -> MCPBuildResult:
    """
    Construct a SamiGPTMCPServer backed by the configured Falcon EDR and optional Vareon CTI.

    A missing or broken integration is skipped so the server still starts.
    """
    config = config or load_runtime_config()
    mcp_logger = logging.getLogger("sami.mcp")

    edr_client = _init_edr_client(config, mcp_logger)
    cti_client = _init_cti_client(config, mcp_logger)
    server = SamiGPTMCPServer(edr_client=edr_client, cti_client=cti_client)

    integrations = {
        "edr": edr_client is not None,
        "cti": cti_client is not None,
        "tools_count": len(server.tools),
    }
    mcp_logger.info(
        "MCP server built with %s tools (edr=%s, cti=%s)",
        integrations["tools_count"],
        integrations["edr"],
        integrations["cti"],
    )
    return MCPBuildResult(server=server, integrations=integrations)
