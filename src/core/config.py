"""
Configuration models and loading logic for SamiGPT.

The goal of this module is to provide a single place where runtime
configuration (API URLs, auth tokens, timeouts, logging settings, etc.)
is defined and loaded from the environment.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Optional

from .errors import ConfigError


@dataclass
class EDRConfig:
    """
    Configuration for the EDR integration (CrowdStrike Falcon).

    edr_type: "falcon"
    base_url: Falcon cloud API URL, e.g. https://api.crowdstrike.com (US-1)
    api_key: Falcon API client ID
    additional_params: {"client_secret": "<Falcon API client secret>"}
    """

    edr_type: str
    base_url: str
    api_key: str
    timeout_seconds: int = 30
    verify_ssl: bool = True
    additional_params: Optional[dict] = None


@dataclass
class LoggingConfig:
    """
    Logging-related configuration.
    """

    log_dir: str = "logs"
    log_level: str = "INFO"


@dataclass
class WebConfig:
    """
    Configuration for the HTTPS web UI.
    password is an Argon2id hash stored in config.json, not the sign-in password.
    """

    username: str = "admin"
    password: str = ""
    session_secret: Optional[str] = None
    session_ttl_seconds: int = 43200
    tls_cert: str = "certs/server.crt"
    tls_key: str = "certs/server.key"


# Starting investigation limits. The General settings page shows these and
# lets the operator save different values in config.json.
DEFAULT_MAX_TOOL_ITERATIONS = 12
DEFAULT_TOOL_RESULT_CHARS = 8000
DEFAULT_TRACE_CHARS = 6000
DEFAULT_REQUEST_TIMEOUT_SECONDS = 180


@dataclass
class GeneralConfig:
    """Display flags and investigation limits edited on the General settings page."""

    debug: bool = False
    thinking: bool = False
    max_tool_iterations: int = DEFAULT_MAX_TOOL_ITERATIONS
    tool_result_chars: int = DEFAULT_TOOL_RESULT_CHARS
    trace_chars: int = DEFAULT_TRACE_CHARS
    request_timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS


@dataclass
class AIControllerConfig:
    """Web controller storage and bind settings."""

    storage_dir: str = "data/ai_controller"
    web_port: int = 8081
    web_host: str = "0.0.0.0"


@dataclass
class LLMProviderEndpointConfig:
    """
    Settings for a single LLM backend.

    Used by OpenAI, OpenRouter, Open WebUI, and any OpenAI-compatible API.
    Extra keys (headers, organization, binary_path, etc.) live in `extra`.
    """

    api_key: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    extra: Optional[dict] = None


@dataclass
class LLMConfig:
    """
    Which LLM backend the web controller uses for freeform prompts.

    Supported provider ids: openai, openrouter, openwebui, custom.
    """

    provider: str = "openwebui"
    system_prompt: Optional[str] = None
    max_tool_iterations: int = 12
    openai: Optional[dict] = None
    openrouter: Optional[dict] = None
    openwebui: Optional[dict] = None
    custom: Optional[dict] = None


@dataclass
class MCPRuntimeConfig:
    """
    HTTP MCP server runtime settings.

    The MCP server is a separate process/listener from the web UI. Stdio
    mode (`python -m src.mcp.mcp_server`) remains available for Claude Desktop and similar clients.
    """

    enabled: bool = True
    auto_start: bool = True
    host: str = "127.0.0.1"
    port: int = 8082


@dataclass
class SamiConfig:
    """
    Top-level configuration for SamiGPT.

    The only security integration is the EDR (CrowdStrike Falcon).
    """

    edr: Optional[EDRConfig] = None
    logging: Optional[LoggingConfig] = None
    web: Optional[WebConfig] = None
    ai_controller: Optional[AIControllerConfig] = None
    llm: Optional[LLMConfig] = None
    mcp: Optional[MCPRuntimeConfig] = None
    general: Optional[GeneralConfig] = None


def _require_env(name: str) -> str:
    """
    Read a required environment variable or raise ConfigError if missing.
    """

    value = os.getenv(name)
    if not value:
        raise ConfigError(f"Required environment variable {name!r} is not set")
    return value


def load_config() -> SamiConfig:
    """
    Load SamiGPT configuration from environment variables.

    Environment variables:
        SAMIGPT_LOG_DIR: Directory for log files (default: "logs").
        SAMIGPT_LOG_LEVEL: Root log level (default: "INFO").
    """
    log_dir = os.getenv("SAMIGPT_LOG_DIR", "logs")
    log_level = os.getenv("SAMIGPT_LOG_LEVEL", "INFO")
    return SamiConfig(logging=LoggingConfig(log_dir=log_dir, log_level=log_level))
