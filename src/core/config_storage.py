"""
Configuration storage and loading for SamiGPT.

This module provides functions to save and load configuration from both JSON and .env files,
allowing the web UI to manage configurations and supporting manual file editing.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from .config import (
    AIControllerConfig,
    EDRConfig,
    DEFAULT_MAX_TOOL_ITERATIONS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    DEFAULT_TOOL_RESULT_CHARS,
    DEFAULT_TRACE_CHARS,
    GeneralConfig,
    LLMConfig,
    LoggingConfig,
    MCPRuntimeConfig,
    SamiConfig,
)
from .errors import ConfigError
from .logging import get_logger

logger = get_logger("sami.core.config_storage")


CONFIG_FILE = os.getenv("SAMIGPT_CONFIG_FILE", "config.json")
# Legacy settings-in-an-env-file source. Deliberately NOT ".env": that name belongs to
# Docker Compose / DATABASE_URL, and when this file exists it takes priority over config.json.
ENV_FILE = os.getenv("SAMIGPT_ENV_FILE", ".samigpt.env")
STARTING_CONFIG_FILE = os.getenv("SAMIGPT_STARTING_CONFIG_FILE", "config.json.example")


def _config_to_dict(config: SamiConfig) -> Dict[str, Any]:
    """Convert SamiConfig to a dictionary."""
    result: Dict[str, Any] = {
        "logging": {
            "log_dir": config.logging.log_dir if config.logging else "logs",
            "log_level": config.logging.log_level if config.logging else "INFO",
        },
    }

    if config.edr:
        result["edr"] = {
            "edr_type": config.edr.edr_type,
            "base_url": config.edr.base_url,
            "api_key": config.edr.api_key,
            "timeout_seconds": config.edr.timeout_seconds,
            "verify_ssl": config.edr.verify_ssl,
            "additional_params": config.edr.additional_params,
        }

    if config.ai_controller:
        result["ai_controller"] = {
            "storage_dir": config.ai_controller.storage_dir,
            "web_port": config.ai_controller.web_port,
            "web_host": config.ai_controller.web_host,
        }

    if config.llm:
        llm_dict: Dict[str, Any] = {
            "provider": config.llm.provider,
            "max_tool_iterations": config.llm.max_tool_iterations,
        }
        if config.llm.system_prompt:
            llm_dict["system_prompt"] = config.llm.system_prompt
        for key in ("openai", "openrouter", "openwebui", "custom"):
            value = getattr(config.llm, key)
            if value:
                llm_dict[key] = value
        result["llm"] = llm_dict

    if config.mcp:
        result["mcp"] = {
            "enabled": config.mcp.enabled,
            "auto_start": config.mcp.auto_start,
            "host": config.mcp.host,
            "port": config.mcp.port,
        }

    if config.general:
        result["general"] = {
            "debug": config.general.debug,
            "thinking": config.general.thinking,
            "max_tool_iterations": config.general.max_tool_iterations,
            "tool_result_chars": config.general.tool_result_chars,
            "trace_chars": config.general.trace_chars,
            "request_timeout_seconds": config.general.request_timeout_seconds,
        }

    if config.intel is not None:
        result["intel"] = config.intel

    return result


def _dict_to_config(data: Dict[str, Any]) -> SamiConfig:
    """Convert a dictionary to SamiConfig."""
    logging_data = data.get("logging", {})
    logging_cfg = LoggingConfig(
        log_dir=logging_data.get("log_dir", "logs"),
        log_level=logging_data.get("log_level", "INFO"),
    ) if logging_data else LoggingConfig()

    edr_cfg: Optional[EDRConfig] = None
    if "edr" in data and data["edr"]:
        edr_data = data["edr"]
        if edr_data.get("base_url") and edr_data.get("api_key"):
            edr_cfg = EDRConfig(
                edr_type=edr_data.get("edr_type", "falcon"),
                base_url=edr_data["base_url"],
                api_key=edr_data["api_key"],
                timeout_seconds=edr_data.get("timeout_seconds", 30),
                verify_ssl=edr_data.get("verify_ssl", True),
                additional_params=edr_data.get("additional_params"),
            )

    ai_controller_cfg: Optional[AIControllerConfig] = None
    if data.get("ai_controller"):
        ac = data["ai_controller"]
        ai_controller_cfg = AIControllerConfig(
            storage_dir=ac.get("storage_dir", "data/ai_controller"),
            web_port=int(ac.get("web_port", 8081)),
            web_host=ac.get("web_host", "0.0.0.0"),
        )

    llm_cfg: Optional[LLMConfig] = None
    if data.get("llm"):
        llm_data = data["llm"]
        llm_cfg = LLMConfig(
            provider=llm_data.get("provider", "openwebui"),
            system_prompt=llm_data.get("system_prompt"),
            max_tool_iterations=int(llm_data.get("max_tool_iterations", 12)),
            openai=llm_data.get("openai"),
            openrouter=llm_data.get("openrouter"),
            openwebui=llm_data.get("openwebui"),
            custom=llm_data.get("custom"),
        )

    mcp_cfg: Optional[MCPRuntimeConfig] = None
    if data.get("mcp"):
        mcp_data = data["mcp"]
        mcp_cfg = MCPRuntimeConfig(
            enabled=bool(mcp_data.get("enabled", True)),
            auto_start=bool(mcp_data.get("auto_start", True)),
            host=mcp_data.get("host", "127.0.0.1"),
            port=int(mcp_data.get("port", 8082)),
        )

    general_cfg: Optional[GeneralConfig] = None
    if data.get("general"):
        general_data = data["general"]
        general_cfg = GeneralConfig(
            debug=bool(general_data.get("debug", False)),
            thinking=bool(general_data.get("thinking", False)),
            max_tool_iterations=int(general_data.get("max_tool_iterations", DEFAULT_MAX_TOOL_ITERATIONS)),
            tool_result_chars=int(general_data.get("tool_result_chars", DEFAULT_TOOL_RESULT_CHARS)),
            trace_chars=int(general_data.get("trace_chars", DEFAULT_TRACE_CHARS)),
            request_timeout_seconds=int(general_data.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS)),
        )

    intel_cfg = dict(data["intel"]) if isinstance(data.get("intel"), dict) else None

    return SamiConfig(
        edr=edr_cfg,
        logging=logging_cfg,
        ai_controller=ai_controller_cfg,
        llm=llm_cfg,
        mcp=mcp_cfg,
        general=general_cfg,
        intel=intel_cfg,
    )


def load_config_from_env_file(env_path: str = ENV_FILE) -> Dict[str, Any]:
    """
    Load configuration from a .env file.

    Args:
        env_path: Path to the .env file.

    Returns:
        Dictionary with configuration values.

    Raises:
        ConfigError: If the file cannot be read or parsed.
    """
    env_file = Path(env_path)
    config_dict: Dict[str, Any] = {}

    if not env_file.exists():
        return config_dict

    try:
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith("#"):
                    continue
                # Parse KEY=VALUE
                if "=" in line:
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    # Remove quotes if present
                    if value.startswith('"') and value.endswith('"'):
                        value = value[1:-1]
                    elif value.startswith("'") and value.endswith("'"):
                        value = value[1:-1]
                    config_dict[key] = value
        return config_dict
    except Exception as e:
        raise ConfigError(f"Failed to load .env file: {e}") from e


def _env_dict_to_config(env_dict: Dict[str, Any]) -> SamiConfig:
    """Convert .env dictionary to SamiConfig."""
    logging_cfg = LoggingConfig(
        log_dir=env_dict.get("SAMIGPT_LOG_DIR", "logs"),
        log_level=env_dict.get("SAMIGPT_LOG_LEVEL", "INFO"),
    )

    edr_cfg: Optional[EDRConfig] = None
    edr_url = env_dict.get("SAMIGPT_EDR_URL")
    edr_api_key = env_dict.get("SAMIGPT_EDR_API_KEY")
    if edr_url and edr_api_key:
        timeout = int(env_dict.get("SAMIGPT_EDR_TIMEOUT_SECONDS", "30"))
        verify_ssl = env_dict.get("SAMIGPT_EDR_VERIFY_SSL", "true").lower() in ("true", "1", "yes")
        edr_cfg = EDRConfig(
            edr_type=env_dict.get("SAMIGPT_EDR_TYPE", "falcon"),
            base_url=edr_url,
            api_key=edr_api_key,
            timeout_seconds=timeout,
            verify_ssl=verify_ssl,
            additional_params=(
                {"client_secret": env_dict["SAMIGPT_EDR_CLIENT_SECRET"]}
                if env_dict.get("SAMIGPT_EDR_CLIENT_SECRET")
                else None
            ),
        )

    return SamiConfig(
        edr=edr_cfg,
        logging=logging_cfg,
    )


def _write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    """Write the config with its secrets sealed (see core/protected.py).

    The file is written next to the target and then moved over it, so a second process reading or writing
    at the same moment never sees a half-written file.
    """
    from . import protected

    sealed = protected.protect_tree(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(sealed, f, indent=2)
            f.write("\n")
        try:
            os.chmod(temp_name, 0o600)  # owner only where the platform honours it
        except OSError:
            pass
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def read_config_file(path: Any) -> Dict[str, Any]:
    """Read config.json with its sealed secrets opened.

    A file that still holds plain-text secrets (an older install, or protection was off) is sealed in place
    the first time it is read, so nothing needs to be done by hand.
    """
    from . import protected

    config_file = Path(path)
    with open(config_file, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        return raw
    opened = protected.unprotect_tree(raw)
    if protected.available() and protected.has_plaintext_secrets(raw):
        try:
            _write_json_atomic(config_file, opened)
            logger.info("Sealed the secrets in %s with Windows DPAPI", config_file.name)
        except Exception as exc:  # a read-only file must not stop the app from starting
            logger.warning("Could not seal the secrets in %s: %s", config_file.name, exc)
    return opened


def _ensure_starting_config(config_path: str = CONFIG_FILE, starting_config_path: str = STARTING_CONFIG_FILE) -> None:
    """
    Ensure config.json exists by copying from starting config if needed.

    Args:
        config_path: Path to the JSON configuration file.
        starting_config_path: Path to the starting/template configuration file.
    """
    config_file = Path(config_path)
    starting_config_file = Path(starting_config_path)

    # If config.json doesn't exist, but starting config does, copy it
    if not config_file.exists() and starting_config_file.exists():
        try:
            shutil.copy2(starting_config_file, config_file)
        except Exception:
            # If copy fails, continue - we'll use defaults
            pass


def load_config_from_file(config_path: str = CONFIG_FILE, env_path: str = ENV_FILE, starting_config_path: str = STARTING_CONFIG_FILE) -> SamiConfig:
    """
    Load configuration from files. Tries .env file first, then JSON file.

    Priority: .env file > JSON file > starting config > defaults

    Args:
        config_path: Path to the JSON configuration file.
        env_path: Path to the .env file.
        starting_config_path: Path to the starting/template configuration file.

    Returns:
        SamiConfig instance.

    Raises:
        ConfigError: If the files cannot be read or parsed.
    """
    env_file = Path(env_path)
    config_file = Path(config_path)
    starting_config_file = Path(starting_config_path)

    # Ensure config.json exists by copying from starting config if needed
    _ensure_starting_config(config_path, starting_config_path)

    # Try .env file first
    if env_file.exists():
        try:
            env_dict = load_config_from_env_file(env_path)
            if env_dict:
                return _env_dict_to_config(env_dict)
        except Exception:
            # If .env parsing fails, try JSON
            pass

    # Fall back to JSON file
    if config_file.exists():
        try:
            data = read_config_file(config_file)
            return _dict_to_config(data)
        except json.JSONDecodeError as e:
            raise ConfigError(f"Invalid JSON in config file: {e}") from e
        except Exception as e:
            raise ConfigError(f"Failed to load config file: {e}") from e

    # Fall back to starting config file
    if starting_config_file.exists():
        try:
            with open(starting_config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return _dict_to_config(data)
        except json.JSONDecodeError as e:
            raise ConfigError(f"Invalid JSON in starting config file: {e}") from e
        except Exception:
            # If starting config fails, continue to defaults
            pass

    # Return default config if no files exist
    return SamiConfig(
        edr=None,
        logging=LoggingConfig(),
    )


def save_config_to_env_file(config: SamiConfig, env_path: str = ENV_FILE) -> None:
    """
    Save configuration to a .env file.

    Args:
        config: SamiConfig instance to save.
        env_path: Path to the .env file.

    Raises:
        ConfigError: If the file cannot be written.
    """
    env_file = Path(env_path)

    try:
        # Create parent directories if needed
        env_file.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            "# SamiGPT Configuration File",
            "# This file can be edited manually or via the web interface",
            "# Changes are synchronized between this file and config.json",
            "",
        ]

        # Logging
        lines.append("# Logging Configuration")
        lines.append(f"SAMIGPT_LOG_DIR={config.logging.log_dir}")
        lines.append(f"SAMIGPT_LOG_LEVEL={config.logging.log_level}")
        lines.append("")

        # EDR
        if config.edr:
            lines.append("# EDR Configuration")
            lines.append(f"SAMIGPT_EDR_TYPE={config.edr.edr_type}")
            lines.append(f"SAMIGPT_EDR_URL={config.edr.base_url}")
            lines.append(f'SAMIGPT_EDR_API_KEY="{config.edr.api_key}"')
            secret = (config.edr.additional_params or {}).get("client_secret")
            if secret:
                lines.append(f'SAMIGPT_EDR_CLIENT_SECRET="{secret}"')
            lines.append(f"SAMIGPT_EDR_TIMEOUT_SECONDS={config.edr.timeout_seconds}")
            lines.append(f"SAMIGPT_EDR_VERIFY_SSL={'true' if config.edr.verify_ssl else 'false'}")
            lines.append("")
        else:
            lines.append("# EDR Configuration (disabled)")
            lines.append("# SAMIGPT_EDR_URL=")
            lines.append("# SAMIGPT_EDR_API_KEY=")
            lines.append("")


        with open(env_file, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except Exception as e:
        raise ConfigError(f"Failed to save .env file: {e}") from e


def save_config_to_file(
    config: SamiConfig, config_path: str = CONFIG_FILE, env_path: str = ENV_FILE, save_both: bool = False
) -> None:
    """
    Save configuration to both JSON and .env files for synchronization.

    Args:
        config: SamiConfig instance to save.
        config_path: Path to the JSON configuration file.
        env_path: Path to the .env file.
        save_both: If True, save to both JSON and .env. If False, only save to JSON.

    Raises:
        ConfigError: If the files cannot be written.
    """
    config_file = Path(config_path)

    try:
        # Create parent directories if needed
        config_file.parent.mkdir(parents=True, exist_ok=True)

        data = _config_to_dict(config)
        _write_json_atomic(config_file, data)

        # Also save to .env file for manual editing
        if save_both:
            save_config_to_env_file(config, env_path)
    except Exception as e:
        raise ConfigError(f"Failed to save config file: {e}") from e


def get_config_dict(config_path: str = CONFIG_FILE, env_path: str = ENV_FILE) -> Dict[str, Any]:
    """
    Get configuration as a dictionary (for API responses).

    Args:
        config_path: Path to the JSON configuration file.
        env_path: Path to the .env file.

    Returns:
        Dictionary representation of the configuration.
    """
    config = load_config_from_file(config_path, env_path)
    return _config_to_dict(config)


def update_config_dict(
    updates: Dict[str, Any], config_path: str = CONFIG_FILE, env_path: str = ENV_FILE, save_both: bool = False
) -> SamiConfig:
    """
    Update configuration with new values and save to both JSON and .env files.

    Args:
        updates: Dictionary with configuration updates.
        config_path: Path to the JSON configuration file.
        env_path: Path to the .env file.
        save_both: If True, save to both JSON and .env. If False, only save to JSON.

    Returns:
        Updated SamiConfig instance.

    Raises:
        ConfigError: If the update fails.
    """
    # Load existing config (checks both .env and JSON)
    config = load_config_from_file(config_path, env_path)

    # Update logging
    if "logging" in updates:
        logging_updates = updates["logging"]
        if "log_dir" in logging_updates:
            config.logging.log_dir = logging_updates["log_dir"]
        if "log_level" in logging_updates:
            config.logging.log_level = logging_updates["log_level"]




    # Update EDR
    if "edr" in updates:
        edr_updates = updates["edr"]
        if edr_updates is None:
            config.edr = None
        elif edr_updates.get("base_url") and edr_updates.get("api_key"):
            config.edr = EDRConfig(
                edr_type=edr_updates.get("edr_type", "falcon"),
                base_url=edr_updates["base_url"],
                api_key=edr_updates["api_key"],
                timeout_seconds=edr_updates.get("timeout_seconds", 30),
                verify_ssl=edr_updates.get("verify_ssl", True),
                additional_params=edr_updates.get("additional_params"),
            )


    # Save updated config to both files
    save_config_to_file(config, config_path, env_path, save_both=save_both)
    return config


def load_raw_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Load the on-disk JSON config without converting to SamiConfig.

    Prefer this when reading/writing sections that must not drop unknown keys
    (llm, mcp, cti_opencti, ai_controller, comments, etc.).
    """
    config_path = config_path or CONFIG_FILE
    _ensure_starting_config(config_path)
    config_file = Path(config_path)
    if not config_file.exists():
        return {}
    try:
        data = read_config_file(config_file)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError as e:
        raise ConfigError(f"Invalid JSON in config file: {e}") from e
    except Exception as e:
        raise ConfigError(f"Failed to load config file: {e}") from e


def save_raw_config(data: Dict[str, Any], config_path: Optional[str] = None) -> None:
    """Write a full JSON config dict to disk, preserving unknown keys."""
    config_path = config_path or CONFIG_FILE
    config_file = Path(config_path)
    try:
        _write_json_atomic(config_file, data)
    except Exception as e:
        raise ConfigError(f"Failed to save config file: {e}") from e


def update_raw_section(
    section: str,
    value: Any,
    config_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Replace a top-level config section and persist the full file."""
    config_path = config_path or CONFIG_FILE
    data = load_raw_config(config_path)
    data[section] = value
    save_raw_config(data, config_path)
    return data


def get_section(section: str, default: Optional[Dict[str, Any]] = None, config_path: Optional[str] = None) -> Dict[str, Any]:
    """Return a top-level config section as a dict."""
    data = load_raw_config(config_path or CONFIG_FILE)
    value = data.get(section, default if default is not None else {})
    return value if isinstance(value, dict) else {}

