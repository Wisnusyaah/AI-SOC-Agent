"""Server-driven setup wizard.

The schema is the only definition of steps, fields, and branch rules. The
page renders it. The tests post the same step endpoints.

Steps: welcome, security, CrowdStrike Falcon EDR, AI and MCP, review, done.
"""

from __future__ import annotations

import copy
import json
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...core.config_storage import (
    get_section,
    save_raw_config,
    update_raw_section,
)
from ...core.secrets import is_masked_secret, mask_secret
from .auth import (
    WEAK_PASSWORD_VALUES,
    apply_credentials,
    get_auth,
    hash_password,
    is_password_hash,
)

OPENWEBUI_MCP_ID = "samigpt-mcp"
MCP_HOST = "0.0.0.0"

FALCON_CLOUDS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "gov-1": "https://api.laggar.gcw.crowdstrike.com",
}

STEP_ORDER: Tuple[str, ...] = (
    "welcome",
    "security",
    "edr",
    "ai",
    "review",
    "done",
)

# Sections a skip restores from config.json.example.
SKIP_SECTIONS = {
    "edr": ("edr",),
    "ai": ("llm", "mcp"),
}


def example_config() -> Dict[str, Any]:
    from ...core import config_storage

    path = Path(config_storage.STARTING_CONFIG_FILE)
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else {}


def example_section(name: str) -> Any:
    value = example_config().get(name)
    return copy.deepcopy(value) if value is not None else None


def _progress() -> Dict[str, Any]:
    stored = get_section("setup", {})
    choices = stored.get("choices") if isinstance(stored.get("choices"), dict) else {}
    skipped = stored.get("skipped") if isinstance(stored.get("skipped"), list) else []
    return {
        "completed": bool(stored.get("completed")),
        "skipped": [str(item) for item in skipped],
        "choices": dict(choices),
    }


def _write_progress(progress: Dict[str, Any]) -> None:
    current = get_section("setup", {})
    current["completed"] = bool(progress.get("completed"))
    current["skipped"] = list(progress.get("skipped") or [])
    current["choices"] = dict(progress.get("choices") or {})
    update_raw_section("setup", current)


def _mark(step_id: str, choice_patch: Dict[str, Any], skipped: bool) -> Dict[str, Any]:
    progress = _progress()
    choices = progress["choices"]
    choices.update(choice_patch)
    progress["choices"] = choices
    names = [item for item in progress["skipped"] if item != step_id]
    if skipped:
        names.append(step_id)
    progress["skipped"] = names
    _write_progress(progress)
    return progress


def is_placeholder(value: Any) -> bool:
    text = str(value or "").strip()
    if not text:
        return True
    lower = text.lower()
    if "example.com" in lower or lower.startswith("your-") or "replace_with" in lower:
        return True
    return False


def _blank_placeholder(value: Any) -> str:
    text = str(value or "").strip()
    if is_placeholder(text):
        return ""
    return text


def _keep_secret(incoming: Any, existing: Any) -> str:
    """Keep a real stored secret when the form sends a blank or a mask."""
    text = str(incoming or "").strip()
    if text and not is_masked_secret(text) and not is_placeholder(text):
        return text
    stored = str(existing or "").strip()
    if stored and not is_placeholder(stored):
        return stored
    return ""


def _restore(name: str) -> None:
    section = example_section(name)
    if section is None:
        return
    update_raw_section(name, section)


def ensure_mcp_host() -> None:
    """The listener always binds every interface. Host is not a wizard field."""
    current = get_section("mcp", {})
    if not current:
        restored = example_section("mcp")
        current = restored if isinstance(restored, dict) else {}
    current["host"] = MCP_HOST
    update_raw_section("mcp", current)


def _next_step(step_id: str) -> str:
    index = STEP_ORDER.index(step_id)
    if index + 1 < len(STEP_ORDER):
        return STEP_ORDER[index + 1]
    return step_id


def _error(errors: Dict[str, str]) -> Dict[str, Any]:
    return {"success": False, "errors": errors}


def _ok(step_id: str) -> Dict[str, Any]:
    return {"success": True, "step": step_id, "next_step": _next_step(step_id)}


def apply_step(step_id: str, action: str, values: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Validate and persist one wizard step. ``action`` is save, skip, or next."""
    if step_id not in STEP_ORDER:
        return _error({"step": "Unknown setup step."})
    action = (action or "save").strip().lower()
    values = dict(values or {})
    if action not in {"save", "skip", "next"}:
        return _error({"action": "Use save, skip, or next."})
    handler = _HANDLERS.get(step_id)
    if handler is None:
        return _error({"step": "This step cannot be saved."})
    if action == "skip" and step_id in {"welcome", "security", "review", "done"}:
        return _error({"action": "This step cannot be skipped."})
    result = handler(action, values)
    if result.get("success") and step_id in {"ai", "review"}:
        ensure_mcp_host()
    return result


def _save_welcome(action: str, _values: Dict[str, Any]) -> Dict[str, Any]:
    _mark("welcome", {}, skipped=False)
    return _ok("welcome")


def _save_security(action: str, values: Dict[str, Any]) -> Dict[str, Any]:
    raw = get_section("web", {})
    username = str(values.get("username") or raw.get("username") or "admin").strip()
    password = str(values.get("password") or "")
    confirm = str(values.get("confirm_password") or "")
    errors: Dict[str, str] = {}
    if not username:
        errors["username"] = "Username is required."
    already = is_password_hash(str(raw.get("password") or ""))
    if password or confirm or not already:
        if password != confirm:
            errors["confirm_password"] = "Confirmation does not match the password."
        if password.strip().lower() in WEAK_PASSWORD_VALUES or not password.strip():
            errors["password"] = "Choose a password that is not a well-known default."
    ttl_raw = values.get("session_ttl_seconds", raw.get("session_ttl_seconds") or 43200)
    try:
        ttl = int(ttl_raw)
    except (TypeError, ValueError):
        ttl = 0
    if ttl < 300:
        errors["session_ttl_seconds"] = "Session length must be at least 300 seconds."
    if errors:
        return _error(errors)

    stored_hash = str(raw.get("password") or "")
    if password:
        stored_hash = hash_password(password)
    elif not is_password_hash(stored_hash):
        return _error({"password": "Password is required."})

    auth = get_auth()
    secret = (raw.get("session_secret") or auth.config.session_secret or "").strip()
    if secret in {"", "changeme"} or len(secret) < 32:
        secret = secrets.token_urlsafe(48)
    persisted = dict(raw)
    persisted["username"] = username
    persisted["password"] = stored_hash
    persisted["session_secret"] = secret
    persisted["session_ttl_seconds"] = ttl
    update_raw_section("web", persisted)
    from .auth import WebAuthConfig

    auth.config = WebAuthConfig(
        username=username,
        password=stored_hash,
        session_secret=secret,
        session_ttl_seconds=max(ttl, 300),
        cookie_secure=auth.config.cookie_secure,
    )
    apply_credentials(username, stored_hash)
    _mark("security", {"security": "set"}, skipped=False)
    result = _ok("security")
    result["session"] = True
    result["username"] = username
    return result



def _existing_edr() -> Dict[str, Any]:
    current = get_section("edr", {})
    return current if isinstance(current, dict) else {}


def _edr_configured() -> bool:
    edr = _existing_edr()
    params = edr.get("additional_params") if isinstance(edr.get("additional_params"), dict) else {}
    return not is_placeholder(edr.get("api_key")) and not is_placeholder(params.get("client_secret"))


def _ai_configured() -> bool:
    """A provider that already has real settings. Skipping the step must not wipe them."""
    llm = get_section("llm", {})
    provider = str(llm.get("provider") or "")
    block = llm.get(provider) if isinstance(llm.get(provider), dict) else {}
    if not provider:
        return False
    if provider == "custom":
        return not is_placeholder(block.get("base_url")) and bool(str(block.get("model") or "").strip())
    return not is_placeholder(block.get("api_key"))


def _save_edr(action: str, values: Dict[str, Any]) -> Dict[str, Any]:
    if action == "skip":
        if _edr_configured():
            # Skipping means "do not change it". Never throw away credentials that are already saved.
            _mark("edr", {"edr": "keep"}, skipped=False)
            return _ok("edr")
        _restore("edr")
        _mark("edr", {"edr": "skip"}, skipped=True)
        return _ok("edr")

    existing = _existing_edr()
    existing_params = existing.get("additional_params") if isinstance(existing.get("additional_params"), dict) else {}

    cloud = str(values.get("cloud") or "us-1").strip().lower()
    custom_url = str(values.get("base_url") or "").strip().rstrip("/")
    if cloud == "custom":
        base_url = custom_url
    elif cloud in FALCON_CLOUDS:
        base_url = FALCON_CLOUDS[cloud]
    else:
        return _error({"cloud": "Choose a Falcon cloud."})

    client_id = _keep_secret(values.get("client_id"), existing.get("api_key"))
    client_secret = _keep_secret(values.get("client_secret"), existing_params.get("client_secret"))
    errors: Dict[str, str] = {}
    if not base_url.startswith("https://"):
        errors["base_url"] = "Falcon API URL must start with https://"
    if not client_id:
        errors["client_id"] = "Falcon API client ID is required."
    if not client_secret:
        errors["client_secret"] = "Falcon API client secret is required."
    if errors:
        return _error(errors)

    verify_raw = values.get("verify_ssl", True)
    verify_ssl = str(verify_raw).lower() in {"1", "true", "yes", "on"} if not isinstance(verify_raw, bool) else verify_raw
    update_raw_section(
        "edr",
        {
            "edr_type": "falcon",
            "base_url": base_url,
            "api_key": client_id,
            "timeout_seconds": int(existing.get("timeout_seconds") or 30),
            "verify_ssl": verify_ssl,
            "additional_params": {
                **{
                    key: value
                    for key, value in existing_params.items()
                    if key != "client_secret"
                },
                "client_secret": client_secret,
            },
        },
    )
    _mark("edr", {"edr": "falcon", "falcon_cloud": cloud}, skipped=False)
    return _ok("edr")


def _save_ai(action: str, values: Dict[str, Any]) -> Dict[str, Any]:
    if action == "skip":
        if _ai_configured():
            ensure_mcp_host()
            _mark("ai", {"ai": "keep"}, skipped=False)
            return _ok("ai")
        _restore("llm")
        _restore("mcp")
        ensure_mcp_host()
        _mark("ai", {"ai": "skip"}, skipped=True)
        return _ok("ai")
    provider = str(values.get("provider") or "openwebui").strip().lower()
    if provider not in {"openai", "openrouter", "openwebui", "custom"}:
        return _error({"provider": "Choose a supported AI provider."})
    example = example_section("llm")
    stored_llm = get_section("llm", {})
    # Start from what is saved, so other providers, the system prompt and tool limits survive. The
    # starting example is only the base on a fresh install.
    llm = copy.deepcopy(stored_llm) if stored_llm else (dict(example) if isinstance(example, dict) else {})
    llm["provider"] = provider
    if isinstance(llm.get(provider), dict):
        block = dict(llm[provider])
    elif isinstance(example, dict) and isinstance(example.get(provider), dict):
        block = dict(example[provider])
    else:
        block = {}
    stored_block = stored_llm.get(provider) if isinstance(stored_llm.get(provider), dict) else {}
    api_key = _keep_secret(values.get("api_key"), stored_block.get("api_key") or block.get("api_key"))
    base_url = str(values.get("base_url") or block.get("base_url") or "").strip().rstrip("/")
    model = str(values.get("model") or "").strip()
    if provider == "openwebui" and not model:
        model = "auto"
    errors: Dict[str, str] = {}
    if not api_key and provider != "custom":
        errors["api_key"] = "API token is required."
    if not base_url:
        errors["base_url"] = "API URL is required."
    if not model and provider != "custom":
        errors["model"] = "Choose a model, or type one."
    if errors:
        return _error(errors)
    block["api_key"] = api_key
    block["base_url"] = base_url
    block["model"] = model
    if provider == "openwebui":
        block["mcp_server_id"] = OPENWEBUI_MCP_ID
    llm[provider] = block
    update_raw_section("llm", llm)

    mcp_example = example_section("mcp")
    stored_mcp = get_section("mcp", {})
    mcp = dict(stored_mcp) if stored_mcp else (dict(mcp_example) if isinstance(mcp_example, dict) else {})
    token = _keep_secret(values.get("mcp_api_token"), stored_mcp.get("api_token"))
    if not token:
        token = secrets.token_urlsafe(32)
    try:
        port = int(values.get("port") or mcp.get("port") or 8082)
    except (TypeError, ValueError):
        return _error({"port": "MCP port must be a number."})
    if port < 1 or port > 65535:
        return _error({"port": "MCP port must be between 1 and 65535."})
    tls_raw = values.get("tls", False)
    tls = str(tls_raw).lower() in {"1", "true", "yes", "on"} if not isinstance(tls_raw, bool) else tls_raw
    enabled_raw = values.get("enabled", True)
    enabled = str(enabled_raw).lower() in {"1", "true", "yes", "on"} if not isinstance(enabled_raw, bool) else bool(enabled_raw)
    auto_raw = values.get("auto_start", True)
    auto_start = str(auto_raw).lower() in {"1", "true", "yes", "on"} if not isinstance(auto_raw, bool) else bool(auto_raw)
    public_url = str(values.get("public_url") or "").strip()
    mcp.update(
        {
            "enabled": enabled,
            "auto_start": auto_start,
            "host": MCP_HOST,
            "port": port,
            "tls": tls,
            "public_url": public_url,
            "api_token": token,
        }
    )
    update_raw_section("mcp", mcp)
    _mark("ai", {"ai": provider}, skipped=False)
    return _ok("ai")


def _save_review(action: str, _values: Dict[str, Any]) -> Dict[str, Any]:
    progress = _progress()
    progress["completed"] = True
    _write_progress(progress)
    ensure_mcp_host()
    return _ok("review")


def _save_done(action: str, _values: Dict[str, Any]) -> Dict[str, Any]:
    return _ok("done")


_HANDLERS = {
    "welcome": _save_welcome,
    "security": _save_security,
    "edr": _save_edr,
    "ai": _save_ai,
    "review": _save_review,
    "done": _save_done,
}


def _field(name: str, label: str, kind: str = "text", **extra: Any) -> Dict[str, Any]:
    payload = {"name": name, "label": label, "type": kind}
    payload.update(extra)
    return payload


def _choice(value: str, label: str, **extra: Any) -> Dict[str, Any]:
    payload = {"value": value, "label": label}
    payload.update(extra)
    return payload


def build_schema() -> Dict[str, Any]:
    """Steps, fields, and notices for the current config. Secrets are masked."""
    progress = _progress()
    choices = progress["choices"]
    web = get_section("web", {})
    edr = _existing_edr()
    edr_params = edr.get("additional_params") if isinstance(edr.get("additional_params"), dict) else {}
    edr_url = _blank_placeholder(edr.get("base_url"))
    cloud = str(choices.get("falcon_cloud") or "")
    if not cloud:
        cloud = next((key for key, url in FALCON_CLOUDS.items() if url == edr_url), "custom" if edr_url else "us-1")
    llm = get_section("llm", {})
    provider = str(choices.get("ai") or llm.get("provider") or "openwebui")
    provider_block = llm.get(provider) if isinstance(llm.get(provider), dict) else {}
    mcp = get_section("mcp", {})

    steps: List[Dict[str, Any]] = [
        {
            "id": "welcome",
            "title": "Welcome",
            "why": "Connect CrowdStrike Falcon and the AI that investigates its detections. Anything you skip stays at its starting placeholder and is not treated as connected.",
            "skippable": False,
            "fields": [],
            "notices": [
                {"tone": "info", "text": "You will set the console password first. After that, each integration is optional."},
            ],
        },
        {
            "id": "security",
            "title": "Security",
            "why": "The console is HTTPS-only and rejects every request without a session. The password is stored as an Argon2id hash. A session secret is generated for you.",
            "skippable": False,
            "fields": [
                _field("username", "Username", value=str(web.get("username") or "admin"), required=True),
                _field("password", "Password", "password", required=not is_password_hash(str(web.get("password") or "")), autocomplete="new-password"),
                _field("confirm_password", "Confirm password", "password", required=not is_password_hash(str(web.get("password") or "")), autocomplete="new-password"),
                _field(
                    "session_ttl_seconds",
                    "Session length (seconds)",
                    "number",
                    value=int(web.get("session_ttl_seconds") or 43200),
                    advanced=True,
                    help="Default is 12 hours.",
                ),
            ],
            "notices": [
                {"tone": "info", "text": "A self-signed certificate is written under certs/ the first time the app starts. The browser warning is expected."},
                {
                    "tone": "info",
                    "text": "A session secret is already in place." if len(str(web.get("session_secret") or "")) >= 32 else "A session secret will be generated when you save this step.",
                },
            ],
        },
        {
            "id": "edr",
            "title": "CrowdStrike Falcon",
            "why": "Falcon is the EDR this install talks to. Detections and hosts are read through one API client.",
            "skippable": True,
            "fields": [
                _field(
                    "cloud",
                    "Falcon cloud",
                    "choice",
                    value=cloud,
                    options=[
                        _choice("us-1", "US-1", help="api.crowdstrike.com"),
                        _choice("us-2", "US-2", help="api.us-2.crowdstrike.com"),
                        _choice("eu-1", "EU-1", help="api.eu-1.crowdstrike.com"),
                        _choice("gov-1", "US-GOV-1", help="api.laggar.gcw.crowdstrike.com"),
                        _choice("custom", "Custom URL", advanced=True),
                    ],
                ),
                _field("base_url", "Falcon API URL", when={"cloud": "custom"}, value=edr_url if cloud == "custom" else "", placeholder="https://api.crowdstrike.com"),
                _field("client_id", "API client ID", "password", value=_display_secret(edr.get("api_key")), required=True),
                _field("client_secret", "API client secret", "password", value=_display_secret(edr_params.get("client_secret")), required=True),
                _field("verify_ssl", "Verify TLS certificates", "checkbox", value=edr.get("verify_ssl", True) is not False, advanced=True),
            ],
            "notices": [
                {"tone": "info", "text": "Create the API client in Falcon under Support and resources, API clients and keys."},
                {"tone": "info", "text": "SamiGPT only reads alerts and hosts, and the Falcon client has no call that changes anything. Scopes needed: Alerts (Read) and Hosts (Read)."},
            ],
        },
        {
            "id": "ai",
            "title": "AI and MCP",
            "why": "The model answers investigations. MCP exposes the skills to that model. The listener always binds 0.0.0.0 so other hosts can reach it.",
            "skippable": True,
            "fields": [
                _field(
                    "provider",
                    "AI provider",
                    "choice",
                    value=provider if provider in {"openai", "openrouter", "openwebui", "custom"} else "openwebui",
                    options=[
                        _choice("openwebui", "Open WebUI"),
                        _choice("openai", "OpenAI"),
                        _choice("openrouter", "OpenRouter"),
                        _choice("custom", "OpenAI-compatible endpoint"),
                    ],
                ),
                _field("base_url", "API URL", when={"provider": ["openwebui", "openai", "openrouter", "custom"]}, value=_blank_placeholder(provider_block.get("base_url"))),
                _field("api_key", "API token", "password", when={"provider": ["openwebui", "openai", "openrouter", "custom"]}, value=_display_secret(provider_block.get("api_key"))),
                _field("model", "Model", "model", when={"provider": ["openwebui", "openai", "openrouter", "custom"]}, value=str(provider_block.get("model") or ("auto" if provider == "openwebui" else "")), help="Refresh loads the models this token can use. Open WebUI can stay on auto."),
                _field("enabled", "Enable MCP", "checkbox", value=mcp.get("enabled", True) is not False),
                _field("auto_start", "Start MCP with the app", "checkbox", value=mcp.get("auto_start", True) is not False),
                _field("port", "MCP port", "number", value=int(mcp.get("port") or 8082)),
                _field("tls", "MCP TLS", "checkbox", value=bool(mcp.get("tls", False)), help="Leave off for an HTTP listener."),
                _field("public_url", "Public MCP URL", value=str(mcp.get("public_url") or ""), placeholder="http://host:8082/mcp", help="The URL the AI platform uses to reach this listener."),
                _field("mcp_api_token", "MCP bearer token", "password", value=_display_secret(mcp.get("api_token")), help="Leave blank to generate one. Open WebUI sends this as Authorization: Bearer."),
            ],
            "notices": [
                {"tone": "info", "text": "MCP listens on 0.0.0.0. Host is not asked."},
                {"tone": "info", "text": "Register with Open WebUI is optional and calls that server. The test does not use it."},
            ],
            "actions": ["refresh_models", "register_openwebui"],
        },
        {
            "id": "review",
            "title": "Review",
            "why": "Confirm what will be saved. Skipped items stay at their starting placeholders.",
            "skippable": False,
            "fields": [],
            "notices": _review_notices(progress),
        },
        {
            "id": "done",
            "title": "You are set up",
            "why": "The console password works, and the choices above are in the config.",
            "skippable": False,
            "fields": [],
            "notices": [
                {"tone": "info", "text": "Open the dashboard and confirm Falcon and the MCP listener."},
                {"tone": "info", "text": "You can reopen Setup later to change any step."},
            ],
        },
    ]
    return {
        "success": True,
        "steps": steps,
        "order": list(STEP_ORDER),
        "completed": progress["completed"],
        "skipped": progress["skipped"],
        "choices": dict(choices),
        "resume_step": _resume_step(progress),
    }


def _review_notices(progress: Dict[str, Any]) -> List[Dict[str, str]]:
    skipped = set(progress["skipped"])
    lines = [
        {"tone": "info", "text": "The password is stored as a hash. The session secret was generated. The UI is HTTPS-only."},
        {"tone": "info", "text": "MCP listens on 0.0.0.0. The bearer token is masked after it is saved."},
    ]
    labels = {"edr": "CrowdStrike Falcon", "ai": "AI provider"}
    for step_id, label in labels.items():
        if step_id in skipped:
            lines.append({"tone": "info", "text": f"{label} skipped. The starting placeholder stays in the config."})
    return lines


def _resume_step(progress: Dict[str, Any]) -> str:
    if progress.get("completed"):
        return "done"
    seen = set(progress["skipped"]) | set(_seen_from_choices(progress["choices"]))
    if is_password_hash(str(get_section("web", {}).get("password") or "")):
        seen.add("security")
    if not seen:
        return "welcome"
    if "security" not in seen:
        return "security"
    for step_id in STEP_ORDER:
        if step_id in {"welcome", "review", "done"}:
            continue
        if step_id not in seen:
            return step_id
    return "review"


def _seen_from_choices(choices: Dict[str, Any]) -> List[str]:
    mapping = {"security": "security", "edr": "edr", "ai": "ai"}
    return [mapping[key] for key in choices if key in mapping]


def _display_secret(value: Any) -> str:
    text = str(value or "").strip()
    if is_placeholder(text):
        return ""
    return mask_secret(text)


def status_payload() -> Dict[str, Any]:
    progress = _progress()
    from .auth import setup_required

    return {
        "success": True,
        "setup_required": setup_required(),
        "completed": progress["completed"],
        "resume_step": _resume_step(progress),
    }


def replace_raw_config(data: Dict[str, Any]) -> None:
    """Test helper. Production steps use update_raw_section."""
    save_raw_config(data)
