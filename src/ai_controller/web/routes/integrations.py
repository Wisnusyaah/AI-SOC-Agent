"""Integration inventory and connection tests for Settings.

SamiGPT is wired to one security integration, the CrowdStrike Falcon EDR, plus
the LLM provider and the MCP tool gateway that agents talk to.
"""

from __future__ import annotations

import asyncio
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ....core.config_storage import get_section, load_raw_config, update_raw_section
from ....core.logging import get_logger
from ....core.secrets import is_masked_secret, mask_secret
from ....integrations.intel.service import get_intel_service
from ....llm.registry import create_provider
from ....mcp.supervisor import get_supervisor

logger = get_logger("sami.web.integrations")

router = APIRouter(prefix="/api/integrations", tags=["integrations"])


@dataclass(frozen=True)
class IntegrationCard:
    id: str
    name: str
    category: str
    description: str
    detail: str
    configured: bool

    def public_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "detail": self.detail,
            "configured": self.configured,
            "testable": True,
            "has_skill_tests": False,
            "skill_count": 0,
        }


def _is_configured(*values: Any) -> bool:
    """Reject empty/example values while never returning their contents."""
    for value in values:
        text = str(value or "").strip().lower()
        if not text:
            return False
        if (
            "example.com" in text
            or text.startswith("your-")
            or "not-real" in text
            or text in {"changeme", "change-me", "placeholder"}
        ):
            return False
    return True


def _host(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return "No endpoint configured"
    parsed = urlparse(text if "://" in text else f"https://{text}")
    return parsed.netloc or parsed.path


def _cards() -> List[IntegrationCard]:
    raw = load_raw_config()
    cards: List[IntegrationCard] = []

    edr = raw.get("edr") if isinstance(raw.get("edr"), dict) else {}
    params = edr.get("additional_params") or {}
    secret = params.get("client_secret")
    mode = "Read-only: detections and hosts."
    cards.append(
        IntegrationCard(
            "edr",
            "CrowdStrike Falcon",
            "Endpoint security",
            mode,
            _host(edr.get("base_url")),
            _is_configured(edr.get("base_url"), edr.get("api_key"), secret),
        )
    )

    intel = raw.get("intel") if isinstance(raw.get("intel"), dict) else {}
    named = [name for name, section in (("VirusTotal", "virustotal"), ("abuse.ch", "abusech")) if _intel_key(intel, section)]
    cards.append(
        IntegrationCard(
            "intel",
            "Threat intel (file hashes)",
            "Threat intelligence",
            "Looks up the SHA256 of an alert's files before the agent judges it. Only the hash is sent.",
            ", ".join(named) if named else "No key set",
            bool(named) and intel.get("enabled", True) is not False,
        )
    )

    llm = raw.get("llm") if isinstance(raw.get("llm"), dict) else {}
    llm_provider = str(llm.get("provider") or "openwebui")
    llm_cfg = llm.get(llm_provider) if isinstance(llm.get(llm_provider), dict) else {}
    llm_configured = _is_configured(llm_cfg.get("base_url"), llm_cfg.get("model"))
    cards.append(
        IntegrationCard(
            "llm",
            llm_provider.replace("_", " ").title(),
            "AI provider",
            "Language model used for investigations and tool orchestration.",
            str(llm_cfg.get("model") or "Active provider"),
            llm_configured,
        )
    )

    mcp = raw.get("mcp") if isinstance(raw.get("mcp"), dict) else {}
    enabled = bool(mcp.get("enabled", True))
    cards.append(
        IntegrationCard(
            "mcp",
            "MCP server",
            "Agent tools",
            "Tool gateway used by agents and external MCP clients.",
            f"{mcp.get('host', '127.0.0.1')}:{mcp.get('port', 8082)}",
            enabled,
        )
    )
    return cards


def _result(ok: bool, message: str, *, level: str | None = None, details: Dict[str, Any] | None = None):
    return {
        "success": ok,
        "ok": ok,
        "level": level or ("success" if ok else "error"),
        "message": message,
        "details": details or {},
    }


def _card(card_id: str) -> IntegrationCard:
    card = next((item for item in _cards() if item.id == card_id), None)
    if not card:
        raise HTTPException(status_code=404, detail="Unknown integration")
    if not card.configured:
        raise HTTPException(status_code=400, detail=f"{card.name} is not configured")
    return card


def credential_hints(client_id: str, client_secret: str) -> List[str]:
    """Plain-language hints when a Falcon credential does not have the usual shape.

    A Falcon client ID is 32 hex characters and a client secret is 40 letters and digits. A value that
    differs usually has extra text pasted with it (a time, a label, quotes). Only lengths and character
    kinds are reported, never the values.
    """
    import re

    hints: List[str] = []
    cid, sec = (client_id or ""), (client_secret or "")
    if cid and not re.fullmatch(r"[0-9a-fA-F]{32}", cid):
        extra = "" if re.fullmatch(r"[A-Za-z0-9]*", cid) else " and it has characters other than letters and digits"
        hints.append(f"The client ID has {len(cid)} characters{extra}; Falcon client IDs are 32 letters and digits (0-9, a-f).")
    if sec and not re.fullmatch(r"[A-Za-z0-9]{40}", sec):
        extra = "" if re.fullmatch(r"[A-Za-z0-9]*", sec) else " and it has characters other than letters and digits"
        hints.append(
            f"The client secret has {len(sec)} characters{extra}; Falcon client secrets are 40 letters and digits. "
            "Text copied together with it (a time, a label, a quote) is the usual cause. Clear the field and paste only the secret."
        )
    if cid and sec and cid == sec:
        hints.append("The client ID and the client secret are the same value.")
    return hints


def _test_falcon(edr: Dict[str, Any]) -> Dict[str, Any]:
    """Validate the Falcon API client id/secret by requesting an OAuth2 token."""
    from ....core.errors import IntegrationError
    from ....integrations.edr.falcon.falcon_http import FalconHttpClient

    client_id = str(edr.get("api_key") or "")
    client_secret = str((edr.get("additional_params") or {}).get("client_secret") or "")
    http = FalconHttpClient(
        base_url=str(edr.get("base_url") or "https://api.crowdstrike.com"),
        client_id=client_id,
        client_secret=client_secret,
        timeout_seconds=min(int(edr.get("timeout_seconds") or 30), 15),
        verify_ssl=bool(edr.get("verify_ssl", True)),
    )
    try:
        http._authenticate(force=True)  # raises IntegrationError on bad credentials / unreachable cloud
    except Exception as exc:
        hints = credential_hints(client_id, client_secret)
        if hints:
            raise IntegrationError(f"{' '.join(hints)} Falcon answered: {exc}") from exc
        raise
    return _result(True, f"Authenticated to Falcon at {_host(http.base_url)}.")


EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # the harmless antivirus test file


def _intel_key(section: Dict[str, Any], name: str) -> str:
    part = section.get(name)
    return str(part.get("api_key") or "").strip() if isinstance(part, dict) else ""


def _test_intel() -> Dict[str, Any]:
    """Ask each source about the EICAR test file's hash, past the cache. Public and harmless: it only checks the keys."""
    service = get_intel_service()
    if service is None:
        raise HTTPException(status_code=400, detail="No threat-intel key is set.")
    sources = list(service.sources)
    with ThreadPoolExecutor(max_workers=max(1, len(sources))) as pool:
        results = list(pool.map(lambda source: source.check(EICAR_SHA256, 15.0), sources))
    parts = [
        f"{r.source}: {r.status}" + (f" ({r.summary})" if r.status in ("error", "skipped") else "") for r in results
    ]
    failed = any(r.status == "error" for r in results)
    asked = any(r.status != "skipped" for r in results)
    ok = asked and not failed
    message = ("Keys work. " if ok else "Test failed. " if failed else "Nothing was asked. ") + "; ".join(parts) + "."
    return _result(ok, message, details={r.source: r.status for r in results})


async def _test_integration(card_id: str) -> Dict[str, Any]:
    raw = load_raw_config()

    if card_id == "edr":
        edr = raw.get("edr") if isinstance(raw.get("edr"), dict) else {}
        return await asyncio.to_thread(_test_falcon, edr)

    if card_id == "intel":
        return await asyncio.to_thread(_test_intel)

    if card_id == "llm":
        llm = get_section("llm", {})
        provider_id = str(llm.get("provider") or "openwebui")
        settings = llm.get(provider_id) if isinstance(llm.get(provider_id), dict) else {}
        health = await create_provider(provider_id, settings).health_check()
        payload = health.to_dict()
        ok = bool(payload.get("ok", payload.get("success", False)))
        return _result(ok, payload.get("message") or f"{provider_id} health check {'passed' if ok else 'failed'}.")

    if card_id == "mcp":
        status = get_supervisor().status()
        running = bool(status.get("running"))
        return _result(
            running,
            "MCP server is running." if running else "MCP server is not running.",
            details={
                "running": running,
                "host": status.get("host"),
                "port": status.get("port"),
                "tool_count": status.get("tools_count"),
            },
        )

    raise HTTPException(status_code=404, detail="Unknown integration")


# -- Falcon settings form ---------------------------------------------------------
class EdrConfigBody(BaseModel):
    cloud: str = "us-1"
    base_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    verify_ssl: bool = True


def _edr_form() -> Dict[str, Any]:
    """What the form shows. Secrets come back masked, never in full."""
    from ..setup_wizard import FALCON_CLOUDS, is_placeholder

    raw = load_raw_config()
    edr = raw.get("edr") if isinstance(raw.get("edr"), dict) else {}
    params = edr.get("additional_params") if isinstance(edr.get("additional_params"), dict) else {}
    base_url = str(edr.get("base_url") or "").rstrip("/")
    cloud = next((name for name, url in FALCON_CLOUDS.items() if url == base_url), "custom" if base_url else "us-1")
    client_id = "" if is_placeholder(edr.get("api_key")) else str(edr.get("api_key"))
    secret = "" if is_placeholder(params.get("client_secret")) else str(params.get("client_secret"))
    from ....core import protected

    return {
        "storage": protected.describe(),
        "cloud": cloud,
        "clouds": [{"id": name, "url": url} for name, url in FALCON_CLOUDS.items()],
        "base_url": base_url,
        "client_id": mask_secret(client_id),
        "client_secret": mask_secret(secret),
        "client_id_set": bool(client_id),
        "client_secret_set": bool(secret),
        "verify_ssl": bool(edr.get("verify_ssl", True)),
    }


@router.get("/edr/config")
async def get_edr_config():
    return {"success": True, "config": _edr_form()}


@router.put("/edr/config")
async def save_edr_config(body: EdrConfigBody):
    """Save the Falcon API client, then try it. A masked or blank secret keeps the stored one.

    Uses the setup wizard's validation, so the rules (https URL, both credentials, read-only kept) are the same.
    """
    from ..setup_wizard import apply_step

    result = await asyncio.to_thread(
        apply_step,
        "edr",
        "save",
        {
            "cloud": body.cloud,
            "base_url": body.base_url,
            "client_id": body.client_id,
            "client_secret": body.client_secret,
            "verify_ssl": body.verify_ssl,
        },
    )
    if not result.get("success"):
        errors = result.get("errors") or {}
        return JSONResponse(
            status_code=400,
            content={"success": False, "errors": errors, "detail": " ".join(errors.values()) or "Could not save."},
        )
    logger.info("Integration settings: Falcon API client saved")

    # Pick the new credentials up without a restart: the MCP tools in this app, and the triage controls.
    try:
        await asyncio.to_thread(get_supervisor().reload_edr_client)
    except Exception:
        logger.warning("Could not reload the Falcon client on the running MCP server", exc_info=True)
    try:
        from ....triage.service import get_service

        get_service().invalidate_readiness()
    except Exception:
        pass

    try:
        test = await _test_integration("edr")
    except Exception as exc:  # saved, but the credentials did not work: say so plainly
        test = _result(False, f"Saved, but the connection test failed: {exc}")
    return {"success": True, "config": _edr_form(), "test": test}


# -- Threat-intel keys form ---------------------------------------------------------
MAX_KEY_CHARS = 200
MAX_PER_MINUTE = 1000
_KEY_SHAPE = re.compile(r"^[A-Za-z0-9._\-]{1,%d}$" % MAX_KEY_CHARS)


class IntelConfigBody(BaseModel):
    enabled: bool = True
    virustotal_key: str = ""
    abusech_key: str = ""
    vt_requests_per_minute: int = 4
    clear_virustotal: bool = False
    clear_abusech: bool = False


def _intel_form() -> Dict[str, Any]:
    """What the form shows. Keys come back masked, never in full."""
    from ....core import protected

    section = get_section("intel", {})
    try:
        per_minute = int(section.get("vt_requests_per_minute", 4))
    except (TypeError, ValueError):
        per_minute = 4
    virustotal, abusech = _intel_key(section, "virustotal"), _intel_key(section, "abusech")
    return {
        "storage": protected.describe(),
        "enabled": section.get("enabled", True) is not False,
        "virustotal_key": mask_secret(virustotal),
        "abusech_key": mask_secret(abusech),
        "virustotal_set": bool(virustotal),
        "abusech_set": bool(abusech),
        "vt_requests_per_minute": per_minute,
    }


@router.get("/intel/config")
async def get_intel_config():
    return {"success": True, "config": _intel_form()}


@router.put("/intel/config")
async def save_intel_config(body: IntelConfigBody):
    """Save the threat-intel keys. A masked or blank key keeps the saved one; clearing one is explicit."""
    existing = get_section("intel", {})
    errors: Dict[str, str] = {}
    section: Dict[str, Any] = dict(existing)
    section["enabled"] = body.enabled
    for name, field, given, clear in (
        ("virustotal", "virustotal_key", body.virustotal_key, body.clear_virustotal),
        ("abusech", "abusech_key", body.abusech_key, body.clear_abusech),
    ):
        text = (given or "").strip()
        if clear:
            key = ""
        elif not text or is_masked_secret(text):
            key = _intel_key(existing, name)
        elif _KEY_SHAPE.match(text):
            key = text
        else:
            errors[field] = f"The key must be 1 to {MAX_KEY_CHARS} letters, digits, dots, dashes or underscores, with no spaces."
            continue
        previous = existing.get(name) if isinstance(existing.get(name), dict) else {}
        section[name] = {**previous, "api_key": key}
    if not 0 <= body.vt_requests_per_minute <= MAX_PER_MINUTE:
        errors["vt_requests_per_minute"] = f"Use a number from 0 (no limit) to {MAX_PER_MINUTE}."
    if errors:
        return JSONResponse(
            status_code=400,
            content={"success": False, "errors": errors, "detail": " ".join(errors.values())},
        )
    section["vt_requests_per_minute"] = body.vt_requests_per_minute
    await asyncio.to_thread(update_raw_section, "intel", section)
    logger.info("Integration settings: threat-intel keys saved")  # the next triage job reads them; no restart
    return {"success": True, "config": _intel_form()}


@router.get("")
async def list_integrations():
    cards = [card.public_dict() for card in _cards()]
    logger.info("Integration settings: listed %s integration(s)", len(cards))
    return {"success": True, "integrations": cards}


@router.post("/{integration_id}/test")
async def test_integration(integration_id: str):
    card = _card(integration_id)
    logger.info("Integration settings: Test clicked id=%s name=%s", card.id, card.name)
    try:
        result = await _test_integration(integration_id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Integration settings: Test failed id=%s error=%s", card.id, exc)
        return _result(False, f"{card.name} test failed: {exc}")
    logger.info(
        "Integration settings: Test completed id=%s ok=%s message=%s",
        card.id,
        result.get("ok"),
        result.get("message"),
    )
    return result
