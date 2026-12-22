"""Integration inventory and connection tests for Settings.

SamiGPT is wired to one security integration, the CrowdStrike Falcon EDR, plus
the LLM provider and the MCP tool gateway that agents talk to.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
import sqlalchemy as sa
from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ....core.config_storage import get_section, load_raw_config, update_raw_section
from ....core.logging import get_logger
from ....core.secrets import is_masked_secret, mask_secret
from ....db.engine import get_engine, session_scope
from ....db.migrate import ensure_schema
from ....db.models import CtiLookup
from ....integrations.intel.base import UnexpectedAnswer, clean_text
from ....integrations.intel.service import (
    _summarize_d3fend,
    get_intel_service,
    get_vareon_client,
    parse_vareon_settings,
    reset_intel_service,
)
from ....integrations.intel.vareon import (
    DEFAULT_CLIENT_ID,
    normalize_base_url,
    summarize_ioc_detail,
)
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
    named: List[str] = []
    vareon_url, vareon_key = _vareon_settings(intel)
    if vareon_url and vareon_key:
        named.append(f"Vareon ({_host(vareon_url)})")
    named.extend(
        name for name, section in (("VirusTotal", "virustotal"), ("abuse.ch", "abusech")) if _intel_key(intel, section)
    )
    cards.append(
        IntegrationCard(
            "intel",
            "Threat intel (Vareon & file hashes)",
            "Threat intelligence",
            "Enriches triage alerts with Vareon Intelligence (hashes, NGSIEM IOCs, D3FEND) and public hash lookups.",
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


def _vareon_settings(section: Dict[str, Any]) -> tuple[str, str]:
    part = section.get("vareon")
    if not isinstance(part, dict):
        return "", ""
    return normalize_base_url(part.get("base_url")), str(part.get("api_key") or "").strip()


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
    vareon_base_url: Optional[str] = None
    vareon_key: str = ""
    vareon_verify_ssl: Optional[bool] = None
    vareon_client_id: Optional[str] = None
    clear_vareon: bool = False


def _intel_form() -> Dict[str, Any]:
    """What the form shows. Keys come back masked, never in full."""
    from ....core import protected

    section = get_section("intel", {})
    try:
        per_minute = int(section.get("vt_requests_per_minute", 4))
    except (TypeError, ValueError):
        per_minute = 4
    virustotal, abusech = _intel_key(section, "virustotal"), _intel_key(section, "abusech")
    vareon = section.get("vareon") if isinstance(section.get("vareon"), dict) else {}
    vareon_url = str(vareon.get("base_url") or "").strip().rstrip("/")
    vareon_key = str(vareon.get("api_key") or "").strip()
    vareon_client_id = str(vareon.get("client_id") or "").strip() or DEFAULT_CLIENT_ID
    return {
        "storage": protected.describe(),
        "enabled": section.get("enabled", True) is not False,
        "virustotal_key": mask_secret(virustotal),
        "abusech_key": mask_secret(abusech),
        "virustotal_set": bool(virustotal),
        "abusech_set": bool(abusech),
        "vt_requests_per_minute": per_minute,
        "vareon_base_url": vareon_url,
        "vareon_key": mask_secret(vareon_key),
        "vareon_set": bool(normalize_base_url(vareon_url) and vareon_key),
        "vareon_verify_ssl": bool(vareon.get("verify_ssl", False)),
        "vareon_client_id": vareon_client_id,
    }


@router.get("/intel/config")
async def get_intel_config():
    return {"success": True, "config": _intel_form()}


@router.put("/intel/config")
async def save_intel_config(body: IntelConfigBody):
    """Save the threat-intel keys (Vareon, VirusTotal, abuse.ch). Masked or blank keys keep saved ones."""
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

    # Vareon Intelligence settings (PAT vrp_... + on-prem server URL)
    prev_vareon = existing.get("vareon") if isinstance(existing.get("vareon"), dict) else {}
    vareon_touched = any((
        body.vareon_base_url is not None,
        bool((body.vareon_key or "").strip()),
        body.vareon_verify_ssl is not None,
        body.vareon_client_id is not None,
        body.clear_vareon,
    ))
    if vareon_touched:
        next_vareon: Dict[str, Any] = dict(prev_vareon)
        if body.vareon_base_url is not None:
            raw_url = body.vareon_base_url.strip()
            if not raw_url:
                next_vareon["base_url"] = ""
            else:
                norm_url = normalize_base_url(raw_url)
                if not norm_url:
                    errors["vareon_base_url"] = "Enter a valid http:// or https:// URL for your Vareon server."
                else:
                    next_vareon["base_url"] = norm_url
        v_text = (body.vareon_key or "").strip()
        if body.clear_vareon:
            next_vareon["api_key"] = ""
        elif not v_text or is_masked_secret(v_text):
            next_vareon["api_key"] = str(prev_vareon.get("api_key") or "").strip()
        elif _KEY_SHAPE.match(v_text):
            next_vareon["api_key"] = v_text
        else:
            errors["vareon_key"] = f"The Vareon token must be 1 to {MAX_KEY_CHARS} letters, digits, dots, dashes or underscores, with no spaces."
        if body.vareon_verify_ssl is not None:
            next_vareon["verify_ssl"] = bool(body.vareon_verify_ssl)
        if body.vareon_client_id is not None:
            cid = body.vareon_client_id.strip()
            if cid and not re.fullmatch(r"[A-Za-z0-9._\-]{1,64}", cid):
                errors["vareon_client_id"] = "Client ID may only contain letters, digits, dots, dashes, or underscores."
            else:
                next_vareon["client_id"] = cid or DEFAULT_CLIENT_ID
        section["vareon"] = next_vareon

    if not 0 <= body.vt_requests_per_minute <= MAX_PER_MINUTE:
        errors["vt_requests_per_minute"] = f"Use a number from 0 (no limit) to {MAX_PER_MINUTE}."
    if errors:
        return JSONResponse(
            status_code=400,
            content={"success": False, "errors": errors, "detail": " ".join(errors.values())},
        )
    section["vt_requests_per_minute"] = body.vt_requests_per_minute
    await asyncio.to_thread(update_raw_section, "intel", section)
    reset_intel_service()
    try:
        await asyncio.to_thread(get_supervisor().reload_cti_client)
    except Exception:
        logger.warning("Could not reload the Vareon CTI client on the running MCP server", exc_info=True)
    logger.info("Integration settings: threat-intel settings saved")  # the next triage job reads them; no restart
    return {"success": True, "config": _intel_form()}


# -- Vareon Intelligence live diagnostics & quick lookup -----------------------------
_VAREON_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VAREON_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_VAREON_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_VAREON_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_VAREON_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_VAREON_LOOKUP_TYPES = frozenset({"auto", "sample", "sha256", "sha1", "md5", "ip", "domain", "url", "cve", "technique", "entity"})


class VareonLookupBody(BaseModel):
    ioc_type: str = "auto"
    value: str = ""


def _safe_vareon_error(exc: Exception) -> str:
    if isinstance(exc, UnexpectedAnswer):
        return "Unexpected response format"
    if isinstance(exc, requests.HTTPError):
        code = getattr(exc.response, "status_code", None)
        if code == 401:
            return "HTTP 401 (invalid or expired PAT)"
        if code == 403:
            return "HTTP 403 (insufficient PAT permissions)"
        return f"HTTP {code}" if code else "HTTP error"
    return type(exc).__name__


def _cti_cache_stats() -> Dict[str, int]:
    try:
        engine = ensure_schema(get_engine())
        with session_scope(engine) as session:
            rows = session.execute(
                sa.select(CtiLookup.status, sa.func.count())
                .where(CtiLookup.source == "Vareon")
                .group_by(CtiLookup.status)
            ).all()
        counts = {str(status): int(count) for status, count in rows}
        return {
            "total": sum(counts.values()),
            "hits": counts.get("found", 0),
            "not_found": counts.get("not_found", 0),
        }
    except Exception:  # noqa: BLE001 - optional diagnostics metric
        return {"total": 0, "hits": 0, "not_found": 0}


def _mcp_vareon_stats() -> Dict[str, Any]:
    try:
        status = get_supervisor().status()
        integrations = status.get("integrations") if isinstance(status, dict) else {}
        cti_active = bool(isinstance(integrations, dict) and integrations.get("cti"))
        tools = status.get("tools") if isinstance(status, dict) else None
        if isinstance(tools, list):
            vareon_tools = [t for t in tools if isinstance(t, str) and t.startswith("vareon_")]
            tool_count = len(vareon_tools)
        else:
            tool_count = 10 if cti_active else 0
        return {"active": cti_active, "tools": tool_count}
    except Exception:  # noqa: BLE001
        return {"active": False, "tools": 0}


def _run_vareon_check() -> Dict[str, Any]:
    section = get_section("intel", {})
    parsed = parse_vareon_settings(section)
    cache_stats = _cti_cache_stats()
    mcp_stats = _mcp_vareon_stats()
    if parsed is None:
        return {
            "success": True,
            "ok": False,
            "configured": False,
            "host": "",
            "client_id": DEFAULT_CLIENT_ID,
            "verify_ssl": False,
            "latency_ms": None,
            "summary": {
                "total_iocs": None,
                "total_articles": None,
                "d3fend_count": None,
                "cache_total": cache_stats["total"],
                "cache_hits": cache_stats["hits"],
                "cache_not_found": cache_stats["not_found"],
                "mcp_active": mcp_stats["active"],
                "mcp_tools": mcp_stats["tools"],
            },
            "probes": [],
            "message": "Vareon Intelligence is not configured. Enter your Server URL and read-only PAT, then save.",
        }

    base_url, _api_key, verify_ssl, client_id, _timeout = parsed
    client = get_vareon_client()
    if client is None:
        return {
            "success": True,
            "ok": False,
            "configured": False,
            "host": _host(base_url),
            "client_id": client_id,
            "verify_ssl": verify_ssl,
            "latency_ms": None,
            "summary": {"cache_total": cache_stats["total"], "cache_hits": cache_stats["hits"], "mcp_active": mcp_stats["active"], "mcp_tools": mcp_stats["tools"]},
            "probes": [],
            "message": "Vareon Intelligence client could not be initialized.",
        }

    def probe_iocs() -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            body = client.check_connection(timeout=10.0)
            ms = round((time.perf_counter() - t0) * 1000)
            total = body.get("total_iocs")
            detail = f"{int(total):,} IOCs" if isinstance(total, int) else "Reachable"
            return {"id": "iocs", "name": "PAT Auth & IOC Feed", "endpoint": "GET /api/iocs?page_size=1", "ok": True, "status": "200 OK", "latency_ms": ms, "detail": detail, "total": total}
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - t0) * 1000)
            return {"id": "iocs", "name": "PAT Auth & IOC Feed", "endpoint": "GET /api/iocs?page_size=1", "ok": False, "status": _safe_vareon_error(exc), "latency_ms": ms, "detail": "Failed", "total": None}

    def probe_articles() -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            body = client.search_articles("", limit=1, timeout=10.0)
            ms = round((time.perf_counter() - t0) * 1000)
            total = body.get("total") if isinstance(body, dict) else None
            articles = body.get("articles") if isinstance(body, dict) else []
            latest = clean_text(articles[0].get("posted_on") or "", 16) if isinstance(articles, list) and articles and isinstance(articles[0], dict) else ""
            detail = f"{int(total):,} articles" if isinstance(total, int) else "Reachable"
            if latest:
                detail = f"{detail} · latest {latest}"
            return {"id": "articles", "name": "Curated Newsroom", "endpoint": "GET /api/articles?page_size=1", "ok": True, "status": "200 OK", "latency_ms": ms, "detail": detail, "total": total}
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - t0) * 1000)
            return {"id": "articles", "name": "Curated Newsroom", "endpoint": "GET /api/articles?page_size=1", "ok": False, "status": _safe_vareon_error(exc), "latency_ms": ms, "detail": "Failed", "total": None}

    def probe_d3fend() -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            raw = client.get_d3fend("T1059.001", timeout=10.0)
            ms = round((time.perf_counter() - t0) * 1000)
            res = _summarize_d3fend("T1059.001", raw)
            cms = res.data.get("countermeasures") if isinstance(res.data, dict) else []
            count = len(cms) if isinstance(cms, list) else 0
            return {"id": "d3fend", "name": "MITRE D3FEND Countermeasures", "endpoint": "GET /api/mitre/d3fend/T1059.001", "ok": True, "status": "200 OK", "latency_ms": ms, "detail": f"{count} mapped", "count": count}
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - t0) * 1000)
            return {"id": "d3fend", "name": "MITRE D3FEND Countermeasures", "endpoint": "GET /api/mitre/d3fend/T1059.001", "ok": False, "status": _safe_vareon_error(exc), "latency_ms": ms, "detail": "Failed", "count": None}

    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="vareon-check") as pool:
        f_iocs = pool.submit(probe_iocs)
        f_articles = pool.submit(probe_articles)
        f_d3fend = pool.submit(probe_d3fend)
        p_iocs, p_articles, p_d3fend = f_iocs.result(), f_articles.result(), f_d3fend.result()

    p_mcp = {
        "id": "mcp",
        "name": "Sessions Chat MCP Tools",
        "endpoint": "lookup_ioc, hunt_pack, cve, briefing, ransomware, crossref...",
        "ok": mcp_stats["active"],
        "status": "Active" if mcp_stats["active"] else "Idle",
        "latency_ms": None,
        "detail": f"{mcp_stats['tools']} read-only tools" if mcp_stats["active"] else "Start MCP server to use in chat",
    }

    probes = [
        {k: v for k, v in p_iocs.items() if k != "total"},
        {k: v for k, v in p_articles.items() if k != "total"},
        {k: v for k, v in p_d3fend.items() if k != "count"},
        p_mcp,
    ]
    core_ok = bool(p_iocs["ok"])
    all_http_ok = bool(p_iocs["ok"] and p_articles["ok"] and p_d3fend["ok"])
    if all_http_ok:
        message = f"Connected to Vareon Intelligence at {_host(base_url)} (read-only PAT valid)."
    elif core_ok:
        message = f"Connected to Vareon IOC API at {_host(base_url)}, but one secondary endpoint failed."
    else:
        message = f"Could not reach Vareon Intelligence at {_host(base_url)}: {p_iocs['status']}."

    return {
        "success": True,
        "ok": core_ok,
        "configured": True,
        "host": _host(base_url),
        "client_id": client_id,
        "verify_ssl": verify_ssl,
        "latency_ms": p_iocs["latency_ms"],
        "summary": {
            "total_iocs": p_iocs.get("total"),
            "total_articles": p_articles.get("total"),
            "d3fend_count": p_d3fend.get("count"),
            "cache_total": cache_stats["total"],
            "cache_hits": cache_stats["hits"],
            "cache_not_found": cache_stats["not_found"],
            "mcp_active": mcp_stats["active"],
            "mcp_tools": mcp_stats["tools"],
        },
        "probes": probes,
        "message": message,
    }


def _detect_lookup_type(raw_type: str, value: str) -> str:
    kind = (raw_type or "auto").strip().lower()
    if kind not in _VAREON_LOOKUP_TYPES:
        raise ValueError("Unsupported lookup type.")
    if kind != "auto":
        return kind
    if _VAREON_CVE_RE.match(value):
        return "cve"
    if _VAREON_TECH_RE.match(value):
        return "technique"
    if value.lower().startswith(("http://", "https://")):
        return "url"
    if _VAREON_SHA256_RE.match(value):
        return "sha256"
    if _VAREON_SHA1_RE.match(value):
        return "sha1"
    if _VAREON_MD5_RE.match(value):
        return "md5"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if "." in value and not any(ch.isspace() for ch in value):
        return "domain"
    if 2 <= len(value) <= 80 and any(ch.isalpha() for ch in value) and "/" not in value:
        return "entity"
    raise ValueError("Could not detect indicator type. Choose a type or enter a valid SHA-256, MD5, IP, domain, URL, CVE, ATT&CK ID, or entity name.")


def _run_vareon_lookup(ioc_type: str, value: str) -> Dict[str, Any]:
    client = get_vareon_client()
    if client is None:
        raise HTTPException(status_code=400, detail="Vareon Intelligence is not configured.")

    raw_val = (value or "").strip()
    kind = (ioc_type or "auto").strip().lower()
    if kind != "sample" and not raw_val:
        raise HTTPException(status_code=400, detail="Enter an IOC, CVE ID, or ATT&CK technique ID to check.")

    t0 = time.perf_counter()
    try:
        if kind == "sample":
            listing = client.search_iocs("", limit=5, timeout=10.0)
            items = listing.get("iocs") if isinstance(listing, dict) else []
            chosen = next(
                (
                    item for item in (items if isinstance(items, list) else [])
                    if isinstance(item, dict)
                    and str(item.get("type") or "").lower() in ("sha256", "sha1", "md5", "ip", "domain", "url")
                    and str(item.get("value") or "").strip()
                    and str(item.get("state") or "active").lower() == "active"
                ),
                None,
            )
            if chosen is None:
                ms = round((time.perf_counter() - t0) * 1000)
                return {
                    "success": True,
                    "found": False,
                    "status": "not_found",
                    "ioc_type": "sample",
                    "value": "",
                    "latency_ms": ms,
                    "endpoint": "GET /api/iocs?page_size=5",
                    "summary": "No active IOC found in Vareon to sample.",
                    "details": {},
                }
            kind = str(chosen.get("type") or "").strip().lower()
            raw_val = str(chosen.get("value") or "").strip()
        else:
            kind = _detect_lookup_type(kind, raw_val)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000)
        return {
            "success": True,
            "found": False,
            "status": "error",
            "ioc_type": kind,
            "value": clean_text(raw_val, 160),
            "latency_ms": ms,
            "endpoint": "GET /api/iocs",
            "summary": _safe_vareon_error(exc),
            "details": {},
        }

    try:
        if kind == "cve":
            clean_id = raw_val.upper()
            detail = client.get_cve(clean_id, timeout=10.0)
            ms = round((time.perf_counter() - t0) * 1000)
            if not isinstance(detail, dict):
                return {
                    "success": True,
                    "found": False,
                    "status": "not_found",
                    "ioc_type": "cve",
                    "value": clean_id,
                    "latency_ms": ms,
                    "endpoint": f"GET /api/cve-db/{clean_id}",
                    "summary": f"{clean_id} was not found in Vareon CVE DB.",
                    "details": {},
                }
            cvss = detail.get("cvss_score") or detail.get("cvss") or detail.get("base_score")
            severity = clean_text(detail.get("severity") or "", 24)
            kev = bool(detail.get("cisa_kev") or detail.get("in_kev") or detail.get("is_kev"))
            epss = detail.get("epss") or detail.get("epss_score")
            desc = clean_text(detail.get("summary") or detail.get("description") or "", 220)
            parts = [p for p in (severity, f"CVSS {cvss}" if cvss is not None else "", "CISA KEV" if kev else "") if p]
            return {
                "success": True,
                "found": True,
                "status": "found",
                "ioc_type": "cve",
                "value": clean_id,
                "latency_ms": ms,
                "endpoint": f"GET /api/cve-db/{clean_id}",
                "summary": " · ".join(parts) + (f" — {desc}" if desc else "") if parts else (desc or "CVE found in Vareon"),
                "details": {
                    "severity": severity,
                    "cvss": cvss,
                    "epss": epss,
                    "cisa_kev": kev,
                    "monitored": bool(detail.get("monitored") or detail.get("in_techstack")),
                    "description": desc,
                },
            }

        if kind == "entity":
            term = clean_text(raw_val, 80)
            resolved = None
            entities: List[Dict[str, Any]] = []
            try:
                resolved = client.resolve_entity(
                    term,
                    entity_type="intrusion-set,malware,tool,campaign",
                    timeout=10.0,
                )
            except Exception:  # noqa: BLE001
                resolved = None
            if isinstance(resolved, dict) and resolved.get("name"):
                entities.append(resolved)
            else:
                listed = client.search_entities(
                    term,
                    entity_type="intrusion-set,malware,tool,campaign",
                    limit=5,
                    timeout=10.0,
                )
                raw_items = listed.get("items") if isinstance(listed, dict) else []
                entities = [it for it in (raw_items if isinstance(raw_items, list) else []) if isinstance(it, dict)][:3]

            art_body = client.search_articles(term, limit=3, sort="priority", timeout=10.0)
            raw_arts = art_body.get("articles") if isinstance(art_body, dict) else []
            articles: List[Dict[str, Any]] = []
            for art in (raw_arts if isinstance(raw_arts, list) else [])[:3]:
                if not isinstance(art, dict) or not art.get("title"):
                    continue
                articles.append({
                    "title": clean_text(art.get("title") or "", 140),
                    "source": clean_text(art.get("source") or "", 48),
                    "posted_on": clean_text(art.get("posted_on") or "", 16)[:10],
                    "url": art.get("url") if isinstance(art.get("url"), str) and art.get("url").lower().startswith(("http://", "https://")) else None,
                    "summary": clean_text(art.get("summary") or "", 180),
                })

            linked_cves: List[str] = []
            if entities and isinstance(entities[0].get("id"), int):
                try:
                    cves_body = client.get_entity_cves(int(entities[0]["id"]), limit=5, timeout=10.0)
                    raw_cves = cves_body.get("cves") if isinstance(cves_body, dict) else (cves_body if isinstance(cves_body, list) else [])
                    for entry in (raw_cves if isinstance(raw_cves, list) else [])[:5]:
                        cid = entry if isinstance(entry, str) else (entry.get("cve_id") or entry.get("name") if isinstance(entry, dict) else "")
                        if isinstance(cid, str) and _VAREON_CVE_RE.match(cid.strip()):
                            linked_cves.append(cid.strip().upper())
                except Exception:  # noqa: BLE001
                    pass

            ms = round((time.perf_counter() - t0) * 1000)
            found = bool(entities or articles)
            primary = entities[0] if entities else None
            if primary:
                ent_summary = f"{clean_text(primary.get('name') or term, 60)} ({clean_text(primary.get('type') or 'entity', 24)})"
                if primary.get("mentions_30d") is not None:
                    ent_summary += f" · {primary['mentions_30d']} mentions (30d)"
                if articles:
                    ent_summary += f" · {len(articles)} related article(s)"
            elif articles:
                ent_summary = f"No exact entity, but found {len(articles)} related CTI article(s) mentioning '{term}'."
            else:
                ent_summary = f"No Vareon entity or CTI articles matched '{term}'."

            return {
                "success": True,
                "found": found,
                "status": "found" if found else "not_found",
                "ioc_type": "entity",
                "value": term,
                "latency_ms": ms,
                "endpoint": "GET /api/entities/resolve + GET /api/articles",
                "summary": ent_summary,
                "details": {
                    "entity": {
                        "name": clean_text(primary.get("name") or "", 64),
                        "type": clean_text(primary.get("type") or "", 24),
                        "aliases": [clean_text(a, 40) for a in (primary.get("aliases") or []) if clean_text(a, 40)][:5],
                        "mentions_30d": primary.get("mentions_30d"),
                        "description": clean_text(primary.get("description") or primary.get("profile_summary") or "", 220),
                    } if primary else None,
                    "articles": articles,
                    "linked_cves": linked_cves,
                },
            }

        if kind == "technique":
            clean_tid = raw_val.upper()
            raw = client.get_d3fend(clean_tid, timeout=10.0)
            ms = round((time.perf_counter() - t0) * 1000)
            res = _summarize_d3fend(clean_tid, raw)
            cms = res.data.get("countermeasures") if isinstance(res.data, dict) else []
            return {
                "success": True,
                "found": res.status == "found",
                "status": res.status,
                "ioc_type": "technique",
                "value": clean_tid,
                "latency_ms": ms,
                "endpoint": f"GET /api/mitre/d3fend/{clean_tid}",
                "summary": res.summary if res.status == "found" else f"No D3FEND countermeasures mapped for {clean_tid}.",
                "details": {"countermeasures": cms},
            }

        detail = client.lookup_ioc(kind, raw_val, timeout=10.0)
        ms = round((time.perf_counter() - t0) * 1000)
        endpoint = f"GET /api/iocs?ioc_type=url&search=..." if kind == "url" else f"GET /api/iocs/{kind}/{clean_text(raw_val, 80)}"
        if detail is None:
            return {
                "success": True,
                "found": False,
                "status": "not_found",
                "ioc_type": kind,
                "value": clean_text(raw_val, 200),
                "latency_ms": ms,
                "endpoint": endpoint,
                "summary": "Vareon: not found (not listed as an active IOC).",
                "details": {},
            }
        summarized = summarize_ioc_detail(detail)
        return {
            "success": True,
            "found": summarized.status == "found",
            "status": summarized.status,
            "ioc_type": kind,
            "value": clean_text(detail.get("value") or raw_val, 200),
            "latency_ms": ms,
            "endpoint": endpoint,
            "summary": f"Vareon: {summarized.summary}",
            "details": summarized.data,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000)
        return {
            "success": True,
            "found": False,
            "status": "error",
            "ioc_type": kind,
            "value": clean_text(raw_val, 200),
            "latency_ms": ms,
            "endpoint": f"GET /api/iocs/{kind}/...",
            "summary": _safe_vareon_error(exc),
            "details": {},
        }


@router.post("/intel/vareon/check")
async def check_vareon_integration():
    """Run live read-only diagnostics against the saved Vareon Intelligence server."""
    return await asyncio.to_thread(_run_vareon_check)


@router.post("/intel/vareon/lookup")
async def lookup_vareon_indicator(body: VareonLookupBody):
    """Run a live read-only IOC, CVE, or MITRE D3FEND test lookup against Vareon Intelligence."""
    return await asyncio.to_thread(_run_vareon_lookup, body.ioc_type, body.value)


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
