"""
Read-only Vareon Intelligence CTI tool wrappers for the MCP server (Sessions chat & external MCP clients).

These tools are intentionally excluded from ``TRIAGE_TOOLS`` so autonomous alert triage remains
deterministic and protected against prompt-injection-driven outbound lookups.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import requests

from ..core.errors import IntegrationError
from ..integrations.intel.base import UnexpectedAnswer
from ..integrations.intel.vareon import VareonClient, summarize_ioc_detail


def _trim(value: Any, limit: int = 800) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "... (truncated)"
    if isinstance(value, list):
        return [_trim(item, limit) for item in value[:30]]
    if isinstance(value, dict):
        return {str(k): _trim(v, limit) for k, v in list(value.items())[:40]}
    return value


def _call_safe(label: str, fn) -> Any:
    try:
        return fn()
    except ValueError as exc:
        raise IntegrationError(f"{label}: {exc}") from exc
    except UnexpectedAnswer:
        raise IntegrationError(f"{label}: unexpected response from Vareon Intelligence") from None
    except requests.HTTPError as exc:
        code = getattr(exc.response, "status_code", None)
        raise IntegrationError(f"{label}: Vareon returned HTTP {code or 'error'}") from None
    except Exception as exc:  # noqa: BLE001 - never leak token or full URL in tool errors
        raise IntegrationError(f"{label}: Vareon request failed ({type(exc).__name__})") from None


def vareon_lookup_ioc(ioc_type: str, value: str, *, client: VareonClient) -> Dict[str, Any]:
    """Look up a single IOC (sha256, sha1, md5, ip, domain, url) in Vareon with enrichment and TA links."""
    detail = _call_safe("vareon_lookup_ioc", lambda: client.lookup_ioc(ioc_type, value))
    if detail is None:
        return {
            "success": True,
            "found": False,
            "ioc_type": ioc_type,
            "value": value,
            "message": "IOC not found in Vareon Intelligence.",
        }
    summarized = summarize_ioc_detail(detail)
    ta_links = None
    try:
        ta_links = client.get_ioc_ta_links(ioc_type, value)
    except Exception:  # noqa: BLE001 - optional secondary enrichment
        ta_links = None
    return {
        "success": True,
        "found": summarized.status == "found",
        "status": summarized.status,
        "ioc_type": detail.get("type") or ioc_type,
        "value": detail.get("value") or value,
        "summary": summarized.summary,
        "details": _trim(summarized.data, 400),
        "ta_links": _trim(ta_links, 400) if ta_links else None,
    }


def vareon_search_entities(
    query: str,
    *,
    entity_type: Optional[str] = None,
    limit: int = 10,
    client: VareonClient,
) -> Dict[str, Any]:
    """Search Vareon entities (threat actors, malware, tools, ATT&CK techniques, CVEs, campaigns)."""
    body = _call_safe(
        "vareon_search_entities",
        lambda: client.search_entities(query, entity_type=entity_type, limit=limit),
    )
    items = body.get("items") if isinstance(body, dict) else []
    compact = []
    for item in (items if isinstance(items, list) else [])[:20]:
        if not isinstance(item, dict):
            continue
        compact.append({
            "id": item.get("id"),
            "type": item.get("type"),
            "name": item.get("name"),
            "external_id": item.get("external_id"),
            "aliases": (item.get("aliases") or [])[:8],
            "mentions_30d": item.get("mentions_30d"),
            "last_seen": item.get("last_seen"),
        })
    return {"success": True, "count": len(compact), "total": body.get("total") if isinstance(body, dict) else None, "entities": _trim(compact, 300)}


def vareon_get_entity_profile(entity_id: int, *, client: VareonClient) -> Dict[str, Any]:
    """Get entity detail, ATT&CK techniques, and linked indicators for a Vareon entity ID."""
    detail = _call_safe("vareon_get_entity_profile", lambda: client.get_entity_detail(entity_id))
    if detail is None:
        return {"success": True, "found": False, "entity_id": int(entity_id), "message": "Entity not found."}
    attack = None
    indicators = None
    try:
        attack = client.get_entity_attack(entity_id)
    except Exception:  # noqa: BLE001
        attack = None
    try:
        indicators = client.get_entity_indicators(entity_id, limit=15)
    except Exception:  # noqa: BLE001
        indicators = None
    return {
        "success": True,
        "found": True,
        "entity": _trim(detail, 600),
        "attack": _trim(attack, 400) if attack else None,
        "indicators": _trim(indicators, 400) if indicators else None,
    }


def vareon_get_hunt_pack(
    anchor_type: str,
    anchor_id: int,
    *,
    days: int = 90,
    client: VareonClient,
) -> Dict[str, Any]:
    """Fetch a Vareon hunting pack (ATT&CK techniques, Sigma rules, Splunk SPL, active IOCs)."""
    pack = _call_safe(
        "vareon_get_hunt_pack",
        lambda: client.get_hunt_pack(anchor_type, anchor_id, days=days, sigma_per_technique=5),
    )
    if pack is None:
        return {
            "success": True,
            "found": False,
            "anchor_type": anchor_type,
            "anchor_id": int(anchor_id),
            "message": "Hunting pack anchor not found in Vareon.",
        }
    return {"success": True, "found": True, "hunt_pack": _trim(pack, 600)}


def vareon_lookup_cve(cve_id: str, *, client: VareonClient) -> Dict[str, Any]:
    """Look up a CVE in Vareon's CVE DB (with fallback to Vareon's live CVE lookup)."""
    detail = _call_safe("vareon_lookup_cve", lambda: client.get_cve(cve_id))
    if detail is None:
        return {"success": True, "found": False, "cve_id": cve_id.upper(), "message": "CVE not found in Vareon."}
    return {"success": True, "found": True, "cve": _trim(detail, 600)}


def vareon_get_d3fend(technique_id: str, *, client: VareonClient) -> Dict[str, Any]:
    """Retrieve MITRE D3FEND defensive countermeasures for an ATT&CK technique ID (e.g. T1059.001)."""
    body = _call_safe("vareon_get_d3fend", lambda: client.get_d3fend(technique_id))
    if body is None:
        return {
            "success": True,
            "found": False,
            "technique_id": technique_id.upper(),
            "message": "Invalid technique ID or no D3FEND countermeasures found.",
        }
    return {"success": True, "found": True, "d3fend": _trim(body, 400)}


def vareon_search_articles(query: str, *, limit: int = 5, client: VareonClient) -> Dict[str, Any]:
    """Search curated threat-intelligence articles in Vareon."""
    body = _call_safe("vareon_search_articles", lambda: client.search_articles(query, limit=limit))
    raw_articles = body.get("articles") if isinstance(body, dict) else []
    compact = []
    for art in (raw_articles if isinstance(raw_articles, list) else [])[:10]:
        if not isinstance(art, dict):
            continue
        compact.append({
            "id": art.get("id") or art.get("_id"),
            "title": art.get("title"),
            "source": art.get("source"),
            "posted_on": art.get("posted_on"),
            "url": art.get("url"),
            "news_type": art.get("news_type"),
            "confidence_score": art.get("confidence_score"),
            "summary": art.get("summary"),
            "threat_actors": (art.get("threat_actors") or [])[:5],
            "ttps": (art.get("ttps") or [])[:8],
            "cves": (art.get("cves") or [])[:8],
        })
    return {
        "success": True,
        "count": len(compact),
        "total": body.get("total") if isinstance(body, dict) else None,
        "articles": _trim(compact, 500),
    }
