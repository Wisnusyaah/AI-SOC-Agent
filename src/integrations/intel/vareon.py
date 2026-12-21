"""
Vareon Intelligence (in-house CTI platform, v0.8.22+ Personal Access Token ``vrp_...``).

Read-only client and Tier-1 ``Source``:
- Only uses HTTP GET requests (compatible with read-only ``vrp_...`` PATs).
- Sends ``Authorization: Bearer <token>`` and optional ``X-Client-ID``.
- Supports self-signed TLS certificates on internal on-prem servers (``verify_ssl=False``).
- Never follows redirects, never logs or exposes the token or full URLs in error messages.
"""

from __future__ import annotations

import re
import time
import warnings
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import requests

from ...core.errors import IntegrationError
from .base import Source, SourceResult, UnexpectedAnswer, _retry_after, clean_text, json_body

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_CLIENT_ID = "default"
_CONNECT_TIMEOUT_CAP = 5.0
_SUPPORTED_IOC_TYPES = frozenset({"sha256", "sha1", "md5", "ip", "domain", "url"})
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_ENTITY_TYPES = frozenset({
    "intrusion-set", "malware", "tool", "attack-pattern", "vulnerability",
    "campaign", "identity", "location",
})


def normalize_base_url(value: Any) -> str:
    """Validate and normalize a Vareon base URL (``http://`` or ``https://``, no trailing slash)."""
    text = str(value or "").strip().rstrip("/")
    if not text or any(ch.isspace() for ch in text) or len(text) > 300:
        return ""
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").lower()
    if not host or "example.com" in host or host.startswith("your-"):
        return ""
    return text


def _safe_http_url(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return text[:300]


def _short_date(value: Any) -> str:
    text = clean_text(value, 32)
    return text[:10] if len(text) >= 10 else text


def _extract_providers(enrichment: Any) -> List[Dict[str, Any]]:
    if not isinstance(enrichment, dict):
        return []
    raw_providers = enrichment.get("providers")
    if not isinstance(raw_providers, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in raw_providers[:8]:
        if not isinstance(item, dict):
            continue
        name = clean_text(item.get("name") or item.get("key") or "", 24)
        verdict = clean_text(item.get("verdict") or "", 20).lower()
        if not name or not verdict:
            continue
        entry: Dict[str, Any] = {"name": name, "verdict": verdict}
        score = item.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            entry["score"] = int(score) if float(score).is_integer() else round(float(score), 1)
        out.append(entry)
    return out


def _extract_sources(raw_sources: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw_sources, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in raw_sources[:3]:
        if not isinstance(item, dict):
            continue
        source_name = clean_text(item.get("source_name") or "", 40)
        context = clean_text(item.get("context") or "", 100)
        url = _safe_http_url(item.get("url"))
        entry: Dict[str, Any] = {}
        if source_name:
            entry["source_name"] = source_name
        if context:
            entry["context"] = context
        if url:
            entry["url"] = url
        if isinstance(item.get("article_id"), int):
            entry["article_id"] = item["article_id"]
        if entry:
            out.append(entry)
    return out


def summarize_ioc_detail(detail: Dict[str, Any]) -> SourceResult:
    """Turn a Vareon ``GET /api/iocs/{type}/{value}`` JSON payload into a sanitized ``SourceResult``."""
    state = clean_text(detail.get("state") or "active", 20).lower()
    if state == "allowlisted":
        reason = clean_text(detail.get("suppression_reason") or "allowlisted", 60)
        return SourceResult(
            "Vareon",
            "clean",
            f"allowlisted in Vareon ({reason})",
            {"state": "allowlisted", "suppression_reason": reason},
        )
    if state == "revoked" or detail.get("auto_suppressed") is True:
        reason = clean_text(detail.get("suppression_reason") or state, 50)
        return SourceResult("Vareon", "not_found", f"suppressed/revoked ({reason})", {"state": state})

    confidence = detail.get("confidence_score")
    conf_val = int(confidence) if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) else None
    actionability = clean_text(detail.get("actionability_label") or "", 24)
    recommended = clean_text(detail.get("recommended_action") or "", 40)
    seen = detail.get("seen_count")
    seen_val = int(seen) if isinstance(seen, int) and not isinstance(seen, bool) else None
    tlp = clean_text(detail.get("tlp") or "", 16).lower()

    actors = [clean_text(a, 40) for a in (detail.get("threat_actors") or []) if clean_text(a, 40)][:5]
    tags = [clean_text(t, 30) for t in (detail.get("tags") or []) if clean_text(t, 30)][:6]
    providers = _extract_providers(detail.get("enrichment"))
    sources = _extract_sources(detail.get("sources"))

    parts: List[str] = []
    if conf_val is not None:
        parts.append(f"conf {conf_val}" + (f" ({actionability})" if actionability else ""))
    elif actionability:
        parts.append(actionability)
    if actors:
        parts.append("TA: " + ", ".join(actors[:2]))
    if tags:
        parts.append("tags: " + ", ".join(tags[:2]))
    flagged = [
        f"{p['name']} {p['verdict']}" + (f"({p['score']})" if "score" in p else "")
        for p in providers
        if p.get("verdict") in ("malicious", "suspicious")
    ]
    if flagged:
        parts.append("; ".join(flagged[:2]))
    elif seen_val:
        parts.append(f"seen {seen_val}x")

    summary = clean_text("; ".join(parts) or f"listed in Vareon ({state})", 118)
    data: Dict[str, Any] = {"state": state}
    if conf_val is not None:
        data["confidence_score"] = conf_val
    if actionability:
        data["actionability_label"] = actionability
    if recommended:
        data["recommended_action"] = recommended
    if seen_val is not None:
        data["seen_count"] = seen_val
    if tlp:
        data["tlp"] = tlp
    if detail.get("first_seen"):
        data["first_seen"] = _short_date(detail.get("first_seen"))
    if detail.get("last_seen"):
        data["last_seen"] = _short_date(detail.get("last_seen"))
    if actors:
        data["threat_actors"] = actors
    if tags:
        data["tags"] = tags
    if providers:
        data["providers"] = providers
    if sources:
        data["sources"] = sources
    return SourceResult("Vareon", "found", summary, data)


class VareonClient:
    """Read-only HTTP client for Vareon Intelligence (``vrp_...`` Personal Access Token)."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        verify_ssl: bool = False,
        client_id: str = DEFAULT_CLIENT_ID,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http: Any = requests,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self.api_key = (api_key or "").strip()
        self.verify_ssl = bool(verify_ssl)
        self.client_id = (client_id or "").strip() or DEFAULT_CLIENT_ID
        self.timeout = max(1.0, float(timeout))
        self.http = http

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
        }
        if self.client_id:
            headers["X-Client-ID"] = self.client_id
        return headers

    def _get(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        allow_404: bool = False,
    ) -> Any:
        if not self.configured:
            raise IntegrationError("Vareon Intelligence is not configured")
        url = f"{self.base_url}/{path.lstrip('/')}"
        read_timeout = max(1.0, float(timeout if timeout is not None else self.timeout))
        req_timeout = (min(_CONNECT_TIMEOUT_CAP, read_timeout), read_timeout)
        kwargs: Dict[str, Any] = {
            "headers": self._headers(),
            "timeout": req_timeout,
            "verify": self.verify_ssl,
            "allow_redirects": False,
        }
        if params:
            kwargs["params"] = params

        with warnings.catch_warnings():
            if not self.verify_ssl:
                try:
                    import urllib3

                    warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                except Exception:  # pragma: no cover
                    pass
            try:
                response = self.http.get(url, **kwargs)
            except TypeError:
                # Minimal test doubles may accept only (url, headers=..., timeout=...)
                fallback = {"headers": kwargs["headers"], "timeout": read_timeout}
                if params:
                    fallback["params"] = params
                response = self.http.get(url, **fallback)

        if 300 <= response.status_code < 400:
            raise UnexpectedAnswer()
        if allow_404 and response.status_code == 404:
            # Verify Vareon JSON 404 ("detail") so a wrong host/path returning HTML 404 is caught as an error.
            body = json_body(response)
            if "detail" not in body:
                raise UnexpectedAnswer()
            return None
        response.raise_for_status()
        return json_body(response)

    # -- IOC endpoints ----------------------------------------------------------
    def lookup_ioc(
        self, ioc_type: str, value: str, *, timeout: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        kind = (ioc_type or "").strip().lower()
        clean_val = (value or "").strip()
        if kind not in _SUPPORTED_IOC_TYPES or not clean_val:
            raise ValueError(f"Unsupported IOC type or empty value: {ioc_type!r}")
        if kind in ("sha256", "sha1", "md5", "domain"):
            clean_val = clean_val.lower()
        if kind == "url":
            # Avoid nginx merge_slashes mangling "https://" in URL path parameters.
            listing = self._get(
                "/api/iocs",
                params={"ioc_type": "url", "search": clean_val, "page_size": 10, "include_suppressed": "true"},
                timeout=timeout,
            )
            items = listing.get("iocs") if isinstance(listing, dict) else None
            if not isinstance(items, list):
                raise UnexpectedAnswer()
            for item in items:
                if isinstance(item, dict) and str(item.get("value") or "").strip() == clean_val:
                    return item
            return None

        encoded = quote(clean_val, safe="")
        return self._get(f"/api/iocs/{quote(kind, safe='')}/{encoded}", timeout=timeout, allow_404=True)

    def get_ioc_ta_links(
        self, ioc_type: str, value: str, *, timeout: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        kind = (ioc_type or "").strip().lower()
        clean_val = (value or "").strip()
        if kind not in _SUPPORTED_IOC_TYPES or not clean_val or kind == "url":
            return None
        if kind in ("sha256", "sha1", "md5", "domain"):
            clean_val = clean_val.lower()
        encoded = quote(clean_val, safe="")
        return self._get(f"/api/iocs/ta-links/{quote(kind, safe='')}/{encoded}", timeout=timeout, allow_404=True)

    def search_iocs(
        self, query: str, *, ioc_type: Optional[str] = None, limit: int = 10, timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"page_size": max(1, min(int(limit), 50))}
        if query and query.strip():
            params["search"] = query.strip()
        if ioc_type and ioc_type.strip().lower() in _SUPPORTED_IOC_TYPES:
            params["ioc_type"] = ioc_type.strip().lower()
        return self._get("/api/iocs", params=params, timeout=timeout)

    # -- Entity / TA / Hunt pack / CVE / MITRE / Article endpoints --------------
    def search_entities(
        self,
        query: str,
        *,
        entity_type: Optional[str] = None,
        limit: int = 10,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"limit": max(1, min(int(limit), 50))}
        if query and query.strip():
            params["q"] = query.strip()
        if entity_type:
            types = [t.strip() for t in entity_type.split(",") if t.strip() in _ENTITY_TYPES]
            if types:
                params["type"] = ",".join(types)
        return self._get("/api/entities", params=params, timeout=timeout)

    def resolve_entity(
        self,
        name: str,
        *,
        entity_type: str = "intrusion-set,malware,tool,attack-pattern,campaign,vulnerability",
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        clean_name = (name or "").strip()
        if not clean_name:
            return None
        types = [t.strip() for t in entity_type.split(",") if t.strip() in _ENTITY_TYPES]
        if not types:
            types = ["intrusion-set", "malware", "tool"]
        return self._get(
            "/api/entities/resolve",
            params={"type": ",".join(types), "name": clean_name},
            timeout=timeout,
            allow_404=True,
        )

    def get_entity_detail(self, entity_id: int, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        return self._get(f"/api/entities/{int(entity_id)}", timeout=timeout, allow_404=True)

    def get_entity_attack(self, entity_id: int, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        return self._get(f"/api/entities/{int(entity_id)}/attack", timeout=timeout, allow_404=True)

    def get_entity_indicators(
        self, entity_id: int, *, limit: int = 20, timeout: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        return self._get(
            f"/api/entities/{int(entity_id)}/indicators",
            params={"limit": max(1, min(int(limit), 50))},
            timeout=timeout,
            allow_404=True,
        )

    def get_entity_stories(
        self, entity_id: int, *, limit: int = 3, timeout: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        return self._get(
            f"/api/entities/{int(entity_id)}/stories",
            params={"limit": max(1, min(int(limit), 10))},
            timeout=timeout,
            allow_404=True,
        )

    def get_entity_cves(
        self, entity_id: int, *, limit: int = 5, timeout: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        return self._get(
            f"/api/entities/{int(entity_id)}/cves",
            params={"limit": max(1, min(int(limit), 20))},
            timeout=timeout,
            allow_404=True,
        )

    def get_watchlist_names(self, *, timeout: Optional[float] = None) -> List[str]:
        """Return threat actor names on the client's Vareon watchlist (``GET /api/ta/watchlist-names``)."""
        body = self._get("/api/ta/watchlist-names", timeout=timeout)
        raw: Any = body
        if isinstance(body, dict):
            raw = body.get("names") or body.get("watchlist") or body.get("items") or body.get("actors") or []
        if not isinstance(raw, list):
            return []
        seen: set = set()
        out: List[str] = []
        for entry in raw[:200]:
            name_raw = entry if isinstance(entry, str) else (
                entry.get("name") or entry.get("actor") if isinstance(entry, dict) else ""
            )
            cleaned = clean_text(name_raw or "", 60)
            if cleaned and cleaned.lower() not in seen:
                seen.add(cleaned.lower())
                out.append(cleaned)
        return out

    def get_hunt_pack(
        self,
        anchor_type: str,
        anchor_id: int,
        *,
        days: int = 90,
        sigma_per_technique: int = 5,
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        kind = (anchor_type or "").strip().lower()
        if kind not in ("entity", "story"):
            raise ValueError("anchor_type must be 'entity' or 'story'")
        return self._get(
            f"/api/hunt-packs/{kind}/{int(anchor_id)}",
            params={
                "days": max(1, min(int(days), 365)),
                "format": "json",
                "sigma_per_technique": max(0, min(int(sigma_per_technique), 20)),
            },
            timeout=timeout,
            allow_404=True,
        )

    def get_cve(self, cve_id: str, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        clean_id = (cve_id or "").strip().upper()
        if not _CVE_ID_RE.match(clean_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")
        encoded = quote(clean_id, safe="")
        detail = self._get(f"/api/cve-db/{encoded}", timeout=timeout, allow_404=True)
        if detail is not None:
            return detail
        return self._get(f"/api/cve/lookup/{encoded}", timeout=timeout, allow_404=True)

    def get_d3fend(self, technique_id: str, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        clean_id = (technique_id or "").strip().upper()
        if not _TECHNIQUE_ID_RE.match(clean_id):
            return None
        return self._get(f"/api/mitre/d3fend/{quote(clean_id, safe='')}", timeout=timeout, allow_404=True)

    def search_articles(
        self,
        query: str,
        *,
        limit: int = 5,
        sort: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"page_size": max(1, min(int(limit), 20))}
        if query and query.strip():
            params["search"] = query.strip()
        if sort in ("recent", "priority"):
            params["sort"] = sort
        return self._get("/api/articles", params=params, timeout=timeout)

    def get_ransomware_victims(
        self,
        *,
        group: Optional[str] = None,
        country: Optional[str] = None,
        industry: Optional[str] = None,
        date_start: Optional[str] = None,
        date_end: Optional[str] = None,
        limit: int = 15,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"page": 1, "page_size": max(1, min(int(limit), 50))}
        for key, raw in (
            ("group", group),
            ("country", country),
            ("industry", industry),
            ("date_start", date_start),
            ("date_end", date_end),
        ):
            if isinstance(raw, str) and raw.strip():
                params[key] = raw.strip()
        return self._get("/api/ransomware/victims", params=params, timeout=timeout)

    def get_spikes(
        self,
        *,
        lookback_days: int = 30,
        z_threshold: float = 2.0,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        days = max(14, min(int(lookback_days), 90))
        threshold = max(1.5, min(float(z_threshold), 4.0))
        return self._get(
            "/api/spikes",
            params={"lookback_days": days, "z_threshold": round(threshold, 2)},
            timeout=timeout,
        )

    def get_recent_clusters(
        self,
        *,
        days: int = 14,
        min_size: int = 2,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        window = max(1, min(int(days), 90))
        size = max(2, min(int(min_size), 50))
        return self._get(
            "/api/clusters/recent",
            params={"days": window, "min_size": size},
            timeout=timeout,
        )

    def crossref_cve(self, cve_id: str, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        clean_id = (cve_id or "").strip().upper()
        if not _CVE_ID_RE.match(clean_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")
        return self._get(f"/api/crossref/cve/{quote(clean_id, safe='')}", timeout=timeout, allow_404=True)

    def crossref_ta(self, actor_name: str, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        clean_name = clean_text(actor_name or "", 100)
        if not clean_name:
            raise ValueError("actor_name must not be empty")
        return self._get(f"/api/crossref/ta/{quote(clean_name, safe='')}", timeout=timeout, allow_404=True)

    def check_connection(self, *, timeout: float = 10.0) -> Dict[str, Any]:
        """Probe reachability and PAT authentication via ``GET /api/iocs?page_size=1``.

        Uses ``/api/iocs`` rather than ``/api/auth/me`` because Vareon v0.8.22 routes
        ``/api/auth/me`` to the web app (session cookie only) on the public nginx host.
        """
        body = self._get("/api/iocs", params={"page_size": 1}, timeout=timeout)
        if not isinstance(body, dict) or "iocs" not in body:
            raise UnexpectedAnswer()
        return {"ok": True, "total_iocs": body.get("total")}


class Vareon(Source):
    """Vareon Intelligence as a Tier-1 intel source (checked before VirusTotal)."""

    name = "Vareon"
    tier = 1

    def __init__(
        self,
        base_url: str = "",
        api_key: str = "",
        *,
        verify_ssl: bool = False,
        client_id: str = DEFAULT_CLIENT_ID,
        http: Any = requests,
        sleep=time.sleep,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__(api_key=api_key, http=http, sleep=sleep, timeout=timeout)
        self.base_url = normalize_base_url(base_url)
        self.verify_ssl = bool(verify_ssl)
        self.client_id = (client_id or "").strip() or DEFAULT_CLIENT_ID
        self.client = VareonClient(
            self.base_url,
            self.api_key,
            verify_ssl=self.verify_ssl,
            client_id=self.client_id,
            timeout=self.timeout,
            http=self.http,
        )

    def _lookup(self, sha256: str, max_wait: float) -> SourceResult:
        return self._lookup_ioc("sha256", sha256, max_wait)

    def _lookup_ioc(self, ioc_type: str, value: str, max_wait: float) -> SourceResult:
        if not self.base_url:
            return self._result("skipped", "Vareon URL not set")
        read_timeout = min(self.timeout, max(1.0, max_wait))
        detail = self.client.lookup_ioc(ioc_type, value, timeout=read_timeout)
        if detail is None:
            return self._result("not_found", "not found")
        if not isinstance(detail, dict) or "value" not in detail:
            raise UnexpectedAnswer()
        return summarize_ioc_detail(detail)

    def check_ioc(self, ioc_type: str, value: str, max_wait: float = 15.0) -> SourceResult:
        """Look up any supported IOC type in Vareon. Never raises."""
        if not self.api_key or not self.base_url:
            return self._result("skipped", "Vareon not configured")
        for attempt in (1, 2):
            try:
                return self._lookup_ioc(ioc_type, value, max_wait)
            except UnexpectedAnswer:
                return self._result("error", "unexpected answer")
            except requests.HTTPError as exc:
                code = getattr(exc.response, "status_code", None)
                if code == 429:
                    wait = _retry_after(exc.response)
                    if attempt == 1 and wait is not None and wait <= max_wait:
                        self._sleep(int(wait) if float(wait).is_integer() else wait)
                        continue
                    return self._result("error", "rate limit")
                return self._result("error", f"HTTP {code}" if code else "HTTP error")
            except Exception as exc:  # noqa: BLE001 - a down on-prem CTI must never break triage
                return self._result("error", type(exc).__name__)
        return self._result("error", "rate limit")
