"""
The lookup itself: cache first, then the sources, inside a time budget, and it never raises.

Sources of tier 1 (Vareon when configured, MalwareBazaar, ThreatFox) are asked together. A tier 2 source
(VirusTotal, whose free key allows a few requests a minute) is asked only when none of them found the hash.
Only real answers are cached: a hash or IOC nobody knew today may be known tomorrow, so ``not_found`` lives
a day, a hit or a clean report a week, and an error or a skip is never kept.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from sqlalchemy.engine import Engine

from ...core.config_storage import get_section
from ...core.logging import get_logger
from ...db.engine import get_engine, session_scope
from ...db.migrate import ensure_schema
from ...db.models import CtiLookup, IntelLookup
from .base import RateLimiter, SourceResult, clean_text
from .malwarebazaar import MalwareBazaar
from .threatfox import ThreatFox
from .vareon import DEFAULT_CLIENT_ID, DEFAULT_TIMEOUT_SECONDS, Vareon, VareonClient, _CVE_ID_RE, _safe_http_url, normalize_base_url
from .virustotal import VirusTotal

logger = get_logger("sami.intel")

TTL: Dict[str, timedelta] = {
    "found": timedelta(days=7),
    "clean": timedelta(days=7),
    "not_found": timedelta(days=1),
}
DEFAULT_BUDGET_SECONDS = 25.0
DEFAULT_CTI_BUDGET_SECONDS = 15.0
DEFAULT_VT_PER_MINUTE = 4
_UNREACHABLE_ERRORS = frozenset({
    "ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout", "SSLError", "ProxyError",
})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # the database holds naive UTC


@dataclass
class HashIntel:
    sha256: str
    role: str
    results: List[SourceResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"sha256": self.sha256, "role": self.role, "results": [r.to_dict() for r in self.results]}


@dataclass
class IocIntel:
    ioc_type: str
    value: str
    role: str
    result: SourceResult

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "role": self.role,
            "source": self.result.source,
            "status": self.result.status,
            "summary": self.result.summary,
            "data": dict(self.result.data),
        }


class IntelCache:
    def __init__(self, engine: Optional[Engine] = None, now: Callable[[], datetime] = _utcnow) -> None:
        self._engine = engine
        self._now = now

    @property
    def engine(self) -> Engine:
        if self._engine is None:
            self._engine = ensure_schema(get_engine())
        return self._engine

    def get(self, sha256: str, source: str) -> Optional[SourceResult]:
        with session_scope(self.engine) as session:
            row = session.get(IntelLookup, (sha256, source))
            if row is None:
                return None
            ttl = TTL.get(row.status)
            if ttl is None or self._now() - row.checked_at > ttl:
                return None
            return SourceResult(source, row.status, row.summary, dict(row.data or {}))

    def put(self, sha256: str, result: SourceResult) -> None:
        if result.status not in TTL:
            return
        with session_scope(self.engine) as session:
            session.merge(IntelLookup(
                sha256=sha256, source=result.source, status=result.status, summary=result.summary,
                data=dict(result.data), checked_at=self._now(),
            ))


class CtiCache:
    """Generalized cache over ``cti_lookups`` for multi-IOC and technique lookups."""

    def __init__(self, engine: Optional[Engine] = None, now: Callable[[], datetime] = _utcnow) -> None:
        self._engine = engine
        self._now = now

    @property
    def engine(self) -> Engine:
        if self._engine is None:
            self._engine = ensure_schema(get_engine())
        return self._engine

    def get(
        self,
        ioc_type: str,
        ioc_value: str,
        source: str,
        *,
        max_age: Optional[timedelta] = None,
    ) -> Optional[SourceResult]:
        key_val = ioc_value[:512]
        with session_scope(self.engine) as session:
            row = session.get(CtiLookup, (ioc_type[:16], key_val, source[:32]))
            if row is None:
                return None
            ttl = max_age if max_age is not None else TTL.get(row.status)
            if ttl is None or self._now() - row.checked_at > ttl:
                return None
            return SourceResult(source, row.status, row.summary, dict(row.data or {}))

    def put(self, ioc_type: str, ioc_value: str, result: SourceResult) -> None:
        if result.status not in TTL:
            return
        with session_scope(self.engine) as session:
            session.merge(CtiLookup(
                ioc_type=ioc_type[:16],
                ioc_value=ioc_value[:512],
                source=result.source[:32],
                status=result.status,
                summary=result.summary,
                data=dict(result.data),
                checked_at=self._now(),
            ))


def _summarize_d3fend(technique_id: str, payload: Optional[Dict[str, Any]]) -> SourceResult:
    if not isinstance(payload, dict):
        return SourceResult("Vareon", "not_found", "no D3FEND mapping")
    raw = payload.get("countermeasures")
    if not isinstance(raw, list) or not raw:
        return SourceResult("Vareon", "not_found", "no D3FEND mapping")
    items: List[Dict[str, str]] = []
    names: List[str] = []
    for entry in raw[:8]:
        if isinstance(entry, dict):
            name = clean_text(entry.get("name") or entry.get("label") or entry.get("d3fend_label") or "", 60)
            did = clean_text(entry.get("id") or entry.get("d3fend_id") or "", 24)
            tactic = clean_text(entry.get("tactic") or entry.get("d3fend_tactic") or "", 30)
            if name:
                items.append({k: v for k, v in (("id", did), ("name", name), ("tactic", tactic)) if v})
                names.append(f"{did} {name}".strip() if did else name)
        elif isinstance(entry, str) and entry.strip():
            name = clean_text(entry, 60)
            items.append({"name": name})
            names.append(name)
    if not names:
        return SourceResult("Vareon", "not_found", "no D3FEND mapping")
    summary = clean_text(", ".join(names[:4]), 118)
    return SourceResult("Vareon", "found", summary, {"technique_id": technique_id, "countermeasures": items})


def _clean_article_card(raw: Any, query: str = "") -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    title = clean_text(raw.get("title") or raw.get("headline") or "", 140)
    if not title:
        return None
    entry: Dict[str, Any] = {"title": title}
    if query:
        entry["query"] = clean_text(query, 40)
    aid = raw.get("id") or raw.get("_id") or raw.get("article_id")
    if isinstance(aid, int):
        entry["id"] = aid
    source = clean_text(raw.get("source") or raw.get("source_name") or "", 48)
    if source:
        entry["source"] = source
    posted = clean_text(raw.get("posted_on") or raw.get("published_at") or raw.get("first_seen_at") or "", 20)
    if posted:
        entry["posted_on"] = posted[:10]
    url = _safe_http_url(raw.get("url"))
    if url:
        entry["url"] = url
    summary = clean_text(raw.get("summary") or raw.get("description") or raw.get("context") or "", 220)
    if summary:
        entry["summary"] = summary
    actors = [clean_text(a, 40) for a in (raw.get("threat_actors") or []) if clean_text(a, 40)][:4]
    if actors:
        entry["threat_actors"] = actors
    ttps = [clean_text(t, 20) for t in (raw.get("ttps") or []) if clean_text(t, 20)][:5]
    if ttps:
        entry["ttps"] = ttps
    cves = [clean_text(c, 24) for c in (raw.get("cves") or []) if clean_text(c, 24)][:4]
    if cves:
        entry["cves"] = cves
    grade = clean_text(raw.get("reliability_grade") or raw.get("admiralty") or "", 8)
    if grade:
        entry["reliability_grade"] = grade
    return entry


def _clean_entity_card(raw: Any, query: str = "") -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    name = clean_text(raw.get("name") or "", 64)
    if not name:
        return None
    entry: Dict[str, Any] = {"name": name}
    if query:
        entry["query"] = clean_text(query, 40)
    eid = raw.get("id")
    if isinstance(eid, int):
        entry["id"] = eid
    etype = clean_text(raw.get("type") or "", 24)
    if etype:
        entry["type"] = etype
    aliases = [clean_text(a, 40) for a in (raw.get("aliases") or []) if clean_text(a, 40)][:5]
    if aliases:
        entry["aliases"] = aliases
    desc = clean_text(raw.get("description") or raw.get("profile_summary") or raw.get("summary") or "", 220)
    if desc:
        entry["description"] = desc
    mentions = raw.get("mentions_30d")
    if isinstance(mentions, int) and not isinstance(mentions, bool):
        entry["mentions_30d"] = mentions
    last_seen = clean_text(raw.get("last_seen") or "", 20)
    if last_seen:
        entry["last_seen"] = last_seen[:10]
    if raw.get("watched") is True:
        entry["watched"] = True
    return entry


def _entity_matches_term(raw: Dict[str, Any], term: str) -> bool:
    needle = term.strip().lower()
    if not needle:
        return False
    names = [str(raw.get("name") or "").strip().lower()]
    for alias in raw.get("aliases") or []:
        if isinstance(alias, str):
            names.append(alias.strip().lower())
    for candidate in names:
        if not candidate:
            continue
        if candidate == needle or needle in candidate.split():
            return True
    return False


def _extract_cve_ids(raw: Any, *, limit: int = 3) -> List[str]:
    items = raw
    if isinstance(raw, dict):
        items = raw.get("cves") or raw.get("items") or raw.get("results") or []
    if not isinstance(items, list):
        return []
    seen: set = set()
    out: List[str] = []
    for entry in items:
        cand = entry if isinstance(entry, str) else (
            entry.get("cve_id") or entry.get("external_id") or entry.get("name") or entry.get("id")
            if isinstance(entry, dict)
            else ""
        )
        cid = str(cand or "").strip().upper()
        if _CVE_ID_RE.match(cid) and cid not in seen:
            seen.add(cid)
            out.append(cid)
            if len(out) >= limit:
                break
    return out


def _summarize_cve_context(cve_id: str, detail: Optional[Dict[str, Any]], crossref: Optional[Dict[str, Any]]) -> SourceResult:
    if not isinstance(detail, dict) and not isinstance(crossref, dict):
        return SourceResult("Vareon", "not_found", "CVE not found")
    d = detail if isinstance(detail, dict) else {}
    x = crossref if isinstance(crossref, dict) else {}

    cvss = d.get("cvss_score") if d.get("cvss_score") is not None else d.get("cvss")
    cvss_val = round(float(cvss), 1) if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else None
    severity = clean_text(d.get("severity") or "", 16).upper()
    epss = d.get("epss_score") if d.get("epss_score") is not None else d.get("epss")
    epss_val = round(float(epss), 3) if isinstance(epss, (int, float)) and not isinstance(epss, bool) else None
    cisa_kev = bool(d.get("cisa_kev") or d.get("in_kev") or d.get("kev"))
    in_techstack = bool(
        d.get("in_techstack")
        or d.get("monitored")
        or d.get("client_affected")
        or d.get("matches_techstack")
        or d.get("tech_matched")
    )
    summary = clean_text(d.get("summary") or d.get("description") or "", 220)

    products: List[str] = []
    for p in (d.get("affected_products") or d.get("products") or d.get("vendors") or [])[:5]:
        text = clean_text(p if isinstance(p, str) else (p.get("name") or p.get("product") if isinstance(p, dict) else ""), 48)
        if text and text not in products:
            products.append(text)

    pirs: List[str] = []
    for pir in (x.get("pirs") or x.get("matched_pirs") or [])[:4]:
        text = clean_text(pir if isinstance(pir, str) else (pir.get("title") or pir.get("name") if isinstance(pir, dict) else ""), 60)
        if text and text not in pirs:
            pirs.append(text)

    actors: List[str] = []
    for ta in (x.get("threat_actors") or x.get("actors") or d.get("threat_actors") or [])[:5]:
        text = clean_text(ta if isinstance(ta, str) else (ta.get("name") if isinstance(ta, dict) else ""), 40)
        if text and text not in actors:
            actors.append(text)

    raw_articles = x.get("articles") if isinstance(x.get("articles"), list) else (
        d.get("articles") if isinstance(d.get("articles"), list) else []
    )
    articles = [a for a in (_clean_article_card(item, query=cve_id) for item in raw_articles[:3]) if a is not None]

    parts: List[str] = []
    if cvss_val is not None:
        parts.append(f"CVSS {cvss_val}" + (f" {severity}" if severity else ""))
    elif severity:
        parts.append(severity)
    if cisa_kev:
        parts.append("CISA KEV")
    if in_techstack:
        parts.append("in client techstack")
    if epss_val is not None:
        parts.append(f"EPSS {epss_val}")
    if pirs:
        parts.append("PIR: " + ", ".join(pirs[:2]))
    if actors:
        parts.append("TA: " + ", ".join(actors[:2]))

    data: Dict[str, Any] = {"cve_id": cve_id}
    if cvss_val is not None:
        data["cvss_score"] = cvss_val
    if severity:
        data["severity"] = severity
    if epss_val is not None:
        data["epss_score"] = epss_val
    if cisa_kev:
        data["cisa_kev"] = True
    if in_techstack:
        data["in_techstack"] = True
    if summary:
        data["summary"] = summary
    if products:
        data["affected_products"] = products
    if pirs:
        data["pirs"] = pirs
    if actors:
        data["threat_actors"] = actors
    if articles:
        data["articles"] = articles
    return SourceResult("Vareon", "found", clean_text("; ".join(parts) or summary or "CVE found in Vareon", 120), data)


class IntelService:
    """``sources`` is in display order. ``lookup`` takes ``(sha256, role)`` pairs and never raises."""

    def __init__(
        self,
        sources: Sequence[Any],
        cache: IntelCache,
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        *,
        vareon: Optional[Vareon] = None,
        cti_cache: Optional[CtiCache] = None,
        cti_budget_seconds: float = DEFAULT_CTI_BUDGET_SECONDS,
    ) -> None:
        self.sources = list(sources)
        self.cache = cache
        self.budget_seconds = budget_seconds
        self._clock = clock
        self.vareon = vareon
        self.cti_cache = cti_cache
        self.cti_budget_seconds = cti_budget_seconds

    @property
    def has_cti(self) -> bool:
        return self.vareon is not None and self.vareon.client.configured

    def lookup(self, refs: Sequence[Tuple[str, str]]) -> List[HashIntel]:
        # Ensure one-time schema migration does not consume a short HTTP lookup budget.
        if self.budget_seconds > 0 and hasattr(self.cache, "engine"):
            try:
                _ = self.cache.engine
            except Exception:  # noqa: BLE001 - broken cache is handled inside _one
                pass
        deadline = self._clock() + self.budget_seconds
        pool = ThreadPoolExecutor(max_workers=max(1, len(self.sources)), thread_name_prefix="intel")
        try:
            return [self._one(pool, sha256, role, deadline) for sha256, role in refs]
        finally:
            pool.shutdown(wait=False, cancel_futures=True)  # a stuck request must not hold the triage

    def lookup_cti(
        self,
        refs: Sequence[Tuple[str, str, str]],
        technique_id: Optional[str] = None,
        *,
        artifacts: Sequence[Tuple[str, str]] = (),
        cves: Sequence[Tuple[str, str]] = (),
        hash_actors: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Look up multi-IOC refs, optional D3FEND technique, contextual entities/articles, CVEs, and watchlist hits.

        Uses ``cti_lookups`` cache first, respects a bounded budget, short-circuits live HTTP calls if the
        on-prem Vareon server is unreachable (e.g. off office WiFi), and never raises.
        """
        if not self.has_cti or self.vareon is None:
            return {"source": "Vareon", "iocs": [], "technique": None}

        cache = self.cti_cache or CtiCache(engine=self.cache._engine, now=self.cache._now)
        if self.cti_budget_seconds > 0 and hasattr(cache, "engine"):
            try:
                _ = cache.engine
            except Exception:  # noqa: BLE001 - cache failure never fails triage
                pass
        deadline = self._clock() + self.cti_budget_seconds
        unreachable = False
        ordered: List[Optional[Dict[str, Any]]] = [None] * len(refs)
        uncached: List[Tuple[int, str, str, str]] = []

        for idx, (ioc_type, value, role) in enumerate(refs):
            cached: Optional[SourceResult] = None
            try:
                cached = cache.get(ioc_type, value, self.vareon.name)
            except Exception:  # noqa: BLE001
                logger.warning("CTI cache could not be read", exc_info=True)
            if cached is not None:
                ordered[idx] = IocIntel(ioc_type, value, role, cached).to_dict()
            else:
                uncached.append((idx, ioc_type, value, role))

        def _fetch_one(ioc_type: str, value: str) -> SourceResult:
            remaining = deadline - self._clock()
            if remaining <= 0:
                return SourceResult(self.vareon.name, "skipped", "timeout")
            res = self.vareon.check_ioc(ioc_type, value, max_wait=remaining)
            try:
                cache.put(ioc_type, value, res)
            except Exception:  # noqa: BLE001
                logger.warning("CTI cache could not be written", exc_info=True)
            return res

        if uncached:
            # Probe the first uncached IOC sequentially so an unreachable on-prem server short-circuits immediately.
            first_idx, first_type, first_val, first_role = uncached[0]
            first_res = _fetch_one(first_type, first_val)
            ordered[first_idx] = IocIntel(first_type, first_val, first_role, first_res).to_dict()
            if first_res.status == "error" and first_res.summary in _UNREACHABLE_ERRORS:
                unreachable = True

            rest = uncached[1:]
            if rest:
                if unreachable:
                    for idx, ioc_type, value, role in rest:
                        ordered[idx] = IocIntel(
                            ioc_type, value, role, SourceResult(self.vareon.name, "skipped", "Vareon unreachable")
                        ).to_dict()
                elif len(rest) == 1:
                    idx, ioc_type, value, role = rest[0]
                    res = _fetch_one(ioc_type, value)
                    if res.status == "error" and res.summary in _UNREACHABLE_ERRORS:
                        unreachable = True
                    ordered[idx] = IocIntel(ioc_type, value, role, res).to_dict()
                else:
                    pool = ThreadPoolExecutor(max_workers=min(4, len(rest)), thread_name_prefix="cti")
                    try:
                        futures = [
                            (idx, ioc_type, value, role, pool.submit(_fetch_one, ioc_type, value))
                            for idx, ioc_type, value, role in rest
                        ]
                        for idx, ioc_type, value, role, fut in futures:
                            try:
                                res = fut.result(timeout=max(0.0, deadline - self._clock()))
                            except FutureTimeout:
                                res = SourceResult(self.vareon.name, "skipped", "timeout")
                            if res.status == "error" and res.summary in _UNREACHABLE_ERRORS:
                                unreachable = True
                            ordered[idx] = IocIntel(ioc_type, value, role, res).to_dict()
                    finally:
                        pool.shutdown(wait=False, cancel_futures=True)

        ioc_results: List[Dict[str, Any]] = [item for item in ordered if item is not None]

        technique_info: Optional[Dict[str, Any]] = None
        if technique_id:
            tech_cached: Optional[SourceResult] = None
            try:
                tech_cached = cache.get("technique", technique_id, self.vareon.name)
            except Exception:  # noqa: BLE001
                logger.warning("CTI technique cache could not be read", exc_info=True)
            if tech_cached is not None:
                if tech_cached.status == "found":
                    technique_info = {"technique_id": technique_id, **tech_cached.data}
            elif not unreachable and (deadline - self._clock()) > 0:
                try:
                    raw = self.vareon.client.get_d3fend(
                        technique_id, timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock()))
                    )
                    tech_res = _summarize_d3fend(technique_id, raw)
                    try:
                        cache.put("technique", technique_id, tech_res)
                    except Exception:  # noqa: BLE001
                        logger.warning("CTI technique cache could not be written", exc_info=True)
                    if tech_res.status == "found":
                        technique_info = {"technique_id": technique_id, **tech_res.data}
                except Exception as exc:  # noqa: BLE001 - optional enrichment
                    if type(exc).__name__ in _UNREACHABLE_ERRORS:
                        unreachable = True
                    logger.debug("Vareon D3FEND lookup failed for %s: %s", technique_id, type(exc).__name__)

        # Contextual Entity & Related Article enrichment for non-generic artifacts (e.g. artex, chisel, rclone)
        entities: List[Dict[str, Any]] = []
        articles: List[Dict[str, Any]] = []
        artifact_queries: List[Dict[str, Any]] = []
        chained_cves: List[Tuple[str, str]] = []
        seen_entities: set = set()
        seen_articles: set = set()

        def _add_entity(card: Dict[str, Any], role: str) -> None:
            key = (card.get("id") or card.get("name", "").lower(), card.get("type", ""))
            if key in seen_entities:
                return
            seen_entities.add(key)
            entities.append({**card, "role": role} if role and "role" not in card else dict(card))

        def _add_article(card: Dict[str, Any]) -> None:
            if len(articles) >= 5:
                return
            key = card.get("id") or card.get("url") or card.get("title", "").lower()
            if key in seen_articles:
                return
            seen_articles.add(key)
            articles.append(dict(card))

        for term, role in artifacts:
            norm_term = clean_text(term, 40)
            if not norm_term:
                continue
            art_cached: Optional[SourceResult] = None
            try:
                art_cached = cache.get("artifact", norm_term.lower(), self.vareon.name)
            except Exception:  # noqa: BLE001
                logger.warning("CTI artifact cache could not be read", exc_info=True)

            if art_cached is not None:
                ent_list = art_cached.data.get("entities") if isinstance(art_cached.data, dict) else []
                doc_list = art_cached.data.get("articles") if isinstance(art_cached.data, dict) else []
                linked_list = art_cached.data.get("linked_cves") if isinstance(art_cached.data, dict) else []
                for e in (ent_list if isinstance(ent_list, list) else []):
                    if isinstance(e, dict):
                        _add_entity(e, role)
                for a in (doc_list if isinstance(doc_list, list) else []):
                    if isinstance(a, dict):
                        _add_article(a)
                        for cid in _extract_cve_ids(a.get("cves") or [], limit=2):
                            chained_cves.append((cid, f"linked via {norm_term}"))
                for cid in _extract_cve_ids(linked_list or [], limit=2):
                    chained_cves.append((cid, f"linked via {norm_term}"))
                artifact_queries.append({
                    "term": norm_term,
                    "role": role,
                    "matched": bool(ent_list or doc_list or linked_list),
                })
                continue

            if unreachable or (deadline - self._clock()) <= 0:
                continue

            found_ents: List[Dict[str, Any]] = []
            found_docs: List[Dict[str, Any]] = []
            found_linked_cves: List[str] = []
            req_ok = False
            try:
                rem = min(self.vareon.timeout, max(1.0, deadline - self._clock()))
                resolved = self.vareon.client.resolve_entity(
                    norm_term,
                    entity_type="malware,tool,intrusion-set,campaign",
                    timeout=rem,
                )
                req_ok = True
                if isinstance(resolved, dict) and resolved.get("name"):
                    card = _clean_entity_card(resolved, query=norm_term)
                    if card:
                        found_ents.append(card)
                elif (deadline - self._clock()) > 0:
                    listed = self.vareon.client.search_entities(
                        norm_term,
                        entity_type="malware,tool,intrusion-set,campaign",
                        limit=3,
                        timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                    )
                    items = listed.get("items") if isinstance(listed, dict) else []
                    for item in (items if isinstance(items, list) else []):
                        if isinstance(item, dict) and _entity_matches_term(item, norm_term):
                            card = _clean_entity_card(item, query=norm_term)
                            if card:
                                found_ents.append(card)
            except Exception as exc:  # noqa: BLE001 - optional enrichment
                if type(exc).__name__ in _UNREACHABLE_ERRORS:
                    unreachable = True
                logger.debug("Vareon entity lookup failed for %s: %s", norm_term, type(exc).__name__)

            if not unreachable and (deadline - self._clock()) > 0:
                try:
                    art_body = self.vareon.client.search_articles(
                        norm_term,
                        limit=3,
                        sort="priority",
                        timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                    )
                    req_ok = True
                    raw_arts = art_body.get("articles") if isinstance(art_body, dict) else []
                    for item in (raw_arts if isinstance(raw_arts, list) else [])[:3]:
                        card = _clean_article_card(item, query=norm_term)
                        if card:
                            found_docs.append(card)
                except Exception as exc:  # noqa: BLE001 - optional enrichment
                    if type(exc).__name__ in _UNREACHABLE_ERRORS:
                        unreachable = True
                    logger.debug("Vareon article lookup failed for %s: %s", norm_term, type(exc).__name__)

            if not found_docs and found_ents and isinstance(found_ents[0].get("id"), int) and not unreachable and (deadline - self._clock()) > 0:
                try:
                    stories_body = self.vareon.client.get_entity_stories(
                        int(found_ents[0]["id"]),
                        limit=3,
                        timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                    )
                    raw_stories = (
                        stories_body.get("stories") or stories_body.get("articles") or stories_body.get("items")
                        if isinstance(stories_body, dict)
                        else stories_body
                    )
                    for item in (raw_stories if isinstance(raw_stories, list) else [])[:3]:
                        card = _clean_article_card(item, query=norm_term)
                        if card:
                            found_docs.append(card)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Vareon entity stories lookup failed for %s: %s", norm_term, type(exc).__name__)

            # Chain entity -> linked CVEs (plus CVEs cited in matched articles)
            for doc in found_docs:
                for cid in _extract_cve_ids(doc.get("cves") or [], limit=2):
                    if cid not in found_linked_cves:
                        found_linked_cves.append(cid)
            if found_ents and isinstance(found_ents[0].get("id"), int) and not unreachable and (deadline - self._clock()) > 0:
                try:
                    ent_cves_body = self.vareon.client.get_entity_cves(
                        int(found_ents[0]["id"]),
                        limit=3,
                        timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                    )
                    for cid in _extract_cve_ids(ent_cves_body, limit=3):
                        if cid not in found_linked_cves:
                            found_linked_cves.append(cid)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Vareon entity CVEs lookup failed for %s: %s", norm_term, type(exc).__name__)

            if req_ok:
                status = "found" if (found_ents or found_docs or found_linked_cves) else "not_found"
                summary = (
                    f"{len(found_ents)} entities, {len(found_docs)} articles"
                    if status == "found"
                    else "no entity or article match"
                )
                cache_payload: Dict[str, Any] = {
                    "query": norm_term,
                    "entities": found_ents,
                    "articles": found_docs,
                }
                if found_linked_cves:
                    cache_payload["linked_cves"] = found_linked_cves[:3]
                art_res = SourceResult(self.vareon.name, status, summary, cache_payload)
                try:
                    cache.put("artifact", norm_term.lower(), art_res)
                except Exception:  # noqa: BLE001
                    logger.warning("CTI artifact cache could not be written", exc_info=True)
                for e in found_ents:
                    _add_entity(e, role)
                for a in found_docs:
                    _add_article(a)
                for cid in found_linked_cves[:2]:
                    chained_cves.append((cid, f"linked via {norm_term}"))
                artifact_queries.append({
                    "term": norm_term,
                    "role": role,
                    "matched": bool(found_ents or found_docs or found_linked_cves),
                })

        # Auto CVE Intelligence + Techstack & PIR Crossref (explicit alert CVEs + entity/article linked CVEs)
        effective_cves: List[Tuple[str, str]] = []
        seen_cve_ids: set = set()
        for cve_id, role in list(cves) + chained_cves:
            norm_cve = clean_text(cve_id, 24).upper()
            if norm_cve and norm_cve not in seen_cve_ids:
                seen_cve_ids.add(norm_cve)
                effective_cves.append((norm_cve, role))
            if len(effective_cves) >= 3:
                break

        cve_results: List[Dict[str, Any]] = []
        for norm_cve, role in effective_cves:
            cve_cached: Optional[SourceResult] = None
            try:
                cve_cached = cache.get("cve", norm_cve, self.vareon.name)
            except Exception:  # noqa: BLE001
                logger.warning("CTI CVE cache could not be read", exc_info=True)
            if cve_cached is not None:
                if cve_cached.status == "found":
                    cve_results.append({"cve_id": norm_cve, "role": role, "summary": cve_cached.summary, **cve_cached.data})
                    for a in (cve_cached.data.get("articles") or []):
                        if isinstance(a, dict):
                            _add_article(a)
                continue
            if unreachable or (deadline - self._clock()) <= 0:
                continue
            try:
                detail = self.vareon.client.get_cve(
                    norm_cve,
                    timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                )
                crossref = None
                if (deadline - self._clock()) > 0:
                    try:
                        crossref = self.vareon.client.crossref_cve(
                            norm_cve,
                            timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                        )
                    except Exception:  # noqa: BLE001 - optional crossref
                        crossref = None
                cve_res = _summarize_cve_context(norm_cve, detail, crossref)
                # Fallback: if CVE exists but crossref had no articles, search Vareon Newsroom directly by CVE ID.
                if (
                    cve_res.status == "found"
                    and not cve_res.data.get("articles")
                    and not unreachable
                    and (deadline - self._clock()) > 0
                ):
                    try:
                        cve_arts_body = self.vareon.client.search_articles(
                            norm_cve,
                            limit=3,
                            sort="priority",
                            timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock())),
                        )
                        raw_cve_arts = cve_arts_body.get("articles") if isinstance(cve_arts_body, dict) else []
                        cve_art_cards = [
                            c for c in (_clean_article_card(it, query=norm_cve) for it in (raw_cve_arts if isinstance(raw_cve_arts, list) else [])[:3])
                            if c is not None
                        ]
                        if cve_art_cards:
                            cve_res.data["articles"] = cve_art_cards
                    except Exception as exc:  # noqa: BLE001 - optional fallback
                        logger.debug("Vareon CVE article fallback failed for %s: %s", norm_cve, type(exc).__name__)
                try:
                    cache.put("cve", norm_cve, cve_res)
                except Exception:  # noqa: BLE001
                    logger.warning("CTI CVE cache could not be written", exc_info=True)
                if cve_res.status == "found":
                    cve_results.append({"cve_id": norm_cve, "role": role, "summary": cve_res.summary, **cve_res.data})
                    for a in (cve_res.data.get("articles") or []):
                        if isinstance(a, dict):
                            _add_article(a)
            except Exception as exc:  # noqa: BLE001 - optional enrichment
                if type(exc).__name__ in _UNREACHABLE_ERRORS:
                    unreachable = True
                logger.debug("Vareon CVE lookup failed for %s: %s", norm_cve, type(exc).__name__)

        # Watchlist Threat Actor Priority Match (only checked when any TA/entity is observed)
        observed_actors: List[str] = []
        seen_actor_keys: set = set()

        def _observe_actor(name: Any) -> None:
            cleaned = clean_text(name or "", 60)
            if cleaned and cleaned.lower() not in seen_actor_keys:
                seen_actor_keys.add(cleaned.lower())
                observed_actors.append(cleaned)

        for a in hash_actors:
            _observe_actor(a)
        for item in ioc_results:
            if item.get("status") == "found":
                for a in ((item.get("data") or {}).get("threat_actors") or []):
                    _observe_actor(a)
        for ent in entities:
            if ent.get("type") == "intrusion-set":
                _observe_actor(ent.get("name"))
                for alias in (ent.get("aliases") or []):
                    _observe_actor(alias)
        for art in articles:
            for a in (art.get("threat_actors") or []):
                _observe_actor(a)
        for cve in cve_results:
            for a in (cve.get("threat_actors") or []):
                _observe_actor(a)

        watchlist_matches: List[str] = []
        watched_seen: set = set()
        for ent in entities:
            if ent.get("watched") is True and ent.get("name"):
                nm = str(ent["name"])
                if nm.lower() not in watched_seen:
                    watched_seen.add(nm.lower())
                    watchlist_matches.append(nm)

        if observed_actors and not unreachable:
            wl_names: Optional[List[str]] = None
            client_key = self.vareon.client.client_id or DEFAULT_CLIENT_ID
            try:
                wl_cached = cache.get("watchlist", client_key, self.vareon.name, max_age=timedelta(hours=1))
                if wl_cached is not None and isinstance(wl_cached.data.get("names"), list):
                    wl_names = [str(n) for n in wl_cached.data["names"] if isinstance(n, str)]
            except Exception:  # noqa: BLE001
                wl_names = None
            if wl_names is None and (deadline - self._clock()) > 0:
                try:
                    wl_names = self.vareon.client.get_watchlist_names(
                        timeout=min(self.vareon.timeout, max(1.0, deadline - self._clock()))
                    )
                    try:
                        cache.put(
                            "watchlist",
                            client_key,
                            SourceResult(self.vareon.name, "found", f"{len(wl_names)} watchlist names", {"names": wl_names}),
                        )
                    except Exception:  # noqa: BLE001
                        pass
                except Exception as exc:  # noqa: BLE001 - optional watchlist check
                    logger.debug("Vareon watchlist lookup failed: %s", type(exc).__name__)
                    wl_names = []
            wl_lookup = {n.lower(): n for n in (wl_names or [])}
            for actor in observed_actors:
                key = actor.lower()
                if key in wl_lookup and key not in watched_seen:
                    watched_seen.add(key)
                    watchlist_matches.append(wl_lookup[key])

        payload: Dict[str, Any] = {
            "source": "Vareon",
            "iocs": ioc_results,
            "technique": technique_info,
        }
        if entities:
            payload["entities"] = entities
        if articles:
            payload["articles"] = articles
        if artifact_queries:
            payload["artifact_queries"] = artifact_queries
        if cve_results:
            payload["cves"] = cve_results
        if watchlist_matches:
            payload["watchlist_matches"] = watchlist_matches
        return payload

    # -- internals -----------------------------------------------------------------
    def _one(self, pool: ThreadPoolExecutor, sha256: str, role: str, deadline: float) -> HashIntel:
        results: Dict[str, SourceResult] = {}
        for source in self.sources:
            try:
                cached = self.cache.get(sha256, source.name)
            except Exception:  # noqa: BLE001 - a broken cache costs a lookup, never a triage
                logger.warning("Intel cache could not be read", exc_info=True)
                cached = None
            if cached is not None:
                results[source.name] = cached
        asked = [s for s in self.sources if s.name not in results]

        results.update(self._ask(pool, [s for s in asked if s.tier == 1], sha256, deadline))
        found = any(r.status == "found" for r in results.values())
        for source in (s for s in asked if s.tier != 1):
            if found:
                results[source.name] = SourceResult(source.name, "skipped", "skipped: already found by another source")
            else:
                results.update(self._ask(pool, [source], sha256, deadline))

        for source in asked:
            try:
                self.cache.put(sha256, results[source.name])
            except Exception:  # noqa: BLE001
                logger.warning("Intel cache could not be written", exc_info=True)
        return HashIntel(sha256, role, [results[s.name] for s in self.sources])

    def _ask(self, pool: ThreadPoolExecutor, sources: Sequence[Any], sha256: str, deadline: float) -> Dict[str, SourceResult]:
        remaining = deadline - self._clock()
        if remaining <= 0:
            return {s.name: SourceResult(s.name, "skipped", "timeout") for s in sources}
        futures: List[Tuple[Any, Future]] = [(s, pool.submit(self._safe_check, s, sha256, remaining)) for s in sources]
        answers: Dict[str, SourceResult] = {}
        for source, future in futures:
            try:
                answers[source.name] = future.result(timeout=max(0.0, deadline - self._clock()))
            except FutureTimeout:
                answers[source.name] = SourceResult(source.name, "skipped", "timeout")
        return answers

    @staticmethod
    def _safe_check(source: Any, sha256: str, max_wait: float) -> SourceResult:
        try:
            return source.check(sha256, max_wait)
        except Exception as exc:  # noqa: BLE001 - Source.check does not raise; a stand-in might
            return SourceResult(source.name, "error", type(exc).__name__)


# -- the service the app uses --------------------------------------------------------
_lock = threading.Lock()
_instance: Optional[IntelService] = None
_signature: Optional[Tuple[Any, ...]] = None


def parse_vareon_settings(section: Any) -> Optional[Tuple[str, str, bool, str, float]]:
    """Extract normalized Vareon config from an ``intel`` section dict, or None when unconfigured."""
    if not isinstance(section, dict) or section.get("enabled", True) is False:
        return None
    part = section.get("vareon")
    if not isinstance(part, dict):
        return None
    base_url = normalize_base_url(part.get("base_url"))
    api_key = str(part.get("api_key") or "").strip()
    if not base_url or not api_key:
        return None
    verify_ssl = bool(part.get("verify_ssl", False))
    client_id = str(part.get("client_id") or "").strip() or DEFAULT_CLIENT_ID
    try:
        timeout = float(part.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT_SECONDS
    return base_url, api_key, verify_ssl, client_id, max(1.0, min(timeout, 60.0))


def build_vareon_client(section: Any) -> Optional[VareonClient]:
    """Build a ``VareonClient`` from an ``intel`` config dict, or None when unconfigured."""
    parsed = parse_vareon_settings(section)
    if parsed is None:
        return None
    base_url, api_key, verify_ssl, client_id, timeout = parsed
    return VareonClient(
        base_url,
        api_key,
        verify_ssl=verify_ssl,
        client_id=client_id,
        timeout=timeout,
    )


def get_vareon_client() -> Optional[VareonClient]:
    """Build a ``VareonClient`` from the current ``intel`` config section, or None."""
    return build_vareon_client(get_section("intel", {}))


def _settings() -> Optional[Tuple[Any, ...]]:
    section = get_section("intel", {})
    if not isinstance(section, dict) or section.get("enabled", True) is False:
        return None

    def key(name: str) -> str:
        part = section.get(name)
        return str(part.get("api_key") or "").strip() if isinstance(part, dict) else ""

    virustotal, abusech = key("virustotal"), key("abusech")
    vareon = parse_vareon_settings(section)
    if not virustotal and not abusech and vareon is None:
        return None
    try:
        per_minute = int(section.get("vt_requests_per_minute", DEFAULT_VT_PER_MINUTE))
    except (TypeError, ValueError):
        per_minute = DEFAULT_VT_PER_MINUTE
    return virustotal, abusech, max(0, per_minute), vareon


def get_intel_service() -> Optional[IntelService]:
    """The service for the current config, or None when enrichment is off or has no source configured.

    One instance is kept while the settings stay the same, so the VirusTotal limiter counts across jobs.
    """
    global _instance, _signature
    settings = _settings()
    with _lock:
        if settings is None:
            _instance = _signature = None
            return None
        if _instance is None or settings != _signature:
            virustotal, abusech, per_minute, vareon_cfg = settings
            limiter = RateLimiter(per_minute) if per_minute > 0 else None
            sources: List[Any] = []
            vareon_source: Optional[Vareon] = None
            if vareon_cfg is not None:
                base_url, api_key, verify_ssl, client_id, timeout = vareon_cfg
                vareon_source = Vareon(
                    base_url,
                    api_key,
                    verify_ssl=verify_ssl,
                    client_id=client_id,
                    timeout=timeout,
                )
                sources.append(vareon_source)
            sources.extend([VirusTotal(virustotal, limiter=limiter), MalwareBazaar(abusech), ThreatFox(abusech)])
            _instance = IntelService(
                sources,
                IntelCache(),
                vareon=vareon_source,
                cti_cache=CtiCache() if vareon_source is not None else None,
            )
            _signature = settings
        return _instance


def reset_intel_service() -> None:
    global _instance, _signature
    with _lock:
        _instance = _signature = None
