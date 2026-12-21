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
from .vareon import DEFAULT_CLIENT_ID, DEFAULT_TIMEOUT_SECONDS, Vareon, VareonClient, normalize_base_url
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

    def get(self, ioc_type: str, ioc_value: str, source: str) -> Optional[SourceResult]:
        key_val = ioc_value[:512]
        with session_scope(self.engine) as session:
            row = session.get(CtiLookup, (ioc_type[:16], key_val, source[:32]))
            if row is None:
                return None
            ttl = TTL.get(row.status)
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
    ) -> Dict[str, Any]:
        """Look up multi-IOC refs ``(ioc_type, value, role)`` and optional MITRE ``technique_id`` in Vareon.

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
                    logger.debug("Vareon D3FEND lookup failed for %s: %s", technique_id, type(exc).__name__)

        return {"source": "Vareon", "iocs": ioc_results, "technique": technique_info}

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
