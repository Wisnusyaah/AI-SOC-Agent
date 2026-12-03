"""
The lookup itself: cache first, then the sources, inside a time budget, and it never raises.

Sources of tier 1 (MalwareBazaar, ThreatFox) are asked together. A tier 2 source (VirusTotal, whose free key
allows a few requests a minute) is asked only when none of them found the hash. Only real answers are cached:
a hash nobody knew today may be known tomorrow, so ``not_found`` lives a day, a hit or a clean report a week,
and an error or a skip is never kept.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ...core.config_storage import get_section
from ...core.logging import get_logger
from ...db.engine import get_engine, session_scope
from ...db.migrate import ensure_schema
from ...db.models import IntelLookup
from .base import RateLimiter, SourceResult
from .malwarebazaar import MalwareBazaar
from .threatfox import ThreatFox
from .virustotal import VirusTotal

logger = get_logger("sami.intel")

TTL: Dict[str, timedelta] = {
    "found": timedelta(days=7),
    "clean": timedelta(days=7),
    "not_found": timedelta(days=1),
}
DEFAULT_BUDGET_SECONDS = 25.0
DEFAULT_VT_PER_MINUTE = 4


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # the database holds naive UTC


@dataclass
class HashIntel:
    sha256: str
    role: str
    results: List[SourceResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"sha256": self.sha256, "role": self.role, "results": [r.to_dict() for r in self.results]}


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


class IntelService:
    """``sources`` is in display order. ``lookup`` takes ``(sha256, role)`` pairs and never raises."""

    def __init__(self, sources: Sequence[Any], cache: IntelCache,
                 budget_seconds: float = DEFAULT_BUDGET_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        self.sources = list(sources)
        self.cache = cache
        self.budget_seconds = budget_seconds
        self._clock = clock

    def lookup(self, refs: Sequence[Tuple[str, str]]) -> List[HashIntel]:
        deadline = self._clock() + self.budget_seconds
        pool = ThreadPoolExecutor(max_workers=max(1, len(self.sources)), thread_name_prefix="intel")
        try:
            return [self._one(pool, sha256, role, deadline) for sha256, role in refs]
        finally:
            pool.shutdown(wait=False, cancel_futures=True)  # a stuck request must not hold the triage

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
_signature: Optional[Tuple[str, str, int]] = None


def _settings() -> Optional[Tuple[str, str, int]]:
    section = get_section("intel", {})
    if section.get("enabled", True) is False:
        return None

    def key(name: str) -> str:
        part = section.get(name)
        return str(part.get("api_key") or "").strip() if isinstance(part, dict) else ""

    virustotal, abusech = key("virustotal"), key("abusech")
    if not virustotal and not abusech:
        return None
    try:
        per_minute = int(section.get("vt_requests_per_minute", DEFAULT_VT_PER_MINUTE))
    except (TypeError, ValueError):
        per_minute = DEFAULT_VT_PER_MINUTE
    return virustotal, abusech, max(0, per_minute)


def get_intel_service() -> Optional[IntelService]:
    """The service for the current config, or None when enrichment is off or has no key at all.

    One instance is kept while the settings stay the same, so the VirusTotal limiter counts across jobs.
    """
    global _instance, _signature
    settings = _settings()
    with _lock:
        if settings is None:
            _instance = _signature = None
            return None
        if _instance is None or settings != _signature:
            virustotal, abusech, per_minute = settings
            limiter = RateLimiter(per_minute) if per_minute > 0 else None
            _instance = IntelService(
                [VirusTotal(virustotal, limiter=limiter), MalwareBazaar(abusech), ThreatFox(abusech)],
                IntelCache(),
            )
            _signature = settings
        return _instance


def reset_intel_service() -> None:
    global _instance, _signature
    with _lock:
        _instance = _signature = None
