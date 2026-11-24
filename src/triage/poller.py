"""
Poller: pull open endpoint alerts from Falcon, store them (dedupe), and queue one job per new detection.

Only one poller should be active across all worker processes. On PostgreSQL that is enforced with a
session-level advisory lock held on a dedicated connection: the process that holds it polls, the others
check again every cycle and take over if the holder dies (its connection drops, Postgres releases the lock).
SQLite has no concurrent processes worth guarding against, so the lock is always granted.
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Connection, Engine

from ..core.logging import get_logger
from ..detections.store import DetectionStore
from .queue import JobQueue

logger = get_logger("sami.triage.poller")

# How many Falcon alerts one poll reads at most.
FETCH_LIMIT = 200


def fetch_recent_open(
    edr_client: Any, hours_back: int, limit: int = FETCH_LIMIT, only_open: bool = True
) -> List[Dict[str, Any]]:
    """Endpoint alerts from Falcon created in the last ``hours_back`` hours (newest first).

    By default only alerts that are still open (status new): closed ones were already handled by an
    analyst. ``only_open=False`` also returns in-progress, reopened and closed alerts, which is useful to
    try the triage on past alerts and compare the verdict with what the analyst decided.
    Blocking (HTTP): call it from a worker thread.
    """
    from ..orchestrator import tools_edr  # looked up per call so tests can patch it

    fetched = tools_edr.list_detections(limit=limit, client=edr_client, only_open=only_open)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, int(hours_back)))
    recent = []
    for detection in fetched.get("detections", []):
        try:
            created = datetime.fromisoformat(str(detection["created_at"]).replace("Z", "+00:00"))
        except (KeyError, ValueError):
            recent.append(detection)  # no usable time: keep it rather than lose it
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created >= cutoff:
            recent.append(detection)
    return recent

# Arbitrary constant: all SamiGPT workers lock this number, together with a hash of the schema they use, so two
# installs that share one PostgreSQL database in different schemas do not lock each other out.
ADVISORY_LOCK_KEY = 0x53414D49  # "SAMI"


class PollerLock:
    """Leader election. ``acquire()`` is cheap to call every cycle."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._conn: Optional[Connection] = None
        self._mutex = threading.Lock()

    @property
    def uses_database_lock(self) -> bool:
        return self.engine.dialect.name == "postgresql"

    def acquire(self) -> bool:
        if not self.uses_database_lock:
            return True
        with self._mutex:
            if self._conn is not None:
                try:
                    self._conn.execute(sa.text("SELECT 1"))  # still alive, so still ours
                    return True
                except Exception:
                    self._drop()
            try:
                conn = self.engine.connect()
                got = conn.execute(sa.text("SELECT pg_try_advisory_lock(:k, hashtext(current_schema()))"), {"k": ADVISORY_LOCK_KEY}).scalar()
                conn.commit()
            except Exception as exc:
                logger.warning("Could not check the poller lock: %s", exc)
                return False
            if got:
                self._conn = conn
                return True
            conn.close()
            return False

    def _drop(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def release(self) -> None:
        with self._mutex:
            if self._conn is not None:
                try:
                    self._conn.execute(sa.text("SELECT pg_advisory_unlock(:k, hashtext(current_schema()))"), {"k": ADVISORY_LOCK_KEY})
                    self._conn.commit()
                except Exception:
                    pass
                self._drop()


@dataclass
class PollResult:
    leader: bool = True
    fetched: int = 0
    new: int = 0
    duplicates: int = 0
    known: int = 0
    invalid: int = 0
    queued: int = 0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


class Poller:
    def __init__(
        self,
        edr_client: Any,
        store: DetectionStore,
        queue: JobQueue,
        *,
        hours_back: int = 24,
        fetch_limit: int = FETCH_LIMIT,
        lock: Optional[PollerLock] = None,
        only_open: bool = True,
    ) -> None:
        self.edr_client = edr_client
        self.store = store
        self.queue = queue
        self.hours_back = hours_back
        self.only_open = only_open  # False: also in-progress, reopened and closed alerts
        self.fetch_limit = fetch_limit
        self.lock = lock or PollerLock(store.engine)
        self.last_result: Optional[PollResult] = None  # what the service shows as "last poll"
        self.last_at: Optional[datetime] = None

    def close(self) -> None:
        """Give up the poller lock so another process can take over."""
        self.lock.release()

    def poll_once(self) -> PollResult:
        """One cycle. Blocking (HTTP and database): run it in a thread from async code. Never raises."""
        result = self._poll()
        self.last_result, self.last_at = result, datetime.now(timezone.utc)
        return result

    def _poll(self) -> PollResult:
        if not self.lock.acquire():
            return PollResult(leader=False)
        result = PollResult()
        try:
            recent = fetch_recent_open(self.edr_client, self.hours_back, self.fetch_limit, self.only_open)
            result.fetched = len(recent)
            ingested = self.store.ingest(recent, source="poll")
            result.new, result.duplicates = ingested.new, ingested.duplicates
            result.known, result.invalid = ingested.known, ingested.invalid
            # Queue everything still waiting, not just what this cycle ingested, so detections
            # stored by an earlier cycle that died before queueing are not lost.
            result.queued = self.queue.enqueue_new()
        except Exception as exc:  # Falcon down, rate limited, database hiccup: try again next cycle
            result.error = f"{type(exc).__name__}: {exc}"
            logger.warning("Poll failed: %s", result.error)
        return result

    async def run(self, interval_seconds: float, stop: asyncio.Event) -> None:
        """Poll every ``interval_seconds`` until ``stop`` is set."""
        try:
            while not stop.is_set():
                result = await asyncio.to_thread(self.poll_once)
                if result.leader and (result.new or result.queued or result.error):
                    logger.info("Poll: %s", result.to_dict())
                try:
                    await asyncio.wait_for(stop.wait(), timeout=max(1.0, interval_seconds))
                except asyncio.TimeoutError:
                    pass
        finally:
            await asyncio.to_thread(self.close)
