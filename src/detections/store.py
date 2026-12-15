"""
Detection store: ingest and dedupe Falcon detections, and keep where each one is in triage.

Lifecycle of a stored detection (``state``):

    new ──JobQueue.enqueue──▶ queued ──(worker job succeeds)──▶ done
                                  └────(job out of attempts)──▶ failed
    The job queue owns ``queued``; its attempts and leases live on the job, not here.

    duplicate         a repeat of another detection (same dedupe key inside the window).
                      It is counted on the original and never triaged by itself.

Dedupe has two layers:
  1. The same Falcon ID (poll and webhook both report it) is stored once.
  2. The same incident (same host, detection, hash, process) inside
     ``dedupe_window`` folds into the first one.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from ..core.logging import get_logger
from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import Detection
from .keys import dedupe_key, severity_rank

logger = get_logger("sami.detections.store")

NEW = "new"
DONE = "done"
FAILED = "failed"
DUPLICATE = "duplicate"
QUEUED = "queued"  # a triage job exists for it (see src/triage/queue.py)
STATES = (NEW, QUEUED, DONE, FAILED, DUPLICATE)

DEFAULT_DEDUPE_WINDOW = timedelta(hours=24)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _to_naive_utc(value: Any) -> Optional[datetime]:
    """Parse an ISO string or datetime into naive UTC. Naive input is taken as UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


@dataclass
class IngestResult:
    new: int = 0          # stored and waiting for triage
    duplicates: int = 0   # folded into an earlier detection
    known: int = 0        # this Falcon ID was already stored
    invalid: int = 0      # missing an id or endpoint_id
    new_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "new": self.new,
            "duplicates": self.duplicates,
            "known": self.known,
            "invalid": self.invalid,
        }


class DetectionStore:
    def __init__(
        self,
        engine: Optional[Engine] = None,
        *,
        dedupe_window: timedelta = DEFAULT_DEDUPE_WINDOW,
    ) -> None:
        self.engine = ensure_schema(engine or get_engine())
        self.dedupe_window = dedupe_window

    # -- ingest -------------------------------------------------------------
    def ingest(self, detections: Iterable[Dict[str, Any]], source: str = "poll") -> IngestResult:
        """Store detections (the dicts ``list_detections`` returns), dropping repeats.

        Safe to call with the same detections again: known IDs are not touched
        apart from ``last_seen_at``.
        """
        result = IngestResult()
        now = _utcnow()
        items = []
        skipped = []
        for raw in detections or []:
            det_id = str(raw.get("id") or "").strip()
            endpoint_id = str(raw.get("endpoint_id") or "").strip()
            if not det_id or not endpoint_id:
                result.invalid += 1
                skipped.append(det_id or "<no id>")
                continue
            created = _to_naive_utc(raw.get("created_at")) or now
            items.append((created, det_id, endpoint_id, raw))
        if skipped:
            # Typically alerts that are not tied to a Falcon host (for example network detections).
            logger.warning(
                "Skipped %s detection(s) with no id or no host (not stored, not triaged): %s%s",
                len(skipped), ", ".join(skipped[:5]), " ..." if len(skipped) > 5 else "",
            )
        # Oldest first, so the earliest of a burst becomes the original.
        items.sort(key=lambda item: (item[0], item[1]))

        with session_scope(self.engine) as session:
            for created, det_id, endpoint_id, raw in items:
                self._ingest_one(session, created, det_id, endpoint_id, raw, source, now, result)
        if result.new or result.duplicates:
            logger.info(
                "Ingested detections (%s): %s new, %s duplicate, %s already known",
                source, result.new, result.duplicates, result.known,
            )
        return result

    def _ingest_one(self, session, created, det_id, endpoint_id, raw, source, now, result) -> None:
        existing = session.get(Detection, det_id)
        if existing is not None:
            self._keep_current(existing, raw, now)
            result.known += 1
            return

        payload = json.loads(json.dumps(raw, default=str))
        key = dedupe_key(payload)
        window = self.dedupe_window
        original = session.scalars(
            sa.select(Detection)
            .where(
                Detection.dedupe_key == key,
                Detection.state != DUPLICATE,
                Detection.created_at >= created - window,
                Detection.created_at <= created + window,
            )
            .order_by(Detection.created_at.desc())
            .limit(1)
        ).first()

        severity = raw.get("severity")
        rank = severity_rank(severity)
        row = Detection(
            id=det_id,
            endpoint_id=endpoint_id,
            severity=str(severity) if severity is not None else None,
            severity_rank=rank,
            detection_type=raw.get("detection_type"),
            description=raw.get("description"),
            file_hash=raw.get("file_hash"),
            created_at=created,
            first_seen_at=now,
            last_seen_at=now,
            source=source,
            dedupe_key=key,
            state=DUPLICATE if original else NEW,
            duplicate_of=original.id if original else None,
            duplicate_count=0,
            attempts=0,
            payload=payload,
        )
        try:
            with session.begin_nested():
                session.add(row)
                session.flush()
        except IntegrityError:
            # Another writer stored this ID between our check and the insert.
            result.known += 1
            return

        if original is None:
            result.new += 1
            result.new_ids.append(det_id)
            return

        result.duplicates += 1
        session.execute(
            sa.update(Detection)
            .where(Detection.id == original.id)
            .values(duplicate_count=Detection.duplicate_count + 1, last_duplicate_at=now)
        )
        # A repeat that is more severe than a still-waiting original raises the original.
        session.execute(
            sa.update(Detection)
            .where(
                Detection.id == original.id,
                Detection.state == NEW,
                Detection.severity_rank < rank,
            )
            .values(severity=str(severity), severity_rank=rank)
        )

    @staticmethod
    def _keep_current(row: Detection, raw: Dict[str, Any], now: datetime) -> None:
        """Take over what Falcon can change or add after we first saw an alert.

        The analyst's outcome changes when the alert gets closed, and alerts stored before the process tree ID
        was kept gain it here. A value the new copy does not carry is never erased.
        """
        row.last_seen_at = now
        changed = {
            key: raw[key]
            for key in ("status", "resolution", "aggregate_id", "disposition")
            if raw.get(key) and raw[key] != (row.payload or {}).get(key)
        }
        if changed:
            row.payload = {**(row.payload or {}), **changed}  # a new dict, so the change is saved

    def refresh(self, alerts: Iterable[Dict[str, Any]]) -> int:
        """Update stored alerts from a fresh read of Falcon. Returns how many of them are stored here."""
        now = _utcnow()
        found = 0
        with session_scope(self.engine) as session:
            for raw in alerts or []:
                row = session.get(Detection, str(raw.get("id") or ""))
                if row is None:
                    continue
                self._keep_current(row, raw, now)
                found += 1
        return found

    # -- read ---------------------------------------------------------------
    def get(self, det_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.engine) as session:
            row = session.get(Detection, det_id)
            return self._record(row) if row else None

    def list(
        self,
        state: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        query = sa.select(Detection).order_by(Detection.created_at.desc(), Detection.id)
        if state:
            query = query.where(Detection.state == state)
        if endpoint_id:
            query = query.where(Detection.endpoint_id == endpoint_id)
        query = query.limit(max(1, min(int(limit), 500))).offset(max(0, int(offset)))
        with session_scope(self.engine) as session:
            return [self._record(row) for row in session.scalars(query).all()]

    def daily_counts(self, days: int = 7, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Alerts Falcon raised on each of the last ``days`` days (UTC), oldest first. Repeats are not counted."""
        now = now or _utcnow()
        if now.tzinfo:
            now = now.astimezone(timezone.utc).replace(tzinfo=None)
        today = now.date()
        first = today - timedelta(days=days - 1)
        counts = {first + timedelta(days=n): 0 for n in range(days)}
        with session_scope(self.engine) as session:
            created = session.scalars(
                sa.select(Detection.created_at).where(
                    Detection.state != DUPLICATE,
                    Detection.created_at >= datetime.combine(first, datetime.min.time()),
                )
            ).all()
        for moment in created:
            if moment.date() in counts:
                counts[moment.date()] += 1
        return [{"date": day.isoformat(), "count": count} for day, count in counts.items()]

    def summary(self) -> Dict[str, Any]:
        with session_scope(self.engine) as session:
            counts = dict(
                session.execute(
                    sa.select(Detection.state, sa.func.count()).group_by(Detection.state)
                ).all()
            )
            folded = session.scalar(
                sa.select(sa.func.coalesce(sa.func.sum(Detection.duplicate_count), 0)).where(
                    Detection.state != DUPLICATE
                )
            )
            oldest_new = session.scalar(
                sa.select(sa.func.min(Detection.created_at)).where(Detection.state == NEW)
            )
        return {
            "states": {state: int(counts.get(state, 0)) for state in STATES},
            "total": int(sum(counts.values())),
            "duplicates_folded": int(folded or 0),
            "oldest_waiting": _iso(oldest_new),
            "settings": {"dedupe_window_hours": self.dedupe_window.total_seconds() / 3600},
        }

    # -- shapes -------------------------------------------------------------
    @staticmethod
    def _record(row: Detection) -> Dict[str, Any]:
        return {
            "id": row.id,
            "endpoint_id": row.endpoint_id,
            "severity": row.severity,
            "severity_rank": row.severity_rank,
            "detection_type": row.detection_type,
            "description": row.description,
            "file_hash": row.file_hash,
            "state": row.state,
            "duplicate_of": row.duplicate_of,
            "duplicate_count": row.duplicate_count,
            "source": row.source,
            "created_at": _iso(row.created_at),
            "first_seen_at": _iso(row.first_seen_at),
            "last_seen_at": _iso(row.last_seen_at),
            "last_duplicate_at": _iso(row.last_duplicate_at),
            "attempts": row.attempts,
            "processed_at": _iso(row.processed_at),
            "run_ref": row.run_ref,
            "last_error": row.last_error,
            "payload": row.payload,
        }


# -- process-wide instance ---------------------------------------------------
_store: Optional[DetectionStore] = None
_store_lock = threading.Lock()


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, ""))
    except ValueError:
        return default


def get_store() -> DetectionStore:
    """The shared store, created (and the schema migrated) on first use."""
    global _store
    with _store_lock:
        if _store is None:
            _store = DetectionStore(
                dedupe_window=timedelta(hours=_env_number("SAMIGPT_DEDUPE_WINDOW_HOURS", 24)),
            )
        return _store


def reset_store() -> None:
    global _store
    with _store_lock:
        _store = None
