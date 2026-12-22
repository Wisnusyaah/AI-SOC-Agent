"""
Job queue for triage, stored in the same database as the detections.

One job = run the agent on one detection. Life of a job (``state``):

    queued ──claim──▶ running ──complete──▶ succeeded      (a finding is stored in the same transaction)
       ▲                 │
       └──fail (retry)───┤   available again after a back-off
                         ├──fail (out of attempts)──▶ failed
                         └──lease runs out (worker died): claimable again, or failed when out of attempts

The detection mirrors it: ``queued`` while a job is open, ``done`` when the job succeeded, ``failed`` when
the job is out of attempts.

Every state change after ``claim`` is made by the worker that holds the job (``locked_by``) and returns
False when it no longer does (its lease ran out and someone else took the job), so a slow worker cannot
overwrite a newer result.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..core.logging import get_logger
from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import Detection, Finding, Job, Recommendation
from ..detections import store as detection_store

logger = get_logger("sami.triage.queue")

QUEUED = "queued"
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
STATES = (QUEUED, RUNNING, SUCCEEDED, FAILED)

DEFAULT_LEASE = timedelta(minutes=10)
DEFAULT_MAX_ATTEMPTS = 3

# Parts of a finding that a run may leave out; stored as they are.
ASSESSMENT_FIELDS = (
    "assessment", "checks", "extra_findings", "checks_answered", "checks_total", "model_verdict", "verdict_note",
    "skill", "skill_hash", "intel", "cti", "ngsiem", "decoded", "fleet",
)
DEFAULT_RETRY_BASE = timedelta(seconds=30)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


class JobQueue:
    def __init__(
        self,
        engine: Optional[Engine] = None,
        *,
        lease: timedelta = DEFAULT_LEASE,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        retry_base: timedelta = DEFAULT_RETRY_BASE,
    ) -> None:
        self.engine = ensure_schema(engine or get_engine())
        self.lease = lease
        self.max_attempts = max_attempts
        self.retry_base = retry_base

    # -- producing ----------------------------------------------------------
    def enqueue_new(self, limit: int = 500) -> int:
        """Create a job for every stored detection still ``new`` (most severe first). Returns how many.

        The detection flips to ``queued`` with a conditional UPDATE in the same transaction as the
        INSERT, so a detection never gets two jobs even if two pollers run at once.
        """
        now = _utcnow()
        created = 0
        with session_scope(self.engine) as session:
            rows = session.execute(
                sa.select(Detection.id, Detection.severity_rank)
                .where(Detection.state == detection_store.NEW)
                .order_by(Detection.severity_rank.desc(), Detection.created_at.asc())
                .limit(max(0, int(limit)))
                .with_for_update(skip_locked=True)
            ).all()
            for det_id, rank in rows:
                flipped = session.execute(
                    sa.update(Detection)
                    .where(Detection.id == det_id, Detection.state == detection_store.NEW)
                    .values(state=detection_store.QUEUED)
                )
                if flipped.rowcount != 1:
                    continue
                session.add(
                    Job(
                        id=str(uuid.uuid4()),
                        detection_id=det_id,
                        state=QUEUED,
                        priority=int(rank or 0),
                        attempts=0,
                        max_attempts=self.max_attempts,
                        available_at=now,
                        created_at=now,
                    )
                )
                created += 1
        if created:
            logger.info("Queued %s triage job(s)", created)
        return created

    def requeue(self, detection_id: str) -> Optional[str]:
        """Triage a finished detection again. Returns the new job id, or None when it cannot be queued.

        Only a ``done`` or ``failed`` detection can be queued again. One that is still waiting or running
        (its detection is ``queued``), is a repeat of another alert, or is not known is refused. The state
        change is a conditional UPDATE, so two clicks at once give one job. Old jobs and findings stay.
        """
        now = _utcnow()
        with session_scope(self.engine) as session:
            flipped = session.execute(
                sa.update(Detection)
                .where(Detection.id == detection_id, Detection.state.in_([detection_store.DONE, detection_store.FAILED]))
                .values(state=detection_store.QUEUED, last_error=None)
            )
            if flipped.rowcount != 1:
                return None
            rank = session.scalar(sa.select(Detection.severity_rank).where(Detection.id == detection_id))
            job = Job(
                id=str(uuid.uuid4()),
                detection_id=detection_id,
                state=QUEUED,
                priority=int(rank or 0),
                attempts=0,
                max_attempts=self.max_attempts,
                available_at=now,
                created_at=now,
            )
            session.add(job)
            logger.info("Queued detection %s for triage again", detection_id)
            return job.id

    # -- consuming ----------------------------------------------------------
    def _claimable(self, now: datetime):
        return sa.or_(
            sa.and_(Job.state == QUEUED, Job.available_at <= now),
            sa.and_(Job.state == RUNNING, Job.locked_until < now, Job.attempts < Job.max_attempts),
        )

    def expire_stale(self) -> int:
        """Fail jobs whose worker vanished on the last allowed attempt."""
        now = _utcnow()
        with session_scope(self.engine) as session:
            rows = session.scalars(
                sa.select(Job).where(
                    Job.state == RUNNING, Job.locked_until < now, Job.attempts >= Job.max_attempts
                )
            ).all()
            for job in rows:
                self._finish_failed(session, job, "Worker stopped answering on the last allowed attempt", now)
            return len(rows)

    def claim(self, owner: str, limit: int = 1) -> List[Dict[str, Any]]:
        """Take up to ``limit`` jobs, most severe first (oldest first within a severity)."""
        self.expire_stale()
        now = _utcnow()
        taken: List[str] = []
        with session_scope(self.engine) as session:
            ids = session.scalars(
                sa.select(Job.id)
                .where(self._claimable(now))
                .order_by(Job.priority.desc(), Job.created_at.asc())
                .limit(max(0, int(limit)))
                .with_for_update(skip_locked=True)
            ).all()
            for job_id in ids:
                outcome = session.execute(
                    sa.update(Job)
                    .where(Job.id == job_id, self._claimable(now))
                    .values(
                        state=RUNNING,
                        attempts=Job.attempts + 1,
                        locked_by=owner,
                        locked_until=now + self.lease,
                        started_at=now,
                        finished_at=None,
                    )
                )
                if outcome.rowcount == 1:
                    taken.append(job_id)
        if not taken:
            return []
        with session_scope(self.engine) as session:
            rows = session.execute(
                sa.select(Job, Detection)
                .join(Detection, Detection.id == Job.detection_id)
                .where(Job.id.in_(taken))
                .order_by(Job.priority.desc(), Job.created_at.asc())
            ).all()
            return [
                {
                    "job_id": job.id,
                    "detection_id": job.detection_id,
                    "attempts": job.attempts,
                    "max_attempts": job.max_attempts,
                    "owner": owner,
                    "detection": self._detection_view(det),
                }
                for job, det in rows
            ]

    @staticmethod
    def _detection_view(det: Detection) -> Dict[str, Any]:
        view = dict(det.payload or {})
        view["duplicate_count"] = det.duplicate_count
        view["first_seen_at"] = _iso(det.first_seen_at)
        return view

    def release(self, job_id: str, owner: str) -> bool:
        """Give a running job back unharmed (the worker is shutting down). It does not use up an attempt."""
        with session_scope(self.engine) as session:
            outcome = session.execute(
                sa.update(Job)
                .where(Job.id == job_id, Job.state == RUNNING, Job.locked_by == owner)
                .values(
                    state=QUEUED,
                    attempts=sa.case((Job.attempts > 0, Job.attempts - 1), else_=0),
                    available_at=_utcnow(),
                    locked_by=None,
                    locked_until=None,
                )
            )
            return outcome.rowcount == 1

    def heartbeat(self, job_id: str, owner: str) -> bool:
        """Extend the lease. False means this worker no longer holds the job: stop working on it."""
        with session_scope(self.engine) as session:
            outcome = session.execute(
                sa.update(Job)
                .where(Job.id == job_id, Job.state == RUNNING, Job.locked_by == owner)
                .values(locked_until=_utcnow() + self.lease)
            )
            return outcome.rowcount == 1

    def complete(
        self,
        job_id: str,
        owner: str,
        finding: Dict[str, Any],
        recommendations: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[str]:
        """Store the finding, mark the job succeeded and the detection done, in one transaction.

        Returns the finding id, or None when this worker no longer holds the job (nothing is written).
        """
        now = _utcnow()
        with session_scope(self.engine) as session:
            job = session.scalars(
                sa.select(Job).where(Job.id == job_id, Job.state == RUNNING, Job.locked_by == owner)
                .with_for_update()
            ).first()
            if job is None:
                return None
            finding_id = str(uuid.uuid4())
            session.add(
                Finding(
                    id=finding_id,
                    job_id=job.id,
                    detection_id=job.detection_id,
                    verdict=finding["verdict"],
                    confidence=finding["confidence"],
                    summary=finding["summary"],
                    evidence=finding.get("evidence") or [],
                    tool_trace=finding.get("tool_trace") or [],
                    provider=finding.get("provider"),
                    model=finding.get("model"),
                    usage=finding.get("usage") or {},
                    answer=finding.get("answer") or "",
                    duration_seconds=finding.get("duration_seconds"),
                    blind=bool(finding.get("blind", False)),
                    redaction=finding.get("redaction") or {},
                    **{key: finding.get(key) for key in ASSESSMENT_FIELDS},
                    created_at=now,
                )
            )
            session.flush()  # the finding must exist before recommendations point at it
            for rec in recommendations or []:
                session.add(
                    Recommendation(
                        id=str(uuid.uuid4()),
                        finding_id=finding_id,
                        kind=rec["kind"],
                        detail=rec["detail"],
                        status="proposed",
                        created_at=now,
                    )
                )
            job.state = SUCCEEDED
            job.finished_at = now
            job.locked_by = None
            job.locked_until = None
            job.last_error = None
            session.execute(
                sa.update(Detection)
                .where(Detection.id == job.detection_id)
                .values(
                    state=detection_store.DONE,
                    processed_at=now,
                    run_ref=f"job:{job.id}",
                    last_error=None,
                )
            )
            return finding_id

    def fail(self, job_id: str, owner: str, error: str, retry: bool = True) -> Optional[str]:
        """The run failed. Returns the job's new state ("queued" or "failed"), None if the job was not ours.

        A retry waits ``retry_base * 2**(attempts-1)`` (30s, 60s, ...) so a broken dependency is not hammered.
        ``retry=False`` gives up now (for errors another attempt cannot fix).
        """
        now = _utcnow()
        with session_scope(self.engine) as session:
            job = session.scalars(
                sa.select(Job).where(Job.id == job_id, Job.state == RUNNING, Job.locked_by == owner)
                .with_for_update()
            ).first()
            if job is None:
                return None
            if retry and job.attempts < job.max_attempts:
                job.state = QUEUED
                job.available_at = now + self.retry_base * (2 ** max(0, job.attempts - 1))
                job.locked_by = None
                job.locked_until = None
                job.last_error = (error or "")[:2000] or None
                return QUEUED
            self._finish_failed(session, job, error, now)
            return FAILED

    @staticmethod
    def _finish_failed(session, job: Job, error: str, now: datetime) -> None:
        job.state = FAILED
        job.finished_at = now
        job.locked_by = None
        job.locked_until = None
        job.last_error = (error or "")[:2000] or None
        session.execute(
            sa.update(Detection)
            .where(Detection.id == job.detection_id)
            .values(state=detection_store.FAILED, last_error=job.last_error)
        )

    # -- read ---------------------------------------------------------------
    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.engine) as session:
            job = session.get(Job, job_id)
            return self._record(job) if job else None

    def list(self, state: Optional[str] = None, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        query = sa.select(Job).order_by(Job.created_at.desc(), Job.id)
        if state:
            query = query.where(Job.state == state)
        query = query.limit(max(1, min(int(limit), 500))).offset(max(0, int(offset)))
        with session_scope(self.engine) as session:
            return [self._record(job) for job in session.scalars(query).all()]

    def summary(self) -> Dict[str, Any]:
        with session_scope(self.engine) as session:
            counts = dict(session.execute(sa.select(Job.state, sa.func.count()).group_by(Job.state)).all())
            oldest = session.scalar(sa.select(sa.func.min(Job.created_at)).where(Job.state == QUEUED))
        return {
            "states": {state: int(counts.get(state, 0)) for state in STATES},
            "total": int(sum(counts.values())),
            "oldest_queued": _iso(oldest),
            "settings": {
                "lease_minutes": self.lease.total_seconds() / 60,
                "max_attempts": self.max_attempts,
                "retry_base_seconds": self.retry_base.total_seconds(),
            },
        }

    @staticmethod
    def _record(job: Job) -> Dict[str, Any]:
        return {
            "id": job.id,
            "detection_id": job.detection_id,
            "state": job.state,
            "priority": job.priority,
            "attempts": job.attempts,
            "max_attempts": job.max_attempts,
            "available_at": _iso(job.available_at),
            "locked_by": job.locked_by,
            "locked_until": _iso(job.locked_until),
            "started_at": _iso(job.started_at),
            "finished_at": _iso(job.finished_at),
            "last_error": job.last_error,
            "created_at": _iso(job.created_at),
        }


# -- process-wide instance ---------------------------------------------------
_queue: Optional[JobQueue] = None
_queue_lock = threading.Lock()


def get_queue() -> JobQueue:
    global _queue
    with _queue_lock:
        if _queue is None:
            import os

            def number(name: str, default: float) -> float:
                try:
                    return float(os.getenv(name, ""))
                except ValueError:
                    return default

            _queue = JobQueue(
                lease=timedelta(minutes=number("SAMIGPT_JOB_LEASE_MINUTES", 10)),
                max_attempts=int(number("SAMIGPT_JOB_MAX_ATTEMPTS", DEFAULT_MAX_ATTEMPTS)),
                retry_base=timedelta(seconds=number("SAMIGPT_JOB_RETRY_SECONDS", 30)),
            )
        return _queue


def reset_queue() -> None:
    global _queue
    with _queue_lock:
        _queue = None
