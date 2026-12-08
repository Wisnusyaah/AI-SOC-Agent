"""Database-backed status for triage workers running outside the API process."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import WorkerHeartbeat

HEARTBEAT_TTL = timedelta(seconds=30)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def _offline_status() -> Dict[str, Any]:
    return {
        "success": True,
        "mode": "external",
        "last_seen_at": None,
        "poller": {
            "state": "stopped",
            "error": None,
            "last_poll": None,
            "last_poll_at": None,
        },
        "worker": {
            "state": "stopped",
            "error": None,
            "running": [],
            "processed": 0,
            "failed": 0,
        },
    }


class WorkerStatusStore:
    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = ensure_schema(engine or get_engine())

    def heartbeat(
        self,
        worker_id: str,
        started_at: datetime,
        snapshot: Dict[str, Any],
    ) -> None:
        now = _utcnow()
        with session_scope(self.engine) as session:
            row = session.get(WorkerHeartbeat, worker_id)
            if row is None:
                row = WorkerHeartbeat(
                    worker_id=worker_id,
                    state="running",
                    started_at=started_at,
                    last_seen_at=now,
                    snapshot=dict(snapshot),
                )
                session.add(row)
            else:
                row.state = "running"
                row.last_seen_at = now
                row.stopped_at = None
                row.snapshot = dict(snapshot)

    def stop(self, worker_id: str, snapshot: Dict[str, Any]) -> None:
        now = _utcnow()
        with session_scope(self.engine) as session:
            row = session.get(WorkerHeartbeat, worker_id)
            if row is None:
                return
            row.state = "stopped"
            row.last_seen_at = now
            row.stopped_at = now
            row.snapshot = dict(snapshot)

    def status(self, ttl: timedelta = HEARTBEAT_TTL) -> Dict[str, Any]:
        with session_scope(self.engine) as session:
            rows = session.scalars(
                sa.select(WorkerHeartbeat)
                .order_by(WorkerHeartbeat.last_seen_at.desc())
                .limit(20)
            ).all()

        if not rows:
            return _offline_status()

        now = _utcnow()
        active = [
            row for row in rows
            if row.state == "running" and row.last_seen_at >= now - ttl
        ]
        if active:
            selected = active[0]
            snapshot = selected.snapshot or {}
            poller = dict(snapshot.get("poller") or {})
            worker = dict(snapshot.get("worker") or {})
            worker["state"] = "running"
            return {
                "success": True,
                "mode": "external",
                "last_seen_at": _iso(selected.last_seen_at),
                "poller": poller,
                "worker": worker,
            }

        latest = rows[0]
        snapshot = latest.snapshot or {}
        result = _offline_status()
        result["last_seen_at"] = _iso(latest.last_seen_at)
        if latest.state == "running":
            result["worker"]["error"] = "Worker heartbeat expired; the process may have stopped unexpectedly."
        else:
            result["poller"] = dict(snapshot.get("poller") or result["poller"])
            result["worker"] = dict(snapshot.get("worker") or result["worker"])
            result["worker"]["state"] = "stopped"
        result["poller"]["state"] = "stopped"
        return result
