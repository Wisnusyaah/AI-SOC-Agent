"""Which stored alerts make up one incident, and the telemetry events that belong to it."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..core.logging import get_logger
from ..db.engine import session_scope
from ..db.models import Detection, Finding
from ..detections.store import DUPLICATE, DetectionStore
from ..triage.findings import FindingReader

logger = get_logger("sami.reports.incident")

RELATED_WINDOW = timedelta(hours=24)


@dataclass
class AlertItem:
    record: Dict[str, Any]  # DetectionStore._record shape
    finding: Optional[Dict[str, Any]] = None  # latest, FindingReader.get shape; a repeat uses its original's


@dataclass
class Incident:
    members: List[AlertItem] = field(default_factory=list)  # oldest first
    related: List[Dict[str, Any]] = field(default_factory=list)  # records, oldest first


@dataclass
class Event:
    id: str  # "E1", "E2", ... in time order
    at: datetime  # aware UTC
    alert_id: str
    fields: Dict[str, Any]  # the stored NGSIEM event


def _tree(row: Detection) -> Optional[str]:
    return (row.payload or {}).get("aggregate_id") or None


def _repeats_one_of(row: Detection, ids: set) -> bool:
    return row.state == DUPLICATE and row.duplicate_of in ids


def _latest_finding_id(session, detection_id: str) -> Optional[str]:
    return session.scalars(
        sa.select(Finding.id)
        .where(Finding.detection_id == detection_id)
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(1)
    ).first()


def load_incident(engine: Engine, detection_id: str, extra_ids: Sequence[str] = ()) -> Optional[Incident]:
    """The incident ``detection_id`` belongs to, or None when that alert is not stored.

    Members share Falcon's process tree ID on one host. Related alerts are the other ones on that host close in
    time: they join only when named in ``extra_ids``. Naming anything else raises ValueError.
    """
    with session_scope(engine) as session:
        start = session.get(Detection, detection_id)
        if start is None:
            return None
        rows = session.scalars(
            sa.select(Detection)
            .where(Detection.endpoint_id == start.endpoint_id)
            .order_by(Detection.created_at, Detection.id)
        ).all()

        tree = _tree(start)
        member_ids = {row.id for row in rows if row.id == detection_id or (tree and _tree(row) == tree)}
        times = [row.created_at for row in rows if row.id in member_ids]
        near = [
            row for row in rows
            if row.id not in member_ids and any(abs(row.created_at - at) <= RELATED_WINDOW for at in times)
        ]
        shown = member_ids | {row.id for row in near}
        related = [row for row in near if not _repeats_one_of(row, shown)]

        extras = set(extra_ids)
        # One that is a member by now is fine: a later read from Falcon can move it into the tree.
        unknown = extras - {row.id for row in related} - member_ids
        if unknown:
            raise ValueError(f"Not a related alert of {detection_id}: {', '.join(sorted(unknown))}")
        member_ids |= extras

        items: List[tuple] = []
        for row in rows:
            # A repeat of a member is in its count, not a line of its own.
            if row.id not in member_ids or _repeats_one_of(row, member_ids):
                continue
            source = row.duplicate_of if row.state == DUPLICATE else row.id
            items.append((DetectionStore._record(row), _latest_finding_id(session, source)))
        others = [
            DetectionStore._record(row) for row in related
            if row.id not in extras and not _repeats_one_of(row, member_ids)
        ]

    reader = FindingReader(engine)
    members = [AlertItem(record, reader.get(finding_id) if finding_id else None) for record, finding_id in items]
    return Incident(members, others)


def refresh_from_falcon(store: DetectionStore, client: Any, detection_id: str) -> bool:
    """Read every stored alert of this alert's host again, so status, outcome and tree ID are current.

    False when that was not possible; nothing is changed then. Blocking (HTTP and database).
    """
    if client is None:
        return False
    try:
        with session_scope(store.engine) as session:
            start = session.get(Detection, detection_id)
            if start is None:
                return False
            ids = list(session.scalars(sa.select(Detection.id).where(Detection.endpoint_id == start.endpoint_id)))
        fresh = client.get_detections_by_ids(ids)
        store.refresh(
            {
                "id": alert.id,
                "status": (alert.raw or {}).get("status"),
                "resolution": (alert.raw or {}).get("resolution"),
                "aggregate_id": (alert.raw or {}).get("aggregate_id"),
                "disposition": (alert.raw or {}).get("pattern_disposition_description"),
            }
            for alert in fresh
        )
        return True
    except Exception as exc:  # Falcon down or refusing: the report is made from what is stored
        logger.warning("Could not refresh alerts from Falcon: %s: %s", type(exc).__name__, exc)
        return False


def _event_time(event: Dict[str, Any]) -> Optional[datetime]:
    """NGSIEM gives epoch milliseconds, as a number or as text."""
    for key in ("@timestamp", "timestamp"):
        try:
            return datetime.fromtimestamp(int(event[key]) / 1000, tz=timezone.utc)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
    return None


def _alert_time(record: Dict[str, Any]) -> datetime:
    value = datetime.fromisoformat(str(record["created_at"]).replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def telemetry_events(members: List[AlertItem], limit: int = 20) -> List[Event]:
    """The members' stored NGSIEM events, each once, oldest first.

    When there are more than ``limit``, the ones closest to an alert are kept.
    """
    found: Dict[str, tuple] = {}
    for item in members:
        search = (item.finding or {}).get("ngsiem") or {}
        for event in search.get("events") or []:
            at = _event_time(event) if isinstance(event, dict) else None
            if at is None:
                continue
            key = str(event.get("@id") or event.get("id") or sorted(event.items()))
            found.setdefault(key, (at, item.record["id"], event))
    moments = [_alert_time(item.record) for item in members]
    closest = sorted(found.values(), key=lambda entry: min(abs(entry[0] - moment) for moment in moments))
    kept = sorted(closest[: max(0, limit)], key=lambda entry: entry[0])
    return [Event(f"E{n}", at, alert_id, fields) for n, (at, alert_id, fields) in enumerate(kept, 1)]
