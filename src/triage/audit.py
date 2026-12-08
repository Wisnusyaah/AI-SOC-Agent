"""Persist AI tool permission decisions in the relational audit store."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import ToolPermissionAudit


def record_tool_permission_decision(
    detection_id: Optional[str],
    tool_name: str,
    decision: str,
    reason: str,
) -> None:
    if decision not in {"allow", "deny"}:
        raise ValueError("decision must be 'allow' or 'deny'")
    engine = ensure_schema(get_engine())
    with session_scope(engine) as session:
        session.add(
            ToolPermissionAudit(
                id=str(uuid.uuid4()),
                detection_id=detection_id,
                tool_name=str(tool_name)[:128],
                decision=decision,
                reason=reason[:256],
                created_at=datetime.now(timezone.utc).replace(tzinfo=None),
            )
        )
