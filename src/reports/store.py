"""Draft incident reports, kept as they are shown on the page so a refresh or a new tab finds them again."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import IncidentReport

MAX_DOCUMENT_BYTES = 2_000_000


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _block_ok(block: Any) -> bool:
    if not isinstance(block, dict):
        return False
    kind = block.get("type")
    if kind == "text":
        return isinstance(block.get("text"), str)
    if kind == "list":
        return _strings(block.get("items"))
    if kind == "table":
        rows = block.get("rows")
        return (_strings(block.get("head")) and isinstance(rows, list) and all(_strings(row) for row in rows)
                and ("widths" not in block or _strings(block["widths"])))
    return False


def validate_document(document: Any) -> Dict[str, Any]:
    """The document unchanged, or ValueError saying what is wrong with it."""
    if not isinstance(document, dict) or not isinstance(document.get("title"), str):
        raise ValueError("A report must be an object with a title.")
    if document.get("notice") is not None and not isinstance(document["notice"], str):
        raise ValueError('"notice" must be text.')
    sections = document.get("sections")
    if not isinstance(sections, list):
        raise ValueError('"sections" must be a list.')
    for section in sections:
        if not (isinstance(section, dict) and isinstance(section.get("number"), str)
                and isinstance(section.get("title"), str) and isinstance(section.get("blocks"), list)
                and all(_block_ok(block) for block in section["blocks"])):
            raise ValueError("A section or block of the report has a shape that is not known.")
    if len(json.dumps(document, ensure_ascii=False).encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise ValueError("The report is too large.")
    return document


class ReportStore:
    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = ensure_schema(engine or get_engine())

    def save(self, document: Dict[str, Any], detection_id: str, created_by: str) -> str:
        validate_document(document)
        meta = document.get("meta") or {}
        now = _now()
        report_id = str(uuid4())
        with session_scope(self.engine) as session:
            session.add(IncidentReport(
                id=report_id,
                title=document["title"],
                detection_id=detection_id,
                host=meta.get("host"),
                severity=meta.get("severity"),
                priority=meta.get("priority"),
                alert_count=int(meta.get("alerts") or 1),
                document=document,
                created_by=(created_by or "")[:128] or None,
                created_at=now,
                updated_at=now,
            ))
        return report_id

    def get(self, report_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.engine) as session:
            row = session.get(IncidentReport, report_id)
            if row is None:
                return None
            return {
                "id": row.id,
                "detection_id": row.detection_id,
                "created_by": row.created_by,
                "created_at": _iso(row.created_at),
                "updated_at": _iso(row.updated_at),
                "document": row.document,
            }

    def update(self, report_id: str, document: Dict[str, Any]) -> bool:
        """Replace the text of a report with the analyst's corrected version. False when there is no such report."""
        validate_document(document)
        with session_scope(self.engine) as session:
            row = session.get(IncidentReport, report_id)
            if row is None:
                return False
            row.document = document
            row.title = document["title"]
            row.updated_at = _now()
        return True

    def list(self, limit: int = 200) -> List[Dict[str, Any]]:
        query = (
            sa.select(IncidentReport)
            .order_by(IncidentReport.created_at.desc(), IncidentReport.id)
            .limit(max(1, min(int(limit), 500)))
        )
        with session_scope(self.engine) as session:
            return [
                {
                    "id": row.id,
                    "title": row.title,
                    "detection_id": row.detection_id,
                    "host": row.host,
                    "severity": row.severity,
                    "priority": row.priority,
                    "alert_count": row.alert_count,
                    "created_at": _iso(row.created_at),
                    "updated_at": _iso(row.updated_at),
                }
                for row in session.scalars(query)
            ]

    def delete(self, report_id: str) -> bool:
        with session_scope(self.engine) as session:
            row = session.get(IncidentReport, report_id)
            if row is None:
                return False
            session.delete(row)
        return True
