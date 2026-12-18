"""Read side for the Detection page: every stored detection with its latest finding.

The join is done in the database, so the filters, the counts and the paging stay correct however many alerts
there are. Nothing here writes, and nothing calls Falcon: the Falcon status shown is the one stored at the
last poll (``last_seen_at`` says when).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import Detection, Finding, Job
from ..detections.store import DUPLICATE, DetectionStore
from .agreement import agreement, analyst_label
from .findings import FindingReader, blind_agreement, percent_of
from .verdict import VERDICTS

FILTERS: Tuple[str, ...] = ("all", "untriaged") + tuple(VERDICTS)
SEVERITY_FILTERS: Tuple[str, ...] = ("", "all", "high_plus", "critical", "high", "medium", "low", "informational")
FALCON_STATUS_FILTERS: Tuple[str, ...] = ("", "all", "open", "closed")
MAX_LIMIT = 500


def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def _like_pattern(text: str) -> str:
    """The text as a literal LIKE pattern: %, _ and the escape character match only themselves."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped.lower()}%"


class DetectionView:
    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = ensure_schema(engine or get_engine())

    # -- list ---------------------------------------------------------------
    @staticmethod
    def _latest():
        """One row per detection that has findings: its newest finding. Window functions work on SQLite and PostgreSQL."""
        ranked = sa.select(
            Finding.id.label("finding_id"),
            Finding.detection_id.label("detection_id"),
            Finding.verdict.label("verdict"),
            Finding.confidence.label("confidence"),
            Finding.blind.label("blind"),
            Finding.checks_answered.label("checks_answered"),
            Finding.checks_total.label("checks_total"),
            sa.func.row_number()
            .over(partition_by=Finding.detection_id, order_by=(Finding.created_at.desc(), Finding.id.desc()))
            .label("rn"),
        ).subquery("ranked")
        return sa.select(ranked).where(ranked.c.rn == 1).subquery("latest")

    def list(
        self,
        filter: str = "all",
        q: str = "",
        limit: int = 50,
        offset: int = 0,
        severity: str = "",
        falcon_status: str = "",
    ) -> Dict[str, Any]:
        if filter not in FILTERS:
            raise ValueError(f"filter must be one of: {', '.join(FILTERS)}")
        sev = (severity or "").strip().lower()
        if sev not in SEVERITY_FILTERS:
            raise ValueError(f"severity must be one of: {', '.join(s for s in SEVERITY_FILTERS if s)}")
        f_status = (falcon_status or "").strip().lower()
        if f_status not in FALCON_STATUS_FILTERS:
            raise ValueError(f"falcon_status must be one of: {', '.join(s for s in FALCON_STATUS_FILTERS if s)}")
        limit = max(1, min(int(limit), MAX_LIMIT))
        offset = max(0, int(offset))
        latest = self._latest()
        joined = sa.outerjoin(Detection, latest, latest.c.detection_id == Detection.id)
        visible = Detection.state != DUPLICATE  # repeats are folded into their original

        where = [visible]
        if filter == "untriaged":
            where.append(latest.c.finding_id.is_(None))
        elif filter != "all":
            where.append(latest.c.verdict == filter)
        if sev == "high_plus":
            where.append(sa.func.lower(Detection.severity).in_(("critical", "high")))
        elif sev and sev != "all":
            where.append(sa.func.lower(Detection.severity) == sev)
        if f_status in ("open", "closed"):
            status_expr = sa.func.lower(Detection.payload["status"].as_string())
            if f_status == "closed":
                where.append(status_expr == "closed")
            else:
                where.append(sa.or_(status_expr.is_(None), status_expr != "closed"))
        text = (q or "").strip()
        if text:
            pattern = _like_pattern(text)
            where.append(
                sa.or_(
                    sa.func.lower(Detection.description).like(pattern, escape="\\"),
                    sa.func.lower(Detection.endpoint_id).like(pattern, escape="\\"),
                    sa.func.lower(Detection.id).like(pattern, escape="\\"),
                    # The stored alert text: hostname, command line and user are in it.
                    sa.func.lower(sa.cast(Detection.payload, sa.Text)).like(pattern, escape="\\"),
                )
            )

        rows_query = (
            sa.select(
                Detection,
                latest.c.finding_id,
                latest.c.verdict,
                latest.c.confidence,
                latest.c.blind,
                latest.c.checks_answered,
                latest.c.checks_total,
            )
            .select_from(joined)
            .where(*where)
            .order_by(Detection.created_at.desc(), Detection.id)
            .limit(limit)
            .offset(offset)
        )
        total_query = sa.select(sa.func.count()).select_from(joined).where(*where)
        counts_query = (
            sa.select(latest.c.verdict, sa.func.count()).select_from(joined).where(visible).group_by(latest.c.verdict)
        )

        with session_scope(self.engine) as session:
            rows = session.execute(rows_query).all()
            total = int(session.scalar(total_query) or 0)
            by_verdict = dict(session.execute(counts_query).all())
            agreement_figure = blind_agreement(session)

        untriaged = int(by_verdict.get(None, 0))
        counts: Dict[str, int] = {"all": int(sum(by_verdict.values())), "untriaged": untriaged}
        counts.update({verdict: int(by_verdict.get(verdict, 0)) for verdict in VERDICTS})
        return {
            "detections": [self._row(*row) for row in rows],
            "total": total,
            "counts": counts,
            "agreement": agreement_figure,
        }

    @staticmethod
    def _row(detection: Detection, finding_id, verdict, confidence, blind, answered, checks) -> Dict[str, Any]:
        payload = detection.payload or {}
        status, resolution = payload.get("status"), payload.get("resolution")
        finding = None
        if finding_id is not None:
            finding = {
                "id": finding_id,
                "verdict": verdict,
                "confidence": confidence,
                "percent": percent_of(answered, checks),
                "checks_answered": answered,
                "checks_total": checks,
                "blind": bool(blind),
                # Only a blind verdict says anything about the model's own judgement.
                "agreement": agreement(verdict, analyst_label(status, resolution)) if blind else None,
            }
        return {
            "id": detection.id,
            "created_at": _iso(detection.created_at),
            "severity": detection.severity,
            "description": detection.description,
            "hostname": payload.get("hostname"),
            "endpoint_id": detection.endpoint_id,
            "duplicate_count": detection.duplicate_count,
            "falcon": {"status": status, "resolution": resolution},
            "state": detection.state,
            "finding": finding,
        }

    # -- one detection ------------------------------------------------------
    def get(self, detection_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.engine) as session:
            detection = session.get(Detection, detection_id)
            if detection is None:
                return None
            data = DetectionStore._record(detection)
            payload = detection.payload or {}
            data["falcon"] = {
                "status": payload.get("status"),
                "resolution": payload.get("resolution"),
                "label": analyst_label(payload.get("status"), payload.get("resolution")),
                "last_seen_at": _iso(detection.last_seen_at),
            }
            job = session.scalars(
                sa.select(Job).where(Job.detection_id == detection_id).order_by(Job.created_at.desc(), Job.id.desc())
            ).first()
            data["triage"] = {
                "state": detection.state,
                "attempts": detection.attempts,
                "last_error": detection.last_error,
                "job": None
                if job is None
                else {
                    "id": job.id,
                    "state": job.state,
                    "attempts": job.attempts,
                    "max_attempts": job.max_attempts,
                    "started_at": _iso(job.started_at),
                    "finished_at": _iso(job.finished_at),
                    "last_error": job.last_error,
                },
            }
            findings = session.scalars(
                sa.select(Finding)
                .where(Finding.detection_id == detection_id)
                .order_by(Finding.created_at.desc(), Finding.id.desc())
            ).all()
            history: List[Dict[str, Any]] = [FindingReader._row(f, detection, brief=True) for f in findings[1:]]
            latest_id = findings[0].id if findings else None
            data["history"] = history
            data["repeats"] = {"count": detection.duplicate_count, "last_duplicate_at": _iso(detection.last_duplicate_at)}
            data["duplicate_of"] = detection.duplicate_of
        # The full finding (with its recommendations) comes from the reader that already knows that shape.
        data["finding"] = FindingReader(self.engine).get(latest_id) if latest_id else None
        return data
