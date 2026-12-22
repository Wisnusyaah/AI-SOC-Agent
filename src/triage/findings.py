"""Read side of the findings: what the agent concluded, and the advice that came with it."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import Detection, Finding, Recommendation
from .agreement import agreement, analyst_label
from .verdict import VERDICTS


def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def blind_agreement(session) -> Dict[str, int]:
    """How often the agent's blind verdict matches what the analyst decided, one vote per alert.

    Only blind findings count: a model that saw the analyst's decision proves nothing by repeating it. Each alert
    counts once, by its latest blind finding, so "Triage again" cannot stack up the figure. ``not_compared`` is the
    blind alerts with nothing to compare (inconclusive, or no clear analyst outcome).
    """
    blind_rows = session.execute(
        sa.select(Finding.detection_id, Finding.verdict, Detection.payload)
        .join(Detection, Detection.id == Finding.detection_id)
        .where(Finding.blind.is_(True))
        .order_by(Finding.created_at, Finding.id)
    ).all()
    latest = {detection_id: (verdict, payload) for detection_id, verdict, payload in blind_rows}
    compared = agreed = 0
    for verdict, payload in latest.values():
        outcome = agreement(verdict, analyst_label((payload or {}).get("status"), (payload or {}).get("resolution")))
        if outcome is not None:
            compared += 1
            agreed += outcome == "agree"
    return {"compared": compared, "agree": agreed, "not_compared": len(latest) - compared}


def percent_of(answered: Optional[int], total: Optional[int]) -> Optional[int]:
    """Share of the skill's checks that have a quote in the data, or None for a finding without checks."""
    return round(100 * (answered or 0) / total) if total else None


class FindingReader:
    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = ensure_schema(engine or get_engine())

    def list(
        self,
        verdict: Optional[str] = None,
        detection_id: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        query = (
            sa.select(Finding, Detection)
            .join(Detection, Detection.id == Finding.detection_id)
            .order_by(Finding.created_at.desc(), Finding.id)
        )
        if verdict:
            query = query.where(Finding.verdict == verdict)
        if detection_id:
            query = query.where(Finding.detection_id == detection_id)
        if endpoint_id:
            query = query.where(Detection.endpoint_id == endpoint_id)
        query = query.limit(max(1, min(int(limit), 500))).offset(max(0, int(offset)))
        with session_scope(self.engine) as session:
            return [self._row(finding, detection, brief=True) for finding, detection in session.execute(query).all()]

    def get(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.engine) as session:
            row = session.execute(
                sa.select(Finding, Detection)
                .join(Detection, Detection.id == Finding.detection_id)
                .where(Finding.id == finding_id)
            ).first()
            if row is None:
                return None
            finding, detection = row
            data = self._row(finding, detection, brief=False)
            recs = session.scalars(
                sa.select(Recommendation).where(Recommendation.finding_id == finding_id).order_by(Recommendation.created_at)
            ).all()
            data["recommendations"] = [self._rec(r) for r in recs]
            return data

    def summary(self) -> Dict[str, Any]:
        with session_scope(self.engine) as session:
            counts = dict(session.execute(sa.select(Finding.verdict, sa.func.count()).group_by(Finding.verdict)).all())
            open_recs = session.scalar(
                sa.select(sa.func.count()).select_from(Recommendation).where(Recommendation.status == "proposed")
            )
            agreement_figure = blind_agreement(session)
        return {
            "verdicts": {verdict: int(counts.get(verdict, 0)) for verdict in VERDICTS},
            "total": int(sum(counts.values())),
            "open_recommendations": int(open_recs or 0),
            # Only blind findings: a model that saw the analyst's answer proves nothing by repeating it.
            "agreement": agreement_figure,
        }

    @staticmethod
    def _row(finding: Finding, detection: Detection, brief: bool) -> Dict[str, Any]:
        analyst = {
            "status": (detection.payload or {}).get("status"),
            "resolution": (detection.payload or {}).get("resolution"),
        }
        analyst["label"] = analyst_label(analyst["status"], analyst["resolution"])
        data = {
            "id": finding.id,
            "job_id": finding.job_id,
            "detection_id": finding.detection_id,
            "endpoint_id": detection.endpoint_id,
            "severity": detection.severity,
            "falcon_status": (detection.payload or {}).get("status"),
            "detection": detection.description,
            "verdict": finding.verdict,
            "confidence": finding.confidence,
            "summary": finding.summary,
            "percent": percent_of(finding.checks_answered, finding.checks_total),
            "checks_answered": finding.checks_answered,
            "checks_total": finding.checks_total,
            "model_verdict": finding.model_verdict,
            "verdict_note": finding.verdict_note,
            "blind": bool(finding.blind),
            "analyst": analyst,
            "agreement": agreement(finding.verdict, analyst["label"]) if finding.blind else None,
            "created_at": _iso(finding.created_at),
        }
        if not brief:
            data.update(
                evidence=finding.evidence,
                tool_trace=finding.tool_trace,
                provider=finding.provider,
                model=finding.model,
                usage=finding.usage,
                answer=finding.answer,
                duration_seconds=finding.duration_seconds,
                redaction=finding.redaction or {},
                assessment=finding.assessment,
                checks=finding.checks,
                extra_findings=finding.extra_findings,
                skill=finding.skill,
                skill_hash=finding.skill_hash,
                intel=finding.intel,
                cti=finding.cti,
                ngsiem=finding.ngsiem,
                decoded=finding.decoded,
                fleet=finding.fleet,
            )
        return data

    @staticmethod
    def _rec(rec: Recommendation) -> Dict[str, Any]:
        return {
            "id": rec.id,
            "kind": rec.kind,
            "detail": rec.detail,
            "status": rec.status,
            "decided_by": rec.decided_by,
            "decided_at": _iso(rec.decided_at),
            "created_at": _iso(rec.created_at),
        }
