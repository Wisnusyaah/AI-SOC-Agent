"""Draft incident reports: which stored alerts belong together, and the report made from them.

Nothing about a report is kept apart from an audit line and a cost row: each request reads Falcon again (read
only) and asks the model once.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ....core.config_storage import get_section
from ....core.logging import get_logger
from ....detections.store import get_store
from ....llm.registry import get_active_provider
from ....mcp.factory import build_edr_client, load_runtime_config
from ....reports.document import build_document, format_time
from ....reports.incident import AlertItem, load_incident, refresh_from_falcon
from ....reports.narrative import ReportError, build_material, write_narrative
from ...usage import record_model_round
from ..audit_log import record_report
from . import saved_reports

logger = get_logger("sami.web.incident_report")

router = APIRouter(prefix="/api/incident-report", tags=["incident-report"])


class ReportRequest(BaseModel):
    extra_ids: List[str] = Field(default_factory=list, max_length=50)


def _edr_client() -> Any:
    """The Falcon client, or None when Falcon is not configured."""
    return build_edr_client(load_runtime_config(), logger)


def _provider() -> Any:
    provider = get_active_provider()
    model = getattr(provider, "_model", None)
    if callable(model) and not model():
        raise RuntimeError("No model is configured for the AI provider. Set one in Settings.")
    return provider


def _refresh(detection_id: str) -> bool:
    try:
        client = _edr_client()
    except Exception as exc:  # a broken Falcon setup still leaves the stored data to report on
        logger.warning("Could not build the Falcon client: %s: %s", type(exc).__name__, exc)
        return False
    return refresh_from_falcon(get_store(), client, detection_id)


async def _incident(detection_id: str, extra_ids: List[str]) -> Any:
    """Read Falcon again, then group. Returns (incident, refreshed)."""
    try:
        refreshed = await asyncio.to_thread(_refresh, detection_id)
        incident = await asyncio.to_thread(load_incident, get_store().engine, detection_id, extra_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Incident query failed")
        raise HTTPException(status_code=503, detail=f"Detection data unavailable: {exc}") from exc
    if incident is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return incident, refreshed


def _row(record: Dict[str, Any], triaged: bool) -> Dict[str, Any]:
    return {
        "id": record["id"],
        "time": format_time(record.get("created_at")),
        "severity": record.get("severity"),
        "description": record.get("description"),
        "triaged": triaged,
    }


@router.get("/{detection_id:path}")
async def options(detection_id: str):
    incident, refreshed = await _incident(detection_id, [])
    return {
        "success": True,
        "refreshed": refreshed,
        "members": [_row(item.record, item.finding is not None) for item in incident.members],
        "related": [_row(record, record.get("state") == "done") for record in incident.related],
    }


def _cost_recorder(detection_id: str) -> Callable[[Any], None]:
    """One ledger row per model round, as the chat sessions do. A ledger failure never fails the report."""

    def record(result: Any) -> None:
        usage = result.usage or {}
        for round_usage in usage.get("rounds") or ([usage] if usage else [{"usage_reported": False}]):
            record_model_round(
                tokens=round_usage,
                provider=result.provider,
                configured_model=usage.get("configured_model") or result.model,
                session_id="incident-reports",
                session_name="Alert reports",
                session_type="report",
                command=f"Report {detection_id}",
            )

    return record


def _audit(request: Request, detection_id: str, members: List[AlertItem]) -> None:
    user = getattr(request.state, "user", None) or {}
    ip = request.client.host if request.client else ""
    try:
        record_report(str(user.get("username") or ""), ip, detection_id, len(members))
    except OSError as exc:  # the report is written: say so in the log rather than report a failure
        logger.warning("A report of %s was made but could not be written to the audit log: %s", detection_id, exc)


async def _keep(request: Request, detection_id: str, document: Dict[str, Any]) -> Optional[str]:
    """Save the report. The AI has been paid for by now, so a failure here is logged and the report still shown."""
    user = getattr(request.state, "user", None) or {}
    try:
        return await asyncio.to_thread(
            lambda: saved_reports._store().save(document, detection_id, str(user.get("username") or ""))
        )
    except Exception as exc:
        logger.warning("A report of %s was made but could not be saved: %s: %s", detection_id, type(exc).__name__, exc)
        return None


@router.post("/{detection_id:path}")
async def make_report(detection_id: str, body: ReportRequest, request: Request):
    incident, refreshed = await _incident(detection_id, body.extra_ids)
    try:
        provider = _provider()
        timeout = float(get_section("general", {}).get("request_timeout_seconds") or 120)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"AI is not available: {exc}") from exc
    try:
        narrative = await write_narrative(
            provider,
            build_material(incident),
            mask_emails=os.getenv("SAMIGPT_TRIAGE_MASK_EMAILS") != "0",
            timeout_seconds=timeout,
            on_result=_cost_recorder(detection_id),
        )
    except ReportError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Report narrative failed")
        raise HTTPException(status_code=502, detail=f"The AI could not write the report: {exc}") from exc
    document = build_document(incident, narrative, refreshed=refreshed)
    _audit(request, detection_id, incident.members)
    report_id = await _keep(request, detection_id, document)
    return {"success": True, "document": document, "id": report_id, "saved": report_id is not None}
