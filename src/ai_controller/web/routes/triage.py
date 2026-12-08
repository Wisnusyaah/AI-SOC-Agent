"""The triage pipeline: read the job queue and findings, and start or stop the poller and the worker."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional

from fastapi import APIRouter, Body, HTTPException, Query
from pydantic import BaseModel

from ....core.logging import get_logger
from ....detections.store import get_store
from ....triage.findings import FindingReader
from ....triage.queue import STATES as JOB_STATES, get_queue
from ....triage.service import ServiceError, get_service
from ....triage.verdict import VERDICTS

logger = get_logger("sami.web.triage")

router = APIRouter(prefix="/api/triage", tags=["triage"])


async def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Triage query failed")
        raise HTTPException(status_code=503, detail=f"Triage data unavailable: {exc}") from exc


def _reader() -> FindingReader:
    return FindingReader(get_queue().engine)


@router.get("/summary")
async def summary():
    queue_summary = await _call(lambda: get_queue().summary())
    finding_summary = await _call(lambda: _reader().summary())
    return {"success": True, "jobs": queue_summary, "findings": finding_summary}


@router.get("/jobs")
async def list_jobs(
    state: Optional[str] = Query(default=None, description=", ".join(JOB_STATES)),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    if state and state not in JOB_STATES:
        raise HTTPException(status_code=400, detail=f"state must be one of: {', '.join(JOB_STATES)}")
    rows = await _call(lambda: get_queue().list(state=state, limit=limit, offset=offset))
    return {"success": True, "count": len(rows), "jobs": rows}


@router.get("/jobs/{job_id}")
async def get_job(job_id: str):
    row = await _call(lambda: get_queue().get(job_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return {"success": True, "job": row}


@router.get("/findings")
async def list_findings(
    verdict: Optional[str] = Query(default=None, description=", ".join(VERDICTS)),
    detection_id: Optional[str] = None,
    endpoint_id: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    if verdict and verdict not in VERDICTS:
        raise HTTPException(status_code=400, detail=f"verdict must be one of: {', '.join(VERDICTS)}")
    rows = await _call(
        lambda: _reader().list(
            verdict=verdict, detection_id=detection_id, endpoint_id=endpoint_id, limit=limit, offset=offset
        )
    )
    return {"success": True, "count": len(rows), "findings": rows}


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str):
    row = await _call(lambda: _reader().get(finding_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"success": True, "finding": row}


# -- start / stop the poller and the worker -----------------------------------
class PollerStart(BaseModel):
    interval_seconds: Optional[float] = None
    hours_back: Optional[int] = None
    include_closed: bool = False  # also pull alerts an analyst already closed or is working on
    max_alerts: Optional[int] = None  # most alerts one poll takes (newest first); default 200


class WorkerStart(BaseModel):
    concurrency: Optional[int] = None


async def _service_status():
    service = get_service()
    ready = await asyncio.to_thread(service.readiness)
    return {"success": True, **service.status(), "ready": ready}


async def _control(action):
    try:
        await action()
    except ServiceError as exc:
        raise HTTPException(status_code=409 if exc.conflict else 400, detail=str(exc)) from exc
    return await _service_status()


@router.get("/service")
async def service_status():
    """State of the poller and the worker started from this console, and whether each could start now."""
    return await _service_status()


@router.post("/service/poller/start")
async def start_poller(body: PollerStart = Body(default_factory=PollerStart)):
    return await _control(lambda: get_service().start_poller(body.interval_seconds, body.hours_back, body.include_closed, body.max_alerts))


@router.post("/service/poller/stop")
async def stop_poller():
    return await _control(lambda: get_service().stop_poller())


@router.post("/service/worker/start")
async def start_worker(body: WorkerStart = Body(default_factory=WorkerStart)):
    return await _control(lambda: get_service().start_worker(body.concurrency))


@router.post("/service/worker/stop")
async def stop_worker():
    return await _control(lambda: get_service().stop_worker())


_NOT_NOW = {
    "queued": "That alert is already waiting for the worker or being triaged.",
    "duplicate": "That alert repeats another one and is never triaged on its own. Triage the original.",
    "new": "That alert has not been triaged yet.",
}


@router.post("/detections/{detection_id}/retriage")
async def retriage(detection_id: str):
    """Queue a finished alert for triage again. The new finding is added next to the old one."""
    job_id = await _call(lambda: get_queue().requeue(detection_id))
    if job_id:
        return {"success": True, "job_id": job_id}
    row = await _call(lambda: get_store().get(detection_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    raise HTTPException(status_code=409, detail=_NOT_NOW.get(row["state"], "That alert cannot be triaged again now."))
