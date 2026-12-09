"""The triage pipeline: read the job queue and findings, and start or stop the poller and the worker."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Literal, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ....core.logging import get_logger
from ....detections.store import get_store
from ....triage.findings import FindingReader
from ....triage.queue import STATES as JOB_STATES, get_queue
from ....triage.verdict import VERDICTS
from ....triage.worker_control import WorkerControlStore
from ....triage.worker_status import WorkerStatusStore

logger = get_logger("sami.web.triage")

router = APIRouter(prefix="/api/triage", tags=["triage"])


class TriageWorkerSettings(BaseModel):
    poll_interval_seconds: Literal[30, 60, 120, 300, 900]
    hours_back: Literal[1, 6, 24, 48, 72, 168, 720, 2160]
    include_closed: bool
    max_alerts: Literal[5, 10, 25, 50, 100, 200]
    concurrency: Literal[1, 2, 3, 4]
    ngsiem_max_window_hours: Literal[1, 6, 12, 24, 48, 72, 168]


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


async def _service_status():
    def read():
        engine = get_queue().engine
        status = WorkerStatusStore(engine).status()
        status["controls"] = WorkerControlStore(engine).get()
        return status

    return await _call(read)


@router.get("/service")
async def service_status():
    """Persisted heartbeat and status from the separately deployed triage worker."""
    return await _service_status()


@router.put("/service/settings")
async def update_service_settings(settings: TriageWorkerSettings):
    controls = await _call(
        lambda: WorkerControlStore(get_queue().engine).update_settings(settings.model_dump())
    )
    return {"success": True, "controls": controls}


@router.post("/service/poller/start")
async def start_poller():
    controls = await _call(lambda: WorkerControlStore(get_queue().engine).set_enabled("poller", True))
    return {"success": True, "controls": controls}


@router.post("/service/poller/stop")
async def stop_poller():
    controls = await _call(lambda: WorkerControlStore(get_queue().engine).set_enabled("poller", False))
    return {"success": True, "controls": controls}


@router.post("/service/worker/start")
async def start_worker():
    controls = await _call(lambda: WorkerControlStore(get_queue().engine).set_enabled("worker", True))
    return {"success": True, "controls": controls}


@router.post("/service/worker/stop")
async def stop_worker():
    controls = await _call(lambda: WorkerControlStore(get_queue().engine).set_enabled("worker", False))
    return {"success": True, "controls": controls}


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
