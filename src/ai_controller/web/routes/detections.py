"""The Detection page: every stored alert with what Falcon, the pipeline and the agent say about it. Read-only."""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query

from ....core.logging import get_logger
from ....triage.detection_view import FILTERS, DetectionView
from ....triage.queue import get_queue

logger = get_logger("sami.web.detections")

router = APIRouter(prefix="/api/detections", tags=["detections"])


def _view() -> DetectionView:
    return DetectionView(get_queue().engine)


async def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Detection query failed")
        raise HTTPException(status_code=503, detail=f"Detection data unavailable: {exc}") from exc


@router.get("")
async def list_detections(
    filter: str = Query(default="all", description=", ".join(FILTERS)),
    q: str = Query(default="", max_length=200, description="Text to look for in the alert"),
    severity: str = Query(default="", max_length=32, description="Optional severity filter"),
    falcon_status: str = Query(default="", max_length=16, description="Optional Falcon status filter: open or closed"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    data = await _call(
        lambda: _view().list(
            filter=filter,
            q=q,
            limit=limit,
            offset=offset,
            severity=severity,
            falcon_status=falcon_status,
        )
    )
    return {"success": True, **data}


@router.get("/{detection_id:path}")
async def get_detection(detection_id: str):
    row = await _call(lambda: _view().get(detection_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return {"success": True, "detection": row}
