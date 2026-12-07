"""Read-only view of the detection store (what was ingested, what is waiting, what repeated)."""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, HTTPException, Query

from ....core.logging import get_logger
from ....db.engine import current_url, safe_url
from ....detections.store import STATES, get_store

logger = get_logger("sami.web.detection_store")

router = APIRouter(prefix="/api/detection-store", tags=["detection-store"])


@router.get("/summary")
async def summary():
    try:
        store = await asyncio.to_thread(get_store)
        data = await asyncio.to_thread(store.summary)
    except Exception as exc:
        logger.exception("Detection store summary failed")
        raise HTTPException(status_code=503, detail=f"Detection store unavailable: {exc}") from exc
    data["database"] = safe_url(current_url() or "")
    data["success"] = True
    return data


@router.get("/daily")
async def daily(days: int = Query(default=7, ge=1, le=30)):
    """Alerts per day for the Home page's chart."""
    try:
        store = await asyncio.to_thread(get_store)
        rows = await asyncio.to_thread(store.daily_counts, days)
    except Exception as exc:
        logger.exception("Detection store daily counts failed")
        raise HTTPException(status_code=503, detail=f"Detection store unavailable: {exc}") from exc
    return {"success": True, "days": rows}


@router.get("")
async def list_detections(
    state: Optional[str] = Query(default=None, description="new, queued, done, failed, or duplicate"),
    endpoint_id: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    if state and state not in STATES:
        raise HTTPException(status_code=400, detail=f"state must be one of: {', '.join(STATES)}")
    try:
        store = await asyncio.to_thread(get_store)
        rows = await asyncio.to_thread(
            store.list, state=state, endpoint_id=endpoint_id, limit=limit, offset=offset
        )
    except Exception as exc:
        logger.exception("Detection store list failed")
        raise HTTPException(status_code=503, detail=f"Detection store unavailable: {exc}") from exc
    return {"success": True, "count": len(rows), "detections": rows}


@router.get("/{detection_id:path}")
async def get_detection(detection_id: str):
    try:
        store = await asyncio.to_thread(get_store)
        row = await asyncio.to_thread(store.get, detection_id)
    except Exception as exc:
        logger.exception("Detection store lookup failed")
        raise HTTPException(status_code=503, detail=f"Detection store unavailable: {exc}") from exc
    if row is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return {"success": True, "detection": row}
