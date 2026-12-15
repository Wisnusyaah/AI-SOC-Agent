"""Draft incident reports that were made: list them, open one, save the analyst's corrections, delete one."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ....core.logging import get_logger
from ....reports.store import ReportStore
from ....triage.queue import get_queue

logger = get_logger("sami.web.saved_reports")

router = APIRouter(prefix="/api/saved-reports", tags=["saved-reports"])

NOT_FOUND = "Report not found"


class Correction(BaseModel):
    document: Dict[str, Any]


def _store() -> ReportStore:
    return ReportStore(get_queue().engine)


async def _call(fn: Callable[[ReportStore], Any]) -> Any:
    try:
        return await asyncio.to_thread(lambda: fn(_store()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Saved report query failed")
        raise HTTPException(status_code=503, detail=f"Saved reports are unavailable: {exc}") from exc


@router.get("")
async def list_reports():
    return {"success": True, "reports": await _call(lambda store: store.list())}


@router.get("/{report_id}")
async def open_report(report_id: str):
    report = await _call(lambda store: store.get(report_id))
    if report is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return {"success": True, "report": report}


@router.put("/{report_id}")
async def save_correction(report_id: str, body: Correction):
    if not await _call(lambda store: store.update(report_id, body.document)):
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    report = await _call(lambda store: store.get(report_id))
    return {"success": True, "updated_at": report["updated_at"] if report else None}


@router.delete("/{report_id}")
async def delete_report(report_id: str):
    if not await _call(lambda store: store.delete(report_id)):
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return {"success": True}
