"""Periodic recovery for detections and jobs that outlive one poll or worker attempt."""

from __future__ import annotations

import asyncio
from typing import Tuple

from ..core.logging import get_logger
from .queue import JobQueue

logger = get_logger("sami.triage.reconciliation")


class ReconciliationScheduler:
    def __init__(self, queue: JobQueue) -> None:
        self.queue = queue

    def run_once(self) -> Tuple[int, int]:
        """Recover stale jobs and enqueue stored detections missed by a prior poll cycle."""
        expired = self.queue.expire_stale()
        queued = self.queue.enqueue_new()
        if expired or queued:
            logger.info("Reconciliation recovered %s expired job(s) and queued %s detection(s)", expired, queued)
        return expired, queued

    async def run(self, interval_seconds: float, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.to_thread(self.run_once)
            except Exception:
                logger.exception("Reconciliation failed; it will retry on the next cycle")
            try:
                await asyncio.wait_for(stop.wait(), timeout=max(1.0, interval_seconds))
            except asyncio.TimeoutError:
                pass
