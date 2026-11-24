"""
TriageService: start and stop the poller and the worker from inside the web app.

They are independent. With only the poller running, alerts are pulled from Falcon, stored, and queued, and
the jobs wait (state ``queued``) until a worker starts. With only the worker running, it works through the
queue that is already there. Both are asyncio tasks in the app's own process; they stop when the app stops.
Nothing starts by itself: after an app restart both are off until someone starts them.

The command line (``python -m src.triage.worker``) does the same job from a terminal. The two can run at the
same time: only one poller is active across processes (database lock), and workers never share a job.
"""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from ..core.logging import get_logger
from .poller import FETCH_LIMIT
from .poller import Poller
from .queue import get_queue
from .worker import Worker

logger = get_logger("sami.triage.service")

DEFAULT_INTERVAL = 120.0
DEFAULT_HOURS_BACK = 24
DEFAULT_CONCURRENCY = 2
MIN_INTERVAL, MAX_INTERVAL = 10.0, 3600.0
MAX_HOURS_BACK = 24 * 365
MAX_CONCURRENCY = 8
MAX_ALERTS = FETCH_LIMIT  # most alerts one poll reads from Falcon
READINESS_TTL = 10.0  # seconds a readiness answer is reused


class ServiceError(RuntimeError):
    """Why a start or stop was refused. ``conflict`` is True when the state is the problem, not the input."""

    def __init__(self, message: str, conflict: bool = False) -> None:
        super().__init__(message)
        self.conflict = conflict


@dataclass
class Deps:
    server: Any       # the MCP server the worker's tools run on
    edr_client: Any   # the Falcon client the poller reads from


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, ""))
    except ValueError:
        return default


def default_deps() -> Deps:
    """Build the Falcon client and tool server from config.json. Raises ServiceError when not usable."""
    from ..mcp.factory import build_mcp_server

    server = build_mcp_server().server
    edr = server.edr_client
    if edr is None:
        raise ServiceError("Falcon is not configured. Add the API client in Integrations first.")
    return Deps(server=server, edr_client=edr)


def default_runner(server: Any):
    from .worker import build_runner

    try:
        return build_runner(server)
    except Exception as exc:
        raise ServiceError(str(exc)) from exc


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat().replace("+00:00", "Z") if value else None


class _Loop:
    """One running task (poller or worker) and what we know about it."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.task: Optional[asyncio.Task] = None
        self.stop: Optional[asyncio.Event] = None
        self.started_at: Optional[datetime] = None
        self.error: Optional[str] = None
        self.settings: Dict[str, Any] = {}
        self.obj: Any = None  # the Poller or Worker

    @property
    def state(self) -> str:
        if self.task is None or self.task.done():
            return "stopped"
        return "stopping" if self.stop is not None and self.stop.is_set() else "running"


class TriageService:
    def __init__(
        self,
        deps: Callable[[], Deps] = default_deps,
        runner_factory: Callable[[Any], Any] = default_runner,
    ) -> None:
        self._deps = deps
        self._runner_factory = runner_factory
        self._lock = asyncio.Lock()
        self.poller = _Loop("poller")
        self.worker = _Loop("worker")
        self._ready: Optional[tuple] = None  # (monotonic time, result): the page asks every few seconds

    def _guard(self) -> asyncio.Lock:
        return self._lock

    # -- readiness -----------------------------------------------------------
    def readiness(self) -> Dict[str, Dict[str, Any]]:
        """Can each part start right now, and if not, why. Blocking (reads config): run in a thread."""
        if self._ready is not None and time.monotonic() - self._ready[0] < READINESS_TTL:
            return self._ready[1]
        result = self._check_ready()
        self._ready = (time.monotonic(), result)
        return result

    def _check_ready(self) -> Dict[str, Dict[str, Any]]:
        result: Dict[str, Dict[str, Any]] = {}
        try:
            deps = self._deps()
        except ServiceError as exc:
            reason = str(exc)
            return {"poller": {"ok": False, "reason": reason}, "worker": {"ok": False, "reason": reason}}
        except Exception as exc:
            reason = f"Could not read the configuration: {exc}"
            return {"poller": {"ok": False, "reason": reason}, "worker": {"ok": False, "reason": reason}}
        result["poller"] = {"ok": True, "reason": None}
        try:
            self._runner_factory(deps.server)
            result["worker"] = {"ok": True, "reason": None}
        except ServiceError as exc:
            result["worker"] = {"ok": False, "reason": str(exc)}
        return result

    def invalidate_readiness(self) -> None:
        """Forget the cached readiness answer (the configuration just changed)."""
        self._ready = None

    # -- start / stop ----------------------------------------------------------
    async def start_poller(
        self,
        interval_seconds: Optional[float] = None,
        hours_back: Optional[int] = None,
        include_closed: bool = False,
        max_alerts: Optional[int] = None,
    ) -> None:
        interval = float(interval_seconds if interval_seconds is not None else _env_number("SAMIGPT_POLL_INTERVAL_SECONDS", DEFAULT_INTERVAL))
        hours = int(hours_back if hours_back is not None else _env_number("SAMIGPT_POLL_HOURS_BACK", DEFAULT_HOURS_BACK))
        if not MIN_INTERVAL <= interval <= MAX_INTERVAL:
            raise ServiceError(f"The poll interval must be between {MIN_INTERVAL:.0f} and {MAX_INTERVAL:.0f} seconds.")
        if not 1 <= hours <= MAX_HOURS_BACK:
            raise ServiceError(f"hours_back must be between 1 and {MAX_HOURS_BACK}.")
        limit = int(max_alerts if max_alerts is not None else MAX_ALERTS)
        if not 1 <= limit <= MAX_ALERTS:
            raise ServiceError(f"The most alerts per poll must be between 1 and {MAX_ALERTS}.")
        async with self._guard():
            self._ready = None
            self._require_free(self.poller)
            deps = await asyncio.to_thread(self._deps)
            from ..detections.store import get_store

            store = await asyncio.to_thread(get_store)
            queue = await asyncio.to_thread(get_queue)
            poller = Poller(deps.edr_client, store, queue, hours_back=hours, only_open=not include_closed, fetch_limit=limit)
            loop = self.poller
            loop.stop, loop.obj, loop.error = asyncio.Event(), poller, None
            loop.settings = {"interval_seconds": interval, "hours_back": hours, "include_closed": bool(include_closed), "max_alerts": limit}
            loop.started_at = datetime.now(timezone.utc)
            loop.task = asyncio.create_task(self._supervise(loop, poller.run(interval, loop.stop)))
            logger.info("Poller started (every %.0fs, last %sh, %s, at most %s alerts per poll)", interval, hours, "all statuses" if include_closed else "open alerts only", limit)

    async def start_worker(self, concurrency: Optional[int] = None) -> None:
        count = int(concurrency if concurrency is not None else _env_number("SAMIGPT_WORKER_CONCURRENCY", DEFAULT_CONCURRENCY))
        if not 1 <= count <= MAX_CONCURRENCY:
            raise ServiceError(f"Concurrency must be between 1 and {MAX_CONCURRENCY}.")
        async with self._guard():
            self._ready = None
            self._require_free(self.worker)
            deps = await asyncio.to_thread(self._deps)
            runner = await asyncio.to_thread(self._runner_factory, deps.server)
            queue = await asyncio.to_thread(get_queue)
            worker = Worker(queue, runner, concurrency=count)
            loop = self.worker
            loop.stop, loop.obj, loop.error = asyncio.Event(), worker, None
            loop.settings = {"concurrency": count}
            loop.started_at = datetime.now(timezone.utc)
            loop.task = asyncio.create_task(self._supervise(loop, worker.run(loop.stop)))
            logger.info("Worker %s started (concurrency %s)", worker.name, count)

    @staticmethod
    def _require_free(loop: _Loop) -> None:
        state = loop.state
        if state == "running":
            raise ServiceError(f"The {loop.name} is already running.", conflict=True)
        if state == "stopping":
            raise ServiceError(f"The {loop.name} is still stopping. Wait for it to finish.", conflict=True)

    async def _supervise(self, loop: _Loop, coroutine) -> None:
        try:
            await coroutine
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # recorded so the page can show why it stopped
            loop.error = f"{type(exc).__name__}: {exc}"
            logger.exception("The %s stopped with an error", loop.name)

    async def stop_poller(self) -> None:
        self._stop(self.poller)

    async def stop_worker(self) -> None:
        """Stop taking new jobs. Jobs already running finish first (state shows "stopping")."""
        self._stop(self.worker)

    @staticmethod
    def _stop(loop: _Loop) -> None:
        if loop.state == "stopped":
            raise ServiceError(f"The {loop.name} is not running.", conflict=True)
        loop.stop.set()
        logger.info("The %s was asked to stop", loop.name)

    async def shutdown(self, timeout: float = 5.0) -> None:
        """App is stopping: ask both to stop, give running jobs a moment, then cancel (jobs are handed back)."""
        tasks = []
        for loop in (self.poller, self.worker):
            if loop.state != "stopped" and loop.stop is not None:
                loop.stop.set()
                tasks.append(loop.task)
        if not tasks:
            return
        _, pending = await asyncio.wait(tasks, timeout=timeout)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    def cancel_all(self) -> None:
        """Synchronous last resort for a hard shutdown: ask both to stop and cancel their tasks."""
        for loop in (self.poller, self.worker):
            if loop.stop is not None:
                loop.stop.set()
            if loop.task is not None and not loop.task.done():
                loop.task.cancel()

    # -- status ----------------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        """What the page shows. Cheap and non-blocking (no config reads)."""
        poller = self.poller
        last = getattr(poller.obj, "last_result", None) if poller.obj else None
        last_at = getattr(poller.obj, "last_at", None) if poller.obj else None
        worker = self.worker
        running: List[Dict[str, str]] = []
        if worker.obj is not None and worker.state != "stopped":
            running = [{"job_id": j, "detection_id": d} for j, d in list(worker.obj.running.items())]
        return {
            "poller": {
                "state": poller.state,
                "started_at": _iso(poller.started_at) if poller.state != "stopped" else None,
                "error": poller.error,
                **poller.settings,
                "last_poll_at": _iso(last_at),
                "last_poll": last.to_dict() if last else None,
            },
            "worker": {
                "state": worker.state,
                "started_at": _iso(worker.started_at) if worker.state != "stopped" else None,
                "error": worker.error,
                **worker.settings,
                "name": getattr(worker.obj, "name", None),
                "running": running,
                "processed": getattr(worker.obj, "processed", 0),
                "failed": getattr(worker.obj, "failed", 0),
            },
        }


_service: Optional[TriageService] = None


def get_service() -> TriageService:
    global _service
    if _service is None:
        _service = TriageService()
    return _service


def reset_service() -> None:
    global _service
    _service = None
