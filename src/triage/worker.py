"""
Triage worker: claims jobs, runs the agent, stores the finding.

    python -m src.triage.worker                 # poll Falcon and work the queue until Ctrl+C
    python -m src.triage.worker --once          # poll once, work until the queue is empty, exit
    python -m src.triage.worker --no-poller     # only work jobs (another process polls)

Several workers can run against the same database: jobs are claimed with row locks, and only one of them
holds the poller lock at a time.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
import uuid
from typing import Any, Dict, List, Optional

from ..core.logging import get_logger
from .poller import FETCH_LIMIT
from .poller import Poller
from .queue import JobQueue
from .runner import RunOutcome, TriageError, TriageRunner

logger = get_logger("sami.triage.worker")


class Worker:
    def __init__(
        self,
        queue: JobQueue,
        runner: Any,
        *,
        concurrency: int = 2,
        idle_interval: float = 5.0,
        heartbeat_interval: Optional[float] = None,
        name: Optional[str] = None,
        run_timeout: float = 900.0,
    ) -> None:
        self.queue = queue
        self.runner = runner
        self.concurrency = max(1, int(concurrency))
        self.idle_interval = idle_interval
        # Renew the lease well inside its length.
        self.heartbeat_interval = heartbeat_interval or max(1.0, queue.lease.total_seconds() / 3)
        self.name = name or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
        self.run_timeout = run_timeout
        self.processed = 0
        self.failed = 0
        self.running: Dict[str, str] = {}  # job id -> detection id, for the jobs in flight

    # -- one job ------------------------------------------------------------
    async def process(self, job: Dict[str, Any]) -> bool:
        """Run one claimed job to its end. Returns True when a finding was stored."""
        job_id, owner = job["job_id"], self.name
        logger.info("Job %s: triaging %s (attempt %s/%s)", job_id, job["detection_id"], job["attempts"], job["max_attempts"])
        self.running[job_id] = job["detection_id"]
        lost = {"lease": False}
        run = asyncio.ensure_future(self.runner.run(job["detection"]))
        beat = asyncio.ensure_future(self._keep_lease(job_id, run, lost))
        try:
            outcome: RunOutcome = await asyncio.wait_for(run, timeout=self.run_timeout)
        except asyncio.CancelledError:
            if lost["lease"]:
                # Our own heartbeat cancelled the run because the lease was lost: someone else owns the job.
                logger.warning("Job %s: lease lost, abandoning the run", job_id)
                return False
            # The worker itself is being cancelled (app shutting down): give the job back right away
            # instead of leaving it locked until the lease runs out.
            self.queue.release(job_id, owner)
            raise
        except asyncio.TimeoutError:
            return self._failed(job_id, owner, f"Run exceeded {self.run_timeout:.0f}s")
        except TriageError as exc:
            return self._failed(job_id, owner, str(exc))
        except Exception as exc:  # a bug or an unexpected provider error must not kill the worker
            logger.exception("Job %s crashed", job_id)
            return self._failed(job_id, owner, f"{type(exc).__name__}: {exc}")
        finally:
            beat.cancel()
            if not run.done():
                run.cancel()
            self.running.pop(job_id, None)

        recs = outcome.verdict.recommendations
        finding_id = await asyncio.to_thread(self.queue.complete, job_id, owner, outcome.finding(), recs)
        if finding_id is None:
            logger.warning("Job %s: finished, but the lease was lost; result discarded", job_id)
            return False
        self.processed += 1
        logger.info(
            "Job %s: %s (%s%% of %s checks, skill %s) in %.1fs, %s tool call(s)",
            job_id, outcome.score.verdict, outcome.score.percent, outcome.score.total, outcome.skill,
            outcome.duration_seconds, outcome.tool_calls,
        )
        return True

    def _failed(self, job_id: str, owner: str, error: str) -> bool:
        state = self.queue.fail(job_id, owner, error)
        self.failed += 1
        logger.warning("Job %s failed (%s): %s", job_id, state or "not ours", error)
        return False

    async def _keep_lease(self, job_id: str, run: "asyncio.Future[Any]", lost: Dict[str, bool]) -> None:
        while True:
            await asyncio.sleep(self.heartbeat_interval)
            try:
                alive = await asyncio.to_thread(self.queue.heartbeat, job_id, self.name)
            except Exception as exc:
                logger.warning("Job %s: heartbeat failed: %s", job_id, exc)
                continue
            if not alive:
                lost["lease"] = True
                run.cancel()
                return

    # -- the loop -----------------------------------------------------------
    async def run(self, stop: asyncio.Event, *, drain: bool = False) -> None:
        """Work jobs until ``stop`` is set. With ``drain``, return once the queue is empty instead."""
        active: set = set()
        try:
            while not stop.is_set():
                free = self.concurrency - len(active)
                claimed: List[Dict[str, Any]] = []
                if free > 0:
                    claimed = await asyncio.to_thread(self.queue.claim, self.name, free)
                for job in claimed:
                    task = asyncio.ensure_future(self.process(job))
                    active.add(task)
                    task.add_done_callback(active.discard)
                if drain and not active and not claimed:
                    return
                if active:
                    waiters = [asyncio.ensure_future(stop.wait())]
                    done, _ = await asyncio.wait(
                        list(active) + waiters,
                        # With a free slot, look for new jobs every idle_interval; when full, wait for one to end.
                        timeout=self.idle_interval if len(active) < self.concurrency else None,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for waiter in waiters:
                        waiter.cancel()
                else:
                    try:
                        await asyncio.wait_for(stop.wait(), timeout=self.idle_interval)
                    except asyncio.TimeoutError:
                        pass
        finally:
            if active:
                logger.info("Stopping: waiting for %s running job(s)", len(active))
                await asyncio.gather(*active, return_exceptions=True)


# -- wiring ------------------------------------------------------------------
def build_runner(server: Any) -> TriageRunner:
    """The runner for the configured LLM provider, calling tools on ``server`` in this process."""
    from ..core.config import (
        DEFAULT_MAX_TOOL_ITERATIONS,
        DEFAULT_REQUEST_TIMEOUT_SECONDS,
        DEFAULT_TOOL_RESULT_CHARS,
        DEFAULT_TRACE_CHARS,
    )
    from ..core.config_storage import get_section
    from ..integrations.intel.service import get_intel_service
    from ..llm.registry import get_active_provider
    from ..mcp.client import MCPToolClient

    llm_cfg = get_section("llm", {})
    general = get_section("general", {})
    provider = get_active_provider()
    model = getattr(provider, "_model", None)
    if callable(model) and not model():
        raise RuntimeError("No model is configured for the AI provider. Set one in Settings.")
    return TriageRunner(
        provider,
        MCPToolClient(server=server),
        max_tool_iterations=general.get("max_tool_iterations")
        or llm_cfg.get("max_tool_iterations", DEFAULT_MAX_TOOL_ITERATIONS),
        tool_result_chars=general.get("tool_result_chars", DEFAULT_TOOL_RESULT_CHARS),
        trace_chars=general.get("trace_chars", DEFAULT_TRACE_CHARS),
        request_timeout_seconds=general.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS),
        # Protections are on unless switched off on purpose. A finding records which it was run with.
        hide_analyst_decisions=os.getenv("SAMIGPT_TRIAGE_SHOW_ANALYST") != "1",
        mask_emails=os.getenv("SAMIGPT_TRIAGE_MASK_EMAILS") != "0",
        intel=get_intel_service(),  # None without a key: triage then runs exactly as before
    )


class LiveRunner:
    """A runner that reads the AI settings again for every job.

    A model or provider changed in Settings applies to the next alert, without stopping the worker. Building one
    at start keeps the old behaviour of refusing to start when no provider is usable.
    """

    def __init__(self, server: Any) -> None:
        self.server = server
        build_runner(server)

    async def run(self, detection: Dict[str, Any]) -> RunOutcome:
        try:
            runner = await asyncio.to_thread(build_runner, self.server)
        except Exception as exc:
            raise TriageError(f"No usable AI provider: {exc}") from exc
        return await runner.run(detection)


async def serve(
    worker: Worker,
    poller: Optional[Poller],
    *,
    poll_interval: float,
    once: bool,
    stop: Optional[asyncio.Event] = None,
) -> None:
    stop = stop or asyncio.Event()
    if once:
        if poller is not None:
            result = await asyncio.to_thread(poller.poll_once)
            logger.info("Poll: %s", result.to_dict())
            if result.error:
                raise SystemExit(f"Poll failed: {result.error}")
        try:
            await worker.run(stop, drain=True)
        finally:
            if poller is not None:
                await asyncio.to_thread(poller.close)
        return
    tasks = [asyncio.ensure_future(worker.run(stop))]
    if poller is not None:
        tasks.append(asyncio.ensure_future(poller.run(poll_interval, stop)))
    await asyncio.gather(*tasks)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m src.triage.worker", description=__doc__.split("\n\n")[0])
    p.add_argument("--once", action="store_true", help="poll once, work until the queue is empty, then exit")
    p.add_argument("--no-poller", action="store_true", help="only work jobs, do not poll Falcon")
    p.add_argument("--concurrency", type=int, default=int(os.getenv("SAMIGPT_WORKER_CONCURRENCY", "2")))
    p.add_argument("--poll-interval", type=float, default=float(os.getenv("SAMIGPT_POLL_INTERVAL_SECONDS", "120")),
                   help="seconds between Falcon polls (default 120)")
    p.add_argument("--include-closed", action="store_true",
                   help="also triage alerts that are in progress or already closed in Falcon (to try it on past alerts)")
    p.add_argument("--max-alerts", type=int, default=FETCH_LIMIT,
                   help=f"most alerts one poll takes, newest first (default {FETCH_LIMIT}). Use a small number to try it out")
    p.add_argument("--hours-back", type=int, default=int(os.getenv("SAMIGPT_POLL_HOURS_BACK", "24")),
                   help="only alerts created in the last N hours (default 24)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    from ..detections.store import get_store
    from ..mcp.factory import build_mcp_server
    from .queue import get_queue

    built = build_mcp_server()
    server = built.server
    if server.edr_client is None:
        print("Falcon is not configured (check the edr block in config.json). Nothing to triage.", file=sys.stderr)
        return 2
    try:
        runner = LiveRunner(server)
    except Exception as exc:
        print(f"No usable LLM provider: {exc}", file=sys.stderr)
        return 2

    queue = get_queue()
    worker = Worker(queue, runner, concurrency=args.concurrency)
    poller = None if args.no_poller else Poller(server.edr_client, get_store(), queue, hours_back=args.hours_back, only_open=not args.include_closed, fetch_limit=max(1, args.max_alerts))
    scope = "all statuses" if args.include_closed else "open alerts only"
    print(f"Worker {worker.name}: concurrency {worker.concurrency}, "
          f"{'no poller' if poller is None else f'polling every {args.poll_interval:.0f}s, last {args.hours_back}h, {scope}, at most {args.max_alerts} per poll'}, "
          f"database {queue.engine.url.render_as_string(hide_password=True)}")

    stop = asyncio.Event()

    async def runner_main() -> None:
        loop = asyncio.get_running_loop()
        try:
            import signal

            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, ValueError, AttributeError):
            pass  # Windows: Ctrl+C is handled as KeyboardInterrupt below
        await serve(worker, poller, poll_interval=args.poll_interval, once=args.once, stop=stop)

    try:
        asyncio.run(runner_main())
    except KeyboardInterrupt:
        print("Stopping.")
    print(f"Done: {worker.processed} finding(s) stored, {worker.failed} failed run(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
