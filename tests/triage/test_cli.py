"""python -m src.triage.worker: start-up checks and --once."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from src.triage import worker as worker_module
from src.triage.poller import PollResult
from src.triage.queue import JobQueue
from src.triage.worker import Worker, main, serve
from src.triage.worker_status import WorkerStatusStore

from tests.detections.test_store import det
from tests.triage.test_worker import FakeRunner, findings
from src.detections.store import get_store


def _built(edr):
    return SimpleNamespace(server=SimpleNamespace(edr_client=edr), integrations={})


def test_without_falcon_it_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setattr("src.mcp.factory.build_mcp_server", lambda: _built(None))
    assert main(["--once"]) == 2
    assert "Falcon is not configured" in capsys.readouterr().err


def test_without_an_llm_it_says_so(monkeypatch, capsys):
    monkeypatch.setattr("src.mcp.factory.build_mcp_server", lambda: _built(SimpleNamespace()))

    def boom(server):
        raise RuntimeError("no model configured")

    monkeypatch.setattr(worker_module, "build_runner", boom)
    assert main(["--once"]) == 2
    assert "No usable LLM provider: no model configured" in capsys.readouterr().err


def test_wait_for_config_retries_until_falcon_and_llm_are_available(monkeypatch):
    results = iter([_built(None), _built(SimpleNamespace())])
    monkeypatch.setattr("src.mcp.factory.build_mcp_server", lambda: next(results))
    monkeypatch.setattr(worker_module, "build_runner", lambda server: FakeRunner())
    monkeypatch.setattr(worker_module.time, "sleep", lambda _seconds: None)

    assert main([
        "--once",
        "--no-poller",
        "--wait-for-config",
        "--config-retry-interval",
        "1",
    ]) == 0


class _Poller:
    def __init__(self, store, queue, error=None):
        self.store, self.queue, self.error, self.closed = store, queue, error, False
        self.last_result: PollResult | None = None
        self.last_at: datetime | None = None
        self.hours_back = 24
        self.only_open = True
        self.fetch_limit = 200

    def poll_once(self):
        if self.error:
            return PollResult(error=self.error)
        self.store.ingest([det("d1"), det("d2", endpoint="dev-002")])
        return PollResult(new=2, queued=self.queue.enqueue_new())

    def close(self):
        self.closed = True

    async def run(self, interval_seconds: float, stop: asyncio.Event):
        await stop.wait()


@pytest.mark.asyncio
async def test_once_polls_then_works_the_queue_dry_and_exits():
    store = get_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    poller = _Poller(store, queue)
    worker = Worker(queue, FakeRunner(), concurrency=2, idle_interval=0.02)
    await serve(worker, poller, poll_interval=1, once=True)
    assert worker.processed == 2 and len(findings(store)) == 2
    assert poller.closed


@pytest.mark.asyncio
async def test_once_reconciles_unqueued_detections_and_persists_worker_status():
    store = get_store()
    store.ingest([det("recovered")])
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    worker = Worker(queue, FakeRunner(), concurrency=1, idle_interval=0.02)
    status_store = WorkerStatusStore(queue.engine)

    await serve(
        worker,
        None,
        poll_interval=1,
        once=True,
        status_store=status_store,
    )

    assert worker.processed == 1
    status = status_store.status()
    assert status["worker"]["state"] == "stopped"
    assert status["worker"]["processed"] == 1


@pytest.mark.asyncio
async def test_once_stops_with_the_error_when_the_poll_fails():
    store = get_store()
    queue = JobQueue(store.engine)
    poller = _Poller(store, queue, error="RuntimeError: Falcon 401")
    with pytest.raises(SystemExit, match="Falcon 401"):
        await serve(Worker(queue, FakeRunner()), poller, poll_interval=1, once=True)


@pytest.mark.asyncio
async def test_runtime_control_enables_worker_and_stops_claiming_new_jobs_when_disabled():
    store = get_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    store.ingest([det("controlled-1"), det("controlled-2", endpoint="dev-002")])
    queue.enqueue_new()
    runner = FakeRunner(delay=2)
    worker = Worker(queue, runner, concurrency=1, idle_interval=0.01)

    class Controls:
        values = {
            "poller_enabled": False,
            "worker_enabled": False,
            "poll_interval_seconds": 120.0,
            "hours_back": 24,
            "include_closed": False,
            "max_alerts": 200,
            "concurrency": 1,
            "ngsiem_max_window_hours": 168,
            "settings_configured": True,
        }

        def get(self):
            return self.values.copy()

    controls = Controls()
    stop = asyncio.Event()
    task = asyncio.create_task(serve(
        worker,
        None,
        poll_interval=1,
        once=False,
        stop=stop,
        control_store=controls,
    ))

    await asyncio.sleep(0.05)
    assert runner.seen == []

    controls.values["worker_enabled"] = True
    for _ in range(60):
        if runner.seen:
            break
        await asyncio.sleep(0.05)
    assert len(runner.seen) == 1

    controls.values["worker_enabled"] = False
    await asyncio.sleep(2.2)
    assert len(runner.seen) == 1
    assert queue.summary()["states"]["queued"] == 1

    stop.set()
    await asyncio.wait_for(task, timeout=5)


@pytest.mark.asyncio
async def test_runtime_settings_reconfigure_poller_worker_and_ngsiem_without_restart(monkeypatch):
    store = get_store()
    queue = JobQueue(store.engine)
    monkeypatch.setattr(worker_module, "build_runner", lambda _server: FakeRunner())
    runner = worker_module.LiveRunner("server")
    worker = Worker(queue, runner, concurrency=1, idle_interval=0.01)

    class Controls:
        values = {
            "poller_enabled": True,
            "worker_enabled": False,
            "poll_interval_seconds": 120.0,
            "hours_back": 24,
            "include_closed": False,
            "max_alerts": 200,
            "concurrency": 1,
            "ngsiem_max_window_hours": 168,
            "settings_configured": True,
        }

        def get(self):
            return self.values.copy()

    class DynamicPoller:
        def __init__(self):
            self.last_result: PollResult | None = None
            self.last_at: datetime | None = None
            self.hours_back = 24
            self.only_open = True
            self.fetch_limit = 200
            self.applied = []

        def poll_once(self):
            return PollResult()

        def close(self):
            return None

        async def run(self, interval_seconds: float, stop: asyncio.Event):
            self.applied.append((interval_seconds, self.hours_back, not self.only_open, self.fetch_limit))
            await stop.wait()

    controls = Controls()
    poller = DynamicPoller()
    stop = asyncio.Event()
    task = asyncio.create_task(serve(
        worker,
        poller,
        poll_interval=120,
        once=False,
        stop=stop,
        control_store=controls,
    ))
    try:
        for _ in range(50):
            if poller.applied:
                break
            await asyncio.sleep(0.05)
        assert poller.applied == [(120.0, 24, False, 200)]

        controls.values.update({
            "poll_interval_seconds": 300.0,
            "hours_back": 72,
            "include_closed": True,
            "max_alerts": 10,
            "concurrency": 3,
            "ngsiem_max_window_hours": 72,
        })
        for _ in range(50):
            if (
                len(poller.applied) > 1
                and worker.concurrency == 3
                and runner.ngsiem_max_window_hours == 72
            ):
                break
            await asyncio.sleep(0.05)
        assert poller.applied[-1] == (300.0, 72, True, 10)
        assert worker.concurrency == 3
        assert runner.ngsiem_max_window_hours == 72
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=5)
