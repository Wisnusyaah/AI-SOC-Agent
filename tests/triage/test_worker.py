"""Worker: claims jobs, runs them, stores findings. The agent itself is faked."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
import sqlalchemy as sa

from src.db.engine import session_scope
from src.db.models import Finding
from src.triage.queue import JobQueue
from src.triage.runner import RunOutcome, TriageError
from src.triage.scoring import Score
from src.triage.verdict import Verdict
from src.triage import worker as worker_module
from src.triage.worker import Worker

from tests.detections.test_store import det, make_store  # noqa: F401


def outcome(verdict="benign"):
    return RunOutcome(
        verdict=Verdict(verdict, "Looks fine", recommendations=[{"kind": "close", "detail": "Nothing to do"}]),
        score=Score(verdict, verdict, None, [], [], 4, 5, 80, "high"),
        answer="...", provider="fake", model="m1", usage={"total_tokens": 5}, tool_trace=[], tool_calls=2,
        duration_seconds=0.1,
    )


class FakeRunner:
    def __init__(self, behaviour=None, delay=0.0):
        self.behaviour = behaviour  # callable(detection) -> outcome | raises
        self.delay = delay
        self.seen = []
        self.running = 0
        self.max_running = 0

    async def run(self, detection):
        self.seen.append(detection["id"])
        self.running += 1
        self.max_running = max(self.max_running, self.running)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.behaviour:
                return self.behaviour(detection)
            return outcome()
        finally:
            self.running -= 1


@pytest.fixture
def setup(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    return store, queue


def seed(store, queue, n=1):
    store.ingest([det(f"d{i}", endpoint=f"dev-{i}") for i in range(n)])
    queue.enqueue_new()


def findings(store):
    with session_scope(store.engine) as session:
        return session.scalars(sa.select(Finding)).all()


async def drain(worker, timeout=20):
    await asyncio.wait_for(worker.run(asyncio.Event(), drain=True), timeout)


@pytest.mark.asyncio
async def test_the_worker_triages_every_queued_detection(setup):
    store, queue = setup
    seed(store, queue, 5)
    runner = FakeRunner()
    worker = Worker(queue, runner, concurrency=2, idle_interval=0.05)
    await drain(worker)
    assert sorted(runner.seen) == [f"d{i}" for i in range(5)]
    assert worker.processed == 5 and len(findings(store)) == 5
    assert store.summary()["states"]["done"] == 5
    assert queue.summary()["states"]["succeeded"] == 5


@pytest.mark.asyncio
async def test_concurrency_is_capped(setup):
    store, queue = setup
    seed(store, queue, 6)
    runner = FakeRunner(delay=0.05)
    await drain(Worker(queue, runner, concurrency=3, idle_interval=0.02))
    assert runner.max_running == 3


@pytest.mark.asyncio
async def test_a_failed_run_is_retried_and_then_succeeds(setup):
    store, queue = setup
    seed(store, queue, 1)
    calls = []

    def flaky(detection):
        calls.append(1)
        if len(calls) < 3:
            raise TriageError("LLM run failed: 503")
        return outcome("suspicious")

    worker = Worker(queue, FakeRunner(flaky), concurrency=1, idle_interval=0.02)
    await drain(worker)
    assert len(calls) == 3 and worker.failed == 2 and worker.processed == 1
    assert findings(store)[0].verdict == "suspicious"
    assert queue.list()[0]["attempts"] == 3


@pytest.mark.asyncio
async def test_a_run_that_never_works_ends_failed_with_the_reason(setup):
    store, queue = setup
    seed(store, queue, 1)
    worker = Worker(queue, FakeRunner(lambda d: (_ for _ in ()).throw(TriageError("no usable verdict"))),
                    concurrency=1, idle_interval=0.02)
    await drain(worker)
    job = queue.list()[0]
    assert job["state"] == "failed" and "no usable verdict" in job["last_error"]
    assert store.get("d0")["state"] == "failed"
    assert findings(store) == []


@pytest.mark.asyncio
async def test_a_crash_in_the_runner_does_not_stop_the_worker(setup):
    store, queue = setup
    seed(store, queue, 2)

    def crash_on_d0(detection):
        if detection["id"] == "d0":
            raise KeyError("bug")
        return outcome()

    worker = Worker(queue, FakeRunner(crash_on_d0), concurrency=1, idle_interval=0.02)
    await drain(worker)
    assert store.get("d1")["state"] == "done"
    assert store.get("d0")["state"] == "failed" and "KeyError" in store.get("d0")["last_error"]


@pytest.mark.asyncio
async def test_a_run_over_the_time_limit_fails(setup):
    store, queue = setup
    seed(store, queue, 1)
    queue.max_attempts = 1
    seed_job = queue.list()[0]
    assert seed_job["max_attempts"] == 3  # the job keeps the limit it was created with
    worker = Worker(queue, FakeRunner(delay=5), concurrency=1, idle_interval=0.02, run_timeout=0.1)
    await drain(worker, timeout=30)
    assert "exceeded" in queue.list()[0]["last_error"]


@pytest.mark.asyncio
async def test_highest_severity_goes_first(setup):
    store, queue = setup
    store.ingest([det("low", endpoint="a", severity="Low"), det("crit", endpoint="b", severity="Critical")])
    queue.enqueue_new()
    runner = FakeRunner()
    await drain(Worker(queue, runner, concurrency=1, idle_interval=0.02))
    assert runner.seen == ["crit", "low"]


@pytest.mark.asyncio
async def test_a_worker_that_loses_its_lease_discards_its_result(make_store):  # noqa: F811
    store = make_store()
    # The slow worker's lease is "already over" the moment it takes the job; the fast worker's is normal,
    # so once it steals the job nobody can steal it back.
    slow_queue = JobQueue(store.engine, lease=timedelta(seconds=-1), retry_base=timedelta(seconds=0))
    fast_queue = JobQueue(store.engine, lease=timedelta(minutes=10), retry_base=timedelta(seconds=0))
    seed(store, slow_queue, 1)
    slow = Worker(slow_queue, FakeRunner(delay=0.3), concurrency=1, idle_interval=0.02, heartbeat_interval=0.05, name="slow")
    fast = Worker(fast_queue, FakeRunner(), concurrency=1, idle_interval=0.02, name="fast")

    first = asyncio.ensure_future(slow.run(asyncio.Event(), drain=True))
    await asyncio.sleep(0.1)  # slow has claimed it and is running
    await drain(fast)
    await asyncio.wait_for(first, 10)

    assert fast.processed == 1 and slow.processed == 0
    assert len(findings(store)) == 1  # one finding, from the worker that held the job


@pytest.mark.asyncio
async def test_stop_lets_running_jobs_finish(setup):
    store, queue = setup
    seed(store, queue, 1)
    worker = Worker(queue, FakeRunner(delay=0.2), concurrency=1, idle_interval=0.02)
    stop = asyncio.Event()
    task = asyncio.ensure_future(worker.run(stop))
    await asyncio.sleep(0.1)
    stop.set()
    await asyncio.wait_for(task, 10)
    assert worker.processed == 1


# -- the AI settings are read again for every job --------------------------------------
@pytest.mark.asyncio
async def test_a_model_changed_in_settings_applies_to_the_next_job(monkeypatch):
    built = []

    class _Runner:
        def __init__(self, model):
            self.model = model

        async def run(self, detection):
            return self.model

    settings = {"model": "old"}
    monkeypatch.setattr(worker_module, "build_runner", lambda server: built.append(server) or _Runner(settings["model"]))
    live = worker_module.LiveRunner("server")
    assert await live.run({"id": "d1"}) == "old"
    settings["model"] = "new"
    assert await live.run({"id": "d2"}) == "new"
    assert built == ["server"] * 3  # once to check at start, then once per job


def test_starting_without_a_usable_provider_fails_at_once(monkeypatch):
    def broken(server):
        raise RuntimeError("No model is configured")

    monkeypatch.setattr(worker_module, "build_runner", broken)
    with pytest.raises(RuntimeError, match="No model is configured"):
        worker_module.LiveRunner("server")


@pytest.mark.asyncio
async def test_a_provider_that_breaks_later_fails_the_job_with_the_reason(monkeypatch):
    calls = []

    def build(server):
        calls.append(1)
        if len(calls) > 1:
            raise RuntimeError("No model is configured")
        return object()

    monkeypatch.setattr(worker_module, "build_runner", build)
    with pytest.raises(TriageError, match="No usable AI provider: No model is configured"):
        await worker_module.LiveRunner("server").run({"id": "d1"})


def test_the_console_worker_uses_the_live_runner(monkeypatch):
    from src.triage import service as service_module

    monkeypatch.setattr(worker_module, "build_runner", lambda server: object())
    assert isinstance(service_module.default_runner("server"), worker_module.LiveRunner)
