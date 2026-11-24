"""Poller: Falcon -> store -> jobs, and the single-poller lock."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from src.orchestrator import tools_edr
from src.triage.poller import Poller, PollerLock
from src.triage.queue import JobQueue

from tests.detections.test_store import make_store  # noqa: F401


def _alert(det_id, *, endpoint="dev-001", ago_minutes=5, severity="High", command="powershell.exe -enc AAAA"):
    created = datetime.now(timezone.utc) - timedelta(minutes=ago_minutes)
    return {
        "id": det_id,
        "endpoint_id": endpoint,
        "created_at": created.isoformat(),
        "detection_type": "suspicious_activity",
        "severity": severity,
        "description": "Suspicious PowerShell",
        "file_hash": "abc123",
        "process": {"pid": 1, "name": "powershell.exe", "command_line": command, "user": "jdoe"},
    }


@pytest.fixture
def falcon(monkeypatch):
    state = MagicMock()
    state.detections = []
    state.error = None

    def fake_list(limit=50, client=None, endpoint_id=None, only_open=False):
        if state.error:
            raise state.error
        return {"success": True, "detections": list(state.detections)}

    monkeypatch.setattr(tools_edr, "list_detections", fake_list)
    return state


@pytest.fixture
def parts(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine)
    poller = Poller(object(), store, queue, hours_back=1)
    yield store, queue, poller
    poller.close()  # the PostgreSQL advisory lock is per database: never leave it held


def test_a_poll_queues_one_job_per_new_detection(falcon, parts):
    store, queue, poller = parts
    falcon.detections = [_alert("d1"), _alert("d2", endpoint="dev-002", severity="Low")]
    result = poller.poll_once()
    assert (result.fetched, result.new, result.queued, result.error) == (2, 2, 2, None)
    assert queue.summary()["states"]["queued"] == 2


def test_polling_again_queues_nothing_new(falcon, parts):
    store, queue, poller = parts
    falcon.detections = [_alert("d1")]
    poller.poll_once()
    for _ in range(3):
        again = poller.poll_once()
        assert (again.new, again.known, again.queued) == (0, 1, 0)
    assert queue.summary()["total"] == 1


def test_a_finished_detection_is_not_queued_again(falcon, parts):
    store, queue, poller = parts
    falcon.detections = [_alert("d1")]
    poller.poll_once()
    job = queue.claim("w1")[0]
    queue.complete(job["job_id"], "w1", {"verdict": "benign", "confidence": "high", "summary": "ok"})
    assert poller.poll_once().queued == 0
    assert queue.summary()["total"] == 1


def test_repeats_get_no_job_of_their_own(falcon, parts):
    store, queue, poller = parts
    falcon.detections = [_alert("d1", ago_minutes=20), _alert("d2", ago_minutes=10)]  # same incident
    result = poller.poll_once()
    assert (result.new, result.duplicates, result.queued) == (1, 1, 1)


def test_alerts_older_than_hours_back_are_ignored(falcon, parts):
    store, queue, poller = parts
    falcon.detections = [_alert("old", ago_minutes=300), _alert("fresh", endpoint="x", ago_minutes=5)]
    result = poller.poll_once()
    assert (result.fetched, result.queued) == (1, 1)


def test_a_falcon_error_is_reported_not_raised(falcon, parts):
    store, queue, poller = parts
    falcon.error = RuntimeError("429 too many requests")
    result = poller.poll_once()
    assert "429" in result.error and result.queued == 0
    falcon.error = None
    falcon.detections = [_alert("d1")]
    assert poller.poll_once().queued == 1  # recovers on the next cycle


def test_detections_stored_but_never_queued_are_picked_up(falcon, parts):
    """A cycle that died between ingest and enqueue must not lose them."""
    store, queue, poller = parts
    store.ingest([_alert("d1")])  # stored, no job yet
    falcon.detections = []
    assert poller.poll_once().queued == 1


class _Lock:
    def __init__(self, granted):
        self.granted = granted
        self.released = False

    def acquire(self):
        return self.granted

    def release(self):
        self.released = True


def test_a_poller_without_the_lock_does_nothing(falcon, make_store):  # noqa: F811
    store = make_store()
    poller = Poller(object(), store, JobQueue(store.engine), hours_back=1, lock=_Lock(False))
    falcon.detections = [_alert("d1")]
    result = poller.poll_once()
    assert result.leader is False and store.summary()["total"] == 0


def test_the_advisory_lock_has_one_holder_at_a_time(make_store):  # noqa: F811
    store = make_store()
    if not PollerLock(store.engine).uses_database_lock:
        pytest.skip("advisory locks are a PostgreSQL feature")
    first, second = PollerLock(store.engine), PollerLock(store.engine)
    try:
        assert first.acquire() is True
        assert second.acquire() is False
        assert first.acquire() is True  # still ours
        first.release()
        assert second.acquire() is True  # taken over once released
    finally:
        first.release()
        second.release()


def test_run_polls_until_stopped_and_releases_the_lock(falcon, make_store):  # noqa: F811
    store = make_store()
    lock = _Lock(True)
    poller = Poller(object(), store, JobQueue(store.engine), hours_back=1, lock=lock)
    falcon.detections = [_alert("d1")]

    async def scenario():
        stop = asyncio.Event()
        task = asyncio.create_task(poller.run(1.0, stop))
        await asyncio.sleep(0.5)
        stop.set()
        await asyncio.wait_for(task, 10)

    asyncio.run(scenario())
    assert store.summary()["states"]["queued"] == 1
    assert lock.released


# -- open only, or every status ------------------------------------------------------------
def test_the_poller_asks_for_open_alerts_only_by_default(monkeypatch, parts):
    store, queue, poller = parts
    asked = []

    def fake_list(limit=50, client=None, endpoint_id=None, only_open=False):
        asked.append(only_open)
        return {"success": True, "detections": []}

    monkeypatch.setattr(tools_edr, "list_detections", fake_list)
    poller.poll_once()
    assert asked == [True]


def test_with_include_closed_the_poller_asks_for_every_status(monkeypatch, make_store):  # noqa: F811
    store = make_store()
    poller = Poller(object(), store, JobQueue(store.engine), hours_back=1, only_open=False)
    asked = []

    def fake_list(limit=50, client=None, endpoint_id=None, only_open=False):
        asked.append(only_open)
        return {"success": True, "detections": [dict(_alert("closed-one"), status="closed")]}

    monkeypatch.setattr(tools_edr, "list_detections", fake_list)
    try:
        result = poller.poll_once()
    finally:
        poller.close()
    assert asked == [False] and result.queued == 1
    assert store.get("closed-one")["payload"]["status"] == "closed"  # Falcon's status is kept for comparison
