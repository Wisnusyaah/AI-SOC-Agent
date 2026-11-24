"""TriageService: poller and worker started and stopped independently, from inside the app."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from src.detections.store import get_store
from src.orchestrator import tools_edr
from src.triage import service as service_module
from src.triage.queue import get_queue
from src.triage.service import Deps, ServiceError, TriageService

from tests.triage.test_worker import FakeRunner, findings


def _alert(det_id, *, endpoint="dev-001", severity="High"):
    created = datetime.now(timezone.utc) - timedelta(minutes=5)
    return {
        "id": det_id, "endpoint_id": endpoint, "created_at": created.isoformat(),
        "detection_type": "suspicious_activity", "severity": severity, "description": "Suspicious PowerShell",
        "file_hash": "abc123",
        "process": {"pid": 1, "name": "powershell.exe", "command_line": f"ps {det_id}", "user": "jdoe"},
    }


@pytest.fixture
def falcon(monkeypatch):
    state = SimpleNamespace(detections=[_alert("d1"), _alert("d2", endpoint="dev-002")], polls=0)

    def fake_list(limit=50, client=None, endpoint_id=None, only_open=False):
        state.polls += 1
        return {"success": True, "detections": list(state.detections)}

    monkeypatch.setattr(tools_edr, "list_detections", fake_list)
    return state


def make_service(runner=None, deps_error=None, runner_error=None):
    runner = runner or FakeRunner()

    def deps():
        if deps_error:
            raise ServiceError(deps_error)
        return Deps(server=object(), edr_client=object())

    def runner_factory(server):
        if runner_error:
            raise ServiceError(runner_error)
        return runner

    return TriageService(deps=deps, runner_factory=runner_factory), runner


async def until(predicate, timeout=10.0):
    end = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > end:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


async def teardown(service):
    await service.shutdown(timeout=5)


@pytest.mark.asyncio
async def test_the_poller_alone_fills_the_queue_and_the_jobs_wait(falcon):
    service, runner = make_service()
    await service.start_poller(interval_seconds=10, hours_back=24)
    try:
        await until(lambda: get_queue().summary()["states"]["queued"] == 2)
        status = service.status()
        assert status["poller"]["state"] == "running" and status["worker"]["state"] == "stopped"
        assert status["poller"]["last_poll"]["queued"] == 2 and status["poller"]["interval_seconds"] == 10
        await asyncio.sleep(0.3)
        assert runner.seen == [] and findings(get_store()) == []  # held: nobody is triaging
        assert get_queue().summary()["states"]["queued"] == 2
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_starting_the_worker_later_works_through_what_was_held(falcon):
    service, runner = make_service()
    await service.start_poller(interval_seconds=10)
    try:
        await until(lambda: get_queue().summary()["states"]["queued"] == 2)
        await service.start_worker(concurrency=2)
        await until(lambda: get_queue().summary()["states"]["succeeded"] == 2)
        assert sorted(runner.seen) == ["d1", "d2"]
        await until(lambda: service.status()["worker"]["processed"] == 2)  # counter follows the DB write
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_the_worker_alone_triages_an_existing_queue_without_polling(falcon):
    get_store().ingest([_alert("d1")])
    get_queue().enqueue_new()
    service, runner = make_service()
    await service.start_worker()
    try:
        await until(lambda: get_queue().summary()["states"]["succeeded"] == 1)
        assert falcon.polls == 0 and service.status()["poller"]["state"] == "stopped"
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_stopping_the_poller_leaves_the_worker_running(falcon):
    service, _ = make_service()
    await service.start_poller(interval_seconds=10)
    await service.start_worker()
    try:
        await until(lambda: get_queue().summary()["states"]["succeeded"] == 2)
        await service.stop_poller()
        await until(lambda: service.status()["poller"]["state"] == "stopped")
        assert service.status()["worker"]["state"] == "running"
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_stopping_the_worker_lets_the_job_in_flight_finish(falcon):
    get_store().ingest([_alert("d1")])
    get_queue().enqueue_new()
    service, runner = make_service(FakeRunner(delay=0.4))
    await service.start_worker(concurrency=1)
    try:
        await until(lambda: service.status()["worker"]["running"])
        assert service.status()["worker"]["running"][0]["detection_id"] == "d1"
        await service.stop_worker()
        assert service.status()["worker"]["state"] == "stopping"
        with pytest.raises(ServiceError, match="still stopping"):
            await service.start_worker()
        await until(lambda: service.status()["worker"]["state"] == "stopped")
        assert get_queue().summary()["states"]["succeeded"] == 1  # it finished, not abandoned
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_starting_twice_or_stopping_a_stopped_part_is_refused(falcon):
    service, _ = make_service()
    await service.start_poller(interval_seconds=10)
    try:
        with pytest.raises(ServiceError, match="already running") as caught:
            await service.start_poller(interval_seconds=10)
        assert caught.value.conflict
        with pytest.raises(ServiceError, match="not running") as caught:
            await service.stop_worker()
        assert caught.value.conflict
    finally:
        await teardown(service)


@pytest.mark.asyncio
@pytest.mark.parametrize("call, args", [
    ("start_poller", {"interval_seconds": 1}),
    ("start_poller", {"interval_seconds": 99999}),
    ("start_poller", {"hours_back": 0}),
    ("start_poller", {"hours_back": 999999}),
    ("start_worker", {"concurrency": 0}),
    ("start_worker", {"concurrency": 50}),
])
async def test_out_of_range_settings_are_refused(falcon, call, args):
    service, _ = make_service()
    with pytest.raises(ServiceError):
        await getattr(service, call)(**args)
    assert service.status()["poller"]["state"] == "stopped" and service.status()["worker"]["state"] == "stopped"


@pytest.mark.asyncio
async def test_a_part_that_is_not_ready_does_not_start_and_says_why(falcon):
    service, _ = make_service(deps_error="Falcon is not configured.")
    with pytest.raises(ServiceError, match="Falcon is not configured"):
        await service.start_poller()
    with pytest.raises(ServiceError, match="Falcon is not configured"):
        await service.start_worker()

    service, _ = make_service(runner_error="No model is configured.")
    await service.start_poller(interval_seconds=10)  # the poller does not need the AI
    try:
        with pytest.raises(ServiceError, match="No model"):
            await service.start_worker()
        assert service.status()["worker"]["state"] == "stopped"
    finally:
        await teardown(service)


def test_readiness_explains_each_part(falcon):
    service, _ = make_service(runner_error="Cursor Agent cannot use the worker's Falcon tools.")
    ready = service.readiness()
    assert ready["poller"] == {"ok": True, "reason": None}
    assert ready["worker"]["ok"] is False and "Cursor" in ready["worker"]["reason"]
    service, _ = make_service(deps_error="Falcon is not configured.")
    assert service.readiness()["poller"]["reason"] == "Falcon is not configured."


def test_readiness_is_cached_briefly(falcon, monkeypatch):
    calls = []
    service = TriageService(deps=lambda: (calls.append(1), Deps(object(), object()))[1], runner_factory=lambda s: object())
    service.readiness()
    service.readiness()
    assert len(calls) == 1
    monkeypatch.setattr(service_module, "READINESS_TTL", 0)
    service.readiness()
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_a_crash_is_shown_and_the_part_can_be_started_again(falcon, monkeypatch):
    service, _ = make_service()

    async def boom(self, interval, stop):
        raise RuntimeError("database went away")

    monkeypatch.setattr(service_module.Poller, "run", boom)
    await service.start_poller(interval_seconds=10)
    await until(lambda: service.status()["poller"]["state"] == "stopped")
    assert "database went away" in service.status()["poller"]["error"]
    monkeypatch.undo()
    await service.start_poller(interval_seconds=10)  # starting again clears the error
    try:
        assert service.status()["poller"]["error"] is None
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_shutdown_hands_a_running_job_back_without_using_an_attempt(falcon):
    get_store().ingest([_alert("d1")])
    get_queue().enqueue_new()
    service, _ = make_service(FakeRunner(delay=30))  # far longer than the shutdown grace period
    await service.start_worker(concurrency=1)
    await until(lambda: service.status()["worker"]["running"])
    await service.shutdown(timeout=0.2)
    job = get_queue().list()[0]
    assert job["state"] == "queued" and job["attempts"] == 0 and job["locked_by"] is None
    assert service.status()["worker"]["state"] == "stopped"


@pytest.mark.asyncio
async def test_the_poller_can_include_closed_alerts_and_the_status_says_so(falcon):
    service, _ = make_service()
    await service.start_poller(interval_seconds=10, include_closed=True)
    try:
        assert service.status()["poller"]["include_closed"] is True
        assert service.poller.obj.only_open is False
    finally:
        await teardown(service)
    service, _ = make_service()
    await service.start_poller(interval_seconds=10)
    try:
        assert service.status()["poller"]["include_closed"] is False and service.poller.obj.only_open is True
    finally:
        await teardown(service)


@pytest.mark.asyncio
async def test_one_poll_takes_at_most_the_chosen_number_of_alerts(monkeypatch):
    asked = []

    def fake_list(limit=50, client=None, endpoint_id=None, only_open=False):
        asked.append(limit)
        return {"success": True, "detections": [_alert(f"d{i}", endpoint=f"dev-{i}") for i in range(limit)]}

    monkeypatch.setattr(tools_edr, "list_detections", fake_list)
    service, _ = make_service()
    await service.start_poller(interval_seconds=10, include_closed=True, max_alerts=5)
    try:
        await until(lambda: get_queue().summary()["states"]["queued"] == 5)
        assert asked[0] == 5 and service.status()["poller"]["max_alerts"] == 5
        await asyncio.sleep(0.2)
        assert get_queue().summary()["states"]["queued"] == 5  # never more than asked for
    finally:
        await teardown(service)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [0, -1, 201, 5000])
async def test_a_silly_alert_limit_is_refused(falcon, value):
    service, _ = make_service()
    with pytest.raises(ServiceError, match="most alerts per poll"):
        await service.start_poller(max_alerts=value)
    assert service.status()["poller"]["state"] == "stopped"


@pytest.mark.asyncio
async def test_without_a_limit_a_poll_takes_the_usual_200(falcon):
    service, _ = make_service()
    await service.start_poller(interval_seconds=10)
    try:
        assert service.status()["poller"]["max_alerts"] == 200
    finally:
        await teardown(service)
