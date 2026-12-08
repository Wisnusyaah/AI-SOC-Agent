from datetime import datetime, timedelta, timezone

from src.triage.worker_status import WorkerStatusStore


def _snapshot():
    return {
        "poller": {
            "state": "running",
            "last_poll": {"leader": True, "new": 1},
            "last_poll_at": "2026-12-08T00:00:00Z",
        },
        "worker": {
            "state": "running",
            "name": "worker-test",
            "concurrency": 2,
            "running": [],
            "processed": 3,
            "failed": 0,
        },
    }


def test_status_is_offline_until_a_worker_heartbeat_exists():
    assert WorkerStatusStore().status()["worker"]["state"] == "stopped"


def test_status_exposes_a_fresh_external_worker_heartbeat():
    store = WorkerStatusStore()
    store.heartbeat("worker-test", datetime.now(timezone.utc).replace(tzinfo=None), _snapshot())

    status = store.status()
    assert status["mode"] == "external"
    assert status["poller"]["state"] == "running"
    assert status["worker"]["state"] == "running"
    assert status["worker"]["processed"] == 3


def test_stale_worker_heartbeat_is_not_reported_as_running():
    store = WorkerStatusStore()
    store.heartbeat("worker-test", datetime.now(timezone.utc).replace(tzinfo=None), _snapshot())

    status = store.status(ttl=timedelta(0))
    assert status["worker"]["state"] == "stopped"
    assert "heartbeat expired" in status["worker"]["error"]
    assert status["poller"]["state"] == "stopped"


def test_graceful_stop_is_persisted():
    store = WorkerStatusStore()
    started = datetime.now(timezone.utc).replace(tzinfo=None)
    store.heartbeat("worker-test", started, _snapshot())
    store.stop("worker-test", _snapshot())

    status = store.status()
    assert status["worker"]["state"] == "stopped"
    assert status["poller"]["state"] == "stopped"
    assert status["last_seen_at"] is not None
