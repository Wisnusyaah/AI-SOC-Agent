"""The API reads external worker heartbeats and cannot control the worker process."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from src.ai_controller.web.server import app
from src.triage.queue import get_queue
from src.triage.worker_status import WorkerStatusStore

from tests.web.helpers import signed_in_client as _client


def test_worker_status_requires_an_admin_session():
    client = TestClient(app, base_url="https://testserver")
    assert client.get("/api/triage/service").status_code in (401, 403)


def test_worker_controls_require_an_admin_session():
    client = TestClient(app, base_url="https://testserver")
    assert client.post("/api/triage/service/worker/start").status_code in (401, 403)


def test_status_reads_the_separate_workers_database_heartbeat(tmp_path):
    status_store = WorkerStatusStore(get_queue().engine)
    status_store.heartbeat(
        "triage-worker-test",
        datetime.now(timezone.utc).replace(tzinfo=None),
        {
            "poller": {
                "state": "running",
                "last_poll": {"leader": True, "new": 2},
                "last_poll_at": "2026-12-08T00:00:00Z",
            },
            "worker": {
                "state": "running",
                "name": "triage-worker-test",
                "running": [],
                "processed": 4,
                "failed": 1,
            },
        },
    )

    body = _client(tmp_path).get("/api/triage/service").json()
    assert body["mode"] == "external"
    assert body["poller"]["state"] == "running"
    assert body["worker"]["state"] == "running"
    assert body["worker"]["processed"] == 4
    assert body["controls"]["poller_enabled"] is True
    assert body["controls"]["worker_enabled"] is True
    assert body["controls"]["poll_interval_seconds"] == 120


def test_admin_can_start_and_stop_components_through_persisted_controls(tmp_path):
    client = _client(tmp_path)
    assert client.post("/api/triage/service/poller/stop").json()["controls"]["poller_enabled"] is False
    assert client.post("/api/triage/service/worker/stop").json()["controls"]["worker_enabled"] is False
    assert client.get("/api/triage/service").json()["controls"]["poller_enabled"] is False
    assert client.post("/api/triage/service/poller/start").json()["controls"]["poller_enabled"] is True
    assert client.post("/api/triage/service/worker/start").json()["controls"]["worker_enabled"] is True


def test_admin_can_update_poller_and_worker_settings(tmp_path):
    client = _client(tmp_path)
    settings = {
        "poll_interval_seconds": 300,
        "hours_back": 72,
        "include_closed": True,
        "max_alerts": 10,
        "concurrency": 3,
        "ngsiem_max_window_hours": 72,
    }

    response = client.put("/api/triage/service/settings", json=settings)
    assert response.status_code == 200
    assert {key: response.json()["controls"][key] for key in settings} == settings
    assert response.json()["controls"]["settings_configured"] is True
    assert client.get("/api/triage/service").json()["controls"]["include_closed"] is True


def test_invalid_worker_settings_are_rejected(tmp_path):
    client = _client(tmp_path)
    response = client.put(
        "/api/triage/service/settings",
        json={
            "poll_interval_seconds": 7,
            "hours_back": 24,
            "include_closed": False,
            "max_alerts": 200,
            "concurrency": 2,
            "ngsiem_max_window_hours": 168,
        },
    )
    assert response.status_code == 422


def test_ngsiem_window_setting_cannot_exceed_seven_days(tmp_path):
    response = _client(tmp_path).put(
        "/api/triage/service/settings",
        json={
            "poll_interval_seconds": 120,
            "hours_back": 24,
            "include_closed": False,
            "max_alerts": 200,
            "concurrency": 2,
            "ngsiem_max_window_hours": 720,
        },
    )
    assert response.status_code == 422
