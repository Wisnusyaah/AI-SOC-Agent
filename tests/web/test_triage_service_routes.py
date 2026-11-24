"""/api/triage/service: start and stop the poller and worker. The service itself is faked here; its real
behaviour is covered in tests/triage/test_service.py."""

from fastapi.testclient import TestClient

from src.ai_controller.web.server import app
from src.triage import service as service_module
from src.triage.service import ServiceError

from tests.web.helpers import signed_in_client as _client


class FakeService:
    def __init__(self):
        self.calls = []
        self.refuse = None
        self.ready = {"poller": {"ok": True, "reason": None}, "worker": {"ok": True, "reason": None}}
        self.poller_state = "stopped"
        self.worker_state = "stopped"

    def readiness(self):
        return self.ready

    def status(self):
        return {
            "poller": {"state": self.poller_state, "error": None, "last_poll": None},
            "worker": {"state": self.worker_state, "error": None, "running": [], "processed": 0, "failed": 0},
        }

    def _do(self, name, *args):
        self.calls.append((name,) + args)
        if self.refuse:
            raise self.refuse

    async def start_poller(self, interval, hours, include_closed, max_alerts):
        self._do("start_poller", interval, hours, include_closed, max_alerts)
        self.poller_state = "running"

    async def stop_poller(self):
        self._do("stop_poller")
        self.poller_state = "stopped"

    async def start_worker(self, concurrency):
        self._do("start_worker", concurrency)
        self.worker_state = "running"

    async def stop_worker(self):
        self._do("stop_worker")
        self.worker_state = "stopped"


def _fake(monkeypatch):
    fake = FakeService()
    monkeypatch.setattr(service_module, "_service", fake)
    return fake


def test_the_controls_need_a_login():
    client = TestClient(app, base_url="https://testserver")
    assert client.get("/api/triage/service").status_code in (401, 403)
    assert client.post("/api/triage/service/worker/start").status_code in (401, 403)


def test_status_includes_whether_each_part_can_start(tmp_path, monkeypatch):
    fake = _fake(monkeypatch)
    fake.ready["worker"] = {"ok": False, "reason": "No model is configured."}
    body = _client(tmp_path).get("/api/triage/service").json()
    assert body["poller"]["state"] == "stopped" and body["worker"]["state"] == "stopped"
    assert body["ready"]["worker"] == {"ok": False, "reason": "No model is configured."}


def test_the_poller_and_worker_start_and_stop_separately(tmp_path, monkeypatch):
    fake = _fake(monkeypatch)
    client = _client(tmp_path)

    body = client.post("/api/triage/service/poller/start", json={"interval_seconds": 30, "hours_back": 48, "include_closed": True, "max_alerts": 10}).json()
    assert body["poller"]["state"] == "running" and body["worker"]["state"] == "stopped"
    assert fake.calls == [("start_poller", 30, 48, True, 10)]

    body = client.post("/api/triage/service/worker/start", json={"concurrency": 3}).json()
    assert body["worker"]["state"] == "running" and body["poller"]["state"] == "running"
    assert fake.calls[-1] == ("start_worker", 3)

    assert client.post("/api/triage/service/worker/stop").json()["worker"]["state"] == "stopped"
    assert client.post("/api/triage/service/poller/stop").json()["poller"]["state"] == "stopped"


def test_a_start_without_a_body_uses_the_defaults(tmp_path, monkeypatch):
    fake = _fake(monkeypatch)
    client = _client(tmp_path)
    assert client.post("/api/triage/service/poller/start").status_code == 200
    assert client.post("/api/triage/service/worker/start").status_code == 200
    assert fake.calls == [("start_poller", None, None, False, None), ("start_worker", None)]  # open alerts only by default


def test_a_refusal_comes_back_with_its_reason(tmp_path, monkeypatch):
    fake = _fake(monkeypatch)
    client = _client(tmp_path)

    fake.refuse = ServiceError("No model is configured for the AI provider.")
    response = client.post("/api/triage/service/worker/start")
    assert response.status_code == 400 and "No model" in response.json()["detail"]

    fake.refuse = ServiceError("The worker is already running.", conflict=True)
    assert client.post("/api/triage/service/worker/start").status_code == 409
    assert client.post("/api/triage/service/worker/stop").status_code == 409


def test_a_body_of_the_wrong_type_is_rejected(tmp_path, monkeypatch):
    fake = _fake(monkeypatch)
    response = _client(tmp_path).post("/api/triage/service/worker/start", json={"concurrency": "many"})
    assert response.status_code == 422 and fake.calls == []
