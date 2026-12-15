"""/api/incident-report: which alerts belong together, and the draft report made from them."""

import json

from fastapi.testclient import TestClient

from src.ai_controller.usage import read_usage
from src.ai_controller.web.routes import incident_report
from src.ai_controller.web.server import app
from src.detections.store import get_store
from src.llm.base import LLMResult
from tests.reports.helpers import alert
from tests.reports.test_narrative import GOOD, FakeProvider
from tests.web.helpers import signed_in_client

USAGE = {"input_tokens": 10, "output_tokens": 5, "usage_reported": True}


def _result(text):
    return LLMResult(success=True, text=text, provider="fake", model="m1", usage=dict(USAGE))


def _setup(tmp_path, monkeypatch, *answers):
    """A signed-in client, three stored alerts, no Falcon and a fake model. Never the real configuration."""
    client = signed_in_client(tmp_path)
    provider = FakeProvider(*[_result(a) for a in (answers or [json.dumps(GOOD)])])
    monkeypatch.setattr(incident_report, "_edr_client", lambda: None)
    monkeypatch.setattr(incident_report, "_provider", lambda: provider)
    get_store().ingest([alert("cid:ind:a/1", "T"), alert("b", "T", minutes=5), alert("c", "U", minutes=10)])
    return client, provider


URL = "/api/incident-report/cid:ind:a/1"


def test_the_report_api_needs_a_login():
    response = TestClient(app, base_url="https://testserver").get("/api/incident-report/a")
    assert response.status_code in (401, 403)


def test_options_list_members_and_related(tmp_path, monkeypatch):
    client, provider = _setup(tmp_path, monkeypatch)
    body = client.get(URL).json()
    assert [r["id"] for r in body["members"]] == ["cid:ind:a/1", "b"]
    assert [r["id"] for r in body["related"]] == ["c"]
    assert body["refreshed"] is False and body["members"][0]["triaged"] is False
    assert body["members"][0]["severity"] == "High" and "2026" in body["members"][0]["time"]
    assert provider.calls == []  # listing spends nothing


def test_a_report_comes_back_with_one_ai_call(tmp_path, monkeypatch):
    client, provider = _setup(tmp_path, monkeypatch)
    response = client.post(URL, json={"extra_ids": ["c"]})
    assert response.status_code == 200
    document = response.json()["document"]
    assert len(provider.calls) == 1
    assert document["sections"][0]["number"] == "1" and document["notice"] is not None
    last = next(s for s in document["sections"] if s["number"] == "5")
    assert len(last["blocks"][0]["rows"]) == 3


def test_the_report_is_audited_and_costed(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch)
    assert client.post(URL, json={}).status_code == 200
    row = read_usage()[-1]
    assert (row["session_type"], row["input_tokens"]) == ("report", 10)
    events = [e for e in client.get("/api/audit").json()["events"] if e["kind"] == "report"]
    assert len(events) == 1 and events[0]["who"] == "admin" and "2 alert" in events[0]["summary"] and "Alert report" in events[0]["summary"]


def test_errors(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch, "nope", "nope")
    assert client.get("/api/incident-report/nope").status_code == 404
    assert client.post("/api/incident-report/nope", json={}).status_code == 404
    assert client.post(URL, json={"extra_ids": ["zzz"]}).status_code == 400

    bad = client.post(URL, json={})
    assert bad.status_code == 502 and "document" not in bad.json()

    def no_model():
        raise RuntimeError("No model is configured for the AI provider. Set one in Settings.")

    monkeypatch.setattr(incident_report, "_provider", no_model)
    refused = client.post(URL, json={})
    assert refused.status_code == 503 and "No model" in refused.json()["detail"]
