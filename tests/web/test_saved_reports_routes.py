"""Saved reports: made with the report, listed, reopened, corrected and deleted."""

import copy
import json

from fastapi.testclient import TestClient

from src.ai_controller.web.routes import saved_reports
from src.ai_controller.web.server import app
from tests.reports.test_narrative import GOOD
from tests.web.test_incident_report_routes import URL, _setup


def make(client):
    body = client.post(URL, json={}).json()
    assert body["saved"] is True
    return body["id"], body["document"]


def test_the_saved_reports_api_needs_a_login():
    client = TestClient(app, base_url="https://testserver")
    for call in (lambda: client.get("/api/saved-reports"), lambda: client.get("/api/saved-reports/x"),
                 lambda: client.put("/api/saved-reports/x", json={}), lambda: client.delete("/api/saved-reports/x")):
        assert call().status_code in (401, 403)


def test_making_a_report_saves_it(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch)
    report_id, document = make(client)
    rows = client.get("/api/saved-reports").json()["reports"]
    assert [r["id"] for r in rows] == [report_id]
    assert (rows[0]["alert_count"], rows[0]["priority"], rows[0]["title"]) == (2, "P2", document["title"])
    opened = client.get(f"/api/saved-reports/{report_id}").json()["report"]
    assert opened["document"] == document and opened["detection_id"] == "cid:ind:a/1"


def test_a_report_is_still_returned_when_saving_fails(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch)

    def broken():
        raise RuntimeError("database is down")

    monkeypatch.setattr(saved_reports, "_store", broken)
    response = client.post(URL, json={})
    body = response.json()
    assert response.status_code == 200 and body["saved"] is False and body["id"] is None
    assert body["document"]["sections"][0]["number"] == "1"


def test_a_correction_is_saved_for_that_report_only(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch, json.dumps(GOOD), json.dumps(GOOD))
    first, document = make(client)
    second, _ = make(client)
    edited = copy.deepcopy(document)
    edited["sections"][0]["blocks"][0]["text"] = "Dikoreksi analis."
    assert client.put(f"/api/saved-reports/{first}", json={"document": edited}).status_code == 200
    assert client.get(f"/api/saved-reports/{first}").json()["report"]["document"]["sections"][0]["blocks"][0]["text"] == "Dikoreksi analis."
    assert client.get(f"/api/saved-reports/{second}").json()["report"]["document"] == document
    assert client.put("/api/saved-reports/nope", json={"document": edited}).status_code == 404
    bad = client.put(f"/api/saved-reports/{first}", json={"document": {"title": 1}})
    assert bad.status_code == 400
    assert client.put(f"/api/saved-reports/{first}", json={}).status_code == 422
    assert client.get(f"/api/saved-reports/{first}").json()["report"]["document"] == edited


def test_delete_removes_it_from_the_list_and_opening_it_is_404(tmp_path, monkeypatch):
    client, _ = _setup(tmp_path, monkeypatch)
    report_id, _ = make(client)
    assert client.delete(f"/api/saved-reports/{report_id}").json() == {"success": True}
    assert client.get("/api/saved-reports").json()["reports"] == []
    opened = client.get(f"/api/saved-reports/{report_id}")
    assert opened.status_code == 404 and "not found" in opened.json()["detail"]
    assert client.delete(f"/api/saved-reports/{report_id}").status_code == 404
