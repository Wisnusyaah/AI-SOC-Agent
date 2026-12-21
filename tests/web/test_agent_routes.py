"""/api/agent: edit the soul and the skills from the console, with an audit trail."""

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.web.server import app

from tests.web.helpers import signed_in_client

REPO = Path(__file__).resolve().parents[2]
BODY = {
    "name": "ransomware", "order": 20, "match": [{"field": "name", "pattern": "*Shadow*"}], "context": "Konteks.",
    "checks": [{"id": "aktor", "mandatory": True, "question": "Siapa?"}],
}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    target = tmp_path / "agent"
    shutil.copytree(REPO / "agent", target, ignore=shutil.ignore_patterns("history"))
    monkeypatch.setenv("SAMIGPT_AGENT_DIR", str(target))
    return target


@pytest.fixture
def client(tmp_path, folder):
    return signed_in_client(tmp_path / "web")


def skill(client, name):
    return next(s for s in client.get("/api/agent").json()["skills"] if s["name"] == name)


def agent_events(client):
    return [e for e in client.get("/api/audit").json()["events"] if e["kind"] == "agent"]


@pytest.mark.parametrize("method, path", [
    ("get", "/api/agent"), ("put", "/api/agent/soul"), ("post", "/api/agent/skills"),
    ("put", "/api/agent/skills/default"), ("delete", "/api/agent/skills/default?digest=x"),
    ("get", "/api/agent/skills/default/prompt"), ("get", "/api/agent/history/soul"),
    ("get", "/api/agent/history/soul/x"), ("post", "/api/agent/history/soul/restore"),
])
def test_every_agent_route_needs_a_login(folder, method, path):
    response = getattr(TestClient(app, base_url="https://testserver"), method)(path)
    assert response.status_code in (401, 403)


def test_overview_lists_the_files(client):
    body = client.get("/api/agent").json()
    assert body["success"] is True and body["soul"]["text"]
    assert [s["name"] for s in body["skills"]] == ["dlp-removal", "sensor-test", "ml-file", "custom-ioa", "default"]
    assert body["deleted"] == [] and "tactic" in body["match_fields"]


def test_create_edit_delete_restore_through_the_api(client, folder):
    created = client.post("/api/agent/skills", json=BODY)
    assert created.status_code == 200 and created.json()["target"] == "ransomware"
    digest = created.json()["new_digest"]
    assert "## Skill: ransomware" in client.get("/api/agent/skills/ransomware/prompt").json()["prompt"]

    changed = client.put("/api/agent/skills/ransomware", json={**BODY, "context": "Baru.", "digest": digest})
    assert changed.status_code == 200 and changed.json()["old_digest"] == digest
    (version,) = client.get("/api/agent/history/ransomware").json()["versions"]
    assert "Konteks." in client.get(f"/api/agent/history/ransomware/{version['version']}").json()["text"]

    deleted = client.delete("/api/agent/skills/ransomware", params={"digest": changed.json()["new_digest"]})
    assert deleted.status_code == 200 and not (folder / "skills" / "20-ransomware.md").exists()
    assert client.get("/api/agent").json()["deleted"] == ["ransomware"]

    restored = client.post("/api/agent/history/ransomware/restore", json={"version": version["version"]})
    assert restored.status_code == 200 and skill(client, "ransomware")["context"] == "Konteks."


def test_the_soul_can_be_saved(client, folder):
    digest = client.get("/api/agent").json()["soul"]["digest"]
    saved = client.put("/api/agent/soul", json={"text": "Tegas dan singkat.", "digest": digest})
    assert saved.status_code == 200
    assert client.get("/api/agent").json()["soul"]["text"] == "Tegas dan singkat."


def test_bad_input_is_400_stale_409_unknown_404_and_nothing_changes(client, folder):
    path = folder / "skills" / "10-dlp-removal.md"
    before = path.read_bytes()
    bad = client.post("/api/agent/skills", json={**BODY, "name": "Nama Salah"})
    assert bad.status_code == 400 and "Nama" in bad.json()["detail"]
    stale = client.put("/api/agent/skills/dlp-removal", json={**BODY, "name": "dlp-removal", "digest": "000000000000"})
    assert stale.status_code == 409 and stale.json()["detail"] == "File sudah berubah, muat ulang."
    assert client.put("/api/agent/skills/tidak-ada", json={**BODY, "digest": "x"}).status_code == 404
    assert client.get("/api/agent/skills/tidak-ada/prompt").status_code == 404
    assert path.read_bytes() == before and not (folder / "skills" / "20-ransomware.md").exists()


@pytest.mark.parametrize("name", ["%2E%2E", "..%2F..%2Fconfig", "A", "a.md"])  # a bare ".." is removed by the client itself
def test_a_traversal_name_is_refused(client, folder, name):
    response = client.get(f"/api/agent/history/{name}")
    assert response.status_code in (400, 404)


def test_each_change_is_audited_with_who_and_digests(client):
    created = client.post("/api/agent/skills", json=BODY).json()
    client.delete("/api/agent/skills/ransomware", params={"digest": created["new_digest"]})
    (version,) = client.get("/api/agent/history/ransomware").json()["versions"]
    client.post("/api/agent/history/ransomware/restore", json={"version": version["version"]})
    soul = client.get("/api/agent").json()["soul"]["digest"]
    client.put("/api/agent/soul", json={"text": "x", "digest": soul})
    events = agent_events(client)
    assert sorted(e["outcome"] for e in events) == ["created", "deleted", "restored", "saved"]
    made = next(e for e in events if e["outcome"] == "created")
    assert made["who"] == "admin" and "ransomware" in made["summary"] and created["new_digest"] in made["summary"]
    assert any("soul" in e["summary"] and soul in e["summary"] for e in events)


def test_a_refused_change_is_not_audited(client):
    client.post("/api/agent/skills", json={**BODY, "name": "dlp-removal"})
    client.put("/api/agent/soul", json={"text": "x", "digest": "000000000000"})
    assert agent_events(client) == []
