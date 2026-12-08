"""Setup wizard: fresh boot, golden-path mapping, and placeholder skips."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.ai_controller.web import auth as auth_mod
from src.ai_controller.web.auth import (
    _login_failures,
    _sessions,
    hash_password,
    setup_required,
)
from src.ai_controller.web.server import app, initialize
from src.mcp.factory import config_file_path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = json.loads((ROOT / "config.json.example").read_text(encoding="utf-8"))
PASSWORD = "onboarding-test-password"


def _fresh_client(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(EXAMPLE), encoding="utf-8")
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    monkeypatch.setattr("src.core.config_storage.STARTING_CONFIG_FILE", str(ROOT / "config.json.example"))
    _sessions.clear()
    _login_failures.clear()
    auth_mod._auth = None
    initialize(
        config_storage_dir=str(tmp_path / "sessions"),
        debug_ui=False,
        mcp_auto_start=False,
        cookie_secure=True,
    )
    return TestClient(app, base_url="https://testserver"), config_path


def _signed_in_client(tmp_path, monkeypatch):
    config = json.loads(json.dumps(EXAMPLE))
    config["web"]["password"] = hash_password(PASSWORD)
    config["web"]["session_secret"] = "test-session-secret-value-minimum-32-chars-long"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    monkeypatch.setattr("src.core.config_storage.STARTING_CONFIG_FILE", str(ROOT / "config.json.example"))
    _sessions.clear()
    _login_failures.clear()
    auth_mod._auth = None
    initialize(
        config_storage_dir=str(tmp_path / "sessions"),
        debug_ui=False,
        mcp_auto_start=False,
        cookie_secure=True,
    )
    return TestClient(app, base_url="https://testserver"), config_path


def test_fresh_install_opens_setup(tmp_path, monkeypatch):
    client, _ = _fresh_client(tmp_path, monkeypatch)
    assert setup_required() is True
    home = client.get("/", follow_redirects=False)
    assert home.status_code == 302
    assert home.headers["location"] == "/setup"
    status = client.get("/api/setup/status")
    assert status.status_code == 200
    assert status.json()["setup_required"] is True
    page = client.get("/setup")
    assert page.status_code == 200
    assert "Skip for now" in page.text
    schema = client.get("/api/setup/schema")
    assert schema.status_code == 200
    ids = [step["id"] for step in schema.json()["steps"]]
    assert ids[0] == "welcome"
    assert ids == ["welcome", "security", "edr", "ai", "review", "done"]


def test_existing_password_is_not_gated(tmp_path, monkeypatch):
    client, _ = _signed_in_client(tmp_path, monkeypatch)
    assert setup_required() is False
    home = client.get("/", follow_redirects=False)
    assert home.status_code == 302
    assert home.headers["location"].startswith("/login")
    blocked = client.get("/api/setup/status")
    assert blocked.status_code == 401


def test_wizard_reaches_configured_sections(tmp_path, monkeypatch):
    client, config_path = _fresh_client(tmp_path, monkeypatch)
    initial = json.loads(config_path.read_text(encoding="utf-8"))
    initial["edr"]["additional_params"]["ngsiem_repository"] = "tenant_repo"
    config_path.write_text(json.dumps(initial), encoding="utf-8")
    assert client.post("/api/setup/steps/welcome", json={"action": "next", "values": {}}).status_code == 200

    security = client.post(
        "/api/setup/steps/security",
        json={
            "action": "save",
            "values": {
                "username": "admin",
                "password": PASSWORD,
                "confirm_password": PASSWORD,
                "session_ttl_seconds": 43200,
            },
        },
    )
    assert security.status_code == 200, security.text

    edr = client.post(
        "/api/setup/steps/edr",
        json={
            "action": "save",
            "values": {
                "cloud": "eu-1",
                "client_id": "falcon-test-client-id",
                "client_secret": "falcon-test-client-secret",
            },
        },
    )
    assert edr.status_code == 200, edr.text

    ai = client.post(
        "/api/setup/steps/ai",
        json={
            "action": "save",
            "values": {
                "provider": "openwebui",
                "base_url": "http://10.10.10.82:8080",
                "api_key": "openwebui-test-token",
                "model": "auto",
                "enabled": True,
                "auto_start": True,
                "port": 8082,
                "tls": False,
                "public_url": "http://10.10.10.33:8082/mcp",
                "mcp_api_token": "mcp-test-token",
            },
        },
    )
    assert ai.status_code == 200, ai.text
    done = client.post("/api/setup/complete")
    assert done.status_code == 200, done.text

    saved = json.loads(config_path.read_text(encoding="utf-8"))
    assert saved["edr"]["edr_type"] == "falcon"
    assert saved["edr"]["base_url"] == "https://api.eu-1.crowdstrike.com"
    assert saved["edr"]["api_key"] == "falcon-test-client-id"
    assert saved["edr"]["additional_params"]["client_secret"] == "falcon-test-client-secret"
    assert saved["edr"]["additional_params"]["ngsiem_repository"] == "tenant_repo"
    assert saved["edr"]["verify_ssl"] is True
    assert saved["mcp"]["host"] == "0.0.0.0"
    assert saved["mcp"]["tls"] is False
    assert saved["mcp"]["api_token"] == "mcp-test-token"
    assert saved["llm"]["provider"] == "openwebui"
    assert saved["llm"]["openwebui"]["model"] == "auto"
    assert saved["llm"]["openwebui"]["mcp_server_id"] == "samigpt-mcp"
    assert saved["web"]["username"] == "admin"
    assert saved["web"]["password"].startswith("$argon2id$")
    assert saved["web"]["password"] != PASSWORD
    assert len(saved["web"]["session_secret"]) >= 32
    assert saved["setup"]["completed"] is True
    # Removed integrations never come back.
    for gone in ("thehive", "iris", "elastic", "cti", "netbox", "eng"):
        assert gone not in saved
    schema = client.get("/api/setup/schema")
    assert "falcon-test-client-secret" not in schema.text
    assert "falcon-test-client-id" not in schema.text


def test_edr_step_requires_credentials_and_skip_keeps_placeholder(tmp_path, monkeypatch):
    client, config_path = _fresh_client(tmp_path, monkeypatch)
    security = client.post(
        "/api/setup/steps/security",
        json={
            "action": "save",
            "values": {
                "username": "admin",
                "password": PASSWORD,
                "confirm_password": PASSWORD,
                "session_ttl_seconds": 43200,
            },
        },
    )
    assert security.status_code == 200, security.text
    missing = client.post(
        "/api/setup/steps/edr",
        json={"action": "save", "values": {"cloud": "us-1", "client_id": "", "client_secret": ""}},
    )
    assert missing.status_code in {400, 422}
    errors = missing.json().get("errors") or {}
    assert "client_id" in errors and "client_secret" in errors

    skipped = client.post("/api/setup/steps/edr", json={"action": "skip", "values": {}})
    assert skipped.status_code == 200
    saved = json.loads(config_path.read_text(encoding="utf-8"))
    assert saved["edr"] == EXAMPLE["edr"]


def test_mcp_config_path_follows_env(monkeypatch, tmp_path):
    target = tmp_path / "isolated.json"
    monkeypatch.setenv("SAMIGPT_CONFIG_FILE", str(target))
    assert config_file_path() == target
