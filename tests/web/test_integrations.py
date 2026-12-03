"""Unified integrations settings API (CrowdStrike Falcon, LLM, MCP)."""

import json

from fastapi.testclient import TestClient

from src.ai_controller.web import auth as auth_mod
from src.ai_controller.web.auth import SessionManagerAuth, WebAuthConfig, _login_failures, _sessions, hash_password
from src.ai_controller.web.server import app, initialize


TEST_PASSWORD = "test-password"

FALCON = {
    "edr_type": "falcon",
    "base_url": "https://api.us-2.crowdstrike.com",
    "api_key": "real-falcon-client-id",
    "additional_params": {"client_secret": "real-falcon-client-secret"},
}

PLACEHOLDER_FALCON = {
    "edr_type": "falcon",
    "base_url": "https://api.crowdstrike.com",
    "api_key": "your-falcon-client-id-here",
    "additional_params": {"client_secret": "your-falcon-client-secret-here"},
}


def _client(tmp_path, monkeypatch, edr=None):
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "edr": edr or PLACEHOLDER_FALCON,
                "llm": {
                    "provider": "custom",
                    "custom": {
                        "base_url": "http://127.0.0.1:11434/v1",
                        "model": "local-model",
                    },
                },
                "mcp": {"enabled": True, "host": "127.0.0.1", "port": 8082},
                "web": {
                    "username": "admin",
                    "password": hash_password(TEST_PASSWORD),
                    "session_secret": "test-session-secret-value-minimum-32-chars-long",
                },
            }
        )
    )
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(config_path))
    _sessions.clear()
    _login_failures.clear()
    initialize(
        config_storage_dir=str(tmp_path / "sessions"),
        debug_ui=False,
        mcp_auto_start=False,
        cookie_secure=True,
    )
    auth_mod._auth = SessionManagerAuth(
        WebAuthConfig(
            username="admin",
            password=hash_password(TEST_PASSWORD),
            session_secret="test-session-secret-value-minimum-32-chars-long",
            session_ttl_seconds=43200,
            cookie_secure=True,
        )
    )
    client = TestClient(app, base_url="https://testserver")
    client.post("/api/auth/login", json={"username": "admin", "password": TEST_PASSWORD})
    return client


def test_lists_falcon_intel_llm_and_mcp_without_secrets(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)

    response = client.get("/api/integrations")
    assert response.status_code == 200, response.text
    body = response.json()
    ids = {item["id"] for item in body["integrations"]}
    assert ids == {"edr", "intel", "llm", "mcp"}
    falcon = next(item for item in body["integrations"] if item["id"] == "edr")
    assert falcon["name"] == "CrowdStrike Falcon"
    assert falcon["configured"] is True
    assert falcon["detail"] == "api.us-2.crowdstrike.com"
    assert "real-falcon-client-id" not in response.text
    assert "real-falcon-client-secret" not in response.text


def test_placeholder_falcon_credentials_are_not_configured(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    body = client.get("/api/integrations").json()
    falcon = next(item for item in body["integrations"] if item["id"] == "edr")
    assert falcon["configured"] is False


def test_falcon_card_authenticates_with_the_saved_client(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    seen = {}

    def fake_authenticate(self, force=False):
        seen.update(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            force=force,
        )
        return "token"

    monkeypatch.setattr(
        "src.integrations.edr.falcon.falcon_http.FalconHttpClient._authenticate", fake_authenticate
    )
    response = client.post("/api/integrations/edr/test")
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True
    assert seen == {
        "base_url": "https://api.us-2.crowdstrike.com",
        "client_id": "real-falcon-client-id",
        "client_secret": "real-falcon-client-secret",
        "force": True,
    }
    assert "real-falcon-client-secret" not in response.text


def test_falcon_card_reports_rejected_credentials(tmp_path, monkeypatch):
    from src.core.errors import IntegrationError

    client = _client(tmp_path, monkeypatch, edr=FALCON)

    def reject(self, force=False):
        raise IntegrationError("Falcon auth failed (401): invalid client")

    monkeypatch.setattr("src.integrations.edr.falcon.falcon_http.FalconHttpClient._authenticate", reject)
    response = client.post("/api/integrations/edr/test")
    assert response.status_code == 200
    assert response.json()["ok"] is False
    assert "401" in response.json()["message"]


def test_unconfigured_integration_test_is_explained(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    response = client.post("/api/integrations/edr/test")
    assert response.status_code == 400
    assert "not configured" in response.json()["detail"]


def test_removed_integrations_are_unknown(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    for removed in ("thehive", "iris", "netbox", "cti", "engineering", "elastic"):
        assert client.post(f"/api/integrations/{removed}/test").status_code == 404
