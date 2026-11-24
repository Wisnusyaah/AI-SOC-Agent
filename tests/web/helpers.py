"""Shared helper for web tests: a TestClient that is already signed in."""

from fastapi.testclient import TestClient

from src.ai_controller.web import auth as auth_mod
from src.ai_controller.web.auth import (
    COOKIE_NAME,
    SessionManagerAuth,
    WebAuthConfig,
    _login_failures,
    _sessions,
    hash_password,
)
from src.ai_controller.web.server import app, initialize

TEST_PASSWORD = "test-password"


def signed_in_client(tmp_path) -> TestClient:
    _sessions.clear()
    _login_failures.clear()
    initialize(config_storage_dir=str(tmp_path), debug_ui=False, mcp_auto_start=False, cookie_secure=True)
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
    login = client.post("/api/auth/login", json={"username": "admin", "password": TEST_PASSWORD})
    assert login.status_code == 200
    assert COOKIE_NAME in client.cookies
    return client
