"""The Falcon settings form (Integrations), and the setup wizard no longer wiping saved settings."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.web.routes import integrations as routes_integrations
from src.ai_controller.web.server import app
from src.ai_controller.web.setup_wizard import apply_step
from src.triage import service as service_module

from tests.web.test_integrations import FALCON, PLACEHOLDER_FALCON, _client
from src.ai_controller.web.page_loader import render_template

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "src" / "ai_controller" / "web"
CLIENT_ID = "0123456789abcdef0123456789abcdef"
SECRET = "S3cretS3cretS3cretS3cretS3cretS3cret0"


@pytest.fixture
def ok_test(monkeypatch):
    """Do not call Falcon: pretend the credentials authenticate."""
    calls = []

    def fake(edr):
        calls.append(edr)
        return {"success": True, "ok": True, "level": "success", "message": "Authenticated to Falcon at api.us-2.crowdstrike.com."}

    monkeypatch.setattr(routes_integrations, "_test_falcon", fake)
    return calls


def _saved(tmp_path):
    return json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))


def _form(**overrides):
    body = {"cloud": "us-2", "base_url": "", "client_id": CLIENT_ID, "client_secret": SECRET, "verify_ssl": True}
    body.update(overrides)
    return body


# -- the form API ------------------------------------------------------------------
def test_the_form_needs_a_login():
    client = TestClient(app, base_url="https://testserver")
    assert client.get("/api/integrations/edr/config").status_code in (401, 403)
    assert client.put("/api/integrations/edr/config", json=_form()).status_code in (401, 403)


def test_an_unconfigured_form_comes_back_empty(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    config = client.get("/api/integrations/edr/config").json()["config"]
    assert (config["client_id"], config["client_secret"]) == ("", "")
    assert config["client_id_set"] is False and config["client_secret_set"] is False


def test_the_form_never_returns_a_secret_in_full(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    response = client.get("/api/integrations/edr/config")
    config = response.json()["config"]
    assert config["cloud"] == "us-2" and config["client_id_set"] and config["client_secret_set"]
    assert "real-falcon-client-secret" not in response.text and "real-falcon-client-id" not in response.text
    assert "..." in config["client_secret"]


def test_saving_stores_the_credentials_and_tests_them(tmp_path, monkeypatch, ok_test):
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    response = client.put("/api/integrations/edr/config", json=_form())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["test"]["ok"] is True and "Authenticated" in body["test"]["message"]
    assert SECRET not in response.text and CLIENT_ID not in response.text  # masked in the reply

    edr = _saved(tmp_path)["edr"]
    assert edr["api_key"] == CLIENT_ID and edr["additional_params"]["client_secret"] == SECRET
    assert edr["base_url"] == "https://api.us-2.crowdstrike.com"
    assert set(edr["additional_params"]) == {"client_secret"}
    assert ok_test[0]["api_key"] == CLIENT_ID  # the saved credentials are what got tested

    cards = {card["id"]: card for card in client.get("/api/integrations").json()["integrations"]}
    assert cards["edr"]["configured"] is True


def test_the_form_says_how_the_secrets_are_stored(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    storage = client.get("/api/integrations/edr/config").json()["config"]["storage"]
    assert storage["mode"] == "plaintext"  # tests run with protection off
    monkeypatch.setenv("SAMIGPT_SECRET_PROTECTION", "auto")
    storage = client.get("/api/integrations/edr/config").json()["config"]["storage"]
    assert storage["mode"] in {"dpapi", "plaintext"} and storage["label"]


def test_a_masked_value_keeps_the_saved_secret(tmp_path, monkeypatch, ok_test):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    masked = client.get("/api/integrations/edr/config").json()["config"]
    response = client.put(
        "/api/integrations/edr/config",
        json=_form(cloud="eu-1", client_id=masked["client_id"], client_secret=masked["client_secret"]),
    )
    assert response.status_code == 200, response.text
    edr = _saved(tmp_path)["edr"]
    assert edr["api_key"] == "real-falcon-client-id" and edr["additional_params"]["client_secret"] == "real-falcon-client-secret"
    assert edr["base_url"] == "https://api.eu-1.crowdstrike.com"


def test_missing_credentials_are_refused_and_nothing_is_overwritten(tmp_path, monkeypatch, ok_test):
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    before = _saved(tmp_path)["edr"]
    response = client.put("/api/integrations/edr/config", json=_form(client_id="", client_secret=""))
    assert response.status_code == 400
    assert "client_id" in response.json()["errors"] and "client_secret" in response.json()["errors"]
    assert "required" in response.json()["detail"]
    assert _saved(tmp_path)["edr"] == before and ok_test == []


def test_a_custom_url_must_be_https(tmp_path, monkeypatch, ok_test):
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    response = client.put("/api/integrations/edr/config", json=_form(cloud="custom", base_url="http://falcon.local"))
    assert response.status_code == 400 and "https" in response.json()["detail"]


def test_credentials_that_do_not_work_are_saved_but_reported(tmp_path, monkeypatch):
    def boom(edr):
        raise RuntimeError("Falcon rejected the credentials (401)")

    monkeypatch.setattr(routes_integrations, "_test_falcon", boom)
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    response = client.put("/api/integrations/edr/config", json=_form())
    assert response.status_code == 200
    test = response.json()["test"]
    assert test["ok"] is False and "401" in test["message"]
    assert _saved(tmp_path)["edr"]["api_key"] == CLIENT_ID  # the user can fix it and test again


GOOD_ID = "0123456789abcdef0123456789abcdef"
GOOD_SECRET = "Ab3dEf6hIj9lMn2pQr5tUv8xYz1CdEfGhIjKlMnO"  # 40 letters and digits


def test_a_correctly_shaped_credential_gets_no_hint():
    assert len(GOOD_SECRET) == 40
    assert routes_integrations.credential_hints(GOOD_ID, GOOD_SECRET) == []


def test_extra_text_pasted_with_the_secret_is_pointed_out_without_repeating_it():
    """The real case: the secret was pasted together with a time, '15:45'."""
    bad = GOOD_SECRET + "15:45"
    hints = " ".join(routes_integrations.credential_hints(GOOD_ID, bad))
    assert "45 characters" in hints and "40 letters and digits" in hints and "characters other than letters and digits" in hints
    assert bad not in hints and GOOD_SECRET not in hints and "15:45" not in hints


def test_other_odd_shapes_are_pointed_out():
    hints = routes_integrations.credential_hints("short", GOOD_SECRET[:30])
    assert any("client ID has 5 characters" in h for h in hints)
    assert any("client secret has 30 characters" in h for h in hints)
    assert any("same value" in h for h in routes_integrations.credential_hints(GOOD_ID, GOOD_ID))


def test_a_failed_test_explains_the_likely_cause(tmp_path, monkeypatch):
    from src.core.errors import IntegrationError
    from src.integrations.edr.falcon import falcon_http

    def reject(self, force=False):
        raise IntegrationError("Falcon auth failed (403): Client authentication failed")

    monkeypatch.setattr(falcon_http.FalconHttpClient, "_authenticate", reject)
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    secret = GOOD_SECRET + "15:45"
    response = client.put("/api/integrations/edr/config", json=_form(client_id=GOOD_ID, client_secret=secret))
    message = response.json()["test"]["message"]
    assert message.startswith("Saved, but the connection test failed")
    assert "45 characters" in message and "Falcon answered" in message and "403" in message
    assert secret not in response.text and GOOD_SECRET not in response.text


def test_saving_makes_the_triage_controls_look_again(tmp_path, monkeypatch, ok_test):
    service = service_module.get_service()
    service._ready = (0.0, {"poller": {"ok": False, "reason": "Falcon is not configured."}})
    client = _client(tmp_path, monkeypatch, edr=PLACEHOLDER_FALCON)
    assert client.put("/api/integrations/edr/config", json=_form()).status_code == 200
    assert service._ready is None


# -- the page ------------------------------------------------------------------------
def test_the_falcon_card_has_a_configure_form():
    index = render_template("index.html")
    script = (WEB / "static" / "js" / "pages" / "integrations_settings.js").read_text(encoding="utf-8")
    api = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
    for marker in ('id="integration-configure-edr"', 'id="edr-form"', 'id="edr-client-id"', 'id="edr-client-secret"', 'id="edr-cloud"', 'id="edr-save"'):
        assert marker in index, marker
    assert "['edr', 'intel'].includes(integration.id)" in script
    form_code = script[script.index("    bindEdrForm()") : script.index("    renderResult(")]
    assert "innerHTML" not in form_code  # what the server returns is shown as text only
    assert "async getEdrConfig(" in api and "async saveEdrConfig(" in api and "method: 'PUT'" in api
    assert "elasticClusters" not in script and "netboxSettings" not in script


# -- the wizard must not wipe what is already saved ----------------------------------------
@pytest.fixture
def config_file(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setattr("src.core.config_storage.CONFIG_FILE", str(path))
    monkeypatch.setattr("src.core.config_storage.STARTING_CONFIG_FILE", str(ROOT / "config.json.example"))
    example = json.loads((ROOT / "config.json.example").read_text(encoding="utf-8"))

    def write(**sections):
        data = json.loads(json.dumps(example))
        data.update(sections)
        path.write_text(json.dumps(data), encoding="utf-8")

    def read():
        return json.loads(path.read_text(encoding="utf-8"))

    write()
    return SimpleNamespaceFile(write, read, example)


class SimpleNamespaceFile:
    def __init__(self, write, read, example):
        self.write, self.read, self.example = write, read, example


def test_skipping_the_falcon_step_keeps_saved_credentials(config_file):
    config_file.write(edr={
        "edr_type": "falcon", "base_url": "https://api.us-2.crowdstrike.com", "api_key": CLIENT_ID,
        "additional_params": {"client_secret": SECRET, "read_only": True},
    })
    result = apply_step("edr", "skip")
    assert result["success"]
    saved = config_file.read()
    assert saved["edr"]["api_key"] == CLIENT_ID and saved["edr"]["additional_params"]["client_secret"] == SECRET
    assert "edr" not in saved["setup"]["skipped"]


def test_skipping_the_falcon_step_with_nothing_saved_still_leaves_the_placeholder(config_file):
    apply_step("edr", "skip")
    saved = config_file.read()
    assert saved["edr"] == config_file.example["edr"] and "edr" in saved["setup"]["skipped"]


def test_skipping_the_ai_step_keeps_a_configured_provider(config_file):
    llm = json.loads(json.dumps(config_file.example["llm"]))
    llm["provider"] = "openai"
    llm["openai"].update({"api_key": "sk-real-key-value", "model": "gpt-4o"})
    llm["system_prompt"] = "My own prompt"
    config_file.write(llm=llm, mcp={**config_file.example["mcp"], "api_token": "keep-this-token"})
    assert apply_step("ai", "skip")["success"]
    saved = config_file.read()
    assert saved["llm"]["openai"]["api_key"] == "sk-real-key-value" and saved["llm"]["system_prompt"] == "My own prompt"
    assert saved["mcp"]["api_token"] == "keep-this-token"
    assert "ai" not in saved["setup"]["skipped"]


def test_saving_the_ai_step_keeps_the_other_settings(config_file):
    llm = json.loads(json.dumps(config_file.example["llm"]))
    llm["openrouter"].update({"api_key": "or-real-key-value", "model": "some/model"})
    llm["system_prompt"] = "My own prompt"
    llm["max_tool_iterations"] = 7
    config_file.write(llm=llm)
    result = apply_step("ai", "save", {
        "provider": "openai", "api_key": "sk-new-key-value", "base_url": "https://api.openai.com/v1", "model": "gpt-4o",
    })
    assert result["success"], result
    saved = config_file.read()["llm"]
    assert saved["provider"] == "openai" and saved["openai"]["api_key"] == "sk-new-key-value"
    assert saved["openrouter"]["api_key"] == "or-real-key-value"  # another provider's settings survive
    assert saved["system_prompt"] == "My own prompt" and saved["max_tool_iterations"] == 7
