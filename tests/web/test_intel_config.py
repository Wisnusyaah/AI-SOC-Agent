"""The threat-intel keys form (Integrations): saved masked, kept when left alone, cleared on purpose, tested on request."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.web.routes import integrations as routes_integrations
from src.ai_controller.web.server import app
from src.integrations.intel.base import SourceResult
from src.integrations.intel.service import get_intel_service, reset_intel_service

from tests.web.test_integrations import FALCON, _client
from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
VT_KEY = "vt" + "0123456789abcdef" * 4
ABUSE_KEY = "abusech-key-0123456789"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
URL = "/api/integrations/intel/config"


def _saved(tmp_path):
    return json.loads((tmp_path / "config.json").read_text(encoding="utf-8")).get("intel")


def _form(**overrides):
    body = {"enabled": True, "virustotal_key": VT_KEY, "abusech_key": ABUSE_KEY, "vt_requests_per_minute": 4,
            "clear_virustotal": False, "clear_abusech": False}
    body.update(overrides)
    return body


def _seed(tmp_path, section):
    path = tmp_path / "config.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["intel"] = section
    path.write_text(json.dumps(data), encoding="utf-8")
    reset_intel_service()


# -- the form API --------------------------------------------------------------------
def test_the_form_needs_a_login():
    client = TestClient(app, base_url="https://testserver")
    assert client.get(URL).status_code in (401, 403)
    assert client.put(URL, json=_form()).status_code in (401, 403)


def test_an_unconfigured_form_comes_back_empty(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    config = client.get(URL).json()["config"]
    assert config["enabled"] is True and config["vt_requests_per_minute"] == 4
    assert (config["virustotal_key"], config["abusech_key"]) == ("", "")
    assert config["virustotal_set"] is False and config["abusech_set"] is False and config["storage"]["label"]


def test_the_form_never_returns_a_key_in_full(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"virustotal": {"api_key": VT_KEY}, "abusech": {"api_key": ABUSE_KEY}})
    response = client.get(URL)
    config = response.json()["config"]
    assert config["virustotal_set"] and config["abusech_set"] and "..." in config["virustotal_key"]
    assert VT_KEY not in response.text and ABUSE_KEY not in response.text


def test_saving_stores_the_keys_nested_and_turns_the_service_on(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    assert get_intel_service() is None
    response = client.put(URL, json=_form())
    assert response.status_code == 200, response.text
    assert VT_KEY not in response.text and ABUSE_KEY not in response.text  # masked in the reply
    saved = _saved(tmp_path)
    assert saved["virustotal"]["api_key"] == VT_KEY and saved["abusech"]["api_key"] == ABUSE_KEY
    assert saved["enabled"] is True and saved["vt_requests_per_minute"] == 4
    assert get_intel_service() is not None  # the next job picks it up, no restart


def test_a_masked_or_blank_key_keeps_the_saved_one(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"virustotal": {"api_key": VT_KEY}, "abusech": {"api_key": ABUSE_KEY}})
    masked = client.get(URL).json()["config"]
    response = client.put(URL, json=_form(virustotal_key=masked["virustotal_key"], abusech_key="  ", vt_requests_per_minute=10))
    assert response.status_code == 200, response.text
    saved = _saved(tmp_path)
    assert saved["virustotal"]["api_key"] == VT_KEY and saved["abusech"]["api_key"] == ABUSE_KEY
    assert saved["vt_requests_per_minute"] == 10


def test_a_key_can_be_cleared_on_purpose(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"virustotal": {"api_key": VT_KEY}, "abusech": {"api_key": ABUSE_KEY}})
    response = client.put(URL, json=_form(virustotal_key="", abusech_key="", clear_virustotal=True))
    assert response.status_code == 200
    saved = _saved(tmp_path)
    assert saved["virustotal"]["api_key"] == "" and saved["abusech"]["api_key"] == ABUSE_KEY
    assert client.get(URL).json()["config"]["virustotal_set"] is False


def test_switching_it_off_keeps_the_keys_but_stops_the_lookups(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    assert client.put(URL, json=_form()).status_code == 200
    assert client.put(URL, json=_form(virustotal_key="", abusech_key="", enabled=False)).status_code == 200
    assert _saved(tmp_path)["abusech"]["api_key"] == ABUSE_KEY and get_intel_service() is None


def test_other_settings_in_the_section_survive_a_save(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"note": "mine", "virustotal": {"api_key": VT_KEY, "extra": 1}})
    assert client.put(URL, json=_form(virustotal_key="")).status_code == 200
    saved = _saved(tmp_path)
    assert saved["note"] == "mine" and saved["virustotal"]["extra"] == 1


@pytest.mark.parametrize("override, field", [
    ({"virustotal_key": "has a space"}, "virustotal_key"),
    ({"abusech_key": "line\nbreak"}, "abusech_key"),
    ({"virustotal_key": "x" * 300}, "virustotal_key"),
    ({"vt_requests_per_minute": -1}, "vt_requests_per_minute"),
    ({"vt_requests_per_minute": 100000}, "vt_requests_per_minute"),
])
def test_a_bad_value_is_refused_and_nothing_is_overwritten(tmp_path, monkeypatch, override, field):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"virustotal": {"api_key": VT_KEY}})
    before = _saved(tmp_path)
    response = client.put(URL, json=_form(**override))
    assert response.status_code == 400 and field in response.json()["errors"]
    assert _saved(tmp_path) == before


# -- the card and its test -----------------------------------------------------------
def test_the_card_shows_whether_a_key_is_set_without_showing_it(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    cards = {c["id"]: c for c in client.get("/api/integrations").json()["integrations"]}
    assert cards["intel"]["configured"] is False
    _seed(tmp_path, {"abusech": {"api_key": ABUSE_KEY}})
    response = client.get("/api/integrations")
    card = {c["id"]: c for c in response.json()["integrations"]}["intel"]
    assert card["configured"] is True and "abuse.ch" in card["detail"] and ABUSE_KEY not in response.text
    _seed(tmp_path, {"enabled": False, "abusech": {"api_key": ABUSE_KEY}})
    assert {c["id"]: c for c in client.get("/api/integrations").json()["integrations"]}["intel"]["configured"] is False


class StubSource:
    def __init__(self, name, status="found", summary="ok"):
        self.name, self.status, self.summary, self.asked = name, status, summary, []

    def check(self, sha256, max_wait=20.0):
        self.asked.append(sha256)
        return SourceResult(self.name, self.status, self.summary)


class StubService:
    def __init__(self, *sources):
        self.sources = list(sources)


def test_the_test_asks_every_source_about_a_harmless_known_hash(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"abusech": {"api_key": ABUSE_KEY}})
    sources = [StubSource("VirusTotal", "skipped", "API key not set"), StubSource("MalwareBazaar"), StubSource("ThreatFox", "not_found", "not found")]
    monkeypatch.setattr(routes_integrations, "get_intel_service", lambda: StubService(*sources))
    result = client.post("/api/integrations/intel/test").json()
    assert result["ok"] is True
    assert [s.asked for s in sources] == [[EICAR]] * 3  # the EICAR test file: not private, not a real sample
    assert "MalwareBazaar" in result["message"] and "ThreatFox" in result["message"]
    assert ABUSE_KEY not in json.dumps(result)


def test_a_rejected_key_fails_the_test_and_names_the_source(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    _seed(tmp_path, {"abusech": {"api_key": ABUSE_KEY}})
    monkeypatch.setattr(routes_integrations, "get_intel_service", lambda: StubService(
        StubSource("MalwareBazaar", "error", "HTTP 401"), StubSource("ThreatFox")))
    result = client.post("/api/integrations/intel/test").json()
    assert result["ok"] is False and "MalwareBazaar" in result["message"] and "HTTP 401" in result["message"]


def test_the_test_needs_a_key(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, edr=FALCON)
    assert client.post("/api/integrations/intel/test").status_code == 400


# -- the page ------------------------------------------------------------------------
def test_the_intel_card_has_a_configure_form():
    index = render_template("index.html")
    script = (WEB / "static" / "js" / "pages" / "integrations_settings.js").read_text(encoding="utf-8")
    api = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
    for marker in ('id="integration-configure-intel"', 'id="intel-form"', 'id="intel-enabled"', 'id="intel-vt-key"',
                   'id="intel-abusech-key"', 'id="intel-vt-rpm"', 'id="intel-clear-vt"', 'id="intel-clear-abusech"', 'id="intel-save"'):
        assert marker in index, marker
    assert 'type="password"' in index[index.index('id="intel-vt-key"') - 40: index.index('id="intel-vt-key"') + 80]
    assert "['edr', 'intel'].includes(integration.id)" in script
    form_code = script[script.index("    bindIntelForm()") : script.index("    renderResult(")]
    assert "innerHTML" not in form_code
    assert "async getIntelConfig(" in api and "async saveIntelConfig(" in api
