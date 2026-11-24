"""The Triage page is wired into the shell, and its script never puts untrusted text in as HTML."""

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
INDEX = (WEB / "templates" / "index.html").read_text(encoding="utf-8")
APP_JS = (WEB / "static" / "app.js").read_text(encoding="utf-8")
API_JS = (WEB / "static" / "api.js").read_text(encoding="utf-8")
TRIAGE_JS = (WEB / "static" / "triage.js").read_text(encoding="utf-8")
TRIAGE_CSS = (WEB / "static" / "css" / "triage.css").read_text(encoding="utf-8")


def test_the_page_is_in_the_shell():
    for marker in (
        'id="nav-triage"', 'data-nav="triage"', 'id="triage-content"', 'id="triage-pipeline"',
        'id="triage-segments"', 'id="triage-table"', 'id="triage-detail"', 'id="triage-refresh"',
        "/static/triage.js", "/static/css/triage.css",
    ):
        assert marker in INDEX, marker


def test_the_page_is_loaded_before_the_app_and_registered():
    assert INDEX.index("/static/triage.js") < INDEX.index("/static/app.js")
    assert "'triage'" in APP_JS and "new TriageManager(this)" in APP_JS
    assert "triageManager.load()" in APP_JS and "triageManager.stop()" in APP_JS


def test_the_api_client_has_every_call_the_page_makes():
    for name in re.findall(r"api\.(get[A-Za-z]+)\(", TRIAGE_JS):
        assert f"async {name}(" in API_JS, name
    for path in ("/api/triage/summary", "/api/triage/findings", "/api/triage/jobs", "/api/detection-store/summary"):
        assert path in API_JS, path


def test_alert_and_model_text_is_never_inserted_as_html():
    """Command lines, hostnames and model answers are attacker-influenced: textContent only."""
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in TRIAGE_JS, forbidden


def test_the_page_can_only_start_stop_and_requeue():
    """No way to touch endpoints or edit findings: the write calls are controlTriage (/service/<part>/<action>) and retriageDetection."""
    assert "method:" not in TRIAGE_JS  # the page itself never builds a request
    assert TRIAGE_JS.count("controlTriage(") == 1
    assert not re.search(r"\b(isolate|approve|kill|contain host)\b", TRIAGE_JS.lower().replace("consider containing", ""))
    start = API_JS.index("async controlTriage(")
    block = API_JS[start : API_JS.index("\n    }\n", start)]
    assert "/api/triage/service/${part}/${action}" in block and "method: 'POST'" in block


def test_the_controls_are_in_the_page_and_wired():
    for marker in (
        'id="triage-poller-toggle"', 'id="triage-worker-toggle"', 'id="triage-interval"', 'id="triage-hours"', 'id="triage-scope"', 'id="triage-max"',
        'id="triage-concurrency"', 'id="triage-held-note"', 'id="triage-poller-info"', 'id="triage-worker-info"',
    ):
        assert marker in INDEX, marker
    for call in ("getTriageService", "controlTriage"):
        assert f"async {call}(" in API_JS
    assert "window.confirm(" in TRIAGE_JS  # starting the worker spends tokens: ask first when alerts are waiting


def test_colours_come_from_theme_tokens():
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", TRIAGE_CSS), "use var(--color-*) so every theme works"


def test_the_agreement_line_the_chips_and_triage_again_are_wired():
    assert 'id="triage-agreement"' in INDEX
    for marker in ("agreement", "blind", "emails_masked", "blocked_tools", "Triage again"):
        assert marker in TRIAGE_JS, marker
    assert TRIAGE_JS.count("retriageDetection(") == 1
    assert TRIAGE_JS.count("window.confirm(") >= 2  # starting the worker and triaging again both spend tokens


def test_triage_again_posts_only_to_the_retriage_route():
    start = API_JS.index("async retriageDetection(")
    block = API_JS[start : API_JS.index("\n    }\n", start)]
    assert "/api/triage/detections/${encodeURIComponent(detectionId)}/retriage" in block
    assert "method: 'POST'" in block


def test_the_page_shows_when_masking_was_off_and_how_many_findings_were_not_compared():
    assert "masking" in TRIAGE_JS and "not_compared" in TRIAGE_JS
