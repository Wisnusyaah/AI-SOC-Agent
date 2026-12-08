"""The Triage page is wired into the shell, and its script never puts untrusted text in as HTML."""

import re
from pathlib import Path
from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
INDEX = render_template("index.html")
APP_JS = (WEB / "static" / "js" / "shell" / "app.js").read_text(encoding="utf-8")
API_JS = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
TRIAGE_JS = (WEB / "static" / "js" / "pages" / "triage.js").read_text(encoding="utf-8")
TRIAGE_CSS = (WEB / "static" / "css" / "triage.css").read_text(encoding="utf-8")


def test_the_page_is_in_the_shell():
    for marker in (
        'id="nav-triage"', 'data-nav="triage"', 'id="triage-content"', 'id="triage-pipeline"',
        'id="triage-table"', 'id="triage-refresh"', 'id="triage-filter"',
        "/static/js/pages/triage.js", "/static/css/triage.css",
    ):
        assert marker in INDEX, marker


def test_the_page_is_loaded_before_the_app_and_registered():
    assert INDEX.index("/static/js/pages/triage.js") < INDEX.index("/static/js/shell/app.js")
    assert "'triage'" in APP_JS and "new TriageManager(this)" in APP_JS
    assert "triageManager.load()" in APP_JS and "triageManager.stop()" in APP_JS


def test_the_api_client_has_every_call_the_page_makes():
    for name in re.findall(r"api\.(get[A-Za-z]+)\(", TRIAGE_JS):
        assert f"async {name}(" in API_JS, name
    for path in ("/api/triage/summary", "/api/triage/jobs", "/api/detection-store/summary"):
        assert path in API_JS, path


def test_alert_and_model_text_is_never_inserted_as_html():
    """Command lines, hostnames and model answers are attacker-influenced: textContent only."""
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in TRIAGE_JS, forbidden


def test_the_page_can_only_start_and_stop():
    """No way to touch endpoints or edit findings: the only write call is controlTriage (/service/<part>/<action>)."""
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


def test_pipeline_summary_precedes_responsive_controls_and_switches_are_accessible():
    block = INDEX[INDEX.index('id="triage-content"'):]
    block = block[: block.index('id="audit-content"')]
    assert block.index('id="triage-pipeline"') < block.index('id="triage-controls"')
    assert 'id="triage-pipeline-state"' in block
    assert "button.replaceChildren(" in TRIAGE_JS
    assert "setAttribute('role', 'switch')" in TRIAGE_JS
    assert "setAttribute('aria-checked'," in TRIAGE_JS
    assert "triage-arrow" not in TRIAGE_JS
    assert "grid-template-columns: repeat(5, minmax(0, 1fr))" in TRIAGE_CSS
    assert "@media (max-width: 760px)" in TRIAGE_CSS


def test_colours_come_from_theme_tokens():
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", TRIAGE_CSS), "use var(--color-*) so every theme works"


def test_the_findings_view_has_moved_to_the_detection_page():
    block = INDEX[INDEX.index('id="triage-content"'):]
    block = block[: block.index('id="audit-content"')]
    for gone in ("triage-agreement", "triage-bar", "triage-segments", "triage-detail"):
        assert gone not in block, gone
    for gone in ("retriageDetection(", "getTriageFinding", "Triage again", "privacyChips", "renderDetail", "agreement"):
        assert gone not in TRIAGE_JS, gone
    assert "Detection page" in block  # the caption says where the alerts went


def test_triage_again_posts_only_to_the_retriage_route():
    start = API_JS.index("async retriageDetection(")
    block = API_JS[start : API_JS.index("\n    }\n", start)]
    assert "/api/triage/detections/${encodeURIComponent(detectionId)}/retriage" in block
    assert "method: 'POST'" in block
