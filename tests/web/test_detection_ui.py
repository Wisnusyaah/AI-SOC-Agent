"""The Detection page is wired into the shell, only reads, and never puts untrusted text in as HTML."""

import re
from pathlib import Path
from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
INDEX = render_template("index.html")
APP_JS = (WEB / "static" / "js" / "shell" / "app.js").read_text(encoding="utf-8")
API_JS = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
# The list and the detail panel are two files; every rule below holds for both together.
DETECTIONS_JS = "".join(
    (WEB / "static" / "js" / "pages" / name).read_text(encoding="utf-8")
    for name in ("detections.js", "detection_detail.js")
)
DETECTIONS_CSS = (WEB / "static" / "css" / "detections.css").read_text(encoding="utf-8")


def test_the_page_is_in_the_shell():
    for marker in (
        'id="nav-detection"', 'data-nav="detection"', 'id="detection-content"', 'id="detection-segments"',
        'id="detection-table"', 'id="detection-detail"', 'id="detection-refresh"', 'id="detection-filter"',
        "/static/js/pages/detections.js", "/static/css/detections.css",
    ):
        assert marker in INDEX, marker
    assert INDEX.index('id="nav-detection"') < INDEX.index('id="nav-triage"') < INDEX.index('id="nav-sessions"')


def test_the_page_is_loaded_before_the_app_and_registered():
    assert INDEX.index("/static/js/pages/detections.js") < INDEX.index("/static/js/shell/app.js")
    assert "'detection'" in APP_JS and "new DetectionsManager(this)" in APP_JS
    assert "detectionsManager.load()" in APP_JS and "detectionsManager.stop()" in APP_JS


def test_the_api_client_has_every_call_the_page_makes():
    calls = re.findall(r"api\.(get[A-Za-z]+)\(", DETECTIONS_JS)
    assert {"getDetections", "getDetection"} <= set(calls)
    for name in calls:
        assert f"async {name}(" in API_JS, name
    assert "/api/detections" in API_JS


def test_alert_and_model_text_is_never_inserted_as_html():
    """Command lines, hostnames and model answers are attacker-influenced: textContent only."""
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in DETECTIONS_JS, forbidden


def test_the_page_only_reads_and_can_triage_again():
    assert "method:" not in DETECTIONS_JS  # the page itself never builds a request
    assert DETECTIONS_JS.count("retriageDetection(") == 1
    assert DETECTIONS_JS.count("window.confirm(") == 1  # triaging again spends tokens: ask first
    assert not re.search(r"\b(isolate|approve|kill)\b", DETECTIONS_JS.lower().replace("consider containing", ""))


def test_agreement_chips_and_the_three_statuses_are_wired():
    for marker in (
        "agreement", "blind", "emails_masked", "blocked_tools", "Triage again", "not_compared", "last_seen_at",
        "Falcon:", "Triage:", "Agent:", "duplicate_of", "history",
    ):
        assert marker in DETECTIONS_JS, marker


def test_the_ids_are_labelled_with_falcon_names():
    """Analysts search Falcon with these, so the labels must be the names Falcon uses."""
    assert "Falcon composite ID" in DETECTIONS_JS
    assert "Device ID (aid)" in DETECTIONS_JS


def test_the_list_is_searched_and_paged_by_the_server():
    assert "getDetections({" in DETECTIONS_JS
    for marker in ("filter", "offset", "q:"):
        assert marker in DETECTIONS_JS, marker


def test_colours_come_from_theme_tokens():
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", DETECTIONS_CSS), "use var(--color-*) so every theme works"


def test_the_assessment_view_is_wired():
    for marker in (
        "checks_total", "verdict_note", "assessment", "what_happened", "authorization", "impact", "unknowns",
        "extra_findings", "skill_hash", "percent", "Keyakinan", "Assessment", "Apa yang terjadi", "Izin", "Dampak",
        "Belum diketahui", "terbukti", "kutipan tidak ditemukan", "tidak ada data", "wajib", "Temuan lain", "Rekomendasi",
        "Persentase menghitung cek yang kutipan buktinya ditemukan di data. Itu bukan jaminan verdictnya benar.",
    ):
        assert marker in DETECTIONS_JS, marker


def test_findings_without_checks_keep_the_old_layout():
    assert "renderAssessment(" in DETECTIONS_JS and "renderPlainFinding(" in DETECTIONS_JS
    for marker in ("Evidence", "Recommended next steps"):
        assert marker in DETECTIONS_JS, marker


def test_a_failed_alert_without_a_finding_can_be_retried():
    assert "Retry triage" in DETECTIONS_JS
    assert re.search(r"state === 'failed'\)\s*host\.append\(this\.triageAgainButton\(detail, 'Retry triage'\)\)", DETECTIONS_JS)


def test_the_page_shows_the_stored_intel_as_text_only():
    assert "finding.intel" in DETECTIONS_JS and "Intel hash" in DETECTIONS_JS
    assert "Intel tidak tersedia" in DETECTIONS_JS  # a lookup that failed is shown, not hidden


def test_the_page_shows_stored_ngsiem_searches_as_text_only():
    assert "finding.ngsiem" in DETECTIONS_JS and "NGSIEM" in DETECTIONS_JS
    assert "CQL proposed by the triage LLM and validated by the backend" in DETECTIONS_JS
    assert "retried with endpoint-only scope" in DETECTIONS_JS
    assert "JSON.stringify(event, null, 2)" in DETECTIONS_JS
    assert "textContent" in DETECTIONS_JS


def test_the_detail_has_five_tabs_and_keeps_the_chosen_one():
    for tab in ("checks", "alert", "ngsiem", "intel", "trace"):
        assert f"'{tab}'" in DETECTIONS_JS, tab
    assert "data-det-tab" in DETECTIONS_JS or "dataset.detTab" in DETECTIONS_JS
    assert "detOrderChecks(" in DETECTIONS_JS
    assert "scrollTop" in DETECTIONS_JS  # the 8-second refresh keeps the analyst's place


def test_the_detail_is_loaded_before_the_list():
    assert INDEX.index("/static/js/pages/detection_detail.js") < INDEX.index("/static/js/pages/detections.js")


def test_the_alert_tab_draws_the_process_chain_when_the_names_are_stored():
    for marker in ("Process chain", "payload.grandparent", "payload.parent", "processChain("):
        assert marker in DETECTIONS_JS, marker
