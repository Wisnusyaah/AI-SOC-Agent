"""The Home page: wired into the shell, reads only, shows untrusted text as text."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
NODE = shutil.which("node")


def read(name: str) -> str:
    return (WEB / "static" / name).read_text(encoding="utf-8")


def test_the_page_is_in_the_shell_and_loaded_before_the_app():
    html = render_template("index.html")
    for marker in ('id="nav-home"', 'id="home-content"', 'id="home-stats"', 'id="home-chart"', 'id="home-verdicts"',
                   'id="home-decide"', 'id="home-health"', "/static/css/home.css"):
        assert marker in html, marker
    assert html.index("/static/js/pages/detections.js") < html.index("/static/js/pages/home.js") < html.index("/static/js/shell/app.js")
    app = read("js/shell/app.js")
    assert "new HomeManager(this)" in app and "homeManager.load()" in app and "homeManager.stop()" in app


def test_it_only_reads_and_never_inserts_html():
    script = read("js/pages/home.js")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "method:"):
        assert forbidden not in script, forbidden
    api = read("js/core/api.js")
    calls = set(re.findall(r"api\.(get[A-Za-z]+)\(", script))
    assert calls == {"getTriageSummary", "getTriageService", "getDetections", "getDetectionDaily"}
    for name in calls:
        assert f"async {name}(" in api, name


def test_the_assistant_card_starts_hidden():
    assert re.search(r'<div id="assistant-card" class="assistant-card" hidden>', render_template("index.html"))


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_what_needs_a_decision_and_the_agreement_figure():
    row = lambda i, verdict, status, when: {
        "id": i, "created_at": when, "falcon": {"status": status}, "finding": {"verdict": verdict}}
    true_positive = [row("tp-old", "true_positive", "new", "2026-12-01T00:00:00Z"),
                     row("tp-closed", "true_positive", "closed", "2026-12-07T00:00:00Z")]
    suspicious = [row("s-new", "suspicious", "new", "2026-12-06T00:00:00Z"),
                  row("s-older", "suspicious", "in_progress", "2026-12-02T00:00:00Z")]
    program = f"""{read("js/pages/home.js")}
    process.stdout.write(JSON.stringify({{
        ids: homeNeedsDecision({json.dumps(true_positive)}, {json.dumps(suspicious)}, 2).map((r) => r.id),
        waiting: homeWaiting({json.dumps(true_positive)}).length,
        some: homeAgreement({{ agree: 41, compared: 47 }}),
        none: homeAgreement({{ agree: 0, compared: 0 }}),
    }}));"""
    run = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", check=True)
    # True positives first, closed alerts are already decided, then the newest suspicious.
    assert json.loads(run.stdout) == {"ids": ["tp-old", "s-new"], "waiting": 1, "some": "87%", "none": "—"}


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_opening_an_alert_selects_it_before_the_page_loads():
    program = f"""{read("js/pages/home.js")}
    const calls = [];
    const home = new HomeManager({{
        setActiveSection: (name) => calls.push(`show ${{name}}`),
        detectionsManager: {{ select: (id) => calls.push(`select ${{id}}`) }},
    }});
    home.open('a1');
    process.stdout.write(calls.join(', '));"""
    run = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", check=True)
    assert run.stdout == "select a1, show detection"
