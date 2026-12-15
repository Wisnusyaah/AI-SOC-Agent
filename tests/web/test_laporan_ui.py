"""The Laporan menu: the saved incident reports, opened in a new tab or deleted."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from src.ai_controller.web.page_loader import render_template

STATIC = Path(__file__).resolve().parents[2] / "src/ai_controller/web/static"
SCRIPT = STATIC / "js/pages/laporan.js"
NODE = shutil.which("node")

FAKE_DOM = """
const make = (tag) => ({
    tag, children: [], attrs: {}, listeners: {}, className: '', textContent: '', href: '', target: '', rel: '',
    hidden: false, disabled: false,
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) { this.children = kids; },
    setAttribute(name, value) { this.attrs[name] = value; },
    addEventListener(name, fn) { this.listeners[name] = fn; },
});
const byId = {};
const document = { createElement: make, getElementById: (id) => byId[id] || (byId[id] = make(id)) };
const all = (node) => [node, ...node.children.flatMap(all)];
const formatPageWhen = (iso) => `at ${iso}`;
const out = (value) => process.stdout.write(JSON.stringify(value));
const ROWS = [
    { id: 'r1', title: 'Percobaan penghapusan agen', host: 'FIN-1', severity: 'Critical', priority: 'P2', alert_count: 4, created_at: '2026-12-15T05:42:00Z' },
    { id: 'r/2', title: '<img src=x onerror=alert(1)>', host: null, severity: null, priority: null, alert_count: 1, created_at: '2026-12-14T02:10:00Z' },
];
"""


def run_page(program: str):
    run = subprocess.run([NODE, "-"], input=f"{FAKE_DOM}\n{SCRIPT.read_text(encoding='utf-8')}\n{program}",
                         capture_output=True, text=True, encoding="utf-8", check=True)
    return json.loads(run.stdout)


def test_the_page_and_the_menu_are_in_the_console():
    html = render_template("index.html")
    assert 'id="laporan-content"' in html and 'id="nav-laporan"' in html
    assert "/static/js/pages/laporan.js" in html and "/static/css/laporan.css" in html
    assert "No reports yet" in html and "Open an alert in Detection, then click Create report." in html
    assert "Alert Reports" in html


def test_the_list_puts_text_on_the_page_as_text_only():
    script = SCRIPT.read_text(encoding="utf-8")
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_each_report_is_a_row_with_open_and_delete():
    result = run_page("""
    (async () => {
        const controller = { api: { listSavedReports: async () => ({ success: true, reports: ROWS }) } };
        const page = new LaporanManager(controller);
        await page.load();
        const nodes = all(byId['laporan-list']);
        const rows = nodes.filter((n) => n.tag === 'li');
        const links = nodes.filter((n) => n.tag === 'a');
        out([rows.length, links.map((n) => [n.href, n.target, n.rel, n.textContent]),
             nodes.some((n) => n.textContent === 'FIN-1 · Critical · P2 · 4 alerts · at 2026-12-15T05:42:00Z'),
             nodes.some((n) => n.tag === 'img'), nodes.some((n) => n.textContent === '<img src=x onerror=alert(1)>'),
             byId['laporan-empty'].hidden, nodes.filter((n) => n.textContent === 'Delete').length]);
    })();
    """)
    assert result == [2, [["/report?id=r1", "_blank", "noopener", "Open"], ["/report?id=r%2F2", "_blank", "noopener", "Open"]],
                      True, False, True, True, 2]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_no_reports_shows_the_empty_state_and_a_failure_shows_its_message():
    result = run_page("""
    (async () => {
        const empty = new LaporanManager({ api: { listSavedReports: async () => ({ success: true, reports: [] }) } });
        await empty.load();
        const first = [byId['laporan-empty'].hidden, byId['laporan-list'].children.length];
        const broken = new LaporanManager({ api: { listSavedReports: async () => ({ success: false, error: 'database down' }) } });
        await broken.load();
        out([first, byId['laporan-status'].textContent, byId['laporan-status'].className]);
    })();
    """)
    assert result == [[False, 0], "database down", "page-status is-error"]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_deleting_asks_first_then_deletes_and_reloads():
    result = run_page("""
    (async () => {
        const deleted = [];
        let rows = ROWS.slice();
        const api = {
            listSavedReports: async () => ({ success: true, reports: rows }),
            deleteSavedReport: async (id) => { deleted.push(id); rows = rows.filter((r) => r.id !== id); return { success: true }; },
        };
        let answer = false;
        const page = new LaporanManager({ api }, { confirm: () => answer });
        await page.load();
        await page.remove(ROWS[0]);
        const declined = [deleted.length, byId['laporan-list'].children.length];
        answer = true;
        await page.remove(ROWS[0]);
        out([declined, deleted, byId['laporan-list'].children.length]);
    })();
    """)
    assert result == [[0, 2], ["r1"], 1]


def test_nothing_in_the_interface_calls_an_alert_report_an_incident():
    """An alert is not an incident until it is a confirmed true positive with real impact."""
    web = STATIC.parent
    for path in (web / "templates/report.html", web / "templates/partials/pages/laporan.html",
                 web / "templates/partials/sidebar.html", SCRIPT, STATIC / "js/pages/incident_report.js"):
        text = path.read_text(encoding="utf-8")
        for name in ("incident_report.js", "IncidentReportPage", "/api/incident-report/"):  # names, never shown
            text = text.replace(name, "")
        assert "incident" not in text.lower(), path.name
