"""The /report page: needs a login, shows alert text only as text, and never asks the model twice at once."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_controller.web.server import app
from tests.web.helpers import signed_in_client

STATIC = Path(__file__).resolve().parents[2] / "src/ai_controller/web/static"
SCRIPT = STATIC / "js/pages/incident_report.js"
DETAIL = STATIC / "js/pages/detection_detail.js"
CSS = STATIC / "css/report.css"
NODE = shutil.which("node")

# Just enough of a DOM for the page script.
FAKE_DOM = """
const make = (tag) => ({
    tag, children: [], attrs: {}, style: {}, listeners: {}, className: '', textContent: '', href: '', hidden: false, disabled: false,
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) { this.children = kids; },
    setAttribute(name, value) { this.attrs[name] = value; },
    addEventListener(name, fn) { this.listeners[name] = fn; },
});
const byId = {};
const document = { title: '', createElement: make, getElementById: (id) => byId[id] || (byId[id] = make(id)) };
const all = (node) => [node, ...node.children.flatMap(all)];
"""


def run_node(script: str, program: str):
    run = subprocess.run([NODE, "-"], input=f"{FAKE_DOM}\n{script}\n{program}", capture_output=True, text=True,
                         encoding="utf-8", check=True)
    return json.loads(run.stdout)


def test_the_report_page_needs_a_login():
    response = TestClient(app, base_url="https://testserver").get("/report", follow_redirects=False)
    assert response.status_code != 200


def test_the_report_page_loads_for_the_operator(tmp_path):
    html = signed_in_client(tmp_path).get("/report").text
    assert "/static/js/pages/incident_report.js" in html and "DRAF" in html
    for text in ('id="report-save-state"', 'id="report-redo"', 'id="report-delete"', 'id="report-related-box"',
                 "← Alert Reports", 'href="/#laporan"', "Create report", "Uses the AI once"):
        assert text in html, text
    assert "Narasi disusun dengan bantuan AI. Periksa sebelum dipakai." in html


def test_alert_text_can_only_reach_the_page_as_text():
    script = SCRIPT.read_text(encoding="utf-8")
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script
    assert "@media print" in CSS.read_text(encoding="utf-8")


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_the_link_from_the_alert_keeps_the_whole_id():
    url = run_node(DETAIL.read_text(encoding="utf-8"), "process.stdout.write(JSON.stringify(detReportUrl('cid:ind:a/1')));")
    assert url == "/report?detection=cid%3Aind%3Aa%2F1"


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_a_second_click_while_writing_does_not_ask_the_model_again():
    result = run_node(SCRIPT.read_text(encoding="utf-8"), """
    let calls = 0;
    let finish;
    const api = { create: () => { calls += 1; return new Promise((resolve) => { finish = resolve; }); } };
    (async () => {
        const page = new IncidentReportPage(document, api, 'a');
        const first = page.generate();
        const second = page.generate();
        const busy = byId['report-make'].disabled;
        finish({ document: { title: 'T', notice: null, sections: [] } });
        await Promise.all([first, second]);
        process.stdout.write(JSON.stringify([calls, busy, byId['report-make'].disabled, document.title]));
    })();
    """)
    assert result == [1, True, False, "DRAF - T"]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_markup_in_an_alert_stays_text_and_the_report_is_editable():
    result = run_node(SCRIPT.read_text(encoding="utf-8"), """
    const bad = '<img src=x onerror=alert(1)>';
    const page = new IncidentReportPage(document, {}, 'a');
    page.render({ title: 'T', notice: null, sections: [{ number: '4.1.1', title: 'Awal', blocks: [
        { type: 'text', text: bad },
        { type: 'list', items: [bad] },
        { type: 'table', head: ['Command line'], rows: [[bad]] },
    ] }] });
    const nodes = all(byId['report-doc']);
    const holding = nodes.filter((n) => n.textContent === bad);
    process.stdout.write(JSON.stringify([
        holding.map((n) => n.tag), holding.every((n) => n.attrs.contenteditable === 'plaintext-only'),
        nodes.some((n) => n.tag === 'img'), nodes.find((n) => n.textContent === '4.1.1. Awal').tag,
        byId['report-sheet'].hidden, byId['report-print'].hidden,
    ]));
    """)
    assert result == [["p", "li", "td"], True, False, "h4", False, False]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_related_alerts_start_unticked_and_only_the_ticked_ones_are_sent():
    result = run_node(SCRIPT.read_text(encoding="utf-8"), """
    let sent;
    const row = (id) => ({ id, time: 't', severity: 'High', description: 'd', triaged: false });
    const api = {
        options: async () => ({ members: [row('a')], related: [row('b'), row('c')], refreshed: true }),
        create: async (id, extra) => { sent = [id, extra]; return { document: { title: 'T', sections: [] } }; },
    };
    (async () => {
        const page = new IncidentReportPage(document, api, 'a');
        await page.load();
        const boxes = all(byId['report-related']).filter((n) => n.tag === 'input');
        const before = boxes.map((n) => Boolean(n.checked));
        const asked = sent !== undefined;
        boxes[1].checked = true;
        await page.generate();
        process.stdout.write(JSON.stringify([before, asked, sent]));
    })();
    """)
    assert result == [[False, False], False, ["a", ["c"]]]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_column_widths_given_by_the_report_are_applied():
    result = run_node(SCRIPT.read_text(encoding="utf-8"), """
    const page = new IncidentReportPage(document, {}, 'a');
    page.render({ title: 'T', sections: [{ number: '1', title: 'A', blocks: [
        { type: 'table', head: ['x', 'y'], rows: [['1', '2']], widths: ['30%', '70%'] } ] }] });
    const nodes = all(byId['report-doc']);
    process.stdout.write(JSON.stringify([nodes.find((n) => n.tag === 'table').className,
        nodes.filter((n) => n.tag === 'col').map((n) => n.style.width)]));
    """)
    assert result == ["report-fixed", ["30%", "70%"]]


TIMERS = """
const fakeTimers = () => {
    const pending = new Map();
    let n = 0;
    return {
        set: (fn) => { pending.set(++n, fn); return n; },
        clear: (id) => { pending.delete(id); },
        run: async () => { const fns = [...pending.values()]; pending.clear(); for (const fn of fns) await fn(); },
        size: () => pending.size,
    };
};
const sample = () => ({ title: 'T', notice: null, sections: [{ number: '1', title: 'A', blocks: [
    { type: 'text', text: 'Cerita.' }, { type: 'table', head: ['x'], rows: [['sel']] } ] }] });
const editables = () => all(byId['report-doc']).filter((n) => n.attrs.contenteditable === 'plaintext-only');
const out = (value) => process.stdout.write(JSON.stringify(value));
"""


def run_page(program: str):
    return run_node(SCRIPT.read_text(encoding="utf-8") + TIMERS, program)


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_an_edit_is_saved_after_the_pause_with_the_text_now_on_the_page():
    assert run_page("""
    (async () => {
        const saved = [];
        const timers = fakeTimers();
        const page = new IncidentReportPage(document, { save: async (id, d) => { saved.push([id, d]); } }, 'a', 'r1', { timers });
        page.render(sample());
        const [paragraph] = editables();
        paragraph.textContent = 'Dikoreksi.';
        paragraph.listeners.input();
        const before = saved.length;
        await timers.run();
        const [id, doc] = saved[0];
        out([before, saved.length, id, doc.sections[0].blocks[0].text, doc.sections[0].blocks[1].rows[0][0],
             byId['report-save-state'].textContent.startsWith('Saved')]);
    })();
    """) == [0, 1, "r1", "Dikoreksi.", "sel", True]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_two_edits_before_the_save_make_one_call_with_the_later_text():
    assert run_page("""
    (async () => {
        const saved = [];
        const timers = fakeTimers();
        const page = new IncidentReportPage(document, { save: async (id, d) => { saved.push(d.sections[0].blocks[0].text); } }, 'a', 'r1', { timers });
        page.render(sample());
        const [paragraph] = editables();
        paragraph.textContent = 'a'; paragraph.listeners.input();
        paragraph.textContent = 'ab'; paragraph.listeners.input();
        const waiting = timers.size();
        await timers.run();
        out([waiting, saved]);
    })();
    """) == [1, ["ab"]]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_an_edit_made_while_saving_is_saved_afterwards():
    assert run_page("""
    (async () => {
        const calls = [];
        let release;
        const api = { save: (id, d) => {
            calls.push(d.sections[0].blocks[0].text);
            return calls.length === 1 ? new Promise((resolve) => { release = resolve; }) : Promise.resolve();
        } };
        const timers = fakeTimers();
        const page = new IncidentReportPage(document, api, 'a', 'r1', { timers });
        page.render(sample());
        const [paragraph] = editables();
        paragraph.textContent = '1'; paragraph.listeners.input();
        const first = timers.run();
        paragraph.textContent = '2'; paragraph.listeners.input();
        release();
        await first;
        await timers.run();
        out(calls);
    })();
    """) == ["1", "2"]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_closing_the_tab_sends_what_was_not_saved_yet():
    assert run_page("""
    const left = [];
    const api = { saveOnLeave: (id, d) => left.push([id, d.sections[0].blocks[0].text]), save: async () => {} };
    const page = new IncidentReportPage(document, api, 'a', 'r1', { timers: fakeTimers() });
    page.render(sample());
    page.flush();
    const idle = left.length;
    const [paragraph] = editables();
    paragraph.textContent = 'baru'; paragraph.listeners.input();
    page.flush(); page.flush();
    out([idle, left]);
    """) == [0, [["r1", "baru"]]]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_a_report_that_could_not_be_stored_says_so_and_never_autosaves():
    assert run_page("""
    (async () => {
        const api = { create: async () => ({ document: sample(), id: null, saved: false }) };
        const timers = fakeTimers();
        const page = new IncidentReportPage(document, api, 'a', null, { timers });
        await page.generate();
        const [paragraph] = editables();
        paragraph.textContent = 'x'; paragraph.listeners.input();
        out([byId['report-save-state'].textContent.startsWith('Not saved'), timers.size(),
             byId['report-delete'].hidden, byId['report-sheet'].hidden]);
    })();
    """) == [True, 0, True, False]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_a_stored_report_takes_over_the_address_and_hides_the_picker():
    assert run_page("""
    (async () => {
        const seen = [];
        const api = { create: async () => ({ document: sample(), id: 'r9', saved: true }) };
        const page = new IncidentReportPage(document, api, 'cid:a', null, { timers: fakeTimers(), onSaved: (id) => seen.push(id) });
        await page.generate();
        out([seen, byId['report-picker'].hidden, byId['report-delete'].hidden, byId['report-redo'].href,
             byId['report-save-state'].textContent.startsWith('Saved')]);
    })();
    """) == [["r9"], True, False, "/report?detection=cid%3Aa", True]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_a_saved_report_opens_without_the_picker_and_a_missing_one_says_so():
    result = run_page("""
    (async () => {
        const good = { open: async () => ({ report: { document: sample(), detection_id: 'cid:a' } }) };
        const page = new IncidentReportPage(document, good, null, 'r1', { timers: fakeTimers() });
        await page.load();
        const opened = [byId['report-picker'].hidden, byId['report-sheet'].hidden, byId['report-redo'].href];
        const gone = { open: async () => { throw new Error('Report not found'); } };
        const other = new IncidentReportPage(document, gone, null, 'r2', { timers: fakeTimers() });
        await other.load();
        out([opened, byId['report-status'].textContent, byId['report-sheet'].hidden]);
    })();
    """)
    assert result == [[True, False, "/report?detection=cid%3Aa"], "Report not found", True]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_deleting_asks_first():
    assert run_page("""
    (async () => {
        const removed = [];
        const api = { remove: async (id) => { removed.push(id); } };
        let answer = false;
        const page = new IncidentReportPage(document, api, 'a', 'r1', { timers: fakeTimers(), confirm: () => answer });
        page.render(sample());
        await page.remove();
        const declined = [removed.length, byId['report-sheet'].hidden];
        answer = true;
        await page.remove();
        out([declined, removed, byId['report-sheet'].hidden, byId['report-status'].textContent]);
    })();
    """) == [[0, False], ["r1"], True, "Report deleted."]
