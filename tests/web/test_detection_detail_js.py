"""Behaviour of the detail panel's script, run with Node when it is installed."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "src/ai_controller/web/static/js/pages/detection_detail.js"
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_unproven_mandatory_checks_come_first_and_order_is_otherwise_kept():
    checks = [
        {"id": "a", "status": "counted", "mandatory": True},
        {"id": "b", "status": "unverified", "mandatory": False},
        {"id": "c", "status": "unknown", "mandatory": True},
        {"id": "d", "status": "counted", "mandatory": False},
        {"id": "e", "status": "unverified", "mandatory": True},
    ]
    program = (
        f"{SCRIPT.read_text(encoding='utf-8')}\n"
        f"process.stdout.write(JSON.stringify(detOrderChecks({json.dumps(checks)}).map((c) => c.id)));"
    )
    run = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", check=True)
    assert json.loads(run.stdout) == ["c", "e", "b", "a", "d"]


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_a_slow_refresh_never_shows_one_alert_under_another():
    """A refresh asks for the selected alert; another is selected before it answers (as Home does)."""
    scripts = "\n".join((SCRIPT.parent / name).read_text(encoding="utf-8") for name in ("detection_detail.js", "detections.js"))
    program = scripts + """
    global.document = { getElementById: () => null, hidden: false };
    global.setInterval = () => 1;
    const waits = {};
    const api = {
        getDetections: async () => ({ detections: [], total: 0 }),
        getDetection: (id) => new Promise((resolve) => { waits[id] = () => resolve({ detection: { id } }); }),
    };
    (async () => {
        const page = new DetectionsManager({ api });
        page.selectedId = 'old';
        const refresh = page.load({ quiet: true });
        const chosen = page.select('new');
        waits.new();
        await chosen;
        waits.old();
        await refresh;
        process.stdout.write(`${page.selectedId} ${page.detail && page.detail.id}`);
    })();
    """
    run = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", check=True)
    assert run.stdout == "new new"
