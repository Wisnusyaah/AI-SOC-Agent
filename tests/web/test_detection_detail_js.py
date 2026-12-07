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
