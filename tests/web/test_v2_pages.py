"""What the V2 list and Triage pages add to the old ones."""

from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web" / "static"


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_the_poller_and_worker_toggles_are_switches():
    script = read("js/pages/triage.js")
    assert "setAttribute('role', 'switch')" in script and "aria-checked" in script
    assert "Start ${part}" in script and "Stop ${part}" in script  # the words stay
    assert "window.confirm(" in script  # starting the worker still asks
    assert ".triage-switch" in read("css/triage.css")


def test_rows_show_severity_and_how_many_checks_are_proven():
    script = read("js/pages/detections.js")
    assert "det-row" in script and "det-meter" in script
    css = read("css/detections.css")
    assert ".det-meter" in css and ".det-row" in css
