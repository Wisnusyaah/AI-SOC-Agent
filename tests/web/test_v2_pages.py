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


def test_the_settings_styles_are_split_by_page():
    index = (STATIC.parent / "templates" / "index.html").read_text(encoding="utf-8")
    order = [index.index(f"/static/css/{name}.css") for name in ("settings", "integrations", "appearance")]
    assert order == sorted(order)  # later files may override earlier ones, as they did in one file
    assert len(read("css/settings.css").splitlines()) < 600
    assert ".integration-card" in read("css/integrations.css") and ".theme-picker" in read("css/appearance.css")


def test_the_page_glow_is_a_token_used_by_the_shell_and_the_sign_in_pages():
    tokens = read("css/tokens.css")
    theme_m = tokens[tokens.index('html[data-theme="m"]'):]
    assert "--page-glow:" in theme_m[: theme_m.index("}")]
    for name in ("css/layout.css", "css/login.css", "css/setup.css"):
        assert "var(--page-glow" in read(name), name
