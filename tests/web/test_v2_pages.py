"""What the V2 list and Triage pages add to the old ones."""

from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web" / "static"


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_poller_and_worker_switches_call_the_control_api():
    script = read("js/pages/triage.js")
    assert "aria-pressed" in script
    assert "toggleComponent(part)" in script
    assert "window.confirm(" not in script
    assert "controlTriage(part, action)" in script
    template = (STATIC.parent / "templates" / "partials" / "pages" / "triage.html").read_text(encoding="utf-8")
    assert 'id="triage-poller-toggle"' in template and 'id="triage-worker-toggle"' in template
    assert 'aria-pressed="false"' in template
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
    theme_dark = tokens[tokens.index('html[data-theme="dark"]'):]
    assert "--page-glow:" in theme_dark[: theme_dark.index("}")]
    for name in ("css/layout.css", "css/login.css", "css/setup.css"):
        assert "var(--page-glow" in read(name), name
