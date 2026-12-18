"""The unified Maroon theme system (Dark default & Light) is complete across every page."""

import re
from pathlib import Path

from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"


def variables(css: str, theme: str) -> set:
    block = css[css.index(f'html[data-theme="{theme}"]'):]
    return set(re.findall(r"(--[a-z0-9-]+):", block[: block.index("}")]))


def test_dark_and_light_maroon_themes_define_the_same_tokens():
    css = (WEB / "static/css/tokens.css").read_text(encoding="utf-8")
    dark_vars = variables(css, "dark")
    light_vars = variables(css, "light")
    assert dark_vars == light_vars


def test_every_page_accepts_dark_and_light_modes():
    for name in ("index.html", "login.html", "setup.html", "report.html"):
        html = render_template(name)
        assert "stored.mode === 'light'" in html, name


def test_dark_and_light_can_be_chosen():
    script = (WEB / "static/js/core/theme.js").read_text(encoding="utf-8")
    modes_line = script.split("MODES = ")[1].split("\n")[0]
    assert "'dark'" in modes_line and "'light'" in modes_line
    html = render_template("index.html")
    assert 'value="dark"' in html and 'value="light"' in html


def test_dark_maroon_is_the_first_visit_default():
    script = (WEB / "static/js/core/theme.js").read_text(encoding="utf-8")
    assert "const DEFAULT_MODE = 'dark'" in script
    for name in ("index.html", "login.html", "setup.html", "report.html"):
        assert "var mode = 'dark';" in render_template(name), name
