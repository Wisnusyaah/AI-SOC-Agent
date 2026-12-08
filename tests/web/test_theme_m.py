"""The maroon theme is complete and every page accepts it."""

import re
from pathlib import Path

from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"


def variables(css: str, theme: str) -> set:
    block = css[css.index(f'html[data-theme="{theme}"]'):]
    return set(re.findall(r"(--[a-z-]+):", block[: block.index("}")]))


def test_theme_m_defines_everything_theme_u_does():
    css = (WEB / "static/css/tokens.css").read_text(encoding="utf-8")
    assert variables(css, "u") - variables(css, "m") == set()


def test_every_page_accepts_theme_m():
    for name in ("index.html", "login.html", "setup.html"):
        assert "'u', 'ft', 'b', 'm'" in render_template(name), name


def test_theme_m_can_be_chosen():
    script = (WEB / "static/js/core/theme.js").read_text(encoding="utf-8")
    assert "'m'" in script.split("MODES = ")[1].split("\n")[0]
    assert 'value="m"' in render_template("index.html")


def test_theme_m_is_the_first_visit_default():
    script = (WEB / "static/js/core/theme.js").read_text(encoding="utf-8")
    assert "const DEFAULT_MODE = 'm'" in script
    for name in ("index.html", "login.html", "setup.html"):
        assert "var mode = 'm';" in render_template(name), name
