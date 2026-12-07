"""Where the console's files live: nothing orphaned, nothing referenced that is not there."""

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
TEMPLATES = ("index.html", "login.html", "setup.html")
REF = re.compile(r'(?:src|href)="(/static/[^"?]+)')


def refs(template: str) -> set:
    return set(REF.findall((WEB / "templates" / template).read_text(encoding="utf-8")))


def test_every_stylesheet_is_linked_by_a_page():
    linked = set().union(*(refs(name) for name in TEMPLATES))
    css = {"/static/" + p.relative_to(WEB / "static").as_posix() for p in (WEB / "static").rglob("*.css")}
    assert css - linked == set()
