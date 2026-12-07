"""Where the console's files live: nothing orphaned, nothing referenced that is not there."""

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
TEMPLATES = ("index.html", "login.html", "setup.html")
REF = re.compile(r'(?:src|href)="(/static/[^"?]+)')


def refs(template: str) -> set:
    return set(REF.findall((WEB / "templates" / template).read_text(encoding="utf-8")))


def on_disk(url: str) -> Path:
    return WEB / url.lstrip("/")


def test_every_stylesheet_is_linked_by_a_page():
    linked = set().union(*(refs(name) for name in TEMPLATES))
    css = {"/static/" + p.relative_to(WEB / "static").as_posix() for p in (WEB / "static").rglob("*.css")}
    assert css - linked == set()


def test_every_static_reference_exists():
    for name in TEMPLATES:
        for url in refs(name):
            assert on_disk(url).is_file(), f"{name}: {url}"


def test_pages_without_a_session_only_load_public_files():
    from src.ai_controller.web import auth

    assert refs("login.html") <= auth.PUBLIC_STATIC_PATHS
    assert refs("setup.html") <= auth.PUBLIC_STATIC_PATHS | auth.SETUP_STATIC_PATHS
    for url in auth.PUBLIC_STATIC_PATHS | auth.SETUP_STATIC_PATHS:
        assert on_disk(url).is_file(), url


def test_scripts_live_in_folders():
    assert not list((WEB / "static").glob("*.js"))
