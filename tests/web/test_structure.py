"""Where the console's files live: nothing orphaned, nothing referenced that is not there."""

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
TEMPLATES = ("index.html", "login.html", "setup.html", "report.html")
REF = re.compile(r'(?:src|href)="(/static/[^"?]+)')


def refs(template: str) -> set:
    from src.ai_controller.web.page_loader import render_template

    return set(REF.findall(render_template(template)))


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


def current_routes() -> list:
    """Every METHOD path. Included routers are only visible through the OpenAPI schema."""
    from src.ai_controller.web.server import app

    listed = {f"{method.upper()} {path}" for path, item in app.openapi()["paths"].items() for method in item}
    direct = {f"{m} {r.path}" for r in app.routes for m in (getattr(r, "methods", None) or ())}
    return sorted(listed | direct)


def test_api_surface_is_unchanged():
    saved = (Path(__file__).parent / "api_routes.txt").read_text(encoding="utf-8").splitlines()
    assert current_routes() == saved


def test_routes_live_in_their_own_package():
    assert not list(WEB.glob("routes_*.py"))


def test_the_shell_is_assembled_from_partials():
    from src.ai_controller.web.page_loader import render_template

    html = render_template("index.html")
    assert "<!-- include:" not in html
    for page in ("reports", "detection", "triage", "agent", "audit", "operators", "cost", "mcp"):
        assert f'id="{page}-content"' in html, page


ROOT = WEB.parents[2]
LINK = re.compile(r"\]\((?!https?://|mailto:|#)([^)#\s]+)")


def test_documentation_links_resolve():
    assert not (ROOT / "documentation").exists()
    pages = [ROOT / "README.md", ROOT / "src/ai_controller/README.md", ROOT / "src/mcp/README.md",
             *(ROOT / "docs/guides").glob("*.md")]
    for page in pages:
        for target in LINK.findall(page.read_text(encoding="utf-8")):
            assert (page.parent / target).exists(), f"{page.name}: {target}"
