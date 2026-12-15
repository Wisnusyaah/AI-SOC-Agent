"""Static UI shell: toasts, navigation, theme, and what was removed."""

import re
from pathlib import Path
from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
TOAST_JS = WEB / "static" / "js" / "core" / "toast.js"
TOAST_CSS = WEB / "static" / "css" / "toast.css"
APP_JS = WEB / "static" / "js" / "shell" / "app.js"


def test_index_uses_toast_region_instead_of_inline_llm_status():
    html = render_template("index.html")
    assert 'id="toast-region"' in html
    assert 'id="llm-status"' not in html
    assert "/static/js/core/toast.js" in html
    assert "/static/css/toast.css" in html
    assert "empty-new-session-btn" in html
    assert "empty-new-autorun-btn" not in html
    assert 'id="session-alert-select"' not in html
    assert 'id="session-cluster-select"' not in html


def test_toast_assets_exist_and_default_to_four_seconds():
    js = TOAST_JS.read_text(encoding="utf-8")
    css = TOAST_CSS.read_text(encoding="utf-8")
    assert "defaultDuration = 4000" in js
    assert "class ToastManager" in js
    assert ".toast-region" in css
    assert "bottom: 20px" in css
    assert "right: 20px" in css


def test_removed_features_are_gone_from_the_shell():
    html = render_template("index.html")
    app_js = APP_JS.read_text(encoding="utf-8")
    for gone in ("nav-requests", "nav-overview", "nav-library", "autorun-content", "autoruns-tabs", "requests.js", "library.js", "overview.js"):
        assert gone not in html, gone
    for gone in ("RequestsManager", "OverviewManager", "LibraryManager", "AutorunsManager"):
        assert gone not in app_js, gone
    for gone in ("requests.js", "overview.js", "library.js", "autoruns.js", "css/autorun.css", "css/requests.css", "css/overview.css"):
        assert not (WEB / "static" / gone).exists(), gone


def test_sidebar_has_the_v2_entries():
    html = render_template("index.html")
    side = html[html.index('<aside class="sidebar">'): html.index("</aside>")]
    assert 'class="sidebar-brand"' in side
    assert re.findall(r'id="(nav-[a-z]+)"', side) == [
        "nav-home", "nav-detection", "nav-triage", "nav-laporan", "nav-sessions", "nav-agent", "nav-cost", "nav-settings"]
    tabs = html[html.index('id="settings-tabs"'):]
    for nav in ("llm", "mcp", "integrations", "general", "appearance", "operators", "audit", "reports", "setup"):
        assert f'id="nav-{nav}"' in tabs, nav


def test_the_settings_tabs_are_wired():
    app_js = APP_JS.read_text(encoding="utf-8")
    assert "getElementById('settings-tabs')" in app_js
    assert "SETTINGS_SECTIONS" in app_js


def test_home_is_the_landing_page():
    html = render_template("index.html")
    assert 'id="nav-home" class="nav-item active"' in html
    assert "setActiveSection('home')" in APP_JS.read_text(encoding="utf-8")
    assert 'id="triage-content"' in html


def test_cost_view_is_in_the_shell():
    html = render_template("index.html")
    app_js = APP_JS.read_text(encoding="utf-8")
    cost_js = (WEB / "static" / "js" / "pages" / "cost.js").read_text(encoding="utf-8")
    assert 'id="nav-cost"' in html
    assert 'id="cost-content"' in html
    assert 'data-cost-page="overview"' in html
    assert 'data-cost-page="sessions"' in html
    assert 'data-cost-page="models"' in html
    assert 'data-cost-page="calls"' in html
    assert 'data-cost-page="rates"' in html
    assert "cost.js" in html
    assert "cost.css" in html
    assert 'data-nav="cost"' in html
    assert "section === 'cost'" in app_js
    assert "CostManager" in app_js
    assert "class CostManager" in cost_js
    assert "/api/usage" in (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")


def test_session_tab_bar_is_separate_from_section_tabs():
    html = render_template("index.html")
    sessions_js = (WEB / "static" / "js" / "shell" / "sessions.js").read_text(encoding="utf-8")
    session_css = (WEB / "static" / "css" / "session_tabs.css").read_text(encoding="utf-8")
    server = (WEB / "server.py").read_text(encoding="utf-8")
    api = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
    assert 'class="session-tab-bar"' in html
    assert 'id="session-tab-new"' in html
    assert 'id="session-tab-overflow"' in html
    assert 'id="sessions-tabs"' in html
    assert 'data-cost-page="overview"' in html
    assert "samigpt.sessionTabs" in sessions_js
    assert "recentlyClosed" in sessions_js
    assert "auxclick" in sessions_js
    assert "Close others" in sessions_js
    assert "deleteSession" not in sessions_js
    assert "method: 'PATCH'" in api
    assert '@app.patch("/api/sessions/{session_id}")' in server
    assert "rename_session" in server
    hex_color = __import__("re").compile(r"#[0-9a-fA-F]{3,8}\b")
    assert not hex_color.search(session_css)


def test_new_session_modal_has_no_elastic_pickers():
    modals = (WEB / "static" / "js" / "shell" / "modals.js").read_text(encoding="utf-8")
    api = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")
    html = render_template("index.html")
    assert "Enter a session name." not in modals
    assert "Session Name (optional)" in html
    assert "Elastic cluster" not in html
    assert "/api/elastic" not in api
    assert "/api/netbox" not in api


def test_mcp_readiness_banner_is_actionable_and_accessible():
    html = render_template("index.html")
    app_js = APP_JS.read_text(encoding="utf-8")

    assert 'id="mcp-readiness-banner"' in html
    assert 'role="alert"' in html
    assert 'aria-live="assertive"' in html
    assert 'id="mcp-readiness-action"' in html
    assert "refreshMCPReadiness({ notify: true })" in app_js
    assert "openMCPReadinessAction()" in app_js
    assert "openwebui-mcp-card" in app_js


def test_removed_integration_panels_are_gone_from_the_shell():
    html = render_template("index.html")
    app_js = APP_JS.read_text(encoding="utf-8")

    assert 'id="integration-configure"' in html
    for gone in ("integration-configure-netbox", "integration-configure-elastic", 'id="netbox-url"'):
        assert gone not in html
    for gone in ("netbox_settings.js", "elastic_settings.js"):
        assert gone not in html
    for gone in ("NetBoxSettingsManager", "ElasticClustersManager"):
        assert gone not in app_js
    for gone in ("netbox_settings.js", "elastic_settings.js"):
        assert not (WEB / "static" / gone).exists()


def test_appearance_theme_system_is_wired():
    html = render_template("index.html")
    login = (WEB / "templates" / "login.html").read_text(encoding="utf-8")
    tokens = (WEB / "static" / "css" / "tokens.css").read_text(encoding="utf-8")
    theme_js = (WEB / "static" / "js" / "core" / "theme.js").read_text(encoding="utf-8")
    css_dir = WEB / "static" / "css"

    assert 'data-settings-page="appearance"' in html
    assert 'data-settings-page-content="appearance"' in html
    assert "/static/css/tokens.css" in html
    assert "/static/js/core/theme.js" in html
    assert "FT-Theme" in html
    assert "U-Theme" in html
    assert "B-Theme" in html
    assert "Match system" in html
    assert 'id="appearance-theme-ft"' in html
    assert 'id="appearance-theme-u"' in html
    assert 'id="appearance-theme-b"' in html
    assert 'id="appearance-theme-system"' in html
    assert 'class="sidebar-title">Work</span>' in html
    assert 'class="sidebar-title">System</span>' in html
    assert html.index('class="sidebar-title">Work</span>') < html.index('class="sidebar-title">System</span>')
    assert 'id="nav-sessions"' in html
    assert 'id="nav-llm"' in html
    assert 'id="nav-mcp"' in html
    assert 'data-settings-page="llm"' in html
    assert 'id="nav-audit"' in html
    assert 'id="nav-reports"' in html
    assert 'id="nav-environment"' not in html
    assert 'id="nav-operators"' in html
    assert 'id="environment-content"' not in html
    assert 'id="reports-content"' in html
    assert 'id="reports-search"' in html
    assert 'Search write-ups' in html
    assert 'id="audit-content"' in html
    assert 'id="operators-content"' in html
    assert "under construction" not in html
    assert "Filter this list" in html

    assert 'html[data-theme="u"]' in tokens
    assert 'html[data-theme="ft"]' in tokens
    assert 'html[data-theme="b"]' in tokens
    assert "samigpt.appearance" in theme_js
    assert "prefers-color-scheme" in theme_js
    assert "samigpt.appearance" in html
    assert "/static/css/tokens.css" in login
    assert "/static/js/core/theme.js" in login
    assert "samigpt.appearance" in login

    hex_color = __import__("re").compile(r"#[0-9a-fA-F]{3,8}\b")
    for path in css_dir.glob("*.css"):
        if path.name == "tokens.css":
            continue
        text = path.read_text(encoding="utf-8")
        assert not hex_color.search(text), path.name

