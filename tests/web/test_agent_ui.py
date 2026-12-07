"""The Agent page: edit the soul and the skills; untrusted text only as text; unsaved edits are not lost silently."""

import re
from pathlib import Path
from src.ai_controller.web.page_loader import render_template

WEB = Path(__file__).resolve().parents[2] / "src" / "ai_controller" / "web"
INDEX = render_template("index.html")
APP_JS = (WEB / "static" / "js" / "shell" / "app.js").read_text(encoding="utf-8")
API_JS = (WEB / "static" / "js" / "core" / "api.js").read_text(encoding="utf-8")


def agent_js():
    return (WEB / "static" / "js" / "pages" / "agent.js").read_text(encoding="utf-8")


def api_block(name):
    start = API_JS.index(f"async {name}(")
    return API_JS[start: API_JS.index("\n    }\n", start)]


def test_the_page_is_in_the_shell_under_ai():
    for marker in (
        'id="nav-agent"', 'data-nav="agent"', 'id="agent-content"', 'id="agent-status"', 'id="agent-tab-soul"',
        'id="agent-tab-skills"', 'id="agent-soul-text"', 'id="agent-soul-save"', 'id="agent-skill-list"',
        'id="agent-skill-form"', 'id="agent-history"', 'id="agent-prompt"', "/static/js/pages/agent.js", "/static/css/agent.css",
    ):
        assert marker in INDEX, marker
    group = INDEX[INDEX.index('class="sidebar-title">AI</span>'): INDEX.index('class="sidebar-title">Connections</span>')]
    assert group.index('id="nav-llm"') < group.index('id="nav-agent"')


def test_the_page_is_loaded_before_the_app_and_guards_unsaved_edits():
    assert INDEX.index("/static/js/pages/agent.js") < INDEX.index("/static/js/shell/app.js")
    assert "'agent'" in APP_JS and "new AgentManager(this)" in APP_JS
    assert "agentManager.load()" in APP_JS and "agentManager.confirmLeave()" in APP_JS
    js = agent_js()
    assert "beforeunload" in js and js.count("window.confirm(") >= 3  # leave, delete, restore
    assert "setInterval" not in js  # nothing may refresh the form by itself


def test_the_api_calls_use_the_right_routes_and_methods():
    expected = {
        "getAgent": ("/api/agent'", None),
        "saveSoul": ("/api/agent/soul", "PUT"),
        "createSkill": ("/api/agent/skills'", "POST"),
        "updateSkill": ("/api/agent/skills/${encodeURIComponent(name)}", "PUT"),
        "deleteSkill": ("/api/agent/skills/${encodeURIComponent(name)}?digest=${encodeURIComponent(digest)}", "DELETE"),
        "getAgentHistory": ("/api/agent/history/${encodeURIComponent(target)}", None),
        "getAgentVersion": ("/api/agent/history/${encodeURIComponent(target)}/${encodeURIComponent(version)}", None),
        "restoreAgentVersion": ("/api/agent/history/${encodeURIComponent(target)}/restore", "POST"),
        "getSkillPrompt": ("/api/agent/skills/${encodeURIComponent(name)}/prompt", None),
    }
    for name, (path, method) in expected.items():
        block = api_block(name)
        assert path in block, name
        if method:
            assert f"method: '{method}'" in block, name
        else:
            assert "method:" not in block, name
    used = set(re.findall(r"api\.([A-Za-z]+)\(", agent_js()))
    assert used == set(expected)


def test_text_is_never_inserted_as_html():
    js = agent_js()
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "method:"):
        assert forbidden not in js, forbidden


def test_the_form_has_every_part_and_the_fixed_messages():
    js = agent_js()
    for marker in (
        "Urutan", "Nama", "Cocok jika salah satu", "lainnya", "Konteks", "Daftar cek", "wajib", "Simpan", "Hapus",
        "Riwayat", "Lihat prompt", "Muat ulang", "Skill terhapus", "Skill baru", "match_fields",
        "Tanpa cek wajib, verdict tidak pernah diturunkan.",
    ):
        assert marker in js, marker


def test_colours_come_from_theme_tokens():
    css = (WEB / "static" / "css" / "agent.css").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", css)


def test_the_audit_page_knows_agent_changes():
    audit = (WEB / "static" / "js" / "pages" / "audit.js").read_text(encoding="utf-8")
    assert "agent: 'Agent'" in audit  # the row label
    assert "['agent', 'Agent'" in audit  # its filter button


def test_compose_keeps_the_agent_folder():
    root = WEB.parents[2]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "samigpt_agent:/app/agent" in compose
    assert "\n  samigpt_agent:" in compose
    assert "agent/history/" in (root / ".gitignore").read_text(encoding="utf-8")
