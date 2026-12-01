# Agent Menu (edit soul and skills) - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A console menu "Agent" where the soul is edited as text and skills are created, edited and deleted through a form, with a version history and an audit trail, without ever leaving a file the worker cannot read.

**Architecture:** `src/triage/agent_files.py` composes, validates, writes and versions the files; `skills.py` stays the only parser and is used to read every composed file back before it is written. A thin router exposes it, and one page script renders the two tabs.

**Tech Stack:** Python 3.14, FastAPI, PyYAML, vanilla JS, pytest.

**Spec:** `docs/superpowers/specs/2026-12-01-agent-menu-design.md`

## Global Constraints

- Only files under the agent folder (`skills.agent_dir()`) are ever written. The client sends names and version ids, never paths.
- Limits: name `[a-z0-9-]{1,40}`; order 1-99; match field `[a-z0-9_]{1,40}`, pattern 1-200 characters on one line, at least one row, each field once; context up to 4000 characters with no line `## Checks`; 1-30 checks; check id `[a-z0-9_]{1,40}` unique; question 1-300 characters on one line; soul 1-8000 characters.
- A digest is the first 12 hex characters of the sha256 of the file bytes (the same value findings store as `skill_hash`).
- History path: `agent/history/<soul or skill name>/<YYYYMMDD-HHMMSS>-<digest>-o<order or 0>.md`.
- Writes are atomic (temporary file not ending in `.md`, then `os.replace`) and serialised by one lock.
- Error messages shown to the user and the labels on this page are Bahasa Indonesia. The stale-version message is exactly `File sudah berubah, muat ulang.` The no-mandatory warning is exactly `Tanpa cek wajib, verdict tidak pernah diturunkan.`
- Page text goes in with `textContent`; no `innerHTML`; colors only from theme tokens.
- No database change. Not a git repository and the user wants no commits: skip commit steps. Tests use a temporary agent folder via `SAMIGPT_AGENT_DIR`, never the repo's `agent/` for writing.

## Review Focus

1. Colons, quotes, `#`, a leading `-`, backslashes and non-ASCII text in context, questions and patterns survive save and reload unchanged.
2. The file changed on disk (hand edit, second tab) between open and save: refused, file untouched, and the form keeps what was typed.
3. Hostile or odd names and version ids (`..`, `/`, `\`, uppercase, `default` for a new skill, a name already used) are refused without touching the disk.
4. One hand-broken file: the page still loads and lists it with its error; the other skills can still be edited.
5. Unsaved edits are not lost silently: switching skill, tab or menu asks first, and nothing refreshes the form by itself.

## Rulings made while planning

- A match field can appear only once per skill, because the file stores `match` as a mapping. The form says so.
- The history file name carries the order, so a deleted skill can be restored to its place.

---

### Task 1: `agent_files` - compose, validate, write, history

**Files:**
- Create: `src/triage/agent_files.py`
- Modify: `src/triage/skills.py` (expose `parse_skill(raw: bytes, filename: str) -> Skill`; `_load_skill` calls it)
- Test: `tests/triage/test_agent_files.py`

**Interfaces:**
- Consumes: `parse_skill`, `agent_dir`, `load_skills`, `load_soul`, `Check` (`skills.py`); `build_system_prompt` (`prompt.py`).
- Produces:
  - `AgentFileError(ValueError)`, `Conflict(AgentFileError)`, `NotFound(AgentFileError)`.
  - `MATCH_FIELDS = ("name", "rule_group_name", "rule_instance_name", "tactic", "technique", "filename")`.
  - `SkillDraft(name: str, order: Optional[int], match: List[Dict[str, str]], context: str, checks: List[Dict[str, Any]])` where a match row is `{"field", "pattern"}` and a check is `{"id", "mandatory", "question"}`.
  - `compose_skill(draft: SkillDraft) -> str` (validates; raises `AgentFileError` naming the field).
  - `AgentFiles(directory: Optional[Path] = None)` with `overview() -> dict`, `save_soul(text: str, digest: str) -> dict`, `create_skill(draft) -> dict`, `update_skill(name: str, draft, digest: str) -> dict`, `delete_skill(name: str, digest: str) -> dict`, `history(target: str) -> list`, `read_version(target: str, version: str) -> str`, `restore(target: str, version: str) -> dict`, `prompt(name: str) -> str`.
  - `overview()` = `{"soul": {"text", "digest", "error"}, "skills": [{"name", "file", "order", "default", "match", "context", "checks", "digest", "error"}], "deleted": [names that have history and no file], "match_fields": [...]}`; skills in the loader's order, `default` last.
  - Every change returns `{"target", "old_digest", "new_digest"}` (`None` when there is no old or new file); `history` items are `{"version", "saved_at", "digest"}` newest first. `target` is `"soul"` or a skill name.

- [ ] **Step 1: Write the failing tests** (a fixture copies the repo `agent/` into `tmp_path`): `test_compose_then_load_keeps_awkward_text` (colons, quotes, `#`, leading `-`, backslash, Indonesian and non-ASCII in context, question and pattern); parametrised `test_each_limit_is_enforced_naming_the_field` (every bound in Global Constraints, including a `## Checks` line in the context, a newline in a question or pattern, a repeated match field, no match row, zero and 31 checks); `test_create_writes_the_numbered_file_the_worker_selects`; `test_a_duplicate_or_reserved_name_is_refused`; parametrised `test_a_name_or_version_that_leaves_the_folder_is_refused` (nothing created outside `agent/`); `test_update_renames_when_order_or_name_changes_and_keeps_history`; `test_a_stale_digest_is_refused_and_the_file_untouched` (message equal to the constant); `test_default_keeps_its_name_and_has_no_match`, `test_default_cannot_be_deleted`; `test_delete_then_restore_brings_back_the_same_bytes_and_order`; `test_restore_saves_the_current_version_first`; `test_soul_save_history_and_restore`; `test_a_hand_broken_file_is_listed_with_its_error_and_others_still_save`; `test_a_failed_write_leaves_the_old_file` (make `os.replace` raise); `test_the_prompt_preview_contains_the_fixed_rules_soul_and_skill`.
- [ ] **Step 2: Run** `python -m pytest tests/triage/test_agent_files.py -q` -> `ModuleNotFoundError`.
- [ ] **Step 3: Implement.** Front matter with `yaml.safe_dump(..., allow_unicode=True, sort_keys=False, default_flow_style=False)`. Before writing, `parse_skill` the composed bytes under the target file name and require checks and match to equal the draft. A skill is found by its front matter name; a broken file is named after its file (number prefix and `.md` removed) and can only be deleted or restored. Names are matched against the limits before any path is built.
- [ ] **Step 4: Run** `python -m pytest tests/triage/test_agent_files.py tests/triage/test_skills.py -q` -> PASS.

---

### Task 2: API and audit

**Files:**
- Create: `src/ai_controller/web/routes_agent.py`
- Modify: `src/ai_controller/web/server.py` (register), `src/ai_controller/web/audit_log.py`, `src/ai_controller/web/routes_audit.py`
- Test: `tests/web/test_agent_routes.py`, `tests/web/test_audit.py`

**Interfaces:**
- Consumes: Task 1; `request.state.user` (set by `AuthMiddleware`) for the user name.
- Produces: the routes in the spec under `/api/agent`. Bodies: soul `{"text", "digest"}`; skill `{"name", "order", "match", "context", "checks"}` plus `"digest"` on update; delete takes `?digest=`; restore `{"version"}`. Success is `{"success": True, ...}`; `AgentFileError` -> 400, `Conflict` -> 409, `NotFound` -> 404, each with `detail`. `audit_log.record_agent_change(username: str, ip: str, action: str, target: str, old_digest: Optional[str], new_digest: Optional[str])` with `action` in `created | saved | deleted | restored`; `read_agent_changes()`; `build_audit(signins, sessions, changes=(), limit=LIMIT)` adds events `kind: "agent"`.

- [ ] **Step 1: Write failing tests:** `test_every_agent_route_needs_a_login`; `test_overview_lists_the_files`; `test_create_edit_delete_restore_through_the_api`; `test_bad_input_is_400_stale_409_unknown_404` (and the file unchanged); `test_a_traversal_name_is_refused`; `test_each_change_is_audited_with_who_and_digests`; `test_audit_page_data_includes_agent_changes`; `test_a_refused_change_is_not_audited`; existing audit test still passes.
- [ ] **Step 2: Run** `python -m pytest tests/web/test_agent_routes.py -q` -> FAIL (404).
- [ ] **Step 3: Implement**, calling `AgentFiles` through `asyncio.to_thread`; record the audit line only after a change succeeded.
- [ ] **Step 4: Run** `python -m pytest tests/web -q` -> PASS.

---

### Task 3: The Agent page

**Files:**
- Create: `src/ai_controller/web/static/agent.js`, `src/ai_controller/web/static/css/agent.css`
- Modify: `static/api.js`, `static/app.js`, `templates/index.html`
- Test: `tests/web/test_agent_ui.py`

**Interfaces:**
- Consumes: Task 2 routes.
- Produces: `api.js`: `getAgent()`, `saveSoul(body)`, `createSkill(body)`, `updateSkill(name, body)`, `deleteSkill(name, digest)`, `getAgentHistory(target)`, `getAgentVersion(target, version)`, `restoreAgentVersion(target, version)`, `getSkillPrompt(name)`, all resolving to `{success:false, error}` on failure. `class AgentManager(controller)` with `load()`, `isDirty()`, `confirmLeave()` (returns false to stay). `index.html`: button `id="nav-agent" data-nav="agent"` in the "AI" group after AI Provider; `#agent-content` with `agent-status`, `agent-tab-soul`, `agent-tab-skills`, `agent-soul-text`, `agent-soul-save`, `agent-skill-list`, `agent-skill-form`, `agent-history`, `agent-prompt`. `app.js`: `'agent'` in the known sections, and `setActiveSection` asks `agentManager.confirmLeave()` before leaving a dirty page.

Behaviour: the layout of the spec. The form: Urutan, Nama (both read only for `default`), match rows (field select with `match_fields` plus "lainnya" revealing a text input; pattern), Konteks, checks with wajib, id, question, move up/down, remove; Simpan, Hapus (not for `default`), Riwayat, Lihat prompt. The warning appears when no check is mandatory. A broken skill shows its error with Hapus and Riwayat only. A new skill starts with order 60, one empty match row and one empty mandatory check. After a successful change the page reloads from the server; after a refused one the typed values stay and the message shows (with a "Muat ulang" button on a stale version). Delete and restore ask with `window.confirm`. No timer refreshes this page; `beforeunload` warns while dirty. History lists time and digest, shows a version in a `<pre>`, and restores it; deleted skills are listed under "Skill terhapus".

- [ ] **Step 1: Write failing tests** in the style of `tests/web/test_detection_ui.py`: shell markers and nav order; script loaded before `app.js` and registered; every `api.xxx(` used by `agent.js` exists in `api.js` and uses the right method and path; no `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`eval(`; the exact warning and stale messages (the stale one comes from the server, so assert the page shows `Muat ulang`); `window.confirm(` for delete, restore and leaving; `confirmLeave` used by `app.js`; no `setInterval` in `agent.js`; token colors in `agent.css`.
- [ ] **Step 2: Run** `python -m pytest tests/web/test_agent_ui.py -q` -> FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `node --check` on changed scripts and `python -m pytest tests/web -q` -> PASS.
- [ ] **Step 5: Browser check** on a demo server (port 8099) started with `SAMIGPT_AGENT_DIR` pointing at a **copy** of `agent/` in the scratchpad: edit the soul; create a skill with a mandatory check; save a wrong name and see the message with the values kept; change the file on disk then save (stale message); delete and restore; confirm the prompt preview; no console errors. Stop only that server.

---

### Task 4: Audit page, Docker volume, docs, full verification

**Files:**
- Modify: `static/audit.js` (an "Agent" segment and row label), `docker-compose.yml` (volume `samigpt_agent:/app/agent`), `documentation/triage.md`, `documentation/setup.md`, `README.md`, `src/ai_controller/README.md`, `.gitignore` (add `agent/history/`)
- Test: `tests/web/test_agent_ui.py`

- [ ] **Step 1: Failing tests:** `test_the_audit_page_knows_agent_changes` (`audit.js` handles `kind === 'agent'`), `test_compose_keeps_the_agent_folder` (`docker-compose.yml` mounts `/app/agent` and declares the volume).
- [ ] **Step 2: Run** -> FAIL. **Step 3: Implement** and write the docs (menu, validation, history and how to trace `skill_hash`, audit, Docker volume note that an existing volume keeps old shipped files).
- [ ] **Step 4: Run** `python -m pyflakes src tests` and `python -m pytest -q -p no:cacheprovider` -> all pass (known: `make_store` notices; the flaky PostgreSQL lease test).
- [ ] **Step 5: Update the project memory** with one line about the Agent menu.
