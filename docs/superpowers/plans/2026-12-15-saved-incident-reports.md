# Laporan Insiden Tersimpan Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Saved incident reports, a Laporan menu to reopen them, autosaved corrections, a tidier report page.

**Architecture:** A new table and `ReportStore` keep the rendered document JSON; a second router serves saved reports; `POST /api/incident-report/{id}` saves what it makes. The report page loads either a detection (to make one) or a saved id; the sidebar gets a list page.

**Tech Stack:** Python 3.14, FastAPI, SQLAlchemy 2.0 + Alembic, plain JavaScript, pytest, Node.

**Spec:** `docs/superpowers/specs/2026-12-15-saved-incident-reports-design.md` (builds on `2026-12-14-incident-report-design.md` and its plan).

## Global Constraints

- Same as the first plan: no new dependency, Falcon read-only, text reaches the page through `textContent` only, no hex colour outside `tokens.css`, never edit `agent/`, never stop Python processes you did not start, do not commit unless asked.
- Report text stays Indonesian; menu and button labels as written in the spec.
- Test command: `python -m pytest tests -q -p no:cacheprovider` (baseline 985 passed, 2 skipped).

## Review Focus

- The database cannot save: the report still shows, and says `Belum tersimpan` (Task 3, Task 4).
- A correction sent for another report's id, a missing id, or a malformed or huge document: 404 or 400, nothing changes (Task 1, Task 3).
- Typing, then closing the tab before the pause ends: the last correction is still sent (Task 4).
- Two quick edits while a save is in flight: the later text wins, no lost edit (Task 4).
- Deleting asks first; the list updates; opening a deleted report's address shows a clear message (Task 3, Task 4, Task 5).

---

### Task 1: Table and store

**Files:**
- Modify: `src/db/models.py` (`IncidentReport`), `tests/db/test_engine_and_migrations.py` (head revision)
- Create: `src/db/migrations/versions/0013_incident_reports.py`, `src/reports/store.py`, `tests/reports/test_store.py`

**Interfaces:**
- Produces:

```python
class ReportStore:
    def __init__(self, engine: Optional[Engine] = None)  # ensure_schema(engine or get_engine())
    def save(self, document: Dict[str, Any], detection_id: str, created_by: str) -> str   # returns the new id
    def get(self, report_id: str) -> Optional[Dict[str, Any]]  # {id, detection_id, created_by, created_at, updated_at, document}
    def update(self, report_id: str, document: Dict[str, Any]) -> bool  # False when unknown; ValueError when malformed
    def list(self, limit: int = 200) -> List[Dict[str, Any]]  # newest first: {id, title, detection_id, host, severity, priority, alert_count, created_at, updated_at}
    def delete(self, report_id: str) -> bool
def validate_document(document: Any) -> Dict[str, Any]   # ValueError with a message; returns it unchanged
MAX_DOCUMENT_BYTES = 2_000_000
```

`save` takes `title` from `document["title"]` and `host`, `severity`, `priority`, `alerts` from `document["meta"]` (Task 2). A document is valid when it is a dict with a string `title`, an optional string-or-None `notice`, a list `sections` of `{number: str, title: str, blocks: list}`, every block `text` (`text: str`), `list` (`items: [str]`) or `table` (`head: [str]`, `rows: [[str]]`, optional `widths: [str]`), and its JSON is at most `MAX_DOCUMENT_BYTES`. `update` replaces `document` and `title` and sets `updated_at`; it never changes `host`, `severity`, `priority`, `alert_count`, `detection_id` or `created_by`. Times are naive UTC as elsewhere.

- [ ] **Step 1: Write the failing tests** in `tests/reports/test_store.py` with a `DOC` fixture (title, one section with one block of each type, `meta={"host": "FIN-1", "severity": "High", "priority": "P2", "alerts": 3}`):
  - `test_a_saved_report_comes_back_whole`: `save` then `get` equals `DOC` under `document`, with `detection_id` and `created_by`.
  - `test_the_list_is_newest_first_and_has_no_body`: two saves; `list()` order, keys exactly as in Interfaces, `alert_count == 3`.
  - `test_a_correction_replaces_the_text_and_nothing_else`: `update` with a changed paragraph; `get` shows it, `updated_at >= created_at`, `list()` host and priority unchanged; `update("nope", DOC)` is `False`.
  - `test_a_malformed_document_is_refused`: parametrised over `None`, `{}`, a block of unknown type, a table row with a non-string, `title` as a number, and a document over `MAX_DOCUMENT_BYTES`: `ValueError`, and a stored report is unchanged afterwards.
  - `test_delete`: `True` then `False`, `get` is `None`, other reports remain.
  In `tests/db/test_engine_and_migrations.py` change the expected head to `"0013_incident_reports"`.
- [ ] **Step 2: Run** `python -m pytest tests/reports/test_store.py tests/db -q -p no:cacheprovider` — Expected: FAIL (no module, no table).
- [ ] **Step 3: Implement** the model (`JSONType` for `document`, `sa.Index("ix_incident_reports_created", "created_at")`), the migration (`down_revision = "0012_ngsiem_window_setting"`; `test_the_migration_matches_the_models` must pass) and `ReportStore` (ids with `uuid4`).
- [ ] **Step 4: Run again** — Expected: PASS.

---

### Task 2: The document carries its summary

**Files:**
- Modify: `src/reports/document.py` (`build_document`), `tests/reports/test_document.py`

**Interfaces:**
- Produces: `document["meta"] = {"host": str, "severity": str, "priority": str, "alerts": int}` (`host` of the first member, `severity` the highest, `priority` the narrative's, `alerts` the member count; strings follow the `MISSING` rule).

- [ ] **Step 1: Write the failing test** `test_the_document_carries_what_the_list_shows`: `build()` gives `meta == {"host": "FIN-1", "severity": "Critical", "priority": "P2", "alerts": 2}`.
- [ ] **Step 2: Run** `python -m pytest tests/reports/test_document.py -q -p no:cacheprovider` — Expected: FAIL (`KeyError: 'meta'`).
- [ ] **Step 3: Implement** in `build_document`, inside the `without_stored_tokens` call.
- [ ] **Step 4: Run again** — Expected: PASS (other document tests unchanged).

---

### Task 3: API

**Files:**
- Create: `src/ai_controller/web/routes/saved_reports.py`
- Modify: `src/ai_controller/web/routes/incident_report.py` (`make_report`), `src/ai_controller/web/server.py` (include router), `tests/web/api_routes.txt`, `tests/web/test_incident_report_routes.py`
- Test: `tests/web/test_saved_reports_routes.py`

**Interfaces:**
- Consumes: `ReportStore`, `validate_document`.
- Produces:
  - `POST /api/incident-report/{detection_id:path}` now returns `{"success", "document", "id": str | None, "saved": bool}`. `saved` is `False` (and `id` `None`) when the store raises; the report is still returned.
  - `GET /api/saved-reports` → `{"success", "reports": [list rows]}`; `GET /api/saved-reports/{report_id}` → `{"success", "report": {id, detection_id, created_at, updated_at, document}}` or 404 (`Laporan tidak ditemukan`); `PUT /api/saved-reports/{report_id}` body `{"document": {...}}` → `{"success", "updated_at"}`, 404 unknown, 400 `ValueError` message, 422 for a body without `document`; `DELETE /api/saved-reports/{report_id}` → `{"success": True}` or 404.
  - Module function `_store()` returning a `ReportStore` on `get_queue().engine`; tests replace it.

- [ ] **Step 1: Write the failing tests** in `tests/web/test_saved_reports_routes.py` (signed-in client, `FakeProvider`, patched `_edr_client`/`_provider` as in the first plan's route tests):
  - `test_the_saved_reports_api_needs_a_login` (401 or 403 on all four verbs).
  - `test_making_a_report_saves_it`: `POST` returns `saved is True` and an `id`; `GET /api/saved-reports` lists one row with `alert_count == 2`, `priority == "P2"`; `GET /api/saved-reports/{id}` has the same `document`.
  - `test_a_report_is_still_returned_when_saving_fails`: `_store` patched to raise `RuntimeError`; status 200, `saved is False`, `id is None`, `document` present.
  - `test_a_correction_is_saved_for_that_report_only`: two reports; `PUT` one with a changed paragraph; the other unchanged; `PUT` unknown id 404; `PUT` malformed 400 and the report unchanged.
  - `test_delete_removes_it_from_the_list_and_opening_it_is_404`.
  Update the existing `test_a_report_comes_back_with_one_ai_call` only if it breaks.
- [ ] **Step 2: Run** `python -m pytest tests/web/test_saved_reports_routes.py tests/web/test_incident_report_routes.py -q -p no:cacheprovider` — Expected: FAIL.
- [ ] **Step 3: Implement** the router and the `make_report` change (save inside `asyncio.to_thread`, `created_by` from `request.state.user`; log, never raise, on a store error). Add the four lines to `tests/web/api_routes.txt` in sorted order.
- [ ] **Step 4: Run** `python -m pytest tests/web -q -p no:cacheprovider` — Expected: PASS.

---

### Task 4: The report page

**Files:**
- Modify: `src/ai_controller/web/templates/report.html`, `.../static/js/pages/incident_report.js`, `.../static/css/report.css`, `tests/web/test_incident_report_page.py`

**Interfaces:**
- Consumes: Task 3 routes.
- Produces: `IncidentReportPage(doc, api, detectionId, reportId = null, timers = { set: setTimeout, clear: clearTimeout })`. `api` gains `save(id, document)`, `saveOnLeave(id, document)` (a `fetch` with `keepalive`), `open(id)`, `remove(id)`. Methods: `load()` (when `reportId` is set, opens it; otherwise lists alerts as before), `generate()` (stores `reportId` from the response and calls `history.replaceState` through an injected `onSaved(id)`), `touch()` (marks dirty, restarts a 1500 ms timer), `flush()` (saves now if dirty; used on `pagehide`), `collect()` (the document with the text now on the page), `remove()` (after `window.confirm`).

Page, as designed: a top bar (`← Laporan` linking `/#laporan`, `#report-heading`, `#report-save-state`, buttons `#report-print`, `#report-redo`, `#report-delete`), the picker as a card (`#report-picker`, a one-line lede, the member list with a severity chip `report-sev is-<severity lower case>`, a `<details id="report-related-box">` whose summary counts the related alerts and is hidden when there are none, `#report-make` labelled **Buat laporan**, a hint `Memakai AI satu kali, bisa sampai 2 menit.`), then the sheet. Save states: `Menyimpan…`, `Tersimpan HH:MM`, `Belum tersimpan: <reason>` (after a failed save or `saved: false`; no autosave runs without an id). Opening a missing report shows its message and no sheet. `#report-redo` goes to `/report?detection=<detection_id>`.

- [ ] **Step 1: Write the failing tests** (extend the fake DOM with `href`, `open`/`details` attributes as needed; `timers` is a fake that stores the callback):
  - `test_an_edit_is_saved_after_the_pause_with_the_text_now_on_the_page`: render a report with one paragraph and one cell, set `reportId`, change a node's `textContent`, call its `input` listener, assert nothing is saved yet, run the stored timer, assert `api.save` got `[id, {… edited text …}]` and the state reads `Tersimpan`.
  - `test_two_edits_before_the_save_make_one_call_with_the_later_text`.
  - `test_an_edit_made_while_saving_is_saved_afterwards` (the first `save` promise is held open).
  - `test_closing_the_tab_sends_what_was_not_saved_yet`: `flush()` after `touch()` calls `saveOnLeave` once; with nothing dirty it calls nothing.
  - `test_a_report_that_could_not_be_stored_says_so_and_never_autosaves`: `generate()` with `{document, id: null, saved: false}`; state starts with `Belum tersimpan`; an edit schedules no timer.
  - `test_a_saved_report_opens_without_the_picker`: `load()` with a `reportId`; `report-picker` hidden, sheet shown, `report-redo` href holds the detection id; a rejected `open` shows its message and no sheet.
  - `test_deleting_asks_first`: `confirm` false → no call; true → `api.remove` called and the sheet hidden.
  - `test_the_page_has_a_bar_and_a_card` (HTML: ids above present, `Buat laporan`, `← Laporan`, `Memakai AI satu kali`).
  Keep the existing safety tests (text only, one AI call, unticked related, widths) green, adjusting ids where the markup changed.
- [ ] **Step 2: Run** `python -m pytest tests/web/test_incident_report_page.py -q -p no:cacheprovider` — Expected: FAIL.
- [ ] **Step 3: Implement** the three files. Every editable node registers a binding that copies its `textContent` back into the in-memory document on `collect()`. The two edits case: a `dirty` flag plus a `saving` promise; after a save finishes and `dirty` is set, save again.
- [ ] **Step 4: Run** `python -m pytest tests/web -q -p no:cacheprovider` — Expected: PASS. Then print a sample (see the first plan's headless Edge recipe) and read it: no top bar or card in the PDF.

---

### Task 5: The Laporan menu

**Files:**
- Create: `src/ai_controller/web/templates/partials/pages/laporan.html`, `.../static/js/pages/laporan.js`, `.../static/css/laporan.css`, `tests/web/test_laporan_ui.py`
- Modify: `src/ai_controller/web/templates/partials/header.html` (sidebar item; find the sidebar partial that holds `nav-triage`), `.../templates/index.html` (include, script, stylesheet), `.../static/js/shell/app.js`, `.../static/js/core/api.js` (`listSavedReports`, `deleteSavedReport`), `tests/web/test_ui_shell.py`

**Interfaces:**
- Consumes: `GET /api/saved-reports`, `DELETE /api/saved-reports/{id}`.
- Produces: sidebar button `id="nav-laporan"` (`data-nav="laporan"`, label `Laporan`) between `nav-triage` and `nav-sessions`; page `id="laporan-content"`; class `LaporanManager(controller)` with `load()`; `app.js` knows section `laporan` and opens it when the address hash is `#laporan`.

List rows: title, then `host · severity · P2 · N alert · <time>`, a **Buka** link (`/report?id=<id>`, `target="_blank"`, `rel="noopener"`) and a **Hapus** button (`window.confirm`, then delete and reload the list). Empty state: `Belum ada laporan` with text `Buka alert di menu Detection, lalu klik Buat laporan.` and a button that opens Detection. All values via `textContent`.

- [ ] **Step 1: Write the failing tests:** in `test_ui_shell.py` the sidebar order becomes `nav-home, nav-detection, nav-triage, nav-laporan, nav-sessions, nav-agent, nav-cost, nav-settings`; `test_laporan_ui.py`: the rendered page contains `id="laporan-content"` and `/static/js/pages/laporan.js`; `laporan.js` has no `innerHTML`; with Node and a fake DOM, `load()` renders one row per report with the **Buka** href and hides the empty state, an empty list shows the empty state, **Hapus** with `confirm` false calls nothing and with true calls `deleteSavedReport` then reloads.
- [ ] **Step 2: Run** `python -m pytest tests/web/test_laporan_ui.py tests/web/test_ui_shell.py tests/web/test_structure.py -q -p no:cacheprovider` — Expected: FAIL.
- [ ] **Step 3: Implement.** CSS uses tokens only.
- [ ] **Step 4: Run** `python -m pytest tests -q -p no:cacheprovider` — Expected: all pass, 2 skipped.

---

### Task 6: Guide and final check

**Files:** Modify `docs/guides/triage.md` (the "Laporan insiden" section: reports are saved, the menu, autosave, delete; remove "Tidak disimpan").

- [ ] **Step 1: Update the guide.**
- [ ] **Step 2: Run the whole suite** — Expected: all pass, 2 skipped.
- [ ] **Step 3: Self-review** the diff of this plan's files against the spec and the Review Focus, and report the result.
