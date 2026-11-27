# Detection Menu Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new **Detection** page that lists every stored Falcon detection (repeats folded) with a detail panel showing the Falcon, Triage and Agent status, while **Triage** keeps only the pipeline controls and the queue.

**Architecture:** A new read-side class `DetectionView` (`src/triage/detections.py`) joins detections with their latest finding in the database and serves a new router `/api/detections`. A new page script `detections.js` renders list and detail. The findings list, verdict bar, agreement line and detail panel move out of `triage.js` into it. No schema change, no Falcon calls.

**Tech Stack:** Python 3.14, FastAPI, SQLAlchemy 2.0 (SQLite and PostgreSQL), vanilla JS, pytest.

**Spec:** `docs/superpowers/specs/2026-11-25-detection-menu-design.md`

## Global Constraints

- Read-only product. Nothing in this work writes to Falcon or changes an alert. `POST /api/triage/detections/{id}/retriage` is unchanged.
- No database migration. Tables and columns stay as they are.
- Must work on SQLite and PostgreSQL. Use SQLAlchemy constructs only (window functions are fine: SQLite 3.25+ and PostgreSQL both have them).
- The repo is not a git repository and the user does not want commits. Skip any commit step; each task ends with its test run.
- UI text is English. All alert and model text goes into the page with `textContent`, never HTML (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(` are forbidden in page scripts; a test enforces it).
- No hard-coded colors in `web/static/css/*.css` except `tokens.css` (a test enforces it). Use `var(--color-*)`.
- Agreement logic lives only in `src/triage/agreement.py`; the "latest blind finding per alert" figure lives in one function (Task 1).
- Existing API paths stay: `/api/triage/*` and `/api/detection-store/*` are not removed or renamed.
- Tests use `@pytest.mark.asyncio` for async tests. `tests/conftest.py` already gives each test its own SQLite database. Store/queue tests that must also run on PostgreSQL take the `make_store` fixture from `tests/detections/test_store.py`.

## Review Focus

1. A detection triaged more than once ("Triage again" leaves several findings): only the latest counts for the row, the verdict filter and the counts. Nothing is double counted.
2. A folded repeat never appears as a row or in `total`/`counts`, but asking for its id returns `duplicate_of`, and the original shows `repeats.count`.
3. `q` containing `%`, `_` or a quote behaves as plain text (no wildcard matches, no error).
4. More than one page of data: `total` and `counts` do not depend on `limit`/`offset`, and the last page is not padded.
5. Rows with a thin payload (no `hostname`, no `status`, no process) and findings with no recommendations render as "—" or "None", never crash the API or the page; alert text containing `<script>` is shown as text.

---

### Task 1: `DetectionView` reader

**Files:**
- Create: `src/triage/detections.py`
- Modify: `src/triage/findings.py` (extract the agreement figure into one reusable function)
- Test: `tests/triage/test_detection_view.py`

**Interfaces:**
- Consumes: `FindingReader._row(finding, detection, brief)`, `FindingReader.get(finding_id)` and `FindingReader.summary()` (`src/triage/findings.py`); `DetectionStore._record(row)` (`src/detections/store.py`); `analyst_label`, `agreement` (`src/triage/agreement.py`); `VERDICTS` (`src/triage/verdict.py`); models `Detection`, `Finding`, `Job`, `Recommendation` (`src/db/models.py`); `JobQueue.complete`, `claim`, `enqueue_new` for test setup.
- Produces:
  - `findings.blind_agreement(session) -> Dict[str, int]` returning `{"compared": n, "agree": n, "not_compared": n}`; `FindingReader.summary()["agreement"]` now calls it and its output must not change.
  - `FILTERS: Tuple[str, ...] = ("all", "untriaged") + VERDICTS` in `src/triage/detections.py`.
  - `class DetectionView` with `__init__(self, engine: Optional[Engine] = None)`, `list(self, filter: str = "all", q: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]` and `get(self, detection_id: str) -> Optional[Dict[str, Any]]`. `list` raises `ValueError` for an unknown filter.
  - `list` returns `{"detections": [row, ...], "total": int, "counts": {"all", "untriaged", <five verdicts>: int}, "agreement": {"compared", "agree", "not_compared"}}`. A row is `{"id", "created_at", "severity", "description", "hostname", "endpoint_id", "duplicate_count", "falcon": {"status", "resolution"}, "state", "finding": {"id", "verdict", "confidence", "blind", "agreement"} | None}`. Timestamps are ISO strings ending in `Z`.
  - `get` returns `None` for an unknown id, else the detection record (`DetectionStore._record`) plus `"falcon": {"status", "resolution", "label", "last_seen_at"}`, `"triage": {"state", "attempts", "last_error", "job": {"id", "state", "attempts", "max_attempts", "started_at", "finished_at", "last_error"} | None}`, `"finding": <FindingReader.get shape, with recommendations> | None`, `"history": [<FindingReader brief rows, newest first, without the latest>]`, `"repeats": {"count", "last_duplicate_at"}`, `"duplicate_of": str | None`.

- [ ] **Step 1: Write the failing tests** in `tests/triage/test_detection_view.py`. Build data with `store.ingest([...])`, `JobQueue(store.engine).enqueue_new()`, `claim`, and `complete(job_id, owner, finding_dict, recommendations)` (see `tests/web/test_triage_routes.py::_seed` for the finding dict). Use `make_store` so it runs on SQLite and PostgreSQL. Test names and assertions:
  - `test_lists_every_detection_and_folds_repeats`: ingest `d1`, a repeat `d1b` (same host/command within the window), and `d2` on another host; `list()["total"] == 2`, ids exclude `d1b`, `d1` row has `duplicate_count == 1`, `d2` has `finding is None`.
  - `test_the_latest_finding_decides_the_verdict_and_counts_once`: two findings for `d1` (first `benign`, then `suspicious`, second created later); row `finding.verdict == "suspicious"`; `counts["suspicious"] == 1`, `counts["benign"] == 0`.
  - `test_filters_untriaged_and_by_verdict`: `filter="untriaged"` returns only detections without a finding (including a `failed` one); `filter="suspicious"` only the matching; `counts["all"]` equals the number of non-duplicate detections.
  - `test_total_and_counts_do_not_depend_on_the_page`: 5 detections, `limit=2, offset=2` gives 2 rows, `total == 5`, same `counts` as `limit=50`; `offset=4` gives 1 row.
  - `test_search_matches_description_host_and_id_and_wildcards_are_literal`: `q="powershell"`, `q=<hostname from payload>`, `q=<id>` match; `q="%"` and `q="_"` match nothing when no stored text contains them; `q="a'b"` does not raise.
  - `test_agreement_matches_the_findings_summary`: with a closed-FP analyst alert and a blind `suspicious` finding, `list()["agreement"] == FindingReader(engine).summary()["agreement"]` and `compared == 1`.
  - `test_a_thin_payload_does_not_break_a_row`: ingest a detection with no `hostname`, `status`, or `process`; row has `hostname is None` and `falcon == {"status": None, "resolution": None}`.
  - `test_detail_has_the_three_statuses_history_and_repeats`: after two findings, `get(id)` has `falcon.status/resolution/label/last_seen_at`, `triage.job.state == "succeeded"`, `finding` equal to the newer one with `recommendations`, `history` of length 1, `repeats.count == 1` after a repeat.
  - `test_detail_of_a_folded_repeat_points_to_the_original` (`duplicate_of == "d1"`) and `test_detail_of_an_unknown_id_is_none`.
  - `test_an_unknown_filter_is_refused` (`pytest.raises(ValueError)`).

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/triage/test_detection_view.py -q`
Expected: collection error or FAIL, `ModuleNotFoundError: src.triage.detections`.

- [ ] **Step 3: Extract `blind_agreement(session)` in `src/triage/findings.py`.** Move the "latest blind finding per alert, then `agreement(...)`" block out of `FindingReader.summary` into a module-level function with the signature above; `summary()` calls it. Same SQL, same output.

- [ ] **Step 4: Run the findings tests unchanged**

Run: `python -m pytest tests/triage tests/web/test_triage_routes.py -q`
Expected: PASS (the refactor changes nothing visible).

- [ ] **Step 5: Implement `DetectionView` in `src/triage/detections.py`.**
  - Build one "latest finding per detection" subquery with `sa.func.row_number().over(partition_by=Finding.detection_id, order_by=(Finding.created_at.desc(), Finding.id.desc()))` and keep `rn == 1`; left join it to `Detection` where `Detection.state != "duplicate"`.
  - `filter` maps to a `where`: `untriaged` -> latest finding id is NULL; a verdict -> latest verdict equals it; `all` -> none.
  - `q`: escape `\`, `%`, `_` in the text, lower-case it, and match `or_` of `lower(Detection.description)`, `lower(Detection.endpoint_id)`, `lower(Detection.id)` and `lower(sa.cast(Detection.payload, sa.Text))` with `.like(pattern, escape="\\")`. (This is a deliberate superset of hostname: the stored alert text also holds command line and user.)
  - `counts`: one grouped query over the same join without `q` (group by the latest verdict; NULL -> `untriaged`; `all` is the sum). `total`: `count()` of the filtered, searched query before `limit`/`offset`. Order rows `Detection.created_at.desc(), Detection.id`; `limit` clamped to 1..500, `offset` at least 0.
  - Row fields come from `Detection` columns and `payload` (`hostname`, `status`, `resolution` via `.get`, never indexing). `agreement` for the row's finding is `agreement(verdict, analyst_label(status, resolution))` only when the finding is blind, else `None` (the same rule as `FindingReader._row`).
  - `get`: load the detection; return `None` if absent; latest job by `Job.created_at.desc()`; findings by `Finding.created_at.desc(), Finding.id.desc()`; full latest via `FindingReader(self.engine).get(latest_id)`; `history` via `FindingReader._row(finding, detection, brief=True)` for the rest; `duplicate_of` from `Detection.duplicate_of`; `repeats` from `duplicate_count`/`last_duplicate_at`.

- [ ] **Step 6: Run to verify pass**

Run: `python -m pytest tests/triage/test_detection_view.py -q`
Expected: PASS on SQLite and, where a PostgreSQL is reachable, on PostgreSQL (skips otherwise).

---

### Task 2: `/api/detections` routes

**Files:**
- Create: `src/ai_controller/web/routes_detections.py`
- Modify: `src/ai_controller/web/server.py` (import and `app.include_router`, next to `triage_router`)
- Test: `tests/web/test_detection_routes.py`

**Interfaces:**
- Consumes: `DetectionView`, `FILTERS` (Task 1); `get_queue().engine` for the engine as `routes_triage._reader()` does; `signed_in_client` from `tests/web/helpers.py`.
- Produces: `GET /api/detections?filter=&q=&limit=&offset=` returning `{"success": True, **DetectionView.list(...)}`; `GET /api/detections/{detection_id:path}` returning `{"success": True, "detection": <get()>}`. Unknown `filter` -> 400 naming the allowed values; unknown id -> 404; any other failure -> 503 `"Detection data unavailable: ..."` (same pattern as `routes_triage._call`). `limit` is `Query(50, ge=1, le=500)`, `offset` `Query(0, ge=0)`, `q` `Query("", max_length=200)`.

- [ ] **Step 1: Write the failing tests** in `tests/web/test_detection_routes.py`, seeding with `get_store()`, `get_queue()` as `tests/web/test_triage_routes.py::_seed` does:
  - `test_the_detection_api_needs_a_login` (unauthenticated `TestClient` gets 401 or 403 on `/api/detections`).
  - `test_the_list_has_rows_counts_total_and_agreement` (keys present, `success is True`).
  - `test_filter_and_search_are_applied_by_the_server` (`filter=untriaged`, `q=` host).
  - `test_a_bad_filter_is_400` and `test_paging_is_validated` (`limit=0` and `limit=501` -> 422).
  - `test_the_detail_returns_the_three_statuses` and `test_an_unknown_detection_is_404`.
  - `test_a_detection_id_with_slashes_or_colons_works` (Falcon composite ids look like `cid:ind:aid:1001`; also one containing `/`).

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/web/test_detection_routes.py -q`
Expected: FAIL, 404 on `/api/detections`.

- [ ] **Step 3: Implement the router** and register it in `server.py`. Run `DetectionView` calls through `asyncio.to_thread`; convert `ValueError` from `list` into `HTTPException(400, ...)`.

- [ ] **Step 4: Run to verify pass**

Run: `python -m pytest tests/web/test_detection_routes.py tests/web/test_triage_routes.py -q`
Expected: PASS.

---

### Task 3: Detection page (frontend)

**Files:**
- Create: `src/ai_controller/web/static/detections.js`, `src/ai_controller/web/static/css/detections.css`
- Modify: `src/ai_controller/web/static/api.js`, `src/ai_controller/web/static/app.js`, `src/ai_controller/web/templates/index.html`
- Test: `tests/web/test_detection_ui.py`

**Interfaces:**
- Consumes: `/api/detections` and `/api/detections/{id}` (Task 2); `retriageDetection(detectionId)` already in `api.js`; the page helpers `.page-header`, `.page-body`, `.page-toolbar`, `.page-segments`, `.page-table`, `.page-note`, `.page-status` from existing CSS.
- Produces:
  - `api.js`: `async getDetections({ filter = 'all', q = '', limit = 50, offset = 0 } = {})` and `async getDetection(id)`; both resolve to `{ success: false, error }` on failure, like the other calls.
  - `detections.js`: `class DetectionsManager` with `constructor(controller)`, `async load({ quiet = false } = {})`, `start()`, `stop()` (periodic refresh every 8000 ms while the page is visible, like `TriageManager`).
  - `index.html`: `<button id="nav-detection" class="nav-item" data-nav="detection">` in the "Work" group between Sessions and Triage; `<div id="detection-content" class="page-content" style="display: none;">` containing `detection-refresh`, `detection-updated`, `detection-status`, `detection-bar`, `detection-agreement`, `detection-segments`, `detection-filter`, `detection-table`, `detection-detail`; `<link ... css/detections.css>` after `triage.css`; `<script src="/static/detections.js">` before `app.js`.
  - `app.js`: `'detection'` added to the `known` sections, `this.detectionsManager = new DetectionsManager(this)`, `show(detectionContent, section === 'detection' ? 'flex' : 'none')`, `this.detectionsManager.load()` when the section opens, `.stop()` when leaving it.

- [ ] **Step 1: Write the failing test** `tests/web/test_detection_ui.py` (same style as `tests/web/test_triage_ui.py`; read it first). Test names and assertions:
  - `test_the_page_is_in_the_shell`: markers `id="nav-detection"`, `data-nav="detection"`, `id="detection-content"`, `detection-segments`, `detection-table`, `detection-detail`, `detection-refresh`, `/static/detections.js`, `/static/css/detections.css` are in `index.html`; `nav-detection` appears between `nav-sessions` and `nav-triage`.
  - `test_the_page_is_loaded_before_the_app_and_registered`: script order; `new DetectionsManager(this)`, `detectionsManager.load()`, `detectionsManager.stop()`, `'detection'` in `app.js`.
  - `test_the_api_client_has_every_call_the_page_makes`: every `api.getXxx(` used in `detections.js` is defined as `async getXxx(` in `api.js`; both `/api/detections` paths appear in `api.js`.
  - `test_alert_and_model_text_is_never_inserted_as_html` (forbidden list as in the triage test).
  - `test_the_page_only_reads_and_can_triage_again`: no `method:` in `detections.js`; `retriageDetection(` appears once; `window.confirm(` appears once.
  - `test_agreement_chips_and_statuses_are_wired`: `detections.js` contains `agreement`, `blind`, `emails_masked`, `blocked_tools`, `Triage again`, `not_compared`, `last_seen_at`, and the three status labels `Falcon`, `Triage`, `Agent`.
  - `test_colours_come_from_theme_tokens` for `detections.css`.

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/web/test_detection_ui.py -q`
Expected: FAIL (file `detections.js` not found).

- [ ] **Step 3: Add the two calls to `api.js`** (copy the shape of `getTriageSummary`; build the query string with `URLSearchParams`; the id goes through `encodeURIComponent`).

- [ ] **Step 4: Add the page markup and wiring** to `index.html` and `app.js` as listed under Produces. Start the container as a copy of the Triage page head (title "Detection", caption "Every alert Falcon reported, what Falcon, the pipeline and the agent say about it. Read-only."); remove nothing from Triage yet.

- [ ] **Step 5: Write `detections.js` and `detections.css`.** Move, not rewrite, the proven rendering code from `triage.js` (`verdictBadge`, `severityBadge`, `privacyChips`, `triageAgainButton`, `section`, `renderBar`, `renderAgreement`, the detail sections) and rename the `triage-` prefix of the moved classes and element ids to `detection-`/`det-` so the two pages no longer share names. Behaviour:
  - State: `filter` (default `all`), `q`, `offset`, `rows`, `counts`, `agreement`, `total`, `selectedId`, `detail`.
  - `load()` calls `getDetections({ filter, q, limit: 50, offset: 0 })` and, when a row is selected, also `getDetection(selectedId)` so the detail never goes stale between refreshes. A "Show more" button under the list fetches `offset += 50` and appends; it is hidden when `rows.length >= total`.
  - Search input is debounced 300 ms and reloads from the server (the server applies `q`).
  - Segments: `All`, the five verdicts, `Not triaged`, each with its count from `counts`; clicking resets `offset` and `selectedId`.
  - List columns: Time, Severity, Detection (with `×N` when `duplicate_count > 0`), Host (`hostname || endpoint_id || '—'`), Falcon (`status` with underscores replaced, plus the resolution in brackets when present), Agent (verdict badge + confidence + the agree/differs flag; for no finding show `Not triaged`, or the detection's `state` when it is `queued` or `failed`).
  - Detail, top to bottom: alert header (severity badge, description, host, time) and a facts block (user, process, command line, hash from `payload`/record, each `—` when missing); the three status lines "Falcon: <status> (<resolution>), last seen <time>", "Triage: <state>, attempt(s) <n>, <last_error>", "Agent: <verdict>/<confidence> or Not triaged"; then, when `finding` exists, the privacy chips, summary, evidence, recommended next steps, tool trace, run details, full answer (reuse the moved code); a "Earlier findings" list from `history` (verdict, confidence, time); the "Triage again" button (same confirm text and behaviour as today); a note when `duplicate_of` is set ("This alert repeats <id>").
  - Empty states: no detections at all ("Nothing stored yet. Start the poller on the Triage page."), no match for the filter, and a load error shown in `detection-status`.

- [ ] **Step 6: Run to verify pass**

Run: `python -m pytest tests/web/test_detection_ui.py tests/web/test_ui_shell.py tests/web/test_triage_ui.py -q`
Expected: PASS (Triage still has its old markup at this point, so its tests still pass).

- [ ] **Step 7: Browser check.** Start the throwaway demo server (`scratchpad/demo_triage_ui.py`, port 8099, login `admin` / `demo-password`), open the Detection page, and check: all rows appear with the seeded filters and counts, a folded repeat shows `×N`, clicking a row fills the detail, "Triage again" asks for confirmation, and `read_console_messages` shows no errors. Stop only that server afterwards (by port 8099).

---

### Task 4: Slim the Triage page, update the docs, verify everything

**Files:**
- Modify: `src/ai_controller/web/static/triage.js`, `src/ai_controller/web/static/css/triage.css`, `src/ai_controller/web/templates/index.html`, `src/ai_controller/web/static/api.js`, `tests/web/test_triage_ui.py`, `tests/web/test_ui_shell.py`, `README.md`, `src/ai_controller/README.md`, `documentation/triage.md`, `documentation/detection-store.md`

**Interfaces:**
- Consumes: the Detection page from Task 3.
- Produces: a Triage page that has the poller and worker cards, `triage-held-note`, the pipeline, and a queue table (open jobs: `running`, `queued`, `failed`) with its text filter, and nothing about findings.

- [ ] **Step 1: Update `tests/web/test_triage_ui.py` first (it must fail against the old page).**
  - `test_the_page_is_in_the_shell`: remove `triage-segments`, `triage-detail` and the `triage-table` markers' dependence on findings; keep `triage-table` (now the queue table), `triage-pipeline`, `triage-refresh`.
  - Replace `test_the_agreement_line_the_chips_and_triage_again_are_wired` and `test_the_page_shows_when_masking_was_off_and_how_many_findings_were_not_compared` with `test_the_findings_view_has_moved_to_the_detection_page`: none of `triage-agreement`, `triage-bar`, `triage-segments`, `triage-detail`, `retriageDetection(`, `getTriageFinding`, `Triage again` appear in `index.html`'s triage block or `triage.js`.
  - `test_the_api_client_has_every_call_the_page_makes` keeps working; drop `/api/triage/findings` from its path list.
  - `test_the_page_can_only_start_stop_and_requeue` becomes `test_the_page_can_only_start_and_stop` (drop the `retriageDetection` mention).
  - In `tests/web/test_ui_shell.py` add `test_detection_is_a_menu_next_to_triage` (`nav-detection` and `nav-triage` both in the Work group).

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/web/test_triage_ui.py tests/web/test_ui_shell.py -q`
Expected: FAIL on the new assertions.

- [ ] **Step 3: Remove the findings view from Triage.**
  - `index.html`: delete `triage-bar`, `triage-agreement`, the `page-toolbar` with `triage-segments` (keep `triage-filter` as the queue filter in a smaller toolbar), and the `<aside id="triage-detail">`; keep `triage-split` -> plain `triage-list` container; update `triage-caption` to "Runs the poller and the worker and shows the queue. The alerts and what the agent concluded are on the Detection page."
  - `triage.js`: remove `findings`, `kind`, `selectedId`, `details`, `renderBar`, `renderSegments`, `renderAgreement`, `findingRow`, `select`, `renderDetail`, `privacyChips`, `triageAgainButton`, `verdictBadge`, the verdict constants and the findings fetch in `load()`; `load()` always fetches open jobs. `renderList()` renders only the queue table (`renderJobs`). In `renderPipeline()` change the "Findings" card hint to "see Detection".
  - `api.js`: remove `getTriageFindings` and `getTriageFinding` (no caller left). Keep `retriageDetection` (used by the Detection page).
  - `triage.css`: delete the rules that only the moved code used (verdict bar and tones, `triage-dot`, `triage-sev`, `triage-conf`, split/detail/section/rec/chip/flag/agreement rules). Keep pipeline, controls, held note, `triage-badge` with the `job-*` variants, `triage-mono`, empty/cmd styles.
  - Bump the `?v=` query on the changed scripts and stylesheets in `index.html`.

- [ ] **Step 4: Update the docs.** `README.md` page table (Triage vs Detection), `src/ai_controller/README.md` page table and file list (`detections.js`, `routes_detections.py`, `src/triage/detections.py`), `documentation/triage.md` ("Results are on the Detection page"), `documentation/detection-store.md` (add the `/api/detections` route next to the raw store API and say which one the page uses).

- [ ] **Step 5: Run the whole suite and lint**

Run: `python -m pyflakes src tests` then `python -m pytest -q -p no:cacheprovider`
Expected: pyflakes prints only the known `make_store` fixture-import notices; pytest all pass (previously 482 passed, 2 skipped, plus the new tests).

- [ ] **Step 6: Final browser check on the demo server** (port 8099): Triage shows controls, pipeline and the queue only, with no console errors; Detection shows the list and detail; the sidebar order is Sessions, Detection, Triage; the page title and header text render without garbled characters.

- [ ] **Step 7: Update the project memory** `C:\Users\WGIS4910\.claude\projects\D--agent-AGENTIC\memory\samigpt-falcon-only.md` with one line: the Detection menu exists, Triage keeps only controls and the queue.
