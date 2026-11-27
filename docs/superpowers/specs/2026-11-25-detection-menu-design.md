# Detection menu (view detection) - design

Status: waiting for approval. Date: 2026-11-25.

## Intent and why

Today the Triage page does two jobs: it runs the pipeline (poller, worker, queue) and it is where an analyst reads what the agent concluded about each alert. The user wants those split. A new **Detection** menu is where alerts are viewed and managed. **Triage** stays as the place that runs the pipeline.

The flow comes from the user's own user-flow diagram ("View Detection"):

1. The user opens the Detection menu.
2. The system fetches the list of detections and shows it.
3. The user picks one detection.
4. The system fetches the detail and the investigation status, and shows them.

The analyst's question when opening a detection is: what is this alert, what has been decided about it so far (by Falcon, by the pipeline, by the agent), and do I agree.

## Goals

- A **Detection** page that lists **every** stored detection, not only the triaged ones: `new`, `queued`, `done`, `failed`. Repeats (`duplicate` state) are folded into their original and shown as a count ("x3"), not as rows of their own. (The user decided both.)
- Filter by verdict (true positive, suspicious, benign, false positive, inconclusive), by "not triaged yet", and by free text. Counts on each filter. Paging that stays correct for any number of alerts (the tenant already has 356).
- A detail panel with the alert and an **investigation status in three separate lines**, because they can disagree (Falcon says false positive while the agent says suspicious):
  - Falcon: status and resolution, and when SamiGPT last saw it.
  - Triage: state of the detection and of its latest job (attempts, last error).
  - Agent: the latest finding (verdict, confidence, evidence, recommendations, privacy chips, "Triage again").
- The verdict bar and the agreement figure move here with the list. They describe findings against analyst decisions, so they belong next to the list.
- Triage keeps: poller and worker cards, pipeline counts, the held-alerts note, and the queue (jobs) view.

## Non-goals

- Nothing here writes to Falcon or changes an alert. Read-only, like the rest of the product.
- No new data collection. The page reads the database only. Opening it never calls Falcon.
- No runbook, precedent or calibration work (postponed by the user).
- No new alert states, no manual verdict override, no analyst notes.

## Anti-goals

- Showing a Falcon status as if it were live. It is the status from the last poll, so the detail says when that was (`last_seen_at`).
- A list that lies once it spans several pages (wrong counts, filters that only apply to the loaded page). This is why the join happens on the server.
- Folded repeats vanishing without a trace. The count must be visible.

## Constraints

- Existing stack: FastAPI routers under `src/ai_controller/web/`, vanilla JS pages under `web/static/`, SQLAlchemy over PostgreSQL or SQLite (both must work, tests run on both for the store), auth through the existing `AuthMiddleware` (no per-route work).
- Database schema does not change. No migration.
- UI text is English, like the rest of the console.
- The verdict, agreement and "Triage again" rules already exist and must not be re-implemented a second way: agreement uses `src/triage/agreement.py`, the "cannot triage now" rules stay in `routes_triage.py`.

## Approaches considered

- **A. A new server-side join endpoint (chosen).** `GET /api/detections` (list + counts) and `GET /api/detections/{id}` (detail), new page `detections.js`, list/detail/bar/agreement code moved out of `triage.js`. Filters, counts and paging are done by the database. Costs new backend code and tests.
- **B. The browser joins the two existing endpoints** (`/api/detection-store` and `/api/triage/findings`). Little backend work, but paging and counts are wrong as soon as the data spans more than one page.
- **C. Keep the list built on findings** and add columns. Fastest, but alerts without a finding never show up, which contradicts "show all".

The user picked A.

## Design

### API: `src/ai_controller/web/routes_detections.py` (prefix `/api/detections`)

Reads go through a new reader in `src/triage/` (next to `FindingReader`, which it reuses for the finding shape and the agreement rule): `DetectionView` with `list(...)`, `counts(...)`, `get(id)`.

`GET /api/detections`

| Query | Meaning |
| --- | --- |
| `filter` | `all` (default), `untriaged`, or one of the five verdicts. A verdict filter means "the latest finding of the detection has this verdict". `untriaged` means "no finding yet". |
| `q` | Case-insensitive text, matched against description, hostname (payload `hostname`, which polling stores), endpoint id and detection id. |
| `limit`, `offset` | Default 50, at most 500. |

Rows are detections whose state is not `duplicate`, newest first (`created_at` desc, then `id`). Each row: `id`, `created_at`, `severity`, `description`, `hostname`, `endpoint_id`, `duplicate_count`, `falcon` (`status`, `resolution`), `state` (the detection's own), and `finding` (latest one, brief: `id`, `verdict`, `confidence`, `blind`, `agreement`) or `null`.

The response also has `total` (rows for the current filter and `q`), `counts` (per filter, ignoring `q`: `all`, `untriaged`, five verdicts) and `agreement` (`compared`, `agree`, `not_compared`, computed exactly as `FindingReader.summary()` does today: latest blind finding per alert).

`GET /api/detections/{id:path}` (404 when unknown) returns the stored detection record, plus:

- `falcon`: `status`, `resolution`, `label` (the analyst label), `last_seen_at`.
- `triage`: `state`, `attempts`, `last_error`, and `job` (latest job: `id`, `state`, `attempts`, `max_attempts`, `started_at`, `finished_at`, `last_error`) or `null`.
- `finding`: the latest finding in full (evidence, recommendations, usage, model, redaction, tool trace) or `null`.
- `history`: older findings, brief, newest first (what "Triage again" leaves behind).
- `repeats`: `count` and `last_duplicate_at`.
- `duplicate_of`: set when the id is itself a folded repeat, so a link or note can point to the original.

Not changed: `POST /api/triage/detections/{id}/retriage` (the button just moves), `/api/triage/*`, and the raw `/api/detection-store/*` routes (kept as the plain store view that `documentation/detection-store.md` describes).

### UI

- Sidebar, group "Work": add **Detection** next to Sessions and Triage. The landing page stays Triage.
- New `static/detections.js` (class `DetectionsManager`, wired in `app.js` and `index.html` like the other pages), `#detection-content` in `index.html`. Layout is the same split as today: toolbar (filter segments with counts, search), list on the left, detail on the right.
- List columns: Time, Severity, Detection (with "x3" when repeats are folded), Host, Falcon, Agent (verdict badge or "not triaged", plus the triage state when it is `queued` or `failed`).
- Detail: alert fields (severity, description, host, user, process, command line, hash, times), then the three status lines, then evidence, recommendations, privacy chips, history, and the "Triage again" button with the rules it already has.
- Refresh: a Refresh button plus the same periodic refresh the Triage page uses while it is visible.
- States to handle: empty database, nothing matches, load error, a detail that no longer exists.
- Triage page keeps the controls, pipeline, held note and the queue view. Remove its findings list, verdict segments, verdict bar, agreement line and detail panel. The pipeline boxes that opened a findings view should open the Detection page filtered the same way, or be plain numbers if that is awkward (builder's call).
- CSS: the list and detail rules move from `triage.css` to a new `detections.css`. No hard-coded colors (a test enforces this).

### Tests

- Reader/API: duplicates are folded and not listed; the "x N" count is right; `untriaged` and each verdict filter use the latest finding; `counts` and `total` stay correct across pages; `q` matches hostname, description and id; agreement equals `FindingReader.summary()["agreement"]` on the same data; detail returns the three status parts, history after "Triage again", `duplicate_of` for a repeat, 404 for an unknown id. Run on SQLite, and on PostgreSQL where the existing store tests do.
- UI shell tests: `nav-detection` and `detection-content` exist and the script is wired; the Triage page no longer has the findings list; the CSS color test still passes.
- Existing triage tests that read the findings list from the Triage page change to the Detection page.

## Parts the user decided

- A separate Detection menu for management; Triage stays.
- The list shows all detections; repeats are folded.
- Approach A.

## My calls (check these)

- Landing page stays Triage.
- Newest first ordering.
- The verdict bar and agreement figure move to Detection with the list.
- Raw `/api/detection-store` routes stay as they are.
- Falcon status is shown as of the last poll, with the time.
- UI text in English.

## Left to the builder

- The exact SQL for "latest finding per detection" (must work on SQLite and PostgreSQL).
- Column widths, empty-state wording, and whether pipeline boxes link to the Detection page.
- How to split `triage.js` and `triage.css` with the least churn.
