# Trustworthy Triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the triage worker's output trustworthy and measurable: the model can only use four read tools, never sees analyst decisions or e-mail addresses, and blind findings are compared with what the analyst decided.

**Architecture:** A per-job `Redactor` and a `GuardedToolClient` wrap the MCP client the worker gives to the LLM provider. Findings record whether they were blind and what was masked. A pure `agreement` module compares verdict and analyst outcome at read time. A `JobQueue.requeue` plus one route and one button allow triaging a finished alert again.

**Tech Stack:** Python 3.14, FastAPI, SQLAlchemy 2.0.x (`<2.1`), Alembic, pytest + pytest-asyncio, vanilla JS (no build step).

**Spec:** `docs/superpowers/specs/2026-11-24-trustworthy-triage-design.md`

## Global Constraints

- Run tests with `python -m pytest <path> -q -p no:cacheprovider`. The only expected failure in the full suite is `tests/ai_controller/test_usage.py::test_ledger_lives_outside_the_install_tree` (Windows path, pre-existing).
- Async tests need `@pytest.mark.asyncio`. `tests/conftest.py` already gives every test its own SQLite database and sets `SAMIGPT_SECRET_PROTECTION=off`.
- Postgres tests reuse the `make_store` fixture (`from tests.detections.test_store import make_store`); they skip when no PostgreSQL is reachable.
- The worker stays read-only: no response tools, ever. Nothing in this plan adds a tool for the model.
- JS: alert and model text is inserted with `textContent` only (a test forbids `innerHTML` in `triage.js`). Colours come from `var(--color-*)` tokens (a test forbids hex colours in `triage.css`). Bump the `?v=` of every changed static file in `templates/index.html`.
- Never print or paste credentials, and never print e-mail addresses from real data; report counts and domains only.
- Environment switches (read in `build_runner`): `SAMIGPT_TRIAGE_SHOW_ANALYST=1` turns blind off; `SAMIGPT_TRIAGE_MASK_EMAILS=0` turns masking off. Default: both protections on.
- Docs and UI text are in English. Chat with the user is in Indonesian.

## Review Focus

1. An e-mail address inside a tool result that is **not JSON** (an error string) is still masked. *(Task 1, 2)*
2. `device.status` (for example `contained`) survives blind mode; only alert-level analyst keys are removed. *(Task 1)*
3. With a protection switched off, the finding records `blind = false` (or `emails_masked = 0` from an unmasked run) so quality metrics can exclude it. *(Task 3)*
4. "Triage again" on a detection that already has a queued or running job is refused, not duplicated. *(Task 7)*
5. The same address maps to the same `<email-N>` in the prompt and in every tool result of one job, and different jobs number independently. *(Task 1, 3)*

---

### Task 0: Baseline commit (needs the user's OK)

All work so far (about 256 changed paths on branch `falcon-edr-only`) is uncommitted. Committing it first makes every later task reviewable as a diff.

- [ ] **Step 1:** Ask the user for permission to commit. Do nothing else in this task without it.
- [ ] **Step 2:** If approved, run `git status --short`, confirm `config.json`, `.env`, `data/` and `*.db` are not listed (they are git-ignored), then `git add -A` and commit with a message describing "Falcon-only trim, detection store, triage worker, UI, secret protection".
- [ ] **Step 3:** If the user declines, skip every "Commit" step below and use the full-suite run as the checkpoint.

---

### Task 1: Redactor

**Files:**
- Create: `src/triage/redact.py`
- Test: `tests/triage/test_redact.py`

**Interfaces:**
- Produces:
  - `ANALYST_DECISION_KEYS: frozenset[str]` = `{"status","resolution","comments","assigned_to_name","assigned_to_uid","assigned_to_uuid","tags","seconds_to_resolved","seconds_to_triaged","updated_timestamp"}`
  - `class Redactor(hide_analyst_decisions: bool = True, mask_emails: bool = True)` with `blind: bool` (property), `text(value: str) -> str`, `tool_result(data: Any) -> Any` (returns a new structure, never mutates), `report() -> dict` = `{"emails_masked": int, "fields_hidden": int}` (`emails_masked` counts distinct addresses).

- [ ] **Step 1: Write the failing tests** in `tests/triage/test_redact.py`:
  - `test_emails_are_replaced_by_numbered_tokens`: `Redactor().text("a@x.com and B@X.com and c@y.org")` == `"<email-1> and <email-1> and <email-2>"` (case-insensitive, numbered by first appearance); `report()["emails_masked"] == 2`.
  - `test_a_non_json_error_string_is_masked_too`: `text('Falcon error for jane.doe@corp.id: 403')` contains no `@`.
  - `test_analyst_keys_are_removed_from_alert_like_objects_only`: input `{"detection": {"status": "closed", "comments": [{"value": "ok"}], "severity": "High"}, "detections": [{"id": "1", "status": "closed", "resolution": "false_positive"}], "falcon_alert": {"status": "closed", "tags": ["x"], "device": {"status": "contained", "hostname": "H"}}, "endpoint": {"status": "normal"}}` → result keeps `severity`, `id`, `device.status == "contained"`, `endpoint.status == "normal"`, and has no `status`/`resolution`/`comments`/`tags` at alert level; `report()["fields_hidden"] == 6`.
  - `test_emails_inside_nested_values_are_masked_and_the_input_is_not_mutated`.
  - `test_switches_off_pass_data_through`: `Redactor(hide_analyst_decisions=False, mask_emails=False)` returns equal data and text; `blind is False`.
  - `test_large_text_is_fast`: a 2 MB string with 20k addresses is processed in under 2 seconds.
- [ ] **Step 2: Run** `python -m pytest tests/triage/test_redact.py -q -p no:cacheprovider`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `src/triage/redact.py`. Use one compiled regex `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`; keep a `dict[str,int]` keyed by lower-cased address. `tool_result` walks dicts and lists; it strips `ANALYST_DECISION_KEYS` only from (a) the dict under key `falcon_alert`, (b) each dict in a list under key `detections`, (c) the dict under key `detection`; every string anywhere goes through `text`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Checkpoint:** run `python -m pytest tests/triage -q -p no:cacheprovider` (all pass); commit `src/triage/redact.py tests/triage/test_redact.py` if Task 0 was approved.

---

### Task 2: GuardedToolClient

**Files:**
- Create: `src/triage/guard.py`
- Test: `tests/triage/test_guard.py`

**Interfaces:**
- Consumes: `Redactor` from Task 1; an inner client with `async list_tools() -> list[dict]` and `async call_tool(name: str, arguments: dict | None) -> str`.
- Produces:
  - `TRIAGE_TOOLS: frozenset[str]` = `{"get_detection_details","get_endpoint_summary","list_detections","list_endpoints"}`
  - `class GuardedToolClient(inner, allowed: frozenset[str], redactor: Redactor)` with `blocked: list[str]`, `async list_tools() -> list[dict]` (only allowed names), `async call_tool(name, arguments=None) -> str`.

- [ ] **Step 1: Write the failing tests** in `tests/triage/test_guard.py` with a fake inner client that records calls and returns canned strings:
  - `test_only_the_allowed_tools_are_listed`: inner lists 15 names → guard lists exactly the four.
  - `test_a_tool_outside_the_list_is_refused_and_not_executed`: `call_tool("save_case_runbook", {...})` returns a string whose JSON has `error.message` containing `"not available in triage"`; inner received no call; `guard.blocked == ["save_case_runbook"]`.
  - `test_json_results_are_redacted`: inner returns `json.dumps({"detection": {"status": "closed", "severity": "High"}, "owner": "a@x.com"})` → result parses, has no `status`, owner is `<email-1>`.
  - `test_a_non_json_result_still_has_its_emails_masked` *(Review Focus 1)*.
  - `test_the_same_address_gets_the_same_token_across_calls` *(Review Focus 5)*.
- [ ] **Step 2: Run** `python -m pytest tests/triage/test_guard.py -q -p no:cacheprovider`. Expected: FAIL.
- [ ] **Step 3: Implement** `src/triage/guard.py`. `call_tool` rejects before touching `inner`; on success it tries `json.loads(result)` → `redactor.tool_result` → `json.dumps(..., default=str)`, and falls back to `redactor.text(result)` when the text is not JSON.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Checkpoint** (full `tests/triage`), commit `src/triage/guard.py tests/triage/test_guard.py`.

---

### Task 3: Wire guard and redactor into the runner and worker

**Files:**
- Modify: `src/triage/runner.py` (`TriageRunner.__init__`, `TriageRunner.run`, `RunOutcome`), `src/triage/worker.py` (`build_runner`)
- Test: `tests/triage/test_runner.py`, `tests/triage/test_end_to_end.py`

**Interfaces:**
- Consumes: `Redactor`, `GuardedToolClient`, `TRIAGE_TOOLS`.
- Produces:
  - `TriageRunner(provider, mcp_client, *, allowed_tools: frozenset[str] = TRIAGE_TOOLS, hide_analyst_decisions: bool = True, mask_emails: bool = True, ...existing...)`.
  - `RunOutcome.blind: bool` and `RunOutcome.redaction: dict` (`{"emails_masked": int, "fields_hidden": int, "blocked_tools": list[str]}`); `RunOutcome.finding()` adds keys `"blind"` and `"redaction"`.
  - In `run()`: a fresh `Redactor` and `GuardedToolClient` per call; the provider receives the guarded client as `mcp_client` on the main call; the prompt passed to the provider is `redactor.text(build_prompt(detection))`; the repair call still gets `mcp_client=None`.
  - `build_runner(server)` reads the two environment switches from Global Constraints.

- [ ] **Step 1: Write the failing tests:**
  - In `test_runner.py`: `test_the_prompt_has_no_email_addresses` (detection with `process.user = "jane@corp.id"` → provider's prompt has `<email-1>`, no `@`); `test_the_provider_gets_a_guarded_client` (main call's `mcp_client` lists only the four tools); `test_the_outcome_reports_what_was_done` (`finding()["blind"] is True`, `["redaction"]["emails_masked"] == 1`); `test_switches_off_are_recorded` *(Review Focus 3)*: `TriageRunner(..., hide_analyst_decisions=False, mask_emails=False)` → `finding()["blind"] is False`, the prompt still contains the address.
  - In `test_end_to_end.py`: `test_a_model_that_tries_a_write_tool_is_refused` (scripted model calls `save_case_runbook` with a path in `tmp_path`; the file does not exist afterwards; the finding's `redaction["blocked_tools"] == ["save_case_runbook"]`) and `test_the_model_never_sees_analyst_fields_or_addresses` (fake Falcon alert has `status: "closed"`, a comment containing `analyst@corp.id`; the scripted model records every tool result string it receives; none contains `closed`-as-alert-status, `comments`, or `@`, while `device.status` is still present).
- [ ] **Step 2: Run** `python -m pytest tests/triage/test_runner.py tests/triage/test_end_to_end.py -q -p no:cacheprovider`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** the wiring as listed under Interfaces. In `build_runner`, `hide = os.getenv("SAMIGPT_TRIAGE_SHOW_ANALYST") != "1"`, `mask = os.getenv("SAMIGPT_TRIAGE_MASK_EMAILS") != "0"`.
- [ ] **Step 4: Run** the same command plus `tests/triage/test_worker.py`. Expected: PASS.
- [ ] **Step 5: Checkpoint** (full `tests/triage`), commit `src/triage/runner.py src/triage/worker.py tests/triage/`.

---

### Task 4: Store `blind` and `redaction` on findings (migration 0004)

**Files:**
- Create: `src/db/migrations/versions/0004_findings_privacy.py`
- Modify: `src/db/models.py` (`Finding`), `src/triage/queue.py` (`JobQueue.complete`)
- Test: `tests/db/test_engine_and_migrations.py`, `tests/triage/test_queue.py`

**Interfaces:**
- Produces: columns `findings.blind` (`Boolean`, not null, default false) and `findings.redaction` (JSON, not null, default `{}`); `JobQueue.complete(job_id, owner, finding, recommendations)` stores `finding.get("blind", False)` and `finding.get("redaction") or {}`. Existing rows read as `blind = false`.

- [ ] **Step 1: Write the failing tests:** in `test_engine_and_migrations.py`, update the head revision assertion to `"0004_findings_privacy"` and keep `test_the_migration_matches_the_models`; in `test_queue.py`, `test_complete_stores_blind_and_the_redaction_report` (complete with `{"blind": True, "redaction": {"emails_masked": 2, "fields_hidden": 3, "blocked_tools": []}}` → row has them) and `test_a_finding_without_them_is_not_blind`.
- [ ] **Step 2: Run** both files. Expected: FAIL.
- [ ] **Step 3: Implement** the model columns (`server_default` so old rows migrate) and migration `0004` (`down_revision = "0003_create_findings"`, `op.add_column` for both).
- [ ] **Step 4: Run** `python -m pytest tests/db tests/triage/test_queue.py -q -p no:cacheprovider`. Expected: PASS on SQLite and PostgreSQL.
- [ ] **Step 5: Checkpoint**, commit the files above.

---

### Task 5: Keep the analyst outcome with the detection

**Files:**
- Modify: `src/orchestrator/tools_edr.py` (`list_detections`, new `_falcon_resolution(detection) -> Optional[str]`), `src/detections/store.py` (`DetectionStore._ingest_one`, known-detection branch)
- Test: `tests/orchestrator/test_tools_edr_detail.py`, `tests/detections/test_store.py`

**Interfaces:**
- Produces: list items gain `"resolution"` (from `raw["resolution"]`, else `None`) next to `"status"`; re-ingesting a known detection refreshes `payload["status"]` and `payload["resolution"]` when the new value is present and different, without changing `state`, `attempts` or counters.

- [ ] **Step 1: Write the failing tests:** `test_the_list_carries_the_resolution` (raw `{"status": "closed", "resolution": "false_positive"}`); `test_polling_a_known_alert_again_refreshes_its_status_and_resolution` (ingest open, then the same id as closed/false_positive → `store.get(id)["payload"]` has both, `state` unchanged, `IngestResult.known == 1`, no new row) *(also pins that no duplicate is created)*.
- [ ] **Step 2: Run** both files. Expected: FAIL.
- [ ] **Step 3: Implement.** Assign a new dict to `existing.payload` (do not mutate in place, so SQLAlchemy sees the change).
- [ ] **Step 4: Run** `python -m pytest tests/orchestrator tests/detections -q -p no:cacheprovider`. Expected: PASS.
- [ ] **Step 5: Checkpoint**, commit.

---

### Task 6: Agreement with the analyst

**Files:**
- Create: `src/triage/agreement.py`
- Modify: `src/triage/findings.py` (`FindingReader._row`, `FindingReader.summary`)
- Test: `tests/triage/test_agreement.py`, `tests/web/test_triage_routes.py`

**Interfaces:**
- Produces:
  - `analyst_label(status: Optional[str], resolution: Optional[str]) -> Optional[str]` returns `"benign"` for `closed` + `false_positive`, `"malicious"` for `closed` + `true_positive`, else `None`.
  - `agreement(verdict: str, label: Optional[str]) -> Optional[str]` returns `"agree"`, `"differs"` or `None` (when the label is `None` or the verdict is `inconclusive`); benign side = `{benign, false_positive}`, malicious side = `{true_positive, suspicious}`.
  - Finding rows (`list` and `get`) gain `"blind": bool`, `"analyst": {"status","resolution","label"}`, `"agreement": Optional[str]` (always `None` when the finding is not blind), and for `get` also `"redaction": dict`.
  - `FindingReader.summary()` gains `"agreement": {"compared": int, "agree": int}` counting blind findings that have a label and a non-inconclusive verdict.

- [ ] **Step 1: Write the failing tests:** table-driven `test_analyst_label` and `test_agreement` covering every combination above, including `closed` without resolution and `new` + `false_positive` (both `None`); in `test_triage_routes.py`, `test_a_non_blind_finding_never_reports_agreement`, `test_a_blind_finding_that_disagrees_is_marked_differs`, `test_the_summary_counts_compared_and_agreeing`.
- [ ] **Step 2: Run** both files. Expected: FAIL.
- [ ] **Step 3: Implement** the pure functions and read them in `_row` from `detection.payload`.
- [ ] **Step 4: Run** `python -m pytest tests/triage/test_agreement.py tests/web/test_triage_routes.py -q -p no:cacheprovider`. Expected: PASS.
- [ ] **Step 5: Checkpoint**, commit.

---

### Task 7: "Triage again"

**Files:**
- Modify: `src/triage/queue.py` (`JobQueue.requeue`), `src/ai_controller/web/routes_triage.py`
- Test: `tests/triage/test_queue.py`, `tests/web/test_triage_routes.py`

**Interfaces:**
- Produces: `JobQueue.requeue(detection_id: str) -> Optional[str]` returns the new job id and sets the detection to `queued`; returns `None` when the detection is unknown, is not `done`/`failed`, or already has a `queued`/`running` job. Route `POST /api/triage/detections/{detection_id}/retriage` returns `{"success": true, "job_id": str}`; `404` for unknown, `409` with a plain message otherwise.

- [ ] **Step 1: Write the failing tests:** `test_requeue_makes_a_new_job_for_a_finished_detection` (priority taken from the detection's severity rank; the old job and finding stay); `test_requeue_is_refused_while_a_job_is_active` *(Review Focus 4)*; `test_requeue_of_a_duplicate_or_unknown_detection_returns_none`; route tests for 200, 404, 409, and that it needs a login.
- [ ] **Step 2: Run** both files. Expected: FAIL.
- [ ] **Step 3: Implement** inside one `session_scope` with a conditional `UPDATE detections ... WHERE state IN ('done','failed')` so two clicks cannot both succeed.
- [ ] **Step 4: Run** the two files. Expected: PASS on SQLite and PostgreSQL.
- [ ] **Step 5: Checkpoint**, commit.

---

### Task 8: UI

**Files:**
- Modify: `src/ai_controller/web/static/triage.js`, `static/api.js` (`retriageDetection(detectionId)`), `static/css/triage.css`, `templates/index.html` (agreement line element `id="triage-agreement"`, version bumps)
- Test: `tests/web/test_triage_ui.py`

**Interfaces:**
- Consumes: finding fields from Task 6 and the route from Task 7.
- Produces: an agreement line above the table (`M of N blind findings agree with the analyst`, hidden when `compared == 0`); in the table a small `differs` flag on blind findings that differ; in the detail panel chips for `Blind` or `Not blind (the model could see the analyst's decision)`, `N e-mail address(es) masked`, a warning chip for each blocked tool, and a `Triage again` button that asks `window.confirm` (it spends tokens), calls `api.retriageDetection`, shows the result and reloads.

- [ ] **Step 1: Write the failing tests** in `test_triage_ui.py`: the ids and API method exist; `triage.js` still has no `innerHTML`; `triage.css` still has no hex colours; `window.confirm(` appears at least twice; `retriageDetection` builds `method: 'POST'` to `/api/triage/detections/` only.
- [ ] **Step 2: Run** the file. Expected: FAIL.
- [ ] **Step 3: Implement** the UI with `textContent`; chips reuse `.triage-badge`/`.triage-kind` styles with tokens only.
- [ ] **Step 4: Run** `python -m pytest tests/web/test_triage_ui.py -q -p no:cacheprovider` and `node --check` on the changed JS. Expected: PASS.
- [ ] **Step 5: Look at it:** start the throwaway demo server in the scratchpad with seeded blind and non-blind findings, open the Triage page in the browser pane, check the table, agreement line, chips and button, then stop the server. Commit.

---

### Task 9: Docs, full verification, real re-run

**Files:**
- Modify: `documentation/triage.md`, `README.md` (one line), `.env.example` (the two switches)

- [ ] **Step 1: Docs.** Add "What the model can see and do" to `documentation/triage.md` (the four tools, blind, e-mail masking, `<email-N>` semantics, the two switches, what `blind = false` means) and update "Trying it on past alerts" (blind makes closed alerts a valid test; the agreement line; "Triage again").
- [ ] **Step 2: Verify the suite.** Run `python -m pytest tests -q -p no:cacheprovider`. Expected: only the known Windows-path failure. Report the exact counts.
- [ ] **Step 3: Ask the user** for permission to spend tokens: about 5 alerts at roughly 20 to 28 thousand input tokens each (the earlier run used 148 thousand for the same five).
- [ ] **Step 4: Real re-run** (after approval and an app restart): poller with Alerts = Open and closed, Look back = 3 days, Max per poll = 10, to refresh the five alerts' status and resolution; then click `Triage again` on the five existing findings; start the worker with 1 alert at a time.
- [ ] **Step 5: Check the result with read-only queries:** all new findings have `blind = true`; the new findings' stored text contains zero `@` (report the count only); `redaction.blocked_tools` is empty or explained; read the agreement figure from `/api/triage/summary`.
- [ ] **Step 6: Report** to the user: the agreement figure, every disagreement with its evidence summarised (no e-mail addresses), and what the result says about trusting the verdicts.

---

## Self-review

- **Spec coverage:** allowlist (Tasks 2, 3); blind always on (Tasks 1, 3); e-mail masking (Tasks 1, 2, 3); blind and redaction stored (Task 4); analyst outcome kept and refreshed (Task 5); agreement and its summary (Task 6); "Triage again" (Task 7); UI (Task 8); docs, verification and the real re-run (Task 9). Cost and grouping are out of scope by decision.
- **Type consistency:** `Redactor`, `GuardedToolClient`, `TRIAGE_TOOLS`, `RunOutcome.blind/redaction`, `JobQueue.requeue`, `analyst_label`, `agreement` are named the same wherever they appear.
- **Proportion:** each task is a signature, tests and one approach line; bodies are left to the implementer.
