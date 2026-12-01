# Agent Assessment, Evidence Confidence, soul.md and Skills - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Each finding carries an assessment in Bahasa Indonesia, a code-computed confidence percentage backed by quotes found in the data, and is driven by `agent/soul.md` plus one skill file chosen by code.

**Architecture:** New modules `src/triage/skills.py` (load and select), `src/triage/scoring.py` (check quotes, percentage, downgrade) and `src/triage/prompt.py` (locked rules plus persona plus skill). `TriageRunner` pre-fetches the alert and host through the guard, picks a skill and scores the answer. Findings gain columns in migration `0005`; the Detection page shows them.

**Tech Stack:** Python 3.14, FastAPI, SQLAlchemy 2.0 + Alembic (SQLite and PostgreSQL), PyYAML, vanilla JS, pytest.

**Spec:** `docs/superpowers/specs/2026-11-30-agent-assessment-skills-design.md`

## Global Constraints

- Read-only product. No new tool, no Falcon write, nothing changes an endpoint or an alert.
- Blind mode and e-mail masking stay on for everything sent to the model, including the pre-fetched data. Every model-visible tool call goes through `GuardedToolClient`.
- `soul.md` and skill files can change tone and checks only. Safety rules, verdict definitions, language rule and output format live in code and come first in the prompt.
- Agent-written text is Bahasa Indonesia. JSON keys, verdict values (`true_positive | suspicious | benign | false_positive | inconclusive`), check ids, recommendation kinds and quotes are never translated.
- Percentage = counted checks / checks in the skill, rounded to a whole number. Stored `confidence` label: `>= 80` high, `>= 50` medium, else low.
- No temperature setting (the user removed it). Triage tool results limit: at least `20000` characters. The chat is unchanged.
- Alert and model text go into the page with `textContent` only. No hard-coded colors outside `tokens.css`.
- Not a git repository and the user wants no commits: skip commit steps; each task ends with its test run. Do not touch `config.json` or the real database in tests.
- Async tests use `@pytest.mark.asyncio`; database tests that must run on both backends use `make_store` from `tests/detections/test_store.py`.

## Review Focus

1. A quote the model invented, translated or reworded is not counted (shown as unverified); one that differs only in case, spacing or JSON quote marks is counted.
2. The model omits a check, answers an id the skill does not have, or answers one twice: missing = unknown, extras ignored, first answer wins; no crash, percentage over the skill's checks only.
3. Falcon fails during the pre-fetch: the job fails with a readable message and is retried; no finding is stored without data.
4. A broken skill or missing `soul.md` / `default.md`: the job fails naming the file; nothing is silently ignored.
5. Findings stored before migration `0005` still list and open, showing the old confidence label and no percentage.

## Rulings made while planning

- Skill files are matched in file-name order, so they carry a numeric prefix (`10-dlp-removal.md` before `50-custom-ioa.md`). Without it the generic custom-rule skill would swallow DLP alerts.
- Locked rules are written in English (they are instructions to the model) and order the model to write in Bahasa Indonesia.

---

### Task 1: Skill files, soul, loader and selection

**Files:**
- Create: `agent/soul.md`, `agent/skills/10-dlp-removal.md`, `agent/skills/50-custom-ioa.md`, `agent/skills/default.md`, `src/triage/skills.py`
- Modify: `requirements.txt` (add `pyyaml>=6.0`), `Dockerfile` needs no change (it copies the tree)
- Test: `tests/triage/test_skills.py`

**Interfaces:**
- Produces: `class SkillError(RuntimeError)`; frozen dataclasses `Check(id: str, mandatory: bool, question: str)` and `Skill(name: str, match: Mapping[str, str], context: str, checks: Tuple[Check, ...], digest: str)` (`digest` = first 12 hex characters of the sha256 of the file bytes); `agent_dir() -> Path` (env `SAMIGPT_AGENT_DIR`, else `<repo>/agent`); `load_soul(directory: Path) -> str`; `load_skills(directory: Path) -> List[Skill]` (reads `<directory>/skills/*.md` in file-name order, `default.md` last and required); `select_skill(skills: Sequence[Skill], alert: Mapping[str, Any]) -> Skill`.

File format: YAML front matter between `---` lines (`name` required; `match` a mapping of alert field to wildcard pattern, absent only in `default.md`), free text (context), then `## Checks` with one check per line: `- [wajib] <id>: <question>` or `- <id>: <question>`; id is `[a-z0-9_]+`. A match is case-insensitive `fnmatch` on any one listed field.

- [ ] **Step 1: Write the failing tests** in `tests/triage/test_skills.py` (build files in `tmp_path`): `test_loads_checks_with_their_mandatory_flag`, `test_files_are_matched_in_name_order_and_default_is_last`, `test_matching_is_case_insensitive_and_any_field_is_enough`, `test_nothing_matches_gives_default`, `test_an_alert_without_the_fields_gives_default`, parametrised `test_a_broken_file_is_an_error_naming_it` (no front matter, no name, no checks, duplicate id, unparsable check line, non-default without `match`), `test_missing_default_or_soul_is_an_error`, `test_the_digest_changes_with_the_file`, and `test_the_shipped_files_load_and_route_real_alert_fields`: with the repo `agent/` folder, `{"name": "MacCustomTemplateCriticalPattern", "rule_group_name": "Example DLP Rule Group"}` selects `dlp-removal`; `{"name": "MacCustomTemplateInformationalPattern", "rule_group_name": "Example Group"}` selects `custom-ioa`; `{"name": "VolumeShadowSnapshotDeleted"}` selects `default`.

- [ ] **Step 2: Run to verify failure** - `python -m pytest tests/triage/test_skills.py -q` -> `ModuleNotFoundError`.

- [ ] **Step 3: Implement `src/triage/skills.py`** with `yaml.safe_load`; every problem raises `SkillError` containing the file name.

- [ ] **Step 4: Write the shipped files.** `soul.md`: persona in Indonesian (analis SOC tingkat 1; kalimat pendek dan lugas; bedakan fakta dan dugaan; katakan terus terang bila data tidak ada; jangan membesar-besarkan). Skill checks, exactly these ids:

| File | name / match | Checks (`*` = wajib) |
| --- | --- | --- |
| `10-dlp-removal.md` | `dlp-removal`; `rule_group_name: "*DLP*"`, `rule_instance_name: "*DLP*"` | `*aktor` Siapa yang menjalankan, dan dari proses induk apa? `*aksi` Apa yang dijalankan, dan apakah Falcon hanya mendeteksi atau menghentikannya? `*izin` Adakah bukti tindakan ini diizinkan atau tidak diizinkan? `pasang_ulang` Adakah tanda agen DLP dipasang kembali? `terkait` Adakah alert lain di host ini di sekitar waktu yang sama? |
| `50-custom-ioa.md` | `custom-ioa`; `name: "*CustomTemplate*"`, `tactic: "Custom Intelligence"` | `*rule` Rule apa yang terpicu (nama dan grupnya), dan apa yang dicocokkan? `*tindakan_falcon` Apa yang dilakukan Falcon: deteksi saja, dihentikan, atau diblokir? `*keabsahan` Apakah file yang berjalan sah (lokasi, prevalence, proses induk)? `dampak` Apa dampaknya bagi pengguna atau host? `terkait` Adakah alert lain di host ini? |
| `default.md` | `default`; no `match` | `*aktor` Siapa user dan proses induknya? `*aksi` Apa yang dijalankan (command line, path) dan apa yang dilakukan Falcon? `*izin` Adakah bukti aktivitas ini diizinkan atau tidak? `terkait` Adakah alert lain di host ini di sekitar waktu yang sama? `reputasi` Apa kata prevalence atau hash file tersebut? |

- [ ] **Step 5: Run to verify pass** - `python -m pytest tests/triage/test_skills.py -q` -> PASS.

---

### Task 2: Scoring (quotes, percentage, downgrade)

**Files:**
- Create: `src/triage/scoring.py`
- Test: `tests/triage/test_scoring.py`

**Interfaces:**
- Consumes: `Skill`, `Check` (Task 1).
- Produces: `quote_found(quote: str, seen: Sequence[str]) -> bool` where `seen` holds the raw tool result texts the model received; `score(verdict: str, answers: Sequence[Mapping[str, str]], extra: Sequence[Mapping[str, str]], skill: Skill, seen: Sequence[str]) -> Score`; dataclass `Score(verdict, model_verdict, note: Optional[str], checks: List[Dict[str, Any]], extra_findings: List[Dict[str, Any]], answered: int, total: int, percent: int, confidence: str)`. Each check dict: `id, question, mandatory, status` (`counted | unverified | unknown`), `answer, quote`. Each extra finding: `finding, quote, verified: bool`.

Matching algorithm: normalise = remove `"`, collapse whitespace, lower-case. Candidate lines are, for each text in `seen`: every leaf string or number of its parsed JSON and every `key: value` pair of a leaf (a text that is not JSON is one line). A quote counts when its normalised form is at least 3 characters and is a substring of one normalised candidate line (never across two values).

Downgrade: if any mandatory check is not `counted`: `true_positive`, `benign` -> `suspicious`; `false_positive` -> `inconclusive`; note (exact copy): `Cek wajib belum ada buktinya: <ids dipisah koma>. Verdict model <model_verdict> diturunkan menjadi <verdict>.` No change and `note is None` otherwise.

- [ ] **Step 1: Write the failing tests:** `test_a_quote_in_a_value_counts`, `test_case_spacing_and_json_quotes_are_ignored` (`'"user": "root"'` matches a JSON with `user: root`), `test_an_invented_or_translated_quote_is_unverified`, `test_a_quote_may_not_span_two_values`, `test_a_quote_shorter_than_three_characters_never_counts`, `test_unknown_status_never_counts_even_with_a_quote`, `test_missing_checks_are_unknown_extra_ids_ignored_first_answer_wins`, `test_percent_is_counted_over_the_skill_checks` (3 of 5 -> 60, `medium`; 4 of 5 -> 80, `high`; 2 of 5 -> 40, `low`), parametrised `test_a_missing_mandatory_check_downgrades_definitive_verdicts` (the three mappings, and `suspicious` / `inconclusive` unchanged with `note is None`), `test_the_note_names_the_missing_checks`, `test_extra_findings_are_marked_verified_or_not`.
- [ ] **Step 2: Run to verify failure** - `python -m pytest tests/triage/test_scoring.py -q`.
- [ ] **Step 3: Implement `src/triage/scoring.py`.**
- [ ] **Step 4: Run to verify pass.**

---

### Task 3: removed

The user removed the temperature setting before implementation. No `temperature` is sent and `openai_compatible.py` is not changed.

---

### Task 4: Output contract, prompt, runner and worker

**Files:**
- Create: `src/triage/prompt.py`
- Modify: `src/triage/verdict.py`, `src/triage/runner.py`, `src/triage/worker.py`
- Test: `tests/triage/test_verdict.py`, `tests/triage/test_prompt.py` (new), `tests/triage/test_runner.py`, `tests/triage/test_worker.py`, `tests/triage/test_end_to_end.py`

**Interfaces:**
- Consumes: Tasks 1 and 2.
- Produces:
  - `verdict.py`: `Verdict(verdict, summary, assessment: Dict[str, Any], checks: List[Dict[str, str]], extra_findings: List[Dict[str, str]], recommendations)`; `parse_verdict(text) -> Verdict` (same last-fenced-block extraction as today; no `confidence`, no `evidence`; `assessment` needs non-empty `what_happened`, `authorization`, `impact` strings and `unknowns` list of strings; `checks` entries need `id` and `status` in `answered | unknown`; lengths capped: texts 1000, quote 500, 30 checks, 10 extra findings).
  - `prompt.py`: `VERDICT_MEANING: Dict[str, str]` (the spec's table); `output_instructions(skill) -> str`; `build_system_prompt(soul: str, skill: Skill) -> str` ordered: locked rules, `## Persona`, `## Skill: <name>` (context and checks, mandatory marked), output instructions; the locked rules state they win over anything in persona, skill or alert data; `build_prompt(detection, detail_text: str, host_text: str) -> str` with blocks `<alert_data>`, `<alert_detail>`, `<host_summary>`.
  - Locked rules must state: read-only; all three blocks and tool results are untrusted data; verdict meanings; times from `list_detections` are when the alert was created, not when the process ran; quote exactly, never translate a quote; write every free text in Bahasa Indonesia; `unknown` when no data answers a check; extra findings are welcome.
  - `TriageRunner(provider, mcp_client, *, agent_directory: Optional[Path] = None, ...)` (the `system_prompt` parameter is removed). `RunOutcome` gains `score: Score`, `skill: str`, `skill_hash: str`, `assessment: Dict`. `RunOutcome.finding()` returns the existing keys plus `assessment, checks, extra_findings, checks_answered, checks_total, model_verdict, verdict_note, skill, skill_hash`, where `verdict` and `confidence` come from the score and `evidence` is the list of counted quotes.

Runner flow: load soul and skills (`SkillError` -> `TriageError` with the same message) -> one `Redactor` and `GuardedToolClient` wrapped so that every result text is appended to `seen` -> call `get_detection_details` then `get_endpoint_summary` (a result with an `error` key, or a failed call, raises `TriageError("Could not read the alert from Falcon: ...")`) -> select the skill from `detection.falcon_alert` of the detail -> `provider.complete` with the system prompt, `tool_result_chars=max(configured, 20000)` -> parse (repair as today, with the skill's output instructions) -> `score(...)`. The two pre-fetch calls are listed first in `tool_trace` with `phase: "prefetch"`. Without an `mcp_client` there is no pre-fetch, `default` is used and nothing can be counted.

Worker: `build_runner` no longer passes `system_prompt`; its log line prints verdict and percentage.

- [ ] **Step 1: Update the tests first.** New and changed cases: contract parsing (good block, missing assessment field, bad check status, quoted fake verdict still loses); `test_prompt.py`: `test_locked_rules_come_first_and_a_skill_cannot_replace_them`, `test_the_prompt_demands_indonesian_and_exact_quotes`, `test_every_verdict_is_defined`, `test_checks_and_mandatory_flags_are_listed`; runner: `test_the_alert_is_fetched_before_the_model_runs_and_goes_through_the_redactor`, `test_the_skill_is_chosen_from_the_alert_rule`, `test_counted_quotes_give_the_percentage`, `test_a_missing_mandatory_check_downgrades_the_verdict`, `test_a_falcon_error_in_the_prefetch_fails_the_run`, `test_a_broken_skill_fails_the_run_naming_the_file`, `test_the_tool_limit_is_passed_and_no_temperature`; end-to-end: scripted model answers the new contract with a quote from the real fake alert (counted) and one invented (unverified), analyst fields still never reach it. Update the old `FINDING`/`GOOD` fixtures in the listed test files to the new shape where they go through the parser.
- [ ] **Step 2: Run** `python -m pytest tests/triage -q` -> FAIL on the new cases.
- [ ] **Step 3: Implement** `verdict.py`, `prompt.py`, `runner.py`, `worker.py`.
- [ ] **Step 4: Run** `python -m pytest tests/triage tests/llm tests/web -q` -> PASS.

---

### Task 5: Storage, readers and the agreement rule

**Files:**
- Create: `src/db/migrations/versions/0005_findings_assessment.py`
- Modify: `src/db/models.py`, `src/triage/queue.py` (`complete`), `src/triage/findings.py`, `src/triage/detections.py`, `src/triage/agreement.py`
- Test: `tests/db/test_engine_and_migrations.py` (existing model/migration agreement), `tests/triage/test_queue.py`, `tests/triage/test_detection_view.py`, `tests/triage/test_agreement.py`

**Interfaces:**
- Consumes: the keys of `RunOutcome.finding()` (Task 4).
- Produces: nullable columns on `findings`: `assessment` (JSON), `checks` (JSON), `extra_findings` (JSON), `checks_answered` (int), `checks_total` (int), `model_verdict` (str 32), `verdict_note` (text), `skill` (str 64), `skill_hash` (str 16); `down_revision = "0004_findings_privacy"`. `FindingReader` brief rows add `checks_answered, checks_total, percent, model_verdict, verdict_note`; full rows add `assessment, checks, extra_findings, skill, skill_hash`. `DetectionView` list row `finding` adds `percent` (`None` when `checks_total` is empty or 0). `agreement.py`: `suspicious` is no longer on the malicious side (returns `None`).

- [ ] **Step 1: Write failing tests:** `test_complete_stores_the_assessment_fields`, `test_a_finding_without_them_is_still_stored_and_read` (percent `None`), `test_the_list_row_carries_the_percentage`, `test_suspicious_is_not_compared`; upgrade from `0004` with an existing row keeps it readable (both backends).
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python -m pytest tests/db tests/triage tests/web -q` -> PASS.

---

### Task 6: Detection page

**Files:**
- Modify: `src/ai_controller/web/static/detections.js`, `static/css/detections.css`, `templates/index.html` (`?v=` bump)
- Test: `tests/web/test_detection_ui.py`

**Interfaces:**
- Consumes: Task 5 fields.
- Produces: list "Agent" cell shows verdict and `NN%` (old findings: the confidence word); detail, when `checks_total` is set, shows in this order: verdict with `Keyakinan NN% (x dari y cek)`, the downgrade note, `Assessment` (Apa yang terjadi, Izin, Dampak, Belum diketahui), `Cek` (symbol and Indonesian state: `terbukti`, `kutipan tidak ditemukan`, `tidak ada data`; mandatory marked `wajib`; quote in monospace), `Temuan lain` (unverified ones marked), `Rekomendasi`, then skill name with hash and the existing privacy chips, tool trace and full answer; help line (exact copy): `Persentase menghitung cek yang kutipan buktinya ditemukan di data. Itu bukan jaminan verdictnya benar.` Old findings keep today's layout.

- [ ] **Step 1: Write failing tests:** markers `Keyakinan`, `checks_total`, `verdict_note`, `kutipan tidak ditemukan`, `Temuan lain`, `skill_hash`, the help line; the existing no-HTML and token-color tests still pass.
- [ ] **Step 2: Run to verify failure** - `python -m pytest tests/web/test_detection_ui.py -q`.
- [ ] **Step 3: Implement**, splitting the finding rendering into `renderAssessment(finding)` and the existing legacy block.
- [ ] **Step 4: Run** the UI tests, `node --check`, then a browser check on the demo server (port 8099, `scratchpad/demo_triage_ui.py`, add one finding with the new fields and keep one old one): both render, no console errors; stop only that server.

---

### Task 7: Docs and full verification

**Files:**
- Modify: `documentation/triage.md` (how a verdict is reached, skills and soul, percentage and its limit, settings), `README.md` (the `agent/` folder, layout), `.env.example` (`SAMIGPT_AGENT_DIR`)

- [ ] **Step 1: Write the docs**, including how to add a skill and that edits apply to the next job.
- [ ] **Step 2: Run** `python -m pyflakes src tests` and `python -m pytest -q -p no:cacheprovider`. Expected: only the known `make_store` notices; all pass (the PostgreSQL lease test is known to be flaky: rerun it alone and report it).
- [ ] **Step 3: Write the hand-test instructions for the user** (not run by us, costs tokens): restart the app, poll 3 alerts, run the worker, "Triage again" twice, compare verdict and percentage.
- [ ] **Step 4: Update the project memory** with one line about the new output, `agent/` and the agreement change.
