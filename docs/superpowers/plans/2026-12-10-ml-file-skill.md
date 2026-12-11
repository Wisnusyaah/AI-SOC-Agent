# ML File Skill Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Falcon machine-learning file detections get their own skill, so the agent judges the file's origin instead of an unanswerable "was it allowed?" check.

**Architecture:** One new skill file in `agent/skills/`, picked by `select_skill` through `tactic: "Machine Learning"`. No code change; the shipped-skills test pins its routing and mandatory checks.

**Tech Stack:** Markdown skill files with YAML front matter, pytest.

**Spec:** `docs/superpowers/specs/2026-12-10-ml-file-skill-design.md`

## Global Constraints

- Skill text in Bahasa Indonesia, like the other skills; check ids lower-case ASCII.
- File name `20-ml-file.md` (tried after `10-dlp-removal`, before `50-custom-ioa`), `name: ml-file`.
- Mandatory checks exactly `file`, `asal`, `tindakan_falcon`, in that order; optional `perilaku`, `reputasi`, `terkait`.
- `default.md` and the other skills are not touched.

## Review Focus

- An ML alert that also carries a DLP rule group: `dlp-removal` (10) wins by file order; acceptable, DLP rules are Custom IOA, not ML.
- A CRLF-saved skill file: the parser already accepts `\r` in the heading.
- The guidance must not let a path alone justify `false_positive`; `asal` is mandatory for that reason.

---

### Task 1: The ml-file skill

**Files:**
- Create: `agent/skills/20-ml-file.md`
- Modify: `tests/triage/test_skills.py` (`test_the_shipped_files_load_and_route_real_alert_fields`)
- Modify: `docs/guides/triage.md` (list of shipped skills, if it has one)

**Interfaces:**
- Consumes: `load_skills`, `select_skill`, `parse_skill` in `src/triage/skills.py` (unchanged).
- Produces: skill `ml-file`.

- [ ] **Step 1: Extend the shipped-skills test**

```python
assert route({"name": "MLSensorFPMLowest", "tactic": "Machine Learning", "technique": "Sensor-based ML"}) == "ml-file"
assert mandatory["ml-file"] == ["file", "asal", "tindakan_falcon"]
```

- [ ] **Step 2: Run it**

Run: `python -m pytest tests/triage/test_skills.py -q`
Expected: FAIL, the alert routes to `default` / `KeyError: 'ml-file'`.

- [ ] **Step 3: Write `agent/skills/20-ml-file.md`**

Front matter `name: ml-file`, `match: {tactic: "Machine Learning"}`. Context: what an ML alert holds (file path in `ioc_description`/`quarantined_files`, hash, confidence where 10 is the lowest, Falcon's action; no process; the writer only in `<ngsiem_data>`), that the question is "is this file malicious", that a path alone is not enough, and the verdict guidance of the spec. Checks as in Global Constraints, questions as in the spec.

- [ ] **Step 4: Run the test and the suite**

Run: `python -m pytest tests/triage/test_skills.py -q` then `python -m pytest -q`
Expected: PASS.

- [ ] **Step 5: Dry run on the real alerts (read-only, no model call)**

Fetch the two stored `MLSensor` alerts from Falcon and print `select_skill(load_skills(agent_dir()), raw).name`.
Expected: `ml-file` for both.

- [ ] **Step 6: Docs**

If `docs/guides/triage.md` lists the shipped skills, add `20-ml-file.md`. No commit (the user commits).
