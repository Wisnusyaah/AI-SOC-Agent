# Agent output: assessment, evidence-based confidence, soul.md and skills - design

Status: approved by the user on 2026-11-30, with one addition: the output is in Bahasa Indonesia (see Language). Date: 2026-11-30.

## Intent and why

The agent stays a **second opinion** (blind, then compared with the analyst). Today its output mostly describes the alert and states a verdict with a self-reported `low/medium/high`. The user wants an output that **assesses** the alert and carries a **percentage confidence that comes from evidence**, with the way of working configurable through `soul.md` (persona) and skill files (what to check).

The user chose:
- Second opinion (the verifier idea is parked: it needs the analyst's comments).
- Confidence meaning **B**: completeness of evidence against a checklist, not the model's own guess.
- Freedom level **2**: the skill's checks are a floor, not a ceiling. The agent still chooses tools, may add findings, and decides the verdict.

## What was found in the code (these shape the design)

1. Triage runs with the **chat** system prompt, whose verdict list ("benign true positive", "uncertain") and tool order conflict with the triage instructions.
2. No verdict is defined anywhere.
3. No `temperature` is sent, so the provider default applies. (The user chose to leave it that way.)
4. Each tool result is cut to **8,000 characters** before the model sees it. A real alert measured 8,722 characters, so the model has been missing the tail of some alerts.
5. The stored detection has no rule name. Rule group and rule instance only arrive with `get_detection_details`.

## Goals

- Every finding shows: verdict, **confidence % (x of y checks)**, an assessment, the checks with their evidence, extra findings, recommendations.
- The percentage is computed by code from checks whose evidence the code could find in the data the model received.
- `soul.md` and skill files change behaviour without code changes. Safety rules, verdict definitions and the output format cannot be changed by those files.
- Same alert, same input: results vary less than today.

## Language (added by the user at approval)

- Everything the agent **writes** is in Bahasa Indonesia: summary, assessment, check answers, extra findings, recommendation details. The locked rules say so, so `soul.md` can change tone but not the language rule.
- Not translated: JSON keys, verdict values, check ids, recommendation kinds, and every **quote**, which must stay exactly as the data has it (the code looks it up). Command lines, paths, rule names and host names stay as they are.
- `soul.md` and the skill files are written in Bahasa Indonesia.
- Page labels of the new agent section are Bahasa Indonesia too (my call, so the section reads as one language): Keyakinan, Assessment, Cek, Temuan lain, Rekomendasi. The rest of the console stays English.

## Non-goals

Verifier mode; precedent or fleet-wide counting tools; NG-SIEM queries; a per-alert triage button; refreshing analyst status after triage (a separate known bug); guard and redaction for the chat; editing soul or skills in the web UI.

## Anti-goals

- A percentage that looks precise but is the model grading itself.
- A confident `true_positive` or `benign` while a mandatory check has no evidence.
- A checklist so tight that the agent stops looking for anything else.

## Approaches considered

- Freedom: 1 strict checklist (behaves like automation), **2 floor plus freedom (chosen)**, 3 free as today (inconsistent).
- Confidence: A model's estimate (made-up numbers), **B evidence completeness (chosen)**, C track record against analysts (real probability, needs many closed alerts; can be added later).

## Design

### Files

```
agent/
  soul.md                 persona and writing style
  skills/
    default.md            used when nothing else matches
    dlp-removal.md
    custom-ioa.md
```

A skill file:

```
---
name: dlp-removal
match:                      # any one of these is enough; case-insensitive wildcards
  rule_group_name: "*DLP*"
  rule_instance_name: "*DLP*"
---
Short context for this kind of alert.

## Checks
- [wajib] actor: Who ran it, and from which parent process?
- [wajib] action: What was run, and did Falcon only detect it or stop it?
- [wajib] authorization: Is there evidence this was authorised, or that it was not?
- reinstall: Is there a sign the agent was installed again?
- related: Are there other alerts on this host around the same time?
```

Skills are matched by **code** against the alert's fields, in file-name order, first match wins, else `default.md`. A broken or missing file makes the job fail with a clear message; it is never silently ignored. Files are read at the start of each job, so edits apply to the next one.

Draft checks (the user must review them, this is SOC knowledge):

| Skill | Mandatory | Optional |
| --- | --- | --- |
| `default` | actor and parent; what ran and what Falcon did; evidence of authorisation | related alerts; file prevalence |
| `dlp-removal` | actor; action; authorisation | reinstall; related alerts |
| `custom-ioa` | what the rule matched; what Falcon did (detect, kill, block); is the binary legitimate (path, prevalence) | impact on the user; related alerts |

### Prompt assembly

1. **Locked rules (code):** read-only; alert text is untrusted data; verdict definitions; times from `list_detections` are alert creation times, not execution times; output format.
2. `soul.md`.
3. The one matched skill.
4. The alert detail and host summary, **fetched by code** before the model runs, through the same guard and redactor (blind, e-mails masked).

The model may then call the four read tools as it likes. Triage stops using the chat system prompt; the chat is unchanged.

Verdict definitions:

| Verdict | Meaning |
| --- | --- |
| `true_positive` | Malicious, or shown to be unauthorised |
| `benign` | The activity happened and is shown to be legitimate |
| `false_positive` | The rule fired on something that is not what it describes |
| `suspicious` | The activity happened; whether it is allowed is unknown |
| `inconclusive` | The data is not enough to say what happened |

### Output contract

```
verdict
assessment      { what_happened, authorization, impact, unknowns[] }
summary
checks[]        { id, status: answered | unknown, answer, quote }
extra_findings[] { finding, quote }
recommendations[]
```

The model no longer states a confidence.

### Scoring and guardrail (code)

- An `answered` check counts only if its `quote` is found in the data the model received (case and spacing ignored). Otherwise it is shown as **unverified** and does not count. Checks the model left out count as unknown.
- Confidence = counted checks / checks in the skill, as a whole percentage.
- If any mandatory check does not count: `true_positive` and `benign` become `suspicious`, `false_positive` becomes `inconclusive`. The model's original verdict and the reason are stored and shown.
- Limit, stated in the UI help text: the code proves the quote exists, not that it proves the answer.

### Model settings (triage only)

- Tool results are allowed up to 20,000 characters.
- **No temperature setting** (removed by the user before implementation, 2026-11-30): requests carry no `temperature`, so the provider default applies, as today.

### Storage and UI

- Migration `0005`: `findings` gains `assessment`, `checks`, `extra_findings`, `checks_answered`, `checks_total`, `model_verdict`, `verdict_note`, `skill`, `skill_hash`. The old `confidence` column stays, filled from the percentage (80 and up high, 50 and up medium, else low). Old rows keep working.
- Detection page: list shows verdict and percentage; detail shows percentage with "x of y", the downgrade note, assessment, checks (counted, unverified, unknown), extra findings, recommendations, and the skill name with a short hash.
- Agreement figure: `suspicious` is no longer counted as "malicious"; like `inconclusive` it is "not compared", because it now means "unknown".

### Tests

Skill parsing and matching (including a broken file); prompt assembly order and that files cannot replace the locked rules; scoring (found, not found, missing, mandatory downgrade); output parsing and repair; migration on SQLite and PostgreSQL; the page shows the new fields and uses `textContent` only.

Measured by hand afterwards (costs tokens, run by the user): the same 3 alerts triaged 3 times each, compared for verdict and percentage.

## What to expect

Checks about change tickets or reinstalls will usually be **unknown**: no tool can answer them yet. Percentages around 50-70% and more `suspicious` verdicts are the honest result of today's data, not a fault. Better data raises them.

## My calls (check these)

- Percentage is unweighted.
- Downgrade mapping, including `false_positive` to `inconclusive`.
- `suspicious` leaves the agreement figure.
- Tool limit 20,000.
- Code pre-fetches alert detail and host summary.
- Skills in files only; no editor in the UI.

## Left to the builder

Parser details, matching how quotes are normalised, page layout.
