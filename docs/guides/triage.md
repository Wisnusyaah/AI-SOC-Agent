# Triage worker

The worker turns Falcon alerts into **findings**: a verdict, the evidence behind it, and advice for an analyst. It runs on its own, with no browser open, and never changes endpoints or alert state. As part of each triage, it starts and polls a bounded NGSIEM search job; no telemetry is changed.

Code: `src/triage/` (queue, poller, runner, verdict, worker, findings), tables in `src/db/models.py`.

## Run it from the web UI

Open **Triage**. At the top there are two independent controls:

| Control | What it does | Costs tokens |
| --- | --- | --- |
| **Poller** | Pulls endpoint alerts from Falcon every N seconds (you pick: 30 s to 15 min) for the last N hours (1 hour to 90 days), stores them, and queues one job per new alert. **Alerts**: *Open only* (status new in Falcon, the default) or *Open and closed* | No |
| **Worker** | Triages the queued jobs with the AI, 1 to 4 at the same time | Yes, one AI run per alert |

They do not depend on each other:

- **Poller only**: alerts keep arriving and are **held in the queue**. The page says "N alert(s) are held in the queue" and nothing is sent to the AI.
- **Worker only**: it works through whatever is already queued, without asking Falcon for more.
- **Both**: the normal mode.

Good to know:

- Neither starts by itself. After `python app.py` restarts, both are off until you start them.
- Starting the worker asks for confirmation when alerts are waiting, because each one is an AI run.
- **Stop worker** lets the alerts it is working on finish (it shows "Stopping…"), then stops. If the app itself is shut down while an alert is in flight, that job goes back to the queue without using up an attempt.
- A part that cannot start shows the reason instead (Falcon not configured, or no model set).
- Settings are locked while a part is running. Stop it to change them.
- If the command-line worker is running too, only one of the pollers polls. The other one says so and stays idle.

## Run it from a terminal

The same pipeline without the web UI. Start it in a terminal, next to `python app.py` or on its own:

```powershell
python -m src.triage.worker                  # poll Falcon every 2 minutes and triage what is new
python -m src.triage.worker --once           # poll once, triage everything waiting, then exit
python -m src.triage.worker --no-poller      # only triage; another worker polls
python -m src.triage.worker --hours-back 720 # first run: also take the last 30 days of open alerts
```

It uses the same `config.json` (Falcon credentials, LLM provider) and the same database as the web UI. It refuses to start if Falcon is missing or if no LLM provider is usable. You can start several workers against one PostgreSQL: they never take the same job, and only one of them polls.

## How an alert becomes a finding

```
Falcon ──poll──▶ detections (dedupe) ──▶ jobs ──claim──▶ agent run ──▶ findings + recommendations
         every 2 min   one row per incident   one per detection   tools: read only     verdict, checks, advice
```

1. **Poll.** One worker holds the poller lock (a PostgreSQL advisory lock) and asks Falcon for open endpoint alerts (`product:'epp'` and `status:'new'`) created in the last `hours-back` hours. If that worker dies, another takes over within one poll interval. Falcon errors (rate limit, outage) are logged and retried next cycle.
2. **Store and dedupe.** Same rules as the [detection store](detection-store.md). A repeat of an incident already stored is counted on the original and gets no job.
3. **Queue.** Every new detection gets one job and the detection becomes `queued`. Polling the same alert again never creates a second job.
4. **Claim.** A worker takes the most severe job first (`FOR UPDATE SKIP LOCKED`) and holds it with a lease, renewed every third of the lease. A worker that dies simply lets the lease run out and the job is taken again.
5. **Plan and search.** A separate LLM call sees the redacted alert and host context and proposes one CQL query. The backend requires the exact alert endpoint as the first `aid` filter, allows at most five additional `AND`-connected field equality filters, and appends `| head(100)`. It rejects `OR`, wildcards, extra pipes, and other query syntax. The backend—not the LLM—sets the maximum 24-hour time window and executes the query. Falcon query-job times are sent as relative durations (for example, `86400s`); a window's future end is clipped at the current time. Search results and query metadata are included in the finding and shown to the analysis model as untrusted evidence. If planning or search fails, the error is recorded and triage continues with the alert and host data.
6. **Run.** The worker loads `agent/soul.md` and the skills, picks one skill from the alert's rule, and runs the analysis model. It can call the four alert/host read tools as often as it likes, but it cannot submit arbitrary NGSIEM queries.
7. **Answer.** The answer must end with a JSON block (below). If it does not parse, the model gets one more call, without tools, to fix it.
8. **Score.** Code looks up every quote in the data the model received, computes the percentage and, if a mandatory check has no evidence, makes the verdict stricter.
9. **Store.** The finding, its recommendations, the job (`succeeded`) and the detection (`done`) are written in one transaction. A worker that lost its lease writes nothing.

## Soul and skills

```
agent/
  soul.md                    persona and writing style
  skills/
    10-dlp-removal.md        rules about DLP agents being removed or stopped
    50-custom-ioa.md         your own Custom IOA rules
    default.md               everything else
```

A skill is a list of checks the agent must answer for one kind of alert:

```
---
name: dlp-removal
match:                       # any one field is enough; * is a wildcard, case does not matter
  rule_group_name: "*DLP*"
  rule_instance_name: "*DLP*"
---
Short context for this kind of alert.

## Checks
- [wajib] aktor: Who ran it, and from which parent process?
- [wajib] izin: Is there evidence this was authorised, or that it was not?
- terkait: Are there other alerts on this host?
```

- **The code chooses the skill**, not the model. Files are tried in name order, so give a more specific skill a lower number; `default.md` is used when nothing matches. The fields that can be matched are those of the Falcon alert (`name`, `rule_group_name`, `rule_instance_name`, `tactic`, `technique`, ...).
- **Edit them in the console** on the **Agent** page (sidebar, under AI), or by hand. Edits apply to the next job; no restart. A broken or missing file makes the job fail with the file name in `last_error`.
- The checks are a **floor**: the agent may use any read tool and report extra findings.
- These files cannot change the fixed rules (read only, untrusted alert text, what each verdict means, Bahasa Indonesia, the answer format). Those are in `src/triage/prompt.py` and come first in the prompt.
- The shipped checks are a starting point. Review them: they are SOC knowledge, and they decide the percentage.
- `SAMIGPT_AGENT_DIR` points the worker at another folder.

### The Agent page

- **Soul** is a text box. **Skills** are edited with a form: order (1-99, lower is tried first), name, match conditions (`*` is a wildcard, each field once), context, and the checks with their mandatory ticks. `default` keeps its name and has no conditions, and cannot be deleted.
- Nothing can be saved that the worker cannot read: the file the form produces is read back with the worker's own parser first.
- A save is refused if the file changed since it was opened ("File sudah berubah, muat ulang."). What you typed stays in the form.
- **Riwayat**: before a file is changed, renamed or deleted, its content is copied to `agent/history/<name>/<time>-<digest>-o<order>.md`. The digest is the `skill_hash` a finding stores, so the checks behind an old result can be found there. Any version can be viewed and restored, deleted skills included.
- **Lihat prompt** shows the full system prompt for a saved skill, fixed rules included.
- A skill file broken by hand is listed as "rusak": delete it or restore an earlier version.
- Comments typed by hand inside the front matter or the checks list are not kept when the form saves the file.
- Every create, save, delete and restore is on the **Audit** page with who did it and the digests.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `true_positive` | Malicious, or shown to be unauthorised |
| `benign` | The activity happened and is shown to be legitimate |
| `false_positive` | The rule fired on something that is not what it describes |
| `suspicious` | The activity happened; whether it is allowed is unknown |
| `inconclusive` | The data is not enough to say what happened |

## Confidence: what the percentage means

The percentage is **the share of the skill's checks that have a quote found in the data**. 3 of 5 is 60%. It is computed by code; the model states no confidence.

- A check counts only if its quote appears inside one value of what the model was given (case, spacing and JSON quote marks are ignored). An invented, translated or reworded quote is shown as "kutipan tidak ditemukan" and does not count.
- If any mandatory check does not count, `true_positive` and `benign` become `suspicious`, and `false_positive` becomes `inconclusive`. The page shows the model's own verdict and the missing checks.
- **Limit:** it proves the quote exists, not that it proves the answer, and it is not a probability that the verdict is right.
- Expect checks about change tickets or reinstalls to stay empty: no tool can answer them yet.

## What the model can see and do

The model is not given the whole system. For every alert:

- **Four read tools only**: `get_detection_details`, `get_endpoint_summary`, `list_detections`, `list_endpoints`. The MCP server offers the same four, and the worker's client still checks every call against that list and refuses the rest, so a tool added later would not reach the model by accident. A refused call is not executed, and it is shown on the finding as "Tried a tool it may not use", because alert text comes from the endpoint and an alert that talks the model into a write tool is worth looking at.
- **Blind**: the analyst's decision is removed from everything the model sees: status, resolution, comments, assignee, tags and resolution times, in the alert and in every other alert the tools return. Without this the model copies the analyst ("an analyst already closed this as a false positive") instead of judging the evidence. Host state such as `contained` stays, because it is not an analyst decision.
- **E-mail addresses are masked** before the triage worker sends anything, in the prompt and in every tool result. Each distinct address becomes `<email-N>`, numbered per alert, so one address keeps one token. The real addresses stay in your local database only. The model's answer therefore contains tokens, not addresses, and the Detection page shows how many were masked. Covered: ordinary and non-ASCII addresses and the URL-encoded form (`bob%40corp.com`). Not covered: addresses written as words ("bob at corp dot com"). Anything shaped like an address is masked, so `ssh admin@db01.corp.local` loses its user and host to one token, and `git@github.com:org/repo` too.
- **A status filter is not offered.** `list_detections(only_open=...)` is hidden from the model and dropped if it sends it: asking for open alerts only and comparing with the full list would show which alert an analyst had handled.

**Scope.** This covers the triage worker (the Triage and Detection pages and `python -m src.triage.worker`). The chat sessions use the same MCP tools without these protections, so what they send to the model provider is not masked and not blind.

Why this matters here: the model provider can be remote even when the URL is `localhost` (a local gateway such as 9Router forwards to the real provider).

Both protections are on by default and recorded on every finding: `blind`, and a `redaction` report (`emails_masked`, `fields_hidden`, `masking` and `blocked_tools`). To turn one off for an experiment, set `SAMIGPT_TRIAGE_SHOW_ANALYST=1` (the model sees the analyst's decision) or `SAMIGPT_TRIAGE_MASK_EMAILS=0` (addresses are sent as they are). A finding made with blind off says "Not blind" and is left out of the agreement figure; one made with masking off says "E-mail masking was off". A refused tool call is only recorded on a finding that was completed; if the run then fails, it appears in the worker log only.

## The answer contract

```json
{
  "verdict": "true_positive | suspicious | benign | false_positive | inconclusive",
  "summary": "2-3 sentences",
  "assessment": {"what_happened": "...", "authorization": "...", "impact": "...", "unknowns": ["..."]},
  "checks": [{"id": "aktor", "status": "answered | unknown", "answer": "...", "quote": "copied from the data"}],
  "extra_findings": [{"finding": "...", "quote": "..."}],
  "recommendations": [{"kind": "investigate | monitor | escalate | contain | close | tune | other", "detail": "..."}]
}
```

The agent writes the free text in Bahasa Indonesia; keys, verdicts, ids and quotes stay as they are. The last JSON block in the answer wins, and it is decoded as real JSON, so text quoted from an alert (including fake verdicts and backticks inside a command line) cannot override or break it. Recommendations are **text for a human**. Nothing executes them; `contain` means "an analyst should consider isolating", because the agent cannot.

Alert fields come from the endpoint, and an attacker controls some of them. The prompt puts them in marked blocks and tells the model to treat them as data.

## Failures

| What happened | Result |
| --- | --- |
| Model call fails, no usable verdict, run over 15 minutes | The job goes back to `queued` and waits 30 s, then 60 s, ... Out of attempts (3): job and detection become `failed` with `last_error` |
| Worker killed mid-run | Lease runs out (10 min), the job is taken again. If that was the last attempt the job is `failed` |
| Worker slow, lease taken over | The slow worker's result is discarded |
| Falcon down while polling | Logged, retried next cycle, jobs already queued keep running |

`last_error` shows what the model gateway answered (for example "model not found"), not only the status code. A `failed` alert is not retried on its own: open it on the **Detection** page and press **Retry triage**.

The worker reads the AI settings again for every job, so a provider or model changed in Settings applies to the next alert.

## Looking at it

**In the web UI:** the alerts and what the agent concluded about them are on the **Detection** page (sidebar, under Work); the **Triage** page runs the pipeline. Both refresh every 8 seconds while they are open.

**Detection page:**

- It lists **every** stored alert, newest first, not only the triaged ones. A repeat of another alert is folded into the original and shown as "×N".
- The coloured bar and the filter buttons split the alerts by verdict, and **Not triaged** shows the ones without a finding yet. Search by host, detection name, id or any text of the stored alert; the search runs on the server, so it covers all alerts, not only the ones on screen. **Show more** loads the next 50.
- Click an alert for three separate status lines, because they can disagree: **Falcon** (what the analyst did there, as of the last poll, with the time), **Triage** (the pipeline state, attempts, last error) and **Agent** (the verdict). Below them: the alert's fields, the verdict note, the assessment, each check with its quote, the recommended next steps, the tool calls the agent made, the model and tokens used, the model's full answer, and earlier findings from "Triage again".
- The line under the bar compares the agent's blind verdicts with what analysts decided in Falcon. Only `true_positive`, `benign` and `false_positive` are compared: `suspicious` and `inconclusive` mean the agent does not know.

**Triage page:**

- The poller and worker controls are at the top (see above).
- The strip below them follows an alert through the pipeline: detections stored, queued, running, findings, failed.
- **Queue and failures** lists jobs that are waiting, running or failed, with the last error.

Between them the pages can start and stop the poller and the worker, and queue a finished alert again (**Triage again**, on the Detection page). They cannot edit a finding or touch an endpoint.

**API** (needs the console sign-in). The first four only read:

| Endpoint | Returns |
| --- | --- |
| `GET /api/triage/summary` | Jobs per state, findings per verdict, open recommendations, and the agreement figure for blind findings |
| `GET /api/triage/jobs?state=failed` | Jobs, newest first, with attempts and `last_error` |
| `GET /api/triage/findings?verdict=suspicious&endpoint_id=...` | Findings, newest first |
| `GET /api/triage/findings/<id>` | One finding with evidence, the tool calls, tokens used, the model's full answer and its recommendations |

| `GET /api/triage/service` | State of the poller and worker started from the console, and whether each could start now (with the reason if not) |
| `POST /api/triage/service/poller/start` (`{"interval_seconds", "hours_back"}`), `.../poller/stop` | Start or stop the poller |
| `POST /api/triage/service/worker/start` (`{"concurrency"}`), `.../worker/stop` | Start or stop the worker |
| `POST /api/triage/detections/<id>/retriage` | Queue a finished alert for triage again (409 while it is waiting or running) |

A start that is refused returns 400 with the reason, or 409 when it is already running or still stopping.

Or in SQL: `select verdict, count(*) from findings group by verdict;`

## Settings

See `.env.example`: poll interval, `hours-back`, concurrency, lease, attempts and retry delay.

## Known limits

- Every failed attempt counts, including ones caused by an LLM outage. A long outage can fail jobs (3 tries over about 2 minutes). Failed jobs stay in the table. A finished alert can be queued again with **Triage again** on its finding. A failed alert has no finding, so use `POST /api/triage/detections/<id>/retriage` for it.
- Recommendations have no accept/dismiss action yet. Their `status` stays `proposed`.
- Token cost is stored as reported by the provider (`usage`), not priced, and these runs are not added to the usage ledger of the web UI.
- The poller reads at most 200 alerts per cycle, newest first, with no paging. A backlog bigger than that needs a higher limit or paging.
- No webhook path yet. When there is one it should call `DetectionStore.ingest(..., source="webhook")`; the queue picks the detections up on the next cycle.

## Trying it on past alerts

Real alerts can be rare. To try the triage on what is already in Falcon, set the poller to **Alerts: Open and closed** (command line: `--include-closed`) and a longer **Look back** (2 or 3 days). *Open only* is status `new`. *Open and closed* also takes `in_progress`, `reopened` and `closed` alerts, which are the ones an analyst already looked at.

**Keep it small.** The poller has a **Max per poll** setting (5 to 200, command line `--max-alerts`): the most alerts one poll takes from Falcon, newest first. Every alert that is queued becomes one AI run, so with *Open and closed* and a long look-back the default of 200 could queue 200 runs. Choosing *Open and closed* in the page sets it to 10 for you. Nothing is triaged until you start the worker, and the worker asks for confirmation with the number of waiting alerts, but the limit is what keeps that number small.

Because the model is blind (see above), a closed alert is a fair test: the analyst's answer is known to you and hidden from the model. The Triage table has a **Falcon** column with the status Falcon gave the alert, and above the table a line says how many **blind** findings agree with the analyst ("3 of 4 agree"). A finding that differs is flagged in its row. Agreement is deliberately coarse: it compares "harmless" with "not harmless" (analyst `closed` + `false_positive` is harmless, `closed` + `true_positive` is not; `suspicious` counts as not harmless; `inconclusive` and alerts without a clear analyst outcome are not counted). Each alert counts once, by its latest blind finding, so pressing **Triage again** does not stack up the figure; the line also says how many blind alerts were left out. A difference is a reason to read the evidence, not proof that the agent is wrong.

Findings made before the protections existed are marked "Not blind". To test an alert again, open its finding and press **Triage again**: it asks for confirmation (one more AI run), queues a new job for that alert, and the new finding is added next to the old one. It is refused while the alert is already waiting or running. The analyst status and resolution stored with the alert are refreshed whenever the poller sees the alert again, so poll once with *Open and closed* and a look-back that covers the alert before comparing.

Turn the poller back to *Open only* for normal use, otherwise every closed alert in the window costs an AI run.
