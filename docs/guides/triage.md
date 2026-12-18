# Triage worker

The worker turns Falcon alerts into **findings**: a verdict, the evidence behind it, and advice for an analyst. It runs on its own, with no browser open, and never changes endpoints or alert state. As part of each triage, it starts and polls a bounded NGSIEM search job; no telemetry is changed.

Code: `src/triage/` (queue, poller, runner, verdict, worker, findings), tables in `src/db/models.py`.

## Runtime architecture

The API and triage worker are separate processes and share the same database:

```text
Analyst → HTTPS API / Web UI → PostgreSQL ← triage-worker
                                      ↑          ├─ Falcon poller
                                      │          ├─ reconciliation scheduler
                                      └──────────┴─ job runner → AI / read-only MCP tools
```

In Docker Compose, `samigpt` is the API service and `triage-worker` is the always-on worker service. The Triage page can enable or disable polling and job processing independently; those desired states are stored in the shared database and applied by the worker. In Docker the web container sets `SAMIGPT_START_WORKER=0` and the `triage-worker` service runs the worker. For a local run, `python app.py` starts the worker as a child process, starts it again if it exits and stops it with the app; `python app.py --no-worker` leaves it out, for example to run it in its own terminal with other options.

The worker continuously polls Falcon and executes jobs. A PostgreSQL advisory lock ensures only one worker polls Falcon at a time; job leases prevent duplicate claims. Every 30 seconds the reconciliation scheduler re-enqueues detections still marked `new` and expires jobs whose final lease elapsed, even if a Falcon poll failed. The worker's heartbeat and latest poll/job status are persisted in `worker_heartbeats` for the API and UI to read. Every AI tool allow/deny decision is also recorded in `tool_permission_audits`, without storing tool arguments.

## Run it from a terminal

The same pipeline without the web UI. Start it in a terminal, next to `python app.py` or on its own:

```powershell
python -m src.triage.worker                  # poll Falcon every 2 minutes and triage what is new
python -m src.triage.worker --once           # poll once, reconcile and drain the queue, then exit
python -m src.triage.worker --no-poller      # only triage; another worker polls
python -m src.triage.worker --reconcile-interval 30
python -m src.triage.worker --wait-for-config # wait for first-time Falcon/LLM setup
python -m src.triage.worker --hours-back 720 # first run: also take the last 30 days of open alerts
```

It uses the same `config.json` (Falcon credentials, LLM provider) and database as the API. Without `--wait-for-config` it refuses to start if Falcon is missing or if no LLM provider is usable. Several worker processes can share one PostgreSQL: they never take the same job, and only one of them polls. Restart the worker after changing Falcon credentials; the active LLM/model configuration is refreshed for each job.

## How an alert becomes a finding

```
Falcon ──poll──▶ detections (dedupe) ──▶ jobs ──claim──▶ agent run ──▶ findings + recommendations
         every 2 min   one row per incident   one per detection   tools: read only     verdict, checks, advice
```

1. **Poll.** One worker holds the poller lock (a PostgreSQL advisory lock) and asks Falcon for open endpoint alerts (`product:'epp'` and `status:'new'`) created in the last `hours-back` hours. If that worker dies, another takes over within one poll interval. Falcon errors (rate limit, outage) are logged and retried next cycle.
2. **Store and dedupe.** Same rules as the [detection store](detection-store.md). A repeat of an incident already stored is counted on the original and gets no job.
3. **Queue.** Every new detection gets one job and the detection becomes `queued`. Polling the same alert again never creates a second job.
4. **Reconcile.** Every 30 seconds, the scheduler recovers stored `new` detections missed between ingestion and queueing, and final-attempt jobs whose worker lease expired.
5. **Claim.** A worker takes the most severe job first (`FOR UPDATE SKIP LOCKED`) and holds it with a lease, renewed every third of the lease. A worker that dies simply lets the lease run out and the job is taken again.
6. **Plan and search.** A separate LLM call sees the redacted alert and host context and proposes optional CQL equality filters. The search duration is fixed to the value selected on the Triage page (1 hour to 7 days); the LLM cannot shorten it. Each optional filter must use `FieldName="literal"`; multiple filters are joined with `AND`. The backend prepends the exact alert endpoint as the `aid` filter, allows at most five additional filters, and appends `| head(100)`. It rejects `OR`, wildcards, extra pipes, and other query syntax. The backend centers the configured duration on the detection timestamp, enforces the hard 7-day maximum, and clips the end at the current time. Falcon query-job times are sent as relative durations (for example, `86400s`). If a successful filtered search returns zero events, the backend makes one bounded retry with endpoint scope only; this can add NGSIEM query cost. Search results and query metadata are included in the finding and shown to the analysis model as untrusted evidence. If planning or search fails, the error is recorded and triage continues with the alert and host data.
7. **Run.** The worker loads `agent/soul.md` and the skills, picks one skill from the alert's rule, and runs the analysis model with temperature `0` to reduce sampling variation. This does not guarantee identical answers, especially when alert details or telemetry differ. It can call the four alert/host read tools as often as it likes, but it cannot submit arbitrary NGSIEM queries.
8. **Answer.** The answer must end with a JSON block (below). If it does not parse, the model gets one more call, without tools, to fix it.
9. **Score.** Code looks up every quote in the data the model received, computes the percentage and, if a mandatory check has no evidence, makes the verdict stricter.
10. **Store.** The finding, its recommendations, the job (`succeeded`) and the detection (`done`) are written in one transaction. A worker that lost its lease writes nothing.

## Soul and skills

```
agent/
  soul.md                    persona and writing style
  skills/
    10-dlp-removal.md        rules about DLP agents being removed or stopped
    20-ml-file.md            Falcon machine-learning file detections (tactic "Machine Learning")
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
| `suspicious` | The activity happened and a specific, material threat risk remains unresolved |
| `inconclusive` | The data is not enough to say what happened |

The model first compares observed behavior with the detection's stated rule, then weighs the strongest benign and threat explanations. `assessment.rule_fit` makes that comparison explicit: `matches`, `mismatch`, or `unclear`, with a short evidence-based reason. An alert firing, its severity, or a missing threat-intel hit does not establish a verdict. `false_positive` requires evidence that the rule detected activity outside its intended behavior; it does not mean merely "no malware found." Missing approval/ticket data means authorization is unknown, not that the activity was unauthorized. The assessment records observed facts, rule fit, authorization evidence, observed impact, and only material unknowns; `suspicious` requires a specific, unresolved threat risk.

Findings are blind by default: the model cannot see an analyst's resolution. Compare its independent result with closed Falcon outcomes on the Detection page; an analyst/model disagreement is a cue to review the evidence, not something the model can copy during that run.

## Offline replay of synthetic cases

To exercise the real triage runner without calling Falcon, NGSIEM, or threat-intel, use the replay CLI with synthetic data:

```powershell
python -m src.triage.replay --input tests\fixtures\triage_replay_sample.json --database data\replays\triage-run-01.db
```

The database path must be new; an existing file or the application's configured database is refused. Each case uses an `offline:` alert and endpoint ID. `ground_truth` is stored separately from the alert and is only used to produce the report after triage; status and resolution are hidden from the model. The replay uses the configured LLM provider, so use synthetic or fully sanitized fixtures only. A remote provider receives the fixture data.

The in-memory EDR adapter exposes only the four read tools. It has no Falcon HTTP client, NGSIEM method, or threat-intel service, and the CLI does not start the poller. The JSON report includes the model's original verdict, the scored verdict, and their separate agreement with the ground truth. `suspicious` and `inconclusive` are not counted as a binary match. The included sample only checks the replay path; it is not a validated benchmark and cannot establish model accuracy.

## Confidence: what the percentage means

The percentage is **evidence coverage**: the share of the skill's checks whose quotes are found in the data. 3 of 5 is 60%. It is computed by code; it is not confidence that the verdict is correct.

- A check counts only if its quote appears inside one value of what the model was given (case, spacing and JSON quote marks are ignored). An invented, translated or reworded quote is shown as "kutipan tidak ditemukan" and does not count.
- If any mandatory check does not count, `true_positive` and `benign` become `suspicious`, and `false_positive` becomes `inconclusive`. The page shows the model's own verdict and the missing checks.
- Actor and action remain mandatory in the generic skill. Authorization is still checked but optional because Falcon telemetry does not include organizational approval tickets. DLP removal also checks authorization, but it is not a mandatory scoring gate; missing ticket evidence alone must not force a suspicious result.
- **Limit:** it proves the quote exists, not that it proves the answer, and it is not a probability that the verdict is right.
- Expect checks about change tickets or reinstalls to stay empty: no tool can answer them yet.

## What the model can see and do

The model is not given the whole system. For every alert:

- **Four read tools only**: `get_detection_details`, `get_endpoint_summary`, `list_detections`, `list_endpoints`. The MCP server offers the same four, and the worker's client still checks every call against that list and refuses the rest, so a tool added later would not reach the model by accident. A refused call is not executed, appears on the finding when a run completes, and is persisted to `tool_permission_audits` even if the run fails.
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
  "assessment": {"what_happened": "...", "rule_fit": {"status": "matches | mismatch | unclear", "reason": "..."}, "authorization": "...", "impact": "...", "unknowns": ["..."]},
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

- The poller and worker cards show the latest status reported by the external worker. Admins can enable or disable each component; a disabled worker stops claiming new jobs and lets active jobs finish, leaving remaining jobs queued. The selects auto-save poll interval, alert scope, maximum alerts per poll, look-back window, and worker concurrency. Changes are persisted and applied by the worker without restarting it. If the worker process is not running, restart `python app.py` (or the `triage-worker` service in Docker).
- The strip follows an alert through the pipeline: detections stored, queued, running, findings, failed.
- **Queue and failures** lists jobs that are waiting, running or failed, with the last error.

The pages can queue a finished alert again (**Triage again**, on the Detection page), but cannot manage the worker process, edit a finding, or touch an endpoint. The app has one configured administrator account; all authenticated API routes are admin-only. Analyst accounts are not implemented yet.

**API** (needs the console sign-in). The first four only read:

| Endpoint | Returns |
| --- | --- |
| `GET /api/triage/summary` | Jobs per state, findings per verdict, open recommendations, and the agreement figure for blind findings |
| `GET /api/triage/jobs?state=failed` | Jobs, newest first, with attempts and `last_error` |
| `GET /api/triage/findings?verdict=suspicious&endpoint_id=...` | Findings, newest first |
| `GET /api/triage/findings/<id>` | One finding with evidence, the tool calls, tokens used, the model's full answer and its recommendations |

| `GET /api/triage/service` | Latest external worker heartbeat, poller state, and job counters |
| `PUT /api/triage/service/settings` | Save poll interval, open/closed scope, look-back, maximum alerts, and concurrency |
| `POST /api/triage/service/poller/start` / `.../poller/stop` | Set the desired polling state; applied by the worker process |
| `POST /api/triage/service/worker/start` / `.../worker/stop` | Set the desired queue-processing state; active jobs finish before stopping |
| `POST /api/triage/detections/<id>/retriage` | Queue a finished alert for triage again (409 while it is waiting or running) |

Or in SQL: `select verdict, count(*) from findings group by verdict;`

## Settings

Poll interval, alert scope, look-back, maximum alerts and concurrency can be changed from the Triage page; the saved values take precedence over startup environment and CLI defaults. See `.env.example` for those defaults and for reconciliation interval, lease, attempts and retry delay. Production Compose uses PostgreSQL; local development can use PostgreSQL or the default SQLite file.

## Known limits

- Every failed attempt counts, including ones caused by an LLM outage. A long outage can fail jobs (3 tries over about 2 minutes). Failed jobs stay in the table. A finished alert can be queued again with **Triage again** on its finding. A failed alert has no finding, so use `POST /api/triage/detections/<id>/retriage` for it.
- Recommendations have no accept/dismiss action yet. Their `status` stays `proposed`.
- Token cost is stored as reported by the provider (`usage`), not priced, and these runs are not added to the usage ledger of the web UI.
- The poller reads at most 200 alerts per cycle, newest first, with no paging. A backlog bigger than that needs a higher limit or paging.
- No webhook path yet. When there is one it should call `DetectionStore.ingest(..., source="webhook")`; the queue picks the detections up on the next cycle.

## Trying it on past alerts

Real alerts can be rare. To pull existing alerts from Falcon, set **Alert** to *Open + closed* and **Ke belakang** to cover the alert (for example, 3 days) in the Triage page. *Hanya open* is status `new`; *Open + closed* also takes `in_progress`, `reopened` and `closed` alerts.

**Keep it small.** The poller takes up to the selected maximum (200 by default), newest first. Each queued alert can become one AI run. For a poller-only test, set **Maks per poll** to 10, turn **Worker** off, and leave **Poller** on; alerts will queue without being analyzed. Turning Worker back on processes the queued alerts.

Because the model is blind (see above), a closed alert is a fair test: the analyst's answer is known to you and hidden from the model. The Triage table has a **Falcon** column with the status Falcon gave the alert, and above the table a line says how many **blind** findings agree with the analyst ("3 of 4 agree"). A finding that differs is flagged in its row. Agreement is deliberately coarse: it compares "harmless" with "not harmless" (analyst `closed` + `false_positive` is harmless, `closed` + `true_positive` is not; `suspicious` counts as not harmless; `inconclusive` and alerts without a clear analyst outcome are not counted). Each alert counts once, by its latest blind finding, so pressing **Triage again** does not stack up the figure; the line also says how many blind alerts were left out. A difference is a reason to read the evidence, not proof that the agent is wrong.

Findings made before the protections existed are marked "Not blind". To test an alert again, open its finding and press **Triage again**: it asks for confirmation (one more AI run), queues a new job for that alert, and the new finding is added next to the old one. It is refused while the alert is already waiting or running. The analyst status and resolution stored with the alert are refreshed whenever the poller sees the alert again, so set the poller to include closed alerts and use a look-back that covers the alert before comparing.

Use the default open-only scope for normal use, otherwise every closed alert in the window costs an AI run.

## Laporan alert

Tombol **Buat laporan** di detail alert (menu Detection) membuka halaman `/report` di tab baru: pilih alert, klik **Buat laporan**. Laporannya draf: teks di halaman boleh dikoreksi, lalu **Simpan PDF** membuka dialog cetak browser (pilih *Save as PDF*; matikan *Headers and footers*). Setiap halaman bertanda DRAF.

- **Satu kejadian.** Alert di satu host dengan `aggregate_id` Falcon yang sama (satu rangkaian proses) masuk otomatis. Alert lain di host itu dalam 24 jam ditampilkan sebagai *mungkin terkait*, tidak tercentang. Hanya alert yang sudah tersimpan di aplikasi yang bisa ikut.
- **Falcon dibaca ulang** (hanya baca) saat halaman dibuka dan saat laporan dibuat: status, keputusan analis, dan `aggregate_id` semua alert tersimpan di host itu. Kalau gagal, data tersimpan yang dipakai dan laporan menyebutkannya.
- **Satu panggilan AI** per klik **Buat** (diulang sekali kalau jawabannya tidak bisa dipakai), tanpa tool. AI menerima data paling banyak 10 alert (yang paling parah) dan 20 event NG-SIEM, termasuk keputusan analis. Email disamarkan seperti pada triage.
- **Fakta dicetak dari data** (waktu, akun, host, hash, command line, verdict). AI hanya menulis narasi, prioritas, rekomendasi, dan memilih event untuk timeline.
- **Ringkas.** Bukti berupa satu tabel alert (dengan aksi Falcon: terdeteksi atau dicegah, kata-kata Falcon sendiri) dan satu baris cek hash per file. Timeline hanya kejadian di host, satu baris per proses. Checklist triage tidak disalin; lihat di detail alert.
- **Periksa narasinya.** AI diminta menyalin path dan nama persis, tetapi masih bisa salah ketik.
- **Prioritas:** P1 harus segera ditangani, P2 hari ini, P3 beberapa hari, P4 informasi.
- **Tersimpan.** Setiap **Buat** menyimpan laporan di database (tabel `incident_reports`, dibuat otomatis saat aplikasi dijalankan). Alamat halaman menjadi `/report?id=…`, jadi refresh atau tab baru tetap menemukannya. Koreksi teks tersimpan sendiri 1,5 detik setelah berhenti mengetik ("Tersimpan 12:42"); kalau database tidak bisa dipakai, halaman bilang **Belum tersimpan** dan laporan tetap bisa dicetak.
- **Menu Alert Reports** di sidebar menampilkan semua laporan tersimpan: **Buka** (tab baru) dan **Hapus** (dengan konfirmasi). **Buat ulang** di halaman laporan membuat laporan baru; yang lama tetap ada sampai dihapus.
- **Dicatat:** satu baris di Audit tiap laporan dibuat, dan biaya AI di halaman Cost.
