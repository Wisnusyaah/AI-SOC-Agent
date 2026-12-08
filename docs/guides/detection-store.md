# Detection store

Falcon detections the poller has seen, kept in a database so that **each detection is triaged at most once** and repeats of the same incident are folded into one.

Code: `src/detections/` (store and dedupe), `src/triage/poller.py` (reads Falcon), `src/db/` (engine and migrations).

## Which database

SamiGPT uses the first of these that is set:

1. `SAMIGPT_DATABASE_URL` or `DATABASE_URL` in the environment (docker compose sets this for its container)
2. `DATABASE_URL` in a `.env` file in the folder you run `python app.py` from
3. `database.url` in `config.json`
4. A SQLite file at `data/ai_controller/samigpt.db`

`postgresql://` URLs are rewritten to the psycopg 3 driver. Tables are created and upgraded automatically on start (Alembic, `src/db/migrations/`). PostgreSQL is the intended database. SQLite is a fallback for a quick local run.

On Windows, psycopg needs `libpq.dll`. If it is not on `PATH`, SamiGPT borrows the one from a PostgreSQL install under `C:\Program Files\PostgreSQL\<version>\bin`. Set `SAMIGPT_LIBPQ_DIR` to use another folder.

## What happens on every poll

```
Falcon ──list──▶ keep those inside hours_back ──▶ ingest ──▶ one job per new detection ──▶ worker ──▶ finding
                                                    │
                                          drop repeats, remember IDs
```

1. The poller asks Falcon for **endpoint alerts** (`product:'epp'`, open ones only by default, newest first) and keeps the ones created in the last `hours_back` hours (only this window is read, so a first run does not triage old history).
2. **Ingest** stores each one. A Falcon ID that is already stored is ignored. A detection that repeats an earlier incident is stored as a `duplicate` and counted on the original.
3. The poller queues new detections, and the worker's periodic reconciliation scheduler recovers any stored detection still marked `new`. The [triage worker](triage.md) takes jobs most severe first and stores a finding for each.

## States

| State | Meaning |
| --- | --- |
| `new` | Stored, no job yet |
| `queued` | The [triage worker](triage.md) has a job for it. Attempts and leases live on the job |
| `done` | Triage finished and a finding is stored |
| `failed` | The job gave up after its attempts. `last_error` has the reason |
| `duplicate` | A repeat of another detection. Never triaged on its own |

A job that fails is tried again later, and the detection stays `queued`. It becomes `failed` only when the job runs out of attempts.

## What counts as a repeat

Two detections are the same incident when they have the same **host, Falcon detection description, file hash, process name, command line, and user**, and were raised within 24 hours of each other. Case, extra spaces, and the process ID are ignored. The first one (by time) is the original; later ones are folded into it. If a repeat is more severe and the original has not been picked up yet, the original takes the higher severity.

When the original was already triaged, a later repeat is **not** triaged again. The agent sees `duplicate_count` on the original, so a detection that keeps firing shows up as one item that says how often it repeated.

A different host, command line, or hash is a different incident, even for the same Falcon rule.

## Which alerts are polled

The Falcon Alerts API returns every product, not just endpoint detections. On a real tenant most of it was third-party network alerts (ExtraHop: no host, no process) plus automated leads. The poller therefore asks Falcon for `product:'epp'` (and `status:'new'` unless you chose "Open and closed" on the Triage page), and the agent tools use `product:'epp'` too. To change it, set `edr.additional_params.alert_filter` in `config.json` to an FQL expression (`""` turns the product filter off). Alerts that have no host are skipped and reported in the log, never stored silently.

## Settings

| Variable | Default | Effect |
| --- | --- | --- |
| `SAMIGPT_DEDUPE_WINDOW_HOURS` | 24 | How far apart two detections can be and still count as one incident |

## Looking at it

Read-only API (needs the console sign-in). The Detection page uses `/api/detections`, which joins each detection with its latest finding in the database:

| Endpoint | Returns |
| --- | --- |
| `GET /api/detections?filter=all&q=&limit=50&offset=0` | Detections without the folded repeats, each with its latest finding; `total`, `counts` per filter, and the agreement figure. `filter` is `all`, `untriaged` or a verdict |
| `GET /api/detections/<detection id>` | One detection with its Falcon, triage and agent status, the latest finding with its recommendations, earlier findings, and `duplicate_of` for a folded repeat |
| `GET /api/detection-store/summary` (raw store view) | Counts per state, repeats folded, oldest waiting, settings, database (password hidden) |
| `GET /api/detection-store?state=new&endpoint_id=...&limit=50` | Stored detections, newest first |
| `GET /api/detection-store/<detection id>` | One detection with its full Falcon data and attempt history |

Or query the table directly: `select state, count(*) from detections group by state;`

## Adding a schema change

Edit `src/db/models.py`, then create a migration with `alembic revision --autogenerate -m "what changed"` (run from the repo root) and review it. A test fails if the models and migrations disagree.

## Known limits

- Two ingests of the same *new* incident at the exact same moment can both become originals (the Falcon ID itself is always stored once). With one poller this does not happen.
- The webhook path (Falcon to n8n to SamiGPT) is not built yet. When it is, it should call `DetectionStore.ingest(..., source="webhook")`, and the dedupe above applies unchanged.
- Existing detections are not deleted. There is no retention job yet.
