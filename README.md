# SamiGPT (CrowdStrike Falcon edition)

An AI agent that triages CrowdStrike Falcon endpoint alerts and leaves a verdict for an analyst. It is built from the SamiGPT / AI-SOC-Agent project ([M507/AI-SOC-Agent](https://github.com/M507/AI-SOC-Agent)) and trimmed to one integration: **CrowdStrike Falcon EDR**.

**Falcon never changes endpoints or alert state.** The agent reads alerts, hosts, and bounded NGSIEM telemetry; NGSIEM searches create and poll a query job but do not modify endpoint, alert, or telemetry data. No isolate, kill, Real Time Response, or alert-closing action is available. The agent writes a finding; the analyst decides what to do.

## What it does

1. The poller asks Falcon for open endpoint alerts and stores them (repeats of the same incident fold into one).
2. The worker triages each new alert with an AI model and stores a **finding**: verdict, assessment, the skill's checks with quoted evidence, a confidence percentage computed from them, and recommendations. The agent writes in Bahasa Indonesia. Its persona is in `agent/soul.md` and its checklists in `agent/skills/`.
3. You read the alerts and the findings on the **Detection** page. The **Triage** page runs the pipeline.

Before the triage analysis runs, a separate LLM call proposes a host-scoped CQL query and chooses a search duration based on the redacted alert context. Set the maximum duration (1 hour to 7 days) on the Triage page; the backend validates the CQL, bounds the duration, centers the window on the detection time, and caps results at 100 events. The analysis model gets the results as evidence plus four alert/host read tools; it never sees what an analyst decided (blind), and e-mail addresses are masked before anything is sent. Details: [docs/guides/triage.md](docs/guides/triage.md).

| MCP tool | What it does |
| --- | --- |
| `list_detections` | Recent Falcon alerts, newest first (optionally for one host, optionally only open ones) |
| `get_detection_details` | Severity, tactic and technique, file, hash, process, command line, user |
| `list_endpoints` | Falcon-managed hosts, most recently seen first |
| `get_endpoint_summary` | Hostname, platform, last seen, primary user, isolation state |
| `search_ngsiem` | Endpoint-scoped CQL search, max 7 days and 100 events |

## Quick start

Needs Python 3.11 or newer (the Docker image uses 3.11).

```bash
git clone https://github.com/Wisnusyaah/AI-SOC-Agent.git
cd AI-SOC-Agent
python -m venv .venv
.venv\Scripts\activate                 # Windows (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
copy config.json.example config.json   # Windows (Linux/macOS: cp). Then edit the edr block, or use the wizard
python app.py                          # web UI on https://localhost:8081, MCP on :8082
```

`config.json`, `.env` and `certs/` are git-ignored and are created on each machine: your Falcon credentials and the self-signed TLS certificate never come from the repository, so every machine enters its own. The browser warns about the self-signed certificate on first visit; that is expected.

With an empty `web.password`, the app opens the setup wizard at `/setup`: console password, **CrowdStrike Falcon**, then AI and MCP. Docker is described in [docs/guides/setup.md](docs/guides/setup.md).

### Falcon configuration

```json
"edr": {
  "edr_type": "falcon",
  "base_url": "https://api.crowdstrike.com",
  "api_key": "<Falcon API client ID>",
  "timeout_seconds": 30,
  "verify_ssl": true,
  "additional_params": {
    "client_secret": "<Falcon API client secret>",
    "ngsiem_repository": "base_sensor"
  }
}
```

`base_url` is your cloud: US-1 `https://api.crowdstrike.com`, US-2 `https://api.us-2.crowdstrike.com`, EU-1 `https://api.eu-1.crowdstrike.com`. Grant **Alerts: Read**, **Hosts: Read**, and **NGSIEM: Read** + **NGSIEM: Write**; the NGSIEM write scope only starts/stops a query job. `ngsiem_repository` defaults to `base_sensor` and can be changed to the tenant's NGSIEM repository. Credentials that still look like the placeholders (`your-...`) are treated as not configured, so Falcon is never called with them.

Use **Settings → Integrations → Test** to confirm the credentials authenticate.

Only endpoint alerts are read by default (`product:'epp'`), because only they have a host and a process. Change this with `edr.additional_params.alert_filter` (an FQL expression; `""` means no filter).

### Connect an AI client

The MCP server runs inside the app (`http(s)://<host>:8082`, bearer token from the wizard) or over stdio with `python -m src.mcp.mcp_server`. Add it to Open WebUI or Claude under their tool settings. See [src/mcp/README.md](src/mcp/README.md).

## The web UI

| Page | What it is for |
| --- | --- |
| Home | The opening page: waiting and triaged counts, alerts per day, verdicts, what still needs a decision |
| Detection | Every alert Falcon reported (repeats folded), with Falcon's status, the pipeline state and the agent's finding; filter, search, triage an alert again |
| Triage | See the external worker, pipeline and queue status |
| Sessions | Ask the AI a question in a chat, with the Falcon read tools |
| Agent | Edit the agent's persona and its skills (what to check for each kind of alert), with version history |
| AI provider, MCP | Which model answers (Open WebUI, OpenAI, OpenRouter, or any OpenAI-compatible URL) and the MCP listener |
| Integrations | The Falcon API client, with a connection test |
| Cost | Tokens and dollars per call, session and model |
| Audit, Reports | Sign-ins and chats; saved write-ups |
| Settings, Setup | Appearance, general options, console account, the setup wizard |

## Separate API and triage worker

```bash
docker compose up -d --build        # starts the API and always-on triage-worker separately
python app.py                        # local: starts the web UI and the triage worker together
python -m src.triage.worker --once   # one poll, reconcile and drain the queue, then exit
```

The Triage page reports worker heartbeats and lets an admin control Falcon polling and job processing, including interval, alert scope, look-back, poll limit and concurrency. Locally, `python app.py` starts the worker as a child process, restarts it if it exits and stops it on Ctrl+C (`--no-worker` or `SAMIGPT_START_WORKER=0` to leave it out). In Docker the `triage-worker` service runs it and the web container sets `SAMIGPT_START_WORKER=0`. The API and worker share PostgreSQL in Compose. Several workers can share that database; job leases prevent duplicate claims and a PostgreSQL advisory lock elects one Falcon poller. Results are on the **Detection** page, at `GET /api/detections`, and in the `findings` table. The poller, queue and stored detections are described in [docs/guides/detection-store.md](docs/guides/detection-store.md).

Production Compose uses PostgreSQL. For local development and tests, set `DATABASE_URL` to PostgreSQL or leave it unset to use SQLite at `data/ai_controller/samigpt.db`.

The console currently has one configured administrator account. All authenticated API and UI access is admin-only; an Analyst role and webhook ingestion endpoint are not enabled yet.

### IOC enrichment (file hashes)

Before the model runs, the worker can look up the SHA256 of the alert's process, parent and grandparent in VirusTotal, MalwareBazaar and ThreatFox, and show the answers to the model as untrusted data. Add the keys on the **Integrations** page (card "Threat intel (file hashes)", Configure; "Test connection" asks each source about the harmless EICAR test hash), or in the `intel` section of `config.json` (see `config.json.example`): `virustotal.api_key`, and `abusech.api_key` (one key from <https://auth.abuse.ch/> for both abuse.ch sources). Keys are sealed like the Falcon secret and shown masked. The worker reads them again for every alert, so a change needs no restart. With no key the step is skipped and triage works as before.

- Only the hash is sent: no host name, path, user, command line or file. Nothing is uploaded.
- "Not found" and "clean" are not proof that a file is legitimate or allowed; the agent is told so.
- Answers are cached (a hit or clean report 7 days, "not found" 1 day), the whole step has a 25 second limit, and a failing source never fails a triage.
- VirusTotal's free key allows 4 requests a minute (`vt_requests_per_minute`), about 500 a day, and its terms exclude commercial use and business workflows. A company SOC needs a licensed key; set `vt_requests_per_minute` to match it (`0` = no limit).
- What the model was shown is stored with the finding and listed on the Detection page.

## Layout

```
agent/
  soul.md                            persona of the agent
  skills/*.md                        what to check for each kind of alert
src/
  api/edr.py                         vendor-neutral EDR interface and DTOs (read-only)
  integrations/edr/falcon/           CrowdStrike Falcon client (OAuth2, alerts, hosts)
  orchestrator/tools_edr.py          the EDR tools the model can call
  mcp/                               MCP server (alert/host tools and NGSIEM search), HTTP listener, factory
  ai_controller/                     web UI, chat sessions, cost ledger, audit
  detections/                        detection store: ingest and dedupe
  triage/                            job queue, poller, worker, skills, prompt, scoring, findings, redaction
  db/                                SQLAlchemy engine and Alembic migrations
  llm/                               LLM providers (Open WebUI, OpenAI, OpenRouter, custom)
  core/                              config, encrypted secrets, logging, TLS
```

To support another EDR, implement the `EDRClient` protocol in [src/api/edr.py](src/api/edr.py) next to the Falcon client and select it in `src/mcp/factory.py`.

## Tests

```bash
pip install pytest pytest-asyncio
pytest tests/
```

The detection-store and queue tests run on SQLite, and also on PostgreSQL when `DATABASE_URL` in `.env` (or `SAMIGPT_TEST_PG_URL`) points to a reachable server. They create and drop a throwaway schema, and never touch your tables. Every other test gets its own SQLite file.

Some web tests assume a `config.json` that already has a console password hash. On a fresh clone, point `SAMIGPT_CONFIG_FILE` at a config with `web.password` set (an Argon2id hash from `src.ai_controller.web.auth.hash_password`), otherwise those tests see the setup wizard instead of the login page.

## What was removed

From the original project: TheHive, DFIR-IRIS, Elastic, OpenCTI, NetBox, the knowledge base, the engineering boards, Detection as Code. From this edition, because nothing used them: the response actions (isolate, release, kill, forensics) and the approval queue behind them, autoruns, runbooks and agent profiles, the rules engine, the Library and Overview pages, and the Cursor provider.

## License

MIT. Original work by M507; see [LICENSE](LICENSE).
