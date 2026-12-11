# Setup

SamiGPT starts in one of two ways. Both use the same console. When `web.password` is empty, the process opens the setup wizard at `/setup` instead of asking for a sign-in. An install that already has an Argon2id password opens the console at sign-in and is not sent through the wizard. After sign-in, **Setup** in the nav reopens the wizard so those values can be edited.

The wizard asks for the console password, then CrowdStrike Falcon (cloud, API client ID, API client secret), then AI with MCP. Each optional step has **Skip for now**. Skip never erases settings that are already saved: on a section that already has real values (Falcon credentials, an AI provider with its key), Skip leaves it as it is. On a section that is still empty, Skip leaves the placeholders from `config.json.example`. Saving the AI step changes only the provider you chose; the other providers, the system prompt, and the tool limits stay. Placeholder Falcon credentials are treated as not connected, so SamiGPT never calls Falcon with them. **Finish** writes the config. The MCP listener binds `0.0.0.0` even when the AI step is skipped.

## Docker Compose

`docker-compose.yml` starts the API, a separate always-on triage worker, PostgreSQL, 9Router (a local LLM gateway) and n8n. The Falcon webhook ingestion endpoint is not part of this release. Copy `.env.example` to `.env`, fill in the passwords, then:

```bash
docker compose up -d --build
```

Open `https://127.0.0.1:8081/setup` (the browser warns about the self-signed certificate the container writes on first start). The API and worker reach PostgreSQL as `postgres:5432` and use the same `DATABASE_URL`.

| What | Where |
| --- | --- |
| Config | `/var/lib/samigpt/config.json` in the `samigpt_state` volume |
| Certificates | `/app/certs` in the `samigpt_certs` volume |
| Findings, jobs, detections | PostgreSQL, in the `postgres_data` volume |
| Soul, skills and their history | `/app/agent` in the `samigpt_agent` volume |
| Worker runtime status | `worker_heartbeats` table in PostgreSQL |
| Triage tool permission decisions | `tool_permission_audits` table in PostgreSQL (no tool arguments are stored) |

The `samigpt_agent` volume is filled from the image the first time only: a newer image does not replace skills that are already there. Config, certificates and data stay across `up`. `docker compose down -v` deletes the volumes, including the wizard config and the database.

The `triage-worker` service owns Falcon polling, queue execution and periodic recovery; it waits for Falcon/LLM configuration during first-time setup and restarts automatically if it exits. The **Triage** page lets an admin enable or disable polling and job processing independently, and configure poll interval, alert scope, look-back, maximum alerts per poll, and worker concurrency. Settings are saved in the database and applied without restarting the worker. In Compose the web container sets `SAMIGPT_START_WORKER=0`, so only the `triage-worker` service runs the worker. For local development, `python app.py` starts the worker itself as a child process (and restarts it if it exits); `python app.py --no-worker` leaves it out. SQLite remains the local fallback; Compose explicitly uses PostgreSQL. The secret protection described below (DPAPI) is a Windows feature, so inside these Linux containers secrets in `config.json` are stored as plain text. Keep the shared config volume private.

The console currently uses one configured account with the `admin` role. Every protected route requires that administrator; analyst accounts and a role-management UI have not been introduced.

MCP on the host is `http://127.0.0.1:18082` when MCP TLS is off, and `https://127.0.0.1:18082` when it is on. Health, tools, and JSON-RPC are `/health`, `/tools`, and `POST /rpc`. Send `Authorization: Bearer` and the MCP token from the AI step.

## Database

Production Compose requires PostgreSQL and sets `DATABASE_URL` for both application processes. For local development, set `DATABASE_URL` to PostgreSQL or leave it unset to use a SQLite file at `data/ai_controller/samigpt.db`. Tables are migrated automatically. See [Detection store](detection-store.md).

For a local PostgreSQL:

```sql
CREATE USER samigpt WITH PASSWORD 'choose-a-password';
CREATE DATABASE samigpt OWNER samigpt;
```

```
DATABASE_URL=postgresql://samigpt:choose-a-password@localhost:5432/samigpt
```

## How secrets are stored

Secrets in `config.json` (Falcon client ID and secret, AI provider keys, the MCP token, the session secret, and a database URL that contains a password) are **encrypted on Windows with DPAPI**. In the file they look like `enc:dpapi:v1:...`. The app opens them when it reads the file, and seals them when it writes it, so nothing else changes for you.

- A file that still has plain-text secrets (an older install) is sealed automatically the first time the app reads it.
- Only the same Windows account on the same machine can open them. A copy of `config.json` in a backup, a zip, a chat or git holds nothing usable. The flip side: if you move the file to another machine or user, enter the Falcon and AI credentials again.
- It does **not** stop software running as you on this machine while you are signed in; DPAPI gives the plain value to any process of your account. Keep the Falcon client scoped to Alerts and Hosts (Read), so a leak could not change anything.
- Not Windows (for example Docker on Linux): encryption is not available and the values stay plain text. Do not copy that file around. Keep it out of git (it already is) and tighten its permissions.
- The console password is already an Argon2id hash and is left as it is. The Falcon form shows how the secrets are stored.
- `SAMIGPT_SECRET_PROTECTION=off` turns sealing off (tests do this). Writes are atomic, so the UI and the worker can save at the same time without corrupting the file.
- The old second copy of the settings in `.samigpt.env` is no longer written.

Other places that can hold secrets, outside this protection: the `DATABASE_URL` in the repo's `.env` (PostgreSQL password), and any scratch `.env` you made for testing, for example the one next to `check_falcon.py`. Delete the scratch files once the credentials are in the console.

## Falcon API client

Create the API client in the Falcon console under **Support and resources → API clients and keys**. Grant only the scopes you need:

The alerts and hosts integration uses two read scopes. Automatic NGSIEM triage also needs its read scope and the write scope used to create/stop a search job. That write scope does not change endpoint, alert, or telemetry data.

| Scope | Needed for |
| --- | --- |
| Alerts: Read | `list_detections`, `get_detection_details` |
| Hosts: Read | `list_endpoints`, `get_endpoint_summary` |
| NGSIEM: Read | Read query job status and search results |
| NGSIEM: Write | Start or stop a query job |

Do not grant other Write scopes.

Only endpoint alerts are read by default (`product:'epp'`). To change that, set `edr.additional_params.alert_filter` to another FQL expression, or `""` for everything.

The client ID goes in `edr.api_key`, the secret in `edr.additional_params.client_secret`, and `edr.base_url` is your cloud's API URL (`https://api.crowdstrike.com` for US-1, `https://api.us-2.crowdstrike.com`, `https://api.eu-1.crowdstrike.com`). The easiest way to enter or change them is **Integrations → CrowdStrike Falcon → Configure**: pick the cloud, paste the client ID and secret, and press **Save and test**. It saves to `config.json`, keeps a masked secret as it is when you only change something else, and tries to authenticate straight away. No restart is needed. Use **Test connection** on the card to check again later.

NGSIEM searches use `edr.additional_params.ngsiem_repository` (default: `base_sensor`). Set it in `config.json` if your tenant uses a different repository.
