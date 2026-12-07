# AI Controller

The web application of SamiGPT: sign-in, the Detection and Triage pages, chat sessions, the settings pages, and the HTTP API behind them. It also starts the MCP listener.

## Run it

```bash
pip install -r requirements.txt
python app.py
```

Open `https://localhost:8081`. The certificate is self-signed, so the browser warns once. Sign in with the username from `config.json` and the password whose Argon2id hash is stored in `web.password` (a plaintext password in that field is not accepted). With an empty `web.password` the app opens the setup wizard at `/setup` instead.

## What is in it

| Page | Code |
| --- | --- |
| Detection: every alert with its Falcon, pipeline and agent status; filter, search, triage again | `web/routes/detections.py`, `src/triage/detection_view.py`, `web/static/js/pages/detections.js` |
| Triage: poller and worker controls, pipeline, queue | `web/routes/triage.py`, `web/static/js/pages/triage.js`, `src/triage/` |
| Sessions: a chat with the AI and the Falcon read tools | `agent_executor.py`, `session_manager.py`, `web/server.py`, `web/static/js/shell/sessions.js`, `terminal.js` (same folder) |
| Agent: edit soul and skills, history | `web/routes/agent.py`, `src/triage/agent_files.py`, `web/static/js/pages/agent.js` |
| AI provider, MCP | `web/routes/llm.py`, `web/routes/mcp.py`, `openwebui_mcp.py`, `web/static/js/pages/settings.js` |
| Integrations (Falcon) | `web/routes/integrations.py`, `web/static/js/pages/integrations_settings.js` |
| Cost | `usage.py`, `web/routes/usage.py`, `web/static/js/pages/cost.js` |
| Audit, Reports | `web/audit_log.py`, `web/routes/audit.py`, `web/reports.py`, `web/routes/reports.py` |
| Sign-in and the console account | `web/auth.py`, `web/routes/auth.py`, `web/routes/operators.py` |
| Setup wizard | `web/setup_wizard.py`, `web/routes/setup.py`, `web/static/js/pages/setup.js` |

The styles are in `web/static/css/` (see its [README](web/static/css/README.md)).

## Configuration

`config.json` (see `config.json.example`). The part that belongs to this package:

```json
{
  "ai_controller": {
    "storage_dir": "data/ai_controller",
    "web_port": 8081,
    "web_host": "0.0.0.0"
  }
}
```

The AI provider is chosen under **Settings → AI provider**: Open WebUI, OpenAI, OpenRouter, or any OpenAI-compatible URL. The **MCP** page shows the health of the MCP listener and its settings.

## Storage

Under `storage_dir` (default `data/ai_controller`):

| Path | What |
| --- | --- |
| `sessions/` | One JSON file per chat session. See [documentation/session-chat-logs.md](../../documentation/session-chat-logs.md) |
| `usage.jsonl`, `pricing.json` | The cost ledger and the price table |
| `audit.jsonl` | Sign-ins and changes to the agent |

Detections, jobs and findings are in the database, not here.
