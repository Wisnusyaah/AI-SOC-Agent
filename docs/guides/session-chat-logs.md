# Session chat logs

The chat for a session is **not** in `logs/debug.log`. Each Sessions conversation is one JSON file named after the session id.

## Where the files are

Default storage is `data/ai_controller/sessions/` under the process working directory.

| How you run SamiGPT | Chat files |
| --- | --- |
| Docker Compose | Inside the container: `/app/data/ai_controller/sessions/<session-id>.json`. This directory is not in a Compose volume, so `down` drops it. Config and certificates are the volumes that stay. |
| `python app.py` from the repo | `<repo>/data/ai_controller/sessions/<session-id>.json` |

`config.json` can change that path with `ai_controller.storage_dir`. The process also honors `SAMI_STORAGE_DIR`.

These files are **kept** across:

- Closing the browser
- **Stop** on a running prompt
- Restarting the app

The UI no longer deletes a session JSON. There is no X on the session tab and no Delete session button. To drop a chat you would have to remove the file on disk yourself.

Token spend for a chat stays in `data/ai_controller/usage.jsonl` (Cost) even if you later remove the session JSON by hand.

## How to find a specific session

1. In the UI, open **Sessions**. The tab label is the session name (often the id).
2. That id is the filename:

```bash
# Live service
ls data/ai_controller/sessions/
jq '{id, name, session_type, status, n: (.entries|length)}' \
  data/ai_controller/sessions/<session-id>.json
```

3. Signed-in API (same JSON the UI uses):

```text
GET https://<host>:8081/api/sessions/<session-id>
```

## What is inside the file

Top level: `id`, `name`, `session_type` (`manual`), `status`, timestamps, `entries`.

Each `entries[]` item is one prompt in that chat:

| Field | Meaning |
| --- | --- |
| `command` | What you typed |
| `timestamp` | When that turn started |
| `status` | `pending`, `running`, `completed`, `failed`, `stopped` |
| `result.output.text` | The assistant reply shown in the terminal |
| `result.output.trace` | Thinking / tool steps when thinking mode was on |
| `result.output.usage` / `usage_footer` | Token counts for that prompt, when recorded |
| `result.error` | Failure text, if any |

A compact read of one chat:

```bash
jq '{name, session_type, entries: [.entries[] | {timestamp, command, reply: .result.output.text, error: .result.error}]}' \
  data/ai_controller/sessions/<session-id>.json
```

These files can contain investigation text, tool output, and host names. Treat them like case data.

## What is *not* the chat log

| Location | What it actually is |
| --- | --- |
| `logs/debug.log`, `logs/error.log`, `logs/warning.log` | Application logs (requests, LLM rounds, errors). |
| `logs/mcp/` | MCP tool traffic |
| `data/ai_controller/usage.jsonl` | Token/cost ledger per model round, not the transcript |

To follow a session in those process logs, grep the session id:

```bash
grep '<session-id>' logs/debug.log
```
