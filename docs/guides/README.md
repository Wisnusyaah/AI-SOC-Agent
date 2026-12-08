# Documentation

Operator notes for SamiGPT that do not belong in code comments.

| Doc | What it covers |
| --- | --- |
| [Setup](setup.md) | The setup wizard, Docker Compose, the database, how secrets are stored, the Falcon API client scopes |
| [Triage worker](triage.md) | How an alert becomes a finding, what the model can see and do, the Detection and Triage pages |
| [Detection store](detection-store.md) | How Falcon detections are polled, stored and deduped; which database; states; the read-only API |
| [Session chat logs](session-chat-logs.md) | Where the transcript of a Sessions chat is stored, how to open it, and how that differs from `logs/` and the Cost ledger |
