# Trustworthy triage: design

Date: 2026-11-24. Status: approved by the user in chat (decisions below).

## Problem

A real run (5 closed Falcon alerts, real LLM) showed two things:

1. **The model copies the analyst's decision.** All 5 findings cite the analyst's closing status, resolution or comment, which the model read from the alert data. The verdicts cannot tell us whether the AI judges well.
2. **The model sees too much.** The worker advertises all 15 MCP tools, including `save_case_runbook` (writes files) and `create_runbook_recommendation`. Alert text is attacker-influenced. The model also received analyst e-mail addresses (7 addresses in 3 of 5 findings). The provider is `custom` at `http://localhost:20128` (9Router), which forwards to an external model provider, so those addresses left the machine.

## Decisions (from the user)

- **Blind is always on.** The model never sees analyst status, resolution, comments, assignee, tags or resolution timing. An environment switch can turn it off; findings then record `blind = false`.
- **E-mail addresses are masked** before anything is sent to the model (prompt and every tool result), as `<email-N>`, consistently within one job. The real addresses stay in the local database only.
- **A "Triage again" button** creates a new job for a finished detection.
- **Cost per finding is postponed** (needs a price table the user does not have yet).
- **Incident grouping is dropped.**

## Design

### What the model may do and see
- `GuardedToolClient` wraps the MCP client for the worker. It lists and allows only `TRIAGE_TOOLS` = `get_detection_details`, `get_endpoint_summary`, `list_detections`, `list_endpoints`. A call to anything else returns an error to the model, is not executed, and is recorded in the finding.
- `Redactor` filters every tool result and the prompt. Analyst keys are removed only from alert-like objects (`falcon_alert`, items of `detections`, `detection`), never from `endpoint` or `device`: `device.status` (for example `contained`) is host state the model needs. E-mail addresses are replaced in all strings, including tool results that are not JSON.
- One `Redactor` per job, so `<email-1>` means the same address in the prompt and in every tool result of that job.

### Measuring quality
- A finding stores `blind` and a `redaction` report (`emails_masked`, `fields_hidden`, `blocked_tools`).
- The detection's own `status` and `resolution` are kept in its stored payload (refreshed when the same alert is polled again) and are never shown to the model.
- `agreement` maps the analyst outcome to a side and compares it with the verdict, for blind findings only:
  - analyst: `closed` + `false_positive` is benign; `closed` + `true_positive` is malicious; anything else is unknown.
  - verdict: `benign` and `false_positive` are benign; `true_positive` and `suspicious` are malicious; `inconclusive` is unknown.
- The Triage page shows "M of N blind findings agree with the analyst", marks the ones that differ, and shows whether a finding was blind, how many addresses were masked, and any blocked tool call.

### Triage again
`JobQueue.requeue(detection_id)` creates a new job for a detection that is `done` or `failed`. It refuses a detection that already has a queued or running job. Findings keep their history (a second finding for the same detection).

## Out of scope
Cost per finding, incident grouping, runbook tools for the model, webhook, NG-SIEM search, notifications, paging, retention, audit of start and stop, writing back to Falcon.

## Success
- A scripted model that calls `save_case_runbook` is refused and nothing is written.
- No e-mail address and no analyst field reaches a scripted model's tool results or prompt.
- Re-running the five closed alerts blind produces findings with `blind = true`, zero e-mail addresses in their stored text, and a measured agreement figure.
