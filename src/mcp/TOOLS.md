# MCP Tools Reference

Every tool takes a JSON object and returns JSON. Errors come back as a JSON-RPC error with the Falcon message.

## Naming conventions

- `endpoint_id` is the Falcon device ID (`aid`).
- `detection_id` is the Falcon alert composite ID (`composite_id`).
- Times are ISO 8601.

## Scope

Alert and host tools only read. `search_ngsiem` starts and polls a bounded search job; it does not change endpoint, alert, or telemetry data. There is no tool that isolates a host, kills a process, runs a command on an endpoint or changes an alert. A call to any other tool name returns "tool not found" (JSON-RPC error `-32601`).

---

## Tools

### `list_detections`

Recent detections, newest first.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `endpoint_id` | string | no | Only detections for this host |
| `limit` | integer | no | Default 50 |
| `only_open` | boolean | no | Only alerts still `new`, not closed by an analyst |

Only endpoint alerts (`product:'epp'`) are listed by default, see `edr.additional_params.alert_filter`.

```json
{
  "success": true,
  "count": 1,
  "detections": [{
    "id": "cid:ind:aid:1001",
    "endpoint_id": "dev-001",
    "created_at": "2026-11-19T02:14:09+00:00",
    "detection_type": "suspicious_activity",
    "severity": "High",
    "description": "Suspicious PowerShell - Encoded command - [Execution / PowerShell]",
    "file_hash": "abc123",
    "process": { "pid": 4242, "name": "powershell.exe", "command_line": "powershell.exe -enc AAAA", "user": "jdoe" }
  }]
}
```

### `get_detection_details`

| Parameter | Type | Required |
|---|---|---|
| `detection_id` | string | yes |

Returns `{ "success": true, "detection": { … } }` with the same fields as above plus `hostname`, `process.path`, and `falcon_alert`: the full alert exactly as Falcon returned it (parent and grandparent process, file paths, IPs, tactic and technique IDs, and whatever else the Alerts API includes). Long strings are trimmed to 600 characters and lists to 25 items. If the alert is still too large (over about 16,000 characters), only its top-level values are kept and `falcon_alert_truncated` is true.

### `list_endpoints`

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `limit` | integer | no | Default 50 |

Returns `{ "success": true, "count": n, "endpoints": [{ "id", "hostname", "platform", "last_seen", "primary_user", "is_isolated" }] }`.

### `get_endpoint_summary`

| Parameter | Type | Required |
|---|---|---|
| `endpoint_id` | string | yes |

Returns `{ "success": true, "endpoint": { … } }`. `is_isolated` is true when Falcon reports the host as `contained` or `containment_pending`.

### `search_ngsiem`

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `query_string` | string | yes | Must start with `aid="<device_id>"`; optional filters are limited to five `AND`-connected field equality conditions. `OR`, wildcards, extra pipes, and other syntax are rejected; the backend appends `\| head(100)`. |
| `start` | string | yes | ISO-8601 search start |
| `end` | string | yes | ISO-8601 search end; the interval must be no more than 24 hours. Falcon receives relative duration values derived from these timestamps. |

Starts a query job in `edr.additional_params.ngsiem_repository` (default `base_sensor`), polls until completion, and returns at most 100 events plus event-count, cost, and warning metadata. A job that times out is stopped. Requires NGSIEM: Write to start/stop jobs and NGSIEM: Read to retrieve results.
