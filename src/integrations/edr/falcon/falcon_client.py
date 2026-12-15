"""
CrowdStrike Falcon implementation of the generic ``EDRClient`` interface.

This client does not change endpoints or alert state. NGSIEM searches create and poll a bounded
query job. API client scopes: Alerts: Read | Hosts: Read | NGSIEM: Read and Write.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ....api.edr import Detection, DetectionType, Endpoint, Platform, Process
from ....core.config import SamiConfig
from ....core.errors import IntegrationError
from ....core.logging import get_logger
from .falcon_http import FalconHttpClient
from .ngsiem_query import MAX_NGSIEM_WINDOW_HOURS, validate_ngsiem_query

logger = get_logger("sami.integrations.falcon.client")

DEFAULT_BASE_URL = "https://api.crowdstrike.com"
DEFAULT_NGSIEM_REPOSITORY = "base_sensor"

# Which alerts SamiGPT looks at. The Alerts API returns every Falcon product: endpoint (epp),
# third-party network detections, automated leads, ... Only endpoint alerts have a host and a
# process, which is what the triage runbook is written for. Override with
# edr.additional_params.alert_filter (an FQL expression; "" means no filter).
DEFAULT_ALERT_FILTER = "product:'epp'"
_SAFE_FQL_VALUE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")

_DEVICE_BATCH = 100  # host IDs per request
_NGSIEM_RESULT_LIMIT = 100
_NGSIEM_QUERY_TIMEOUT_SECONDS = 45
_NGSIEM_POLL_INTERVAL_SECONDS = 1
_SAFE_NGSIEM_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SAFE_NGSIEM_SEARCH_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _relative_duration(when: datetime, now: datetime) -> str:
    """Encode an absolute UTC timestamp as the duration-from-now format required by queryjobs."""
    seconds_ago = max(0, int((now - when).total_seconds()))
    return f"{seconds_ago}s"


def _parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _platform(name: Optional[str]) -> Platform:
    n = (name or "").lower()
    if "windows" in n:
        return Platform.WINDOWS
    if "linux" in n:
        return Platform.LINUX
    if "mac" in n:
        return Platform.MACOS
    return Platform.OTHER


class FalconEDRClient:
    """Falcon EDR client; it never changes endpoint or alert state."""

    def __init__(
        self,
        http_client: FalconHttpClient,
        alert_filter: str = DEFAULT_ALERT_FILTER,
        ngsiem_repository: str = DEFAULT_NGSIEM_REPOSITORY,
    ) -> None:
        self._http = http_client
        self.alert_filter = alert_filter
        self.ngsiem_repository = ngsiem_repository

    @classmethod
    def from_config(cls, config: SamiConfig) -> "FalconEDRClient":
        """
        Build from ``config.edr``:
          edr_type = "falcon" (alias: "crowdstrike")
          base_url = Falcon cloud API URL (default US-1)
          api_key  = Falcon API client ID
          additional_params = {"client_secret": "...", "ngsiem_repository": "base_sensor"}
        """
        if not config.edr:
            raise IntegrationError("EDR configuration is not set in SamiConfig")
        if config.edr.edr_type not in ("falcon", "crowdstrike"):
            raise IntegrationError(
                f"EDR type '{config.edr.edr_type}' is not supported. Use 'falcon'."
            )
        secret = (config.edr.additional_params or {}).get("client_secret")
        if not secret:
            raise IntegrationError("Falcon needs edr.additional_params.client_secret")
        return cls(
            FalconHttpClient(
                base_url=config.edr.base_url or DEFAULT_BASE_URL,
                client_id=config.edr.api_key,
                client_secret=secret,
                timeout_seconds=config.edr.timeout_seconds,
                verify_ssl=config.edr.verify_ssl,
            ),
            alert_filter=str(
                (config.edr.additional_params or {}).get("alert_filter", DEFAULT_ALERT_FILTER) or ""
            ).strip(),
            ngsiem_repository=str(
                (config.edr.additional_params or {}).get(
                    "ngsiem_repository", DEFAULT_NGSIEM_REPOSITORY
                )
                or DEFAULT_NGSIEM_REPOSITORY
            ).strip(),
        )

    # -- hosts --------------------------------------------------------------
    @staticmethod
    def _to_endpoint(d: Dict[str, Any]) -> Endpoint:
        return Endpoint(
            id=d.get("device_id", ""),
            hostname=d.get("hostname") or d.get("device_id", ""),
            platform=_platform(d.get("platform_name")),
            last_seen=_parse_ts(d.get("last_seen")),
            primary_user=d.get("last_login_user"),
            is_isolated=(d.get("status") or "").lower() in ("contained", "containment_pending"),
        )

    def _get_devices(self, ids: List[str]) -> List[Dict[str, Any]]:
        if not ids:
            return []
        # GET with ids in the query string (the form already seen working against a live tenant).
        # Batched so a long host list never makes the URL too long.
        resources: List[Dict[str, Any]] = []
        for start in range(0, len(ids), _DEVICE_BATCH):
            body = self._http.get(
                "/devices/entities/devices/v2", params={"ids": ids[start:start + _DEVICE_BATCH]}
            )
            resources.extend(body.get("resources", []))
        return resources

    def get_endpoint_summary(self, endpoint_id: str) -> Endpoint:
        devices = self._get_devices([endpoint_id])
        if not devices:
            raise IntegrationError(f"Falcon host not found: {endpoint_id}")
        return self._to_endpoint(devices[0])

    def list_endpoints(self, limit: int = 50) -> List[Endpoint]:
        body = self._http.get(
            "/devices/queries/devices/v1",
            params={"limit": min(limit, 500), "sort": "last_seen.desc"},
        )
        return [self._to_endpoint(d) for d in self._get_devices(body.get("resources", []))]

    # -- detections ---------------------------------------------------------
    @staticmethod
    def _to_detection(a: Dict[str, Any]) -> Detection:
        tactic = (a.get("tactic") or "").lower()
        if "malware" in tactic or tactic == "machine learning":
            dtype = DetectionType.MALWARE
        elif "policy" in tactic:
            dtype = DetectionType.POLICY_VIOLATION
        else:
            dtype = DetectionType.SUSPICIOUS_ACTIVITY

        process = None
        pid = a.get("local_process_id") or a.get("process_id")
        if a.get("filename") or a.get("cmdline"):
            try:
                pid_int = int(pid) if pid is not None else 0
            except (TypeError, ValueError):
                pid_int = 0
            process = Process(
                pid=pid_int,
                name=a.get("filename") or "",
                path=a.get("filepath"),
                user=a.get("user_name"),
                command_line=a.get("cmdline"),
            )

        desc_parts = [a.get("name"), a.get("description")]
        if a.get("tactic") or a.get("technique"):
            desc_parts.append(f"[{a.get('tactic', '')} / {a.get('technique', '')}]")
        return Detection(
            id=a.get("composite_id", ""),
            endpoint_id=(a.get("device") or {}).get("device_id", ""),
            created_at=_parse_ts(a.get("created_timestamp")) or _now(),
            detection_type=dtype,
            severity=a.get("severity_name") or (str(a["severity"]) if "severity" in a else None),
            description=" - ".join(p for p in desc_parts if p) or None,
            file_hash=a.get("sha256") or a.get("md5"),
            process=process,
            raw=a,
        )

    def get_detection_details(self, detection_id: str) -> Detection:
        body = self._http.post("/alerts/entities/alerts/v2", json={"composite_ids": [detection_id]})
        resources = body.get("resources", [])
        if not resources:
            raise IntegrationError(f"Falcon alert not found: {detection_id}")
        return self._to_detection(resources[0])

    def get_detections_by_ids(self, detection_ids: List[str]) -> List[Detection]:
        """The current state of these alerts. IDs Falcon no longer knows are simply absent."""
        found: List[Detection] = []
        for start in range(0, len(detection_ids), 1000):  # the most one call takes
            chunk = detection_ids[start:start + 1000]
            body = self._http.post("/alerts/entities/alerts/v2", json={"composite_ids": chunk})
            found.extend(self._to_detection(a) for a in body.get("resources", []))
        return found

    def _alert_query_filter(self, endpoint_id: Optional[str], only_open: bool) -> str:
        """The FQL filter for an alert query. Parts are joined with '+' (AND)."""
        parts: List[str] = []
        if self.alert_filter:
            parts.append(self.alert_filter)
        if only_open:
            parts.append("status:'new'")
        if endpoint_id:
            if not _SAFE_FQL_VALUE.match(endpoint_id):
                raise IntegrationError(f"Not a valid Falcon device id: {endpoint_id!r}")
            parts.append(f"device.device_id:'{endpoint_id}'")
        return "+".join(parts)

    def list_detections(
        self, endpoint_id: Optional[str] = None, limit: int = 50, only_open: bool = False
    ) -> List[Detection]:
        params: Dict[str, Any] = {"limit": min(limit, 1000), "sort": "created_timestamp|desc"}
        fql = self._alert_query_filter(endpoint_id, only_open)
        if fql:
            params["filter"] = fql
        ids = self._http.get("/alerts/queries/alerts/v2", params=params).get("resources", [])
        if not ids:
            return []
        body = self._http.post("/alerts/entities/alerts/v2", json={"composite_ids": ids})
        # The entities call does not return alerts in the order of the IDs we sent (seen against a
        # live tenant). Put them back in the query's order so "newest first" really is newest first.
        by_id = {a.get("composite_id"): a for a in body.get("resources", [])}
        detections = [self._to_detection(by_id[i]) for i in ids if i in by_id]
        # Falcon's own sort did not give a strict newest-first order on a live tenant (open endpoint
        # alerts came back out of order). Sort by the time we show, so the promise holds. The sort is
        # stable, so alerts with the same time keep Falcon's order.
        detections.sort(key=lambda d: d.created_at, reverse=True)
        return detections

    # -- NGSIEM -------------------------------------------------------------
    def search_ngsiem(self, query_string: str, start: str, end: str) -> Dict[str, Any]:
        """Run a bounded CQL query job and return at most 100 telemetry events."""
        repository = self.ngsiem_repository
        if not _SAFE_NGSIEM_REPOSITORY.fullmatch(repository):
            raise IntegrationError("Falcon NGSIEM repository must contain only letters, digits, '.', '_' or '-'")
        try:
            query_string = validate_ngsiem_query(query_string)
        except ValueError as exc:
            raise IntegrationError(str(exc)) from exc

        try:
            start_at = datetime.fromisoformat(start.replace("Z", "+00:00"))
            end_at = datetime.fromisoformat(end.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise IntegrationError("Falcon NGSIEM search needs valid ISO-8601 start and end times") from exc
        if start_at.tzinfo is None:
            start_at = start_at.replace(tzinfo=timezone.utc)
        if end_at.tzinfo is None:
            end_at = end_at.replace(tzinfo=timezone.utc)
        if end_at <= start_at or end_at - start_at > timedelta(hours=MAX_NGSIEM_WINDOW_HOURS):
            raise IntegrationError(
                "Falcon NGSIEM search range must be positive and no longer than 7 days"
            )
        now = _now()
        if start_at >= now:
            raise IntegrationError("Falcon NGSIEM search start time must be earlier than the current time")
        end_at = min(end_at, now)
        if end_at <= start_at:
            raise IntegrationError("Falcon NGSIEM search range must include a time before now")

        path = f"/humio/api/v1/repositories/{repository}/queryjobs"
        started = self._http.post(
            path,
            json={
                "queryString": query_string,
                "start": _relative_duration(start_at, now),
                "end": _relative_duration(end_at, now),
                "timeZone": "UTC",
                "isLive": False,
                "allowEventSkipping": True,
            },
        )
        search_id = started.get("id")
        if not isinstance(search_id, str) or not _SAFE_NGSIEM_SEARCH_ID.fullmatch(search_id):
            raise IntegrationError("Falcon NGSIEM did not return a valid search job ID")

        job_path = f"{path}/{search_id}"
        deadline = time.monotonic() + _NGSIEM_QUERY_TIMEOUT_SECONDS
        cancelled = False
        try:
            while time.monotonic() < deadline:
                status = self._http.get(
                    job_path,
                    params={"paginationLimit": _NGSIEM_RESULT_LIMIT, "paginationOffset": 0},
                )
                if status.get("cancelled"):
                    cancelled = True
                    raise IntegrationError("Falcon NGSIEM search was cancelled")
                if status.get("done"):
                    events = status.get("events", [])
                    if not isinstance(events, list):
                        raise IntegrationError("Falcon NGSIEM returned an invalid events list")
                    metadata = status.get("metaData")
                    if not isinstance(metadata, dict):
                        metadata = {}
                    return {
                        "success": True,
                        "repository": repository,
                        "search_id": search_id,
                        "event_count": metadata.get("eventCount", len(events)),
                        "events": events[:_NGSIEM_RESULT_LIMIT],
                        "costs": metadata.get("costs") or {},
                        "warnings": (
                            status.get("warnings")
                            or metadata.get("warnings")
                            or ([metadata["warning"]] if metadata.get("warning") else [])
                        ),
                    }
                time.sleep(_NGSIEM_POLL_INTERVAL_SECONDS)
        except IntegrationError:
            if not cancelled:
                self._stop_ngsiem_search(job_path, search_id)
            raise

        self._stop_ngsiem_search(job_path, search_id)
        raise IntegrationError(
            f"Falcon NGSIEM search {search_id} did not finish within "
            f"{_NGSIEM_QUERY_TIMEOUT_SECONDS} seconds"
        )

    def _stop_ngsiem_search(self, job_path: str, search_id: str) -> None:
        try:
            self._http.delete(job_path)
        except IntegrationError as exc:
            logger.warning("Could not stop Falcon NGSIEM search %s: %s", search_id, exc)
