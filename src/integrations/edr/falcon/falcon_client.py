"""
CrowdStrike Falcon implementation of the generic ``EDRClient`` interface.

Read-only by construction: this client has no call that changes anything on Falcon or on an
endpoint. API client scopes needed: Alerts: Read | Hosts: Read.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ....api.edr import Detection, DetectionType, Endpoint, Platform, Process
from ....core.config import SamiConfig
from ....core.errors import IntegrationError
from ....core.logging import get_logger
from .falcon_http import FalconHttpClient

logger = get_logger("sami.integrations.falcon.client")

DEFAULT_BASE_URL = "https://api.crowdstrike.com"

# Which alerts SamiGPT looks at. The Alerts API returns every Falcon product: endpoint (epp),
# third-party network detections, automated leads, ... Only endpoint alerts have a host and a
# process, which is what the triage runbook is written for. Override with
# edr.additional_params.alert_filter (an FQL expression; "" means no filter).
DEFAULT_ALERT_FILTER = "product:'epp'"
_SAFE_FQL_VALUE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")

_DEVICE_BATCH = 100  # host IDs per request


def _now() -> datetime:
    return datetime.now(timezone.utc)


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
    """EDR client backed by CrowdStrike Falcon. Read-only: it only lists and fetches alerts and hosts."""

    def __init__(self, http_client: FalconHttpClient, alert_filter: str = DEFAULT_ALERT_FILTER) -> None:
        self._http = http_client
        self.alert_filter = alert_filter

    @classmethod
    def from_config(cls, config: SamiConfig) -> "FalconEDRClient":
        """
        Build from ``config.edr``:
          edr_type = "falcon" (alias: "crowdstrike")
          base_url = Falcon cloud API URL (default US-1)
          api_key  = Falcon API client ID
          additional_params = {"client_secret": "..."}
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
