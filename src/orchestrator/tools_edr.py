"""
LLM-callable tools for EDR operations.

These functions wrap the generic EDRClient interface and provide
LLM-friendly error handling and return values.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import json

from ..api.edr import EDRClient
from ..core.errors import IntegrationError

# The full Falcon alert is passed to the model so it sees everything Falcon reports (parent
# process, paths, IPs, ...), not just the handful of fields we map. Long values are trimmed.
_RAW_STRING_LIMIT = 600
_RAW_LIST_LIMIT = 25
_RAW_TOTAL_LIMIT = 16000


def _trim(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= _RAW_STRING_LIMIT else value[:_RAW_STRING_LIMIT] + "..."
    if isinstance(value, dict):
        return {key: _trim(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trim(item) for item in value[:_RAW_LIST_LIMIT]]
    return value


def _raw_for_model(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The Falcon alert, trimmed to a size a model can read. Empty when there is none."""
    if not raw:
        return {}
    trimmed = _trim(raw)
    if len(json.dumps(trimmed, default=str)) <= _RAW_TOTAL_LIMIT:
        return {"falcon_alert": trimmed}
    # Too big: keep the top-level values that are not nested.
    flat = {k: v for k, v in trimmed.items() if not isinstance(v, (dict, list))}
    return {"falcon_alert": flat, "falcon_alert_truncated": True}


def _hostname(detection: Any) -> Optional[str]:
    device = (getattr(detection, "raw", None) or {}).get("device") or {}
    return device.get("hostname") if isinstance(device, dict) else None


def _ancestor(detection: Any, key: str) -> Optional[Dict[str, str]]:
    """The name of the parent or grandparent process (``key`` is the Falcon block), if the alert names one."""
    block = (getattr(detection, "raw", None) or {}).get(key)
    name = block.get("filename") if isinstance(block, dict) else None
    return {"name": str(name)} if name else None


def _falcon_status(detection: Any) -> Optional[str]:
    """Falcon's own status for the alert (new, in_progress, reopened, closed)."""
    status = (getattr(detection, "raw", None) or {}).get("status")
    return str(status) if status else None


def _falcon_resolution(detection: Any) -> Optional[str]:
    """What the analyst concluded when closing the alert (for example false_positive), if Falcon says."""
    resolution = (getattr(detection, "raw", None) or {}).get("resolution")
    return str(resolution) if resolution else None


def get_endpoint_summary(
    endpoint_id: str,
    client: EDRClient = None,  # type: ignore
) -> Dict[str, Any]:
    """
    Get a summary of an endpoint.

    Tool schema:
    - name: get_endpoint_summary
    - description: Retrieve summary information about an endpoint including
      hostname, platform, last seen time, primary user, and isolation status.
    - parameters:
      - endpoint_id (str, required): The endpoint ID.

    Args:
        endpoint_id: The endpoint ID.
        client: The EDR client.

    Returns:
        Dictionary containing endpoint summary.

    Raises:
        IntegrationError: If retrieving endpoint fails.
    """
    if client is None:
        raise IntegrationError("EDR client not provided")

    try:
        endpoint = client.get_endpoint_summary(endpoint_id)

        return {
            "success": True,
            "endpoint": {
                "id": endpoint.id,
                "hostname": endpoint.hostname,
                "platform": endpoint.platform.value,
                "last_seen": endpoint.last_seen.isoformat()
                if endpoint.last_seen
                else None,
                "primary_user": endpoint.primary_user,
                "is_isolated": endpoint.is_isolated,
            },
        }
    except Exception as e:
        raise IntegrationError(f"Failed to get endpoint summary for {endpoint_id}: {str(e)}") from e


def get_detection_details(
    detection_id: str,
    client: EDRClient = None,  # type: ignore
) -> Dict[str, Any]:
    """
    Get details of a detection.

    Tool schema:
    - name: get_detection_details
    - description: Retrieve detailed information about a specific detection
      including type, severity, description, associated file hash, and process.
    - parameters:
      - detection_id (str, required): The detection ID.

    Args:
        detection_id: The detection ID.
        client: The EDR client.

    Returns:
        Dictionary containing detection details.

    Raises:
        IntegrationError: If retrieving detection fails.
    """
    if client is None:
        raise IntegrationError("EDR client not provided")

    try:
        detection = client.get_detection_details(detection_id)

        return {
            "success": True,
            "detection": {
                "id": detection.id,
                "endpoint_id": detection.endpoint_id,
                "hostname": _hostname(detection),
                "created_at": detection.created_at.isoformat(),
                "detection_type": detection.detection_type.value,
                "severity": detection.severity,
                "description": detection.description,
                "file_hash": detection.file_hash,
                "process": {
                    "pid": detection.process.pid,
                    "name": detection.process.name,
                    "path": detection.process.path,
                    "user": detection.process.user,
                    "command_line": detection.process.command_line,
                }
                if detection.process
                else None,
                **_raw_for_model(detection.raw),
            },
        }
    except Exception as e:
        raise IntegrationError(f"Failed to get detection details for {detection_id}: {str(e)}") from e


def list_endpoints(
    limit: int = 50,
    client: EDRClient = None,  # type: ignore
) -> Dict[str, Any]:
    """
    List endpoints (hosts) known to the EDR, most recently seen first.

    Tool schema:
    - name: list_endpoints
    - parameters:
      - limit (int, optional): Max endpoints to return (default 50).
    """
    if client is None:
        raise IntegrationError("EDR client not provided")
    try:
        endpoints = client.list_endpoints(limit=limit)
        return {
            "success": True,
            "count": len(endpoints),
            "endpoints": [
                {
                    "id": e.id,
                    "hostname": e.hostname,
                    "platform": e.platform.value,
                    "last_seen": e.last_seen.isoformat() if e.last_seen else None,
                    "primary_user": e.primary_user,
                    "is_isolated": e.is_isolated,
                }
                for e in endpoints
            ],
        }
    except Exception as e:
        raise IntegrationError(f"Failed to list endpoints: {str(e)}") from e


def list_detections(
    endpoint_id: Optional[str] = None,
    limit: int = 50,
    client: EDRClient = None,  # type: ignore
    only_open: bool = False,
) -> Dict[str, Any]:
    """
    List recent EDR detections (alerts), newest first.

    Tool schema:
    - name: list_detections
    - parameters:
      - endpoint_id (str, optional): Only detections for this endpoint.
      - limit (int, optional): Max detections to return (default 50).
      - only_open (bool, optional): Only alerts that are still new (not closed by an analyst).
    """
    if client is None:
        raise IntegrationError("EDR client not provided")
    try:
        detections = client.list_detections(endpoint_id=endpoint_id, limit=limit, only_open=only_open)
        return {
            "success": True,
            "count": len(detections),
            "detections": [
                {
                    "id": d.id,
                    "endpoint_id": d.endpoint_id,
                    "hostname": _hostname(d),
                    "status": _falcon_status(d),
                    "resolution": _falcon_resolution(d),
                    # Alerts of one process tree on one host share it: Falcon's own grouping.
                    "aggregate_id": (d.raw or {}).get("aggregate_id"),
                    # Whether Falcon only detected it or stopped it, in Falcon's own words.
                    "disposition": (d.raw or {}).get("pattern_disposition_description"),
                    "created_at": d.created_at.isoformat(),
                    "detection_type": d.detection_type.value,
                    "severity": d.severity,
                    "description": d.description,
                    "file_hash": d.file_hash,
                    "parent": _ancestor(d, "parent_details"),
                    "grandparent": _ancestor(d, "grandparent_details"),
                    "process": {
                        "pid": d.process.pid,
                        "name": d.process.name,
                        "command_line": d.process.command_line,
                        "user": d.process.user,
                    }
                    if d.process
                    else None,
                }
                for d in detections
            ],
        }
    except Exception as e:
        raise IntegrationError(f"Failed to list detections: {str(e)}") from e
