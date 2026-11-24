"""Identity helpers for detections: the dedupe key and the severity rank."""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Optional

SEVERITY_RANKS = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "informational": 0,
    "info": 0,
}


def _norm(value: Any) -> str:
    """Lowercase and collapse whitespace so cosmetic differences do not split a group."""
    return " ".join(str(value or "").lower().split())


def dedupe_key(detection: Dict[str, Any]) -> str:
    """A stable key for "the same thing happening again" on the same host.

    Built from the host, what Falcon says it is, the file hash, and the process
    (name, command line, user). The PID is left out on purpose, it changes on
    every run. Two detections with the same key inside the dedupe window are
    treated as one incident.
    """
    process = detection.get("process") or {}
    parts = [
        _norm(detection.get("endpoint_id")),
        _norm(detection.get("description")),
        _norm(detection.get("file_hash")),
        _norm(process.get("name")),
        _norm(process.get("command_line")),
        _norm(process.get("user")),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def severity_rank(severity: Optional[Any]) -> int:
    """Map a Falcon severity (a name like "High", or a 0-100 number) to 0..4."""
    if severity is None:
        return 0
    text = str(severity).strip().lower()
    if text in SEVERITY_RANKS:
        return SEVERITY_RANKS[text]
    try:
        value = float(text)
    except ValueError:
        return 0
    if value >= 90:
        return 4
    if value >= 70:
        return 3
    if value >= 40:
        return 2
    if value >= 20:
        return 1
    return 0
