"""Fleet blast-radius context from the local detections database.

Answers "is this isolated to one host or widespread across the fleet?" in a few milliseconds using local
stored detections without making extra Falcon API calls and without ever reading analyst resolutions
(preserving blind triage).
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from ..core.logging import get_logger
from ..db.engine import session_scope
from ..db.models import Detection
from ..integrations.intel.base import clean_text

logger = get_logger("sami.triage.fleet")

DEFAULT_LOOKBACK_DAYS = 7
MAX_FLEET_BLOCK_CHARS = 2500
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _parse_naive_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.now(timezone.utc)
    else:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _rule_name(detection: Dict[str, Any], alert: Dict[str, Any]) -> str:
    name = str(alert.get("name") or "").strip()
    if name:
        return clean_text(name, 100)
    desc = str(detection.get("description") or "").strip()
    if " - " in desc:
        return clean_text(desc.split(" - ", 1)[0], 100)
    return clean_text(desc, 100)


def _target_hash(detection: Dict[str, Any], alert: Dict[str, Any]) -> str:
    candidates = [
        *(
            str(qf.get("sha256") or "")
            for qf in (alert.get("quarantined_files") or [])
            if isinstance(qf, dict)
        ),
        str(alert.get("sha256") or ""),
        str(detection.get("file_hash") or ""),
    ]
    for candidate in candidates:
        low = candidate.strip().lower()
        if _SHA256_RE.match(low):
            return low
    return ""


def _host_label(endpoint_id: str, payload: Any) -> str:
    if isinstance(payload, dict):
        hostname = str(payload.get("hostname") or "").strip()
        if hostname:
            return clean_text(hostname, 64)
    return clean_text(endpoint_id, 40)


def _scope_label(unique_hosts: int) -> str:
    if unique_hosts <= 1:
        return "isolated_to_this_host"
    if unique_hosts <= 3:
        return "limited_few_hosts"
    return "widespread_across_fleet"


def fleet_blast_radius(
    engine: Optional[Engine],
    detection: Dict[str, Any],
    alert: Optional[Dict[str, Any]] = None,
    *,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
) -> Optional[Dict[str, Any]]:
    """Compute cross-host prevalence for the alert's hash, rule, and 2-hour host burst. Never raises."""
    if engine is None:
        return None
    alert_dict = alert if isinstance(alert, dict) else {}
    endpoint_id = str(detection.get("endpoint_id") or "").strip()
    if not endpoint_id:
        return None

    anchor = _parse_naive_utc(detection.get("created_at"))
    since = anchor - timedelta(days=max(1, int(lookback_days)))
    until = anchor + timedelta(days=1)
    burst_start = anchor - timedelta(hours=2)
    burst_end = anchor + timedelta(hours=2)

    sha256 = _target_hash(detection, alert_dict)
    rule = _rule_name(detection, alert_dict)

    try:
        with session_scope(engine) as session:
            # 1. Same file hash across fleet
            hash_info: Optional[Dict[str, Any]] = None
            if sha256:
                rows = session.execute(
                    sa.select(Detection.endpoint_id, Detection.payload)
                    .where(
                        sa.func.lower(Detection.file_hash) == sha256,
                        Detection.created_at >= since,
                        Detection.created_at <= until,
                        Detection.state != "duplicate",
                    )
                    .limit(500)
                ).all()
                hosts: Dict[str, str] = {endpoint_id: _host_label(endpoint_id, detection.get("payload"))}
                for ep, payload in rows:
                    if ep:
                        hosts.setdefault(str(ep), _host_label(str(ep), payload))
                other_hosts = [label for ep, label in hosts.items() if ep != endpoint_id][:5]
                hash_info = {
                    "sha256": sha256,
                    "unique_hosts": len(hosts),
                    "total_alerts": max(1, len(rows)),
                    "scope": _scope_label(len(hosts)),
                }
                if other_hosts:
                    hash_info["other_hosts"] = other_hosts

            # 2. Same detection rule across fleet
            rule_info: Optional[Dict[str, Any]] = None
            if rule and len(rule) >= 4:
                rows = session.execute(
                    sa.select(Detection.endpoint_id, Detection.payload)
                    .where(
                        Detection.description.like(f"{rule}%"),
                        Detection.created_at >= since,
                        Detection.created_at <= until,
                        Detection.state != "duplicate",
                    )
                    .limit(500)
                ).all()
                hosts_r: Dict[str, str] = {endpoint_id: _host_label(endpoint_id, detection.get("payload"))}
                for ep, payload in rows:
                    if ep:
                        hosts_r.setdefault(str(ep), _host_label(str(ep), payload))
                other_r = [label for ep, label in hosts_r.items() if ep != endpoint_id][:5]
                rule_info = {
                    "rule": rule,
                    "unique_hosts": len(hosts_r),
                    "total_alerts": max(1, len(rows)),
                    "scope": _scope_label(len(hosts_r)),
                }
                if other_r:
                    rule_info["other_hosts"] = other_r

            # 3. Same host burst within +/- 2 hours
            burst_count = session.scalar(
                sa.select(sa.func.count())
                .select_from(Detection)
                .where(
                    Detection.endpoint_id == endpoint_id,
                    Detection.created_at >= burst_start,
                    Detection.created_at <= burst_end,
                    Detection.state != "duplicate",
                )
            )
    except Exception as exc:  # noqa: BLE001 - optional enrichment must never fail triage
        logger.debug("Fleet blast-radius lookup skipped: %s", type(exc).__name__)
        return None

    result: Dict[str, Any] = {
        "window_days": max(1, int(lookback_days)),
        "same_host_2h_alerts": max(1, int(burst_count or 0)),
    }
    if hash_info is not None:
        result["same_hash"] = hash_info
    if rule_info is not None:
        result["same_rule"] = rule_info
    return result


def render_fleet_block(context: Optional[Dict[str, Any]], *, max_chars: int = MAX_FLEET_BLOCK_CHARS) -> str:
    """Render sanitized fleet blast-radius context inside ``<fleet_context>``."""
    if not context:
        return ""
    body = json.dumps(context, ensure_ascii=False)
    if len(body) > max_chars - 32:
        body = body[: max_chars - 44] + "... (cut)"
    return f"<fleet_context>\n{body}\n</fleet_context>"
