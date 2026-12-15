"""Append-only log of sign-ins and agent changes, and the audit feed (those and the chats)."""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from uuid import uuid4

from ..session_manager import Session

_LOCK = threading.Lock()
_PATH: Optional[Path] = None
_KEEP = 1000
LIMIT = 200

_SIGNIN = {
    "signed_in": "Signed in",
    "failed": "Failed sign-in",
    "signed_out": "Signed out",
}
def configure_audit_log(path: Path) -> None:
    global _PATH
    _PATH = Path(path)


def audit_log_path() -> Path:
    if _PATH is None:
        return Path("data/ai_controller/audit.jsonl")
    return _PATH


def record_signin(outcome: str, username: str, ip: str) -> None:
    """Append one sign-in outcome. Never include a password or session token."""
    if outcome not in _SIGNIN:
        raise ValueError(f"Unknown sign-in outcome {outcome!r}")
    event = {
        "id": str(uuid4()),
        "at": datetime.now().isoformat(timespec="seconds"),
        "username": (username or "").strip()[:128],
        "ip": (ip or "").strip()[:64],
        "outcome": outcome,
    }
    _append(event)


_AGENT_ACTIONS = {"created": "Created", "saved": "Saved", "deleted": "Deleted", "restored": "Restored"}


def record_agent_change(
    username: str, ip: str, action: str, target: str, old_digest: Optional[str], new_digest: Optional[str]
) -> None:
    """Append one change to the agent's soul or a skill: it changes how alerts are judged."""
    if action not in _AGENT_ACTIONS:
        raise ValueError(f"Unknown agent change {action!r}")
    _append({
        "id": str(uuid4()),
        "at": datetime.now().isoformat(timespec="seconds"),
        "username": (username or "").strip()[:128],
        "ip": (ip or "").strip()[:64],
        "kind": "agent",
        "action": action,
        "target": target[:64],
        "old_digest": old_digest,
        "new_digest": new_digest,
    })


def record_report(username: str, ip: str, detection_id: str, alerts: int) -> None:
    """Append one alert report: alert data went to the AI provider on someone's request."""
    _append({
        "id": str(uuid4()),
        "at": datetime.now().isoformat(timespec="seconds"),
        "username": (username or "").strip()[:128],
        "ip": (ip or "").strip()[:64],
        "kind": "report",
        "target": detection_id[:255],
        "alerts": int(alerts),
    })


def read_reports() -> List[Dict[str, Any]]:
    return [item for item in _read() if item.get("kind") == "report"]


def _append(event: Dict[str, Any]) -> None:
    path = audit_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False) + "\n"
    with _LOCK:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)
        _trim(path)


def read_signins() -> List[Dict[str, Any]]:
    return [item for item in _read() if item.get("outcome") in _SIGNIN]


def read_agent_changes() -> List[Dict[str, Any]]:
    return [item for item in _read() if item.get("kind") == "agent" and item.get("action") in _AGENT_ACTIONS]


def _read() -> List[Dict[str, Any]]:
    path = audit_log_path()
    if not path.is_file():
        return []
    found: List[Dict[str, Any]] = []
    with _LOCK:
        text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            found.append(item)
    return found


def build_audit(
    signins: Iterable[Dict[str, Any]],
    sessions: Iterable[Session],
    changes: Iterable[Dict[str, Any]] = (),
    limit: int = LIMIT,
    reports: Iterable[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    events: List[Dict[str, Any]] = []
    for item in reports:
        events.append({
            "id": item.get("id") or str(uuid4()),
            "at": item.get("at") or "",
            "kind": "report",
            "who": item.get("username") or "—",
            "summary": f"Alert report for {item.get('target')} ({item.get('alerts')} alert)",
            "outcome": "created",
            "ip": item.get("ip") or "",
            "session_id": None,
            "session_name": "",
        })
    for item in changes:
        versions = " → ".join(digest or "—" for digest in (item.get("old_digest"), item.get("new_digest")))
        events.append({
            "id": item.get("id") or str(uuid4()),
            "at": item.get("at") or "",
            "kind": "agent",
            "who": item.get("username") or "—",
            "summary": f"{_AGENT_ACTIONS.get(item.get('action'), 'Changed')} agent {item.get('target')} ({versions})",
            "outcome": item.get("action") or "",
            "ip": item.get("ip") or "",
            "session_id": None,
            "session_name": "",
        })
    for item in signins:
        outcome = item.get("outcome") or ""
        ip = (item.get("ip") or "").strip()
        label = _SIGNIN.get(outcome, "Sign-in")
        summary = f"{label} from {ip}" if ip else label
        events.append({
            "id": item.get("id") or str(uuid4()),
            "at": item.get("at") or "",
            "kind": "signin",
            "who": item.get("username") or "—",
            "summary": summary,
            "outcome": outcome,
            "ip": ip,
            "session_id": None,
            "session_name": "",
        })
    for session in sessions:
        for entry in session.entries:
            command = " ".join((entry.command or "").split())
            status = entry.status.value
            summary = command or "(empty message)"
            if status != "completed":
                summary = f"{summary} · {status}"
            events.append({
                "id": entry.id,
                "at": entry.timestamp.isoformat(timespec="seconds"),
                "kind": "chat",
                "who": session.name,
                "summary": _clip(summary, 500),
                "outcome": status,
                "ip": "",
                "session_id": session.id,
                "session_name": session.name,
                    })
    events.sort(key=lambda item: _stamp(item.get("at")), reverse=True)
    truncated = len(events) > limit
    return {
        "success": True,
        "events": events[:limit],
        "truncated": truncated,
        "limit": limit,
    }


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _stamp(value: Optional[str]) -> datetime:
    if not value:
        return datetime.min
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.min
    if parsed.tzinfo is not None:
        return parsed.replace(tzinfo=None)
    return parsed


def _trim(path: Path) -> None:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [line for line in lines if line.strip()]
    if len(kept) <= _KEEP:
        return
    path.write_text("\n".join(kept[-_KEEP:]) + "\n", encoding="utf-8")
