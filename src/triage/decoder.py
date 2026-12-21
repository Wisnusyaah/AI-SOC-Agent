"""Deterministic command-line decoder for triage evidence and IOC extraction.

Decodes common attacker obfuscation (PowerShell ``-EncodedCommand`` / ``-enc``, explicit Base64 decode
pipelines, ``FromBase64String``, and URL-encoded payloads) in pure Python before LLM reasoning or CTI
enrichment. Output is strictly bounded, sanitized against tag breakout, and treated as untrusted data.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import unquote

from ..integrations.intel.base import clean_text

MAX_ARTIFACTS = 6
MAX_DECODED_CHARS = 600
MAX_BLOCK_CHARS = 2500
_MAX_SCAN_COMMANDS = 20

_PS_ENC_RE = re.compile(
    r"(?i)(?:^|[\s;|&])-(?:e|ec|enc|en|enco|encod|encode|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{16,4096})['\"]?"
)
_B64_CALL_RE = re.compile(
    r"(?i)(?:FromBase64String\s*\(\s*['\"]([A-Za-z0-9+/=]{16,4096})['\"]\s*\)"
    r"|(?:echo|printf)\s+(?:-[ne]+\s+)?['\"]?([A-Za-z0-9+/=]{16,4096})['\"]?\s*\|\s*(?:openssl\s+base64|base64)\s+(?:-d|-D|--decode)"
    r"|base64\s+(?:-d|-D|--decode)\s*<<<\s*['\"]?([A-Za-z0-9+/=]{16,4096})['\"]?)"
)
_PCT_SEQ_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _is_readable(text: str) -> bool:
    """True when decoded bytes look like real text/commands rather than binary gibberish."""
    stripped = text.strip()
    if len(stripped) < 4:
        return False
    printable = sum(1 for ch in stripped if ch.isprintable() or ch in "\r\n\t")
    if printable / len(stripped) < 0.85:
        return False
    alnum = sum(1 for ch in stripped if ch.isalnum())
    return alnum >= 3


def _decode_b64_blob(blob: str, *, prefer_utf16le: bool = False) -> Optional[str]:
    clean = re.sub(r"\s+", "", blob)
    pad = (-len(clean)) % 4
    if pad:
        clean += "=" * pad
    try:
        raw = base64.b64decode(clean, validate=True)
    except Exception:  # noqa: BLE001
        return None
    if not raw or len(raw) > 8192:
        return None

    encodings = ("utf-16-le", "utf-8") if prefer_utf16le else ("utf-8", "utf-16-le")
    for enc in encodings:
        if enc == "utf-16-le" and (len(raw) % 2 != 0 or b"\x00" not in raw):
            continue
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if "\x00" in text:
            continue
        if _is_readable(text):
            return clean_text(text, MAX_DECODED_CHARS)
    return None


def _decode_url_payload(cmd: str) -> Optional[str]:
    if len(_PCT_SEQ_RE.findall(cmd)) < 3:
        return None
    try:
        decoded = unquote(cmd)
    except Exception:  # noqa: BLE001
        return None
    if decoded == cmd or not _is_readable(decoded):
        return None
    return clean_text(decoded, MAX_DECODED_CHARS)


def _command_sources(
    alert: Optional[Dict[str, Any]],
    detection: Optional[Dict[str, Any]] = None,
    ngsiem: Optional[Dict[str, Any]] = None,
) -> List[tuple[str, str]]:
    out: List[tuple[str, str]] = []
    seen_cmds: set[str] = set()

    def add(source: str, value: Any) -> None:
        if len(out) >= _MAX_SCAN_COMMANDS or not isinstance(value, str):
            return
        text = value.strip()
        if not text or text in seen_cmds:
            return
        seen_cmds.add(text)
        out.append((source, text))

    if isinstance(alert, dict):
        add("alert cmdline", alert.get("cmdline"))
        parent = alert.get("parent_details")
        if isinstance(parent, dict):
            add("parent cmdline", parent.get("cmdline"))
        grand = alert.get("grandparent_details")
        if isinstance(grand, dict):
            add("grandparent cmdline", grand.get("cmdline"))
    if isinstance(detection, dict):
        proc = detection.get("process")
        if isinstance(proc, dict):
            add("detection command_line", proc.get("command_line"))
    events = (ngsiem or {}).get("events") if isinstance(ngsiem, dict) else None
    if isinstance(events, list):
        for ev in events:
            if isinstance(ev, dict):
                add("NGSIEM CommandLine", ev.get("CommandLine"))
    return out


def decode_commands(
    alert: Optional[Dict[str, Any]],
    detection: Optional[Dict[str, Any]] = None,
    ngsiem: Optional[Dict[str, Any]] = None,
    *,
    limit: int = MAX_ARTIFACTS,
) -> List[Dict[str, str]]:
    """Extract sanitized decoded payloads from obfuscated commands across alert and NGSIEM telemetry."""
    artifacts: List[Dict[str, str]] = []
    seen_decoded: set[str] = set()

    def record(source: str, encoding: str, decoded: Optional[str]) -> None:
        if not decoded or len(artifacts) >= limit:
            return
        key = decoded.lower()
        if key in seen_decoded:
            return
        seen_decoded.add(key)
        artifacts.append({
            "source": clean_text(source, 40),
            "encoding": encoding,
            "decoded": decoded,
        })

    for source, cmd in _command_sources(alert, detection, ngsiem):
        if len(artifacts) >= limit:
            break
        for match in _PS_ENC_RE.finditer(cmd):
            record(source, "powershell_base64", _decode_b64_blob(match.group(1), prefer_utf16le=True))
        for match in _B64_CALL_RE.finditer(cmd):
            blob = next((g for g in match.groups() if g), "")
            if blob:
                record(source, "base64", _decode_b64_blob(blob, prefer_utf16le=False))
        url_dec = _decode_url_payload(cmd)
        if url_dec:
            record(source, "url_encoded", url_dec)

    return artifacts[:limit]


def render_decoded_block(artifacts: Sequence[Dict[str, str]], *, max_chars: int = MAX_BLOCK_CHARS) -> str:
    """Render sanitized decoded command artifacts inside ``<decoded_artifacts>``."""
    if not artifacts:
        return ""
    lines = ["<decoded_artifacts>"]
    for item in artifacts:
        src = clean_text(item.get("source") or "cmdline", 40)
        enc = clean_text(item.get("encoding") or "decoded", 24)
        text = clean_text(item.get("decoded") or "", MAX_DECODED_CHARS)
        if text:
            lines.append(f"- [{enc}] ({src}): {text}")
    if len(lines) == 1:
        return ""
    body = "\n".join(lines)
    closing = "\n</decoded_artifacts>"
    if len(body) + len(closing) > max_chars:
        body = body[: max(len("<decoded_artifacts>"), max_chars - len(closing) - 12)].rstrip() + "\n... (cut)"
    return body + closing


def decoded_seen_json(artifacts: Sequence[Dict[str, str]]) -> str:
    """JSON representation added to ``scoring`` ``seen`` so decoded strings are quote-verifiable."""
    if not artifacts:
        return ""
    return json.dumps(list(artifacts), ensure_ascii=False)
