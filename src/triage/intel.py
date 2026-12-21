"""
Intel for one alert: which file hashes and multi-IOC indicators to look up, what the model is told,
and what may count as evidence.

The lookup is plain code run by the runner before the model starts. The model has no tool for it, so a
hostile alert cannot make it send anything anywhere. What comes back is data from outside, like the alert
itself, and is shown inside ``<intel_data>`` (file hashes) and optional ``<cti_data>`` (Vareon multi-IOC
and D3FEND context). "Not found" and "clean" are facts about the sources, not about the file or host:
the fixed rules in ``prompt`` say so.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from ..core.logging import get_logger
from ..integrations.intel.base import clean_text
from ..integrations.intel.service import HashIntel
from .skills import Check, Skill

logger = get_logger("sami.triage.intel")

MAX_HASHES = 5
MAX_CTI_IOCS = 10
MAX_CTI_BLOCK_CHARS = 6000
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_MD5 = re.compile(r"^[0-9a-f]{32}$")
_SHA256_FIND = re.compile(r"\b[0-9a-fA-F]{64}\b")
_URL_FIND = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
_IP4_FIND = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_FIND = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,18}\b")
_TECHNIQUE_FIND = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

_SKIP_DOMAIN_TLDS = frozenset({
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "sh", "py", "tmp", "log", "txt",
    "dat", "dmp", "json", "xml", "yml", "yaml", "ini", "cfg", "conf", "csv", "pdf", "doc",
    "docx", "xls", "xlsx", "zip", "tar", "gz", "dmg", "pkg", "app", "plist",
    "local", "lan", "internal", "localhost", "arpa", "home", "corp", "localdomain",
})

_NGSIEM_IOC_KEYS = (
    ("RemoteAddressIP4", "ip"),
    ("RemoteAddressIP6", "ip"),
    ("RemoteIP", "ip"),
    ("dst_ip", "ip"),
    ("DomainName", "domain"),
    ("DnsRequest", "domain"),
    ("domain", "domain"),
    ("RequestURL", "url"),
    ("url", "url"),
    ("SHA256HashData", "sha256"),
    ("MD5HashData", "md5"),
)

INTEL_CHECK = Check("intel", False, "What do the intel sources say about the hash or IOCs of this alert?")


def _hash(value: Any) -> Optional[str]:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if _SHA256.match(text) else None


def _sha1(value: Any) -> Optional[str]:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if _SHA1.match(text) else None


def _md5(value: Any) -> Optional[str]:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if _MD5.match(text) else None


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_external_domain(value: str, hostname: str = "") -> bool:
    dom = value.strip().lower().rstrip(".")
    if not dom or "." not in dom or len(dom) > 253:
        return False
    if _IP4_FIND.fullmatch(dom):
        return False
    tld = dom.rsplit(".", 1)[-1]
    if tld in _SKIP_DOMAIN_TLDS:
        return False
    if hostname:
        h = hostname.strip().lower().rstrip(".")
        if dom == h or dom.endswith("." + h):
            return False
    return True


def _clean_external_url(value: str, hostname: str = "") -> Optional[str]:
    raw = value.strip().rstrip("),.;")
    if not raw or len(raw) > 500:
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _is_external_domain(host, hostname):
            return None
    else:
        if not _is_public_ip(host):
            return None
    return raw


def hashes_from_alert(alert: Dict[str, Any], detection: Optional[Dict[str, Any]] = None,
                      limit: int = MAX_HASHES) -> List[Tuple[str, str]]:
    """``(sha256, role)`` for the process, its parent and its grandparent, without repeats.

    Falls back to the stored detection's ``file_hash`` for the process when the alert has none. Only SHA256
    counts: an MD5 or a short string is ignored.
    """
    candidates = [
        ("process", alert.get("sha256"), alert.get("filename")),
        ("parent", (alert.get("parent_details") or {}).get("sha256"), (alert.get("parent_details") or {}).get("filename")),
        ("grandparent", (alert.get("grandparent_details") or {}).get("sha256"),
         (alert.get("grandparent_details") or {}).get("filename")),
    ]
    if not _hash(alert.get("sha256")) and detection:
        candidates[0] = ("process", detection.get("file_hash"), alert.get("filename"))
    for qfile in alert.get("quarantined_files") or []:
        if isinstance(qfile, dict):
            qname = qfile.get("filename") or qfile.get("name") or ""
            candidates.append(("quarantined", qfile.get("sha256"), qname))
    seen: set = set()
    refs: List[Tuple[str, str]] = []
    for kind, value, filename in candidates:
        sha256 = _hash(value)
        if sha256 is None or sha256 in seen:
            continue
        seen.add(sha256)
        refs.append((sha256, clean_text(f"{kind} {filename}" if filename else kind)))
    return refs[:limit]


def technique_id_from_alert(alert: Dict[str, Any]) -> Optional[str]:
    """Extract a MITRE ATT&CK technique ID (e.g. ``T1059.001``) from a Falcon alert, if present."""
    for field in ("technique_id", "technique"):
        value = alert.get(field)
        if isinstance(value, str):
            match = _TECHNIQUE_FIND.search(value)
            if match:
                return match.group(1).upper()
    return None


def iocs_from_context(
    alert: Dict[str, Any],
    detection: Optional[Dict[str, Any]] = None,
    ngsiem: Optional[Dict[str, Any]] = None,
    *,
    exclude_hashes: Collection[str] = (),
    decoded_artifacts: Sequence[Dict[str, str]] = (),
    limit: int = MAX_CTI_IOCS,
) -> List[Tuple[str, str, str]]:
    """Extract deduplicated ``(ioc_type, value, role)`` from alert metadata, command line, and NGSIEM telemetry.

    Private/RFC1918/loopback IPs, local domains, file extensions, and endpoint hostnames are filtered out so
    internal host details are never sent for CTI lookup.
    """
    device = alert.get("device") if isinstance(alert.get("device"), dict) else {}
    payload = (detection or {}).get("payload") if isinstance(detection, dict) else {}
    hostname = str(device.get("hostname") or (payload or {}).get("hostname") or "").strip().lower()
    excluded = {h.lower() for h in exclude_hashes}

    seen: set = set()
    refs: List[Tuple[str, str, str]] = []

    def add(ioc_type: str, raw_value: Any, role: str) -> None:
        if len(refs) >= limit or not isinstance(raw_value, str):
            return
        text = raw_value.strip()
        if not text:
            return
        if ioc_type == "sha256":
            val = _hash(text)
            if not val or val in excluded:
                return
        elif ioc_type == "sha1":
            val = _sha1(text)
            if not val:
                return
        elif ioc_type == "md5":
            val = _md5(text)
            if not val:
                return
        elif ioc_type == "ip":
            if not _is_public_ip(text):
                return
            val = text
        elif ioc_type == "domain":
            if not _is_external_domain(text, hostname):
                return
            val = text.lower().rstrip(".")
        elif ioc_type == "url":
            val = _clean_external_url(text, hostname)
            if not val:
                return
        else:
            return
        key = (ioc_type, val.lower() if ioc_type != "url" else val)
        if key in seen:
            return
        seen.add(key)
        refs.append((ioc_type, val, clean_text(role, 60)))
        if ioc_type == "url" and len(refs) < limit:
            host = (urlparse(val).hostname or "").strip().lower()
            if host:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    add("domain", host, f"{role} host")
                else:
                    add("ip", host, f"{role} host")

    # 1. Secondary hashes & explicit IOC fields from Falcon alert
    add("md5", alert.get("md5"), f"process {alert.get('filename') or 'md5'}")
    parent = alert.get("parent_details") if isinstance(alert.get("parent_details"), dict) else {}
    add("md5", parent.get("md5"), f"parent {parent.get('filename') or 'md5'}")
    for qfile in alert.get("quarantined_files") or []:
        if isinstance(qfile, dict):
            add("sha256", qfile.get("sha256"), "quarantined file")
    ioc_type_raw = str(alert.get("ioc_type") or "").strip().lower()
    ioc_val_raw = alert.get("ioc_value")
    if ioc_type_raw in ("ipv4", "ipv6", "ip"):
        add("ip", ioc_val_raw, "alert ioc_value")
    elif ioc_type_raw == "domain":
        add("domain", ioc_val_raw, "alert ioc_value")
    elif ioc_type_raw == "url":
        add("url", ioc_val_raw, "alert ioc_value")
    elif ioc_type_raw in ("sha256", "sha1", "md5"):
        add(ioc_type_raw, ioc_val_raw, "alert ioc_value")

    # 2. Structured NGSIEM telemetry fields (remote IPs, DNS domains, URLs, dropped hashes)
    events = (ngsiem or {}).get("events") if isinstance(ngsiem, dict) else None
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            for field_name, kind in _NGSIEM_IOC_KEYS:
                val = event.get(field_name)
                if isinstance(val, str) and val.strip():
                    add(kind, val, f"NGSIEM {field_name}")

    # 3. Embedded URLs, public IPs, external domains, and hashes in command line & decoded payloads
    def scan_text(text: Any, role: str) -> None:
        if not isinstance(text, str) or not text.strip():
            return
        for match in _URL_FIND.findall(text):
            add("url", match, role)
        for match in _IP4_FIND.findall(text):
            add("ip", match, role)
        for match in _DOMAIN_FIND.findall(text):
            add("domain", match, role)
        for match in _SHA256_FIND.findall(text):
            add("sha256", match, role)

    scan_text(alert.get("cmdline"), "cmdline")
    for item in decoded_artifacts or ():
        if isinstance(item, dict):
            scan_text(item.get("decoded"), "decoded cmdline")

    return refs[:limit]


def _line(result: Any) -> str:
    summary = clean_text(result.summary, 120)
    if result.status == "skipped":
        return f"not checked ({summary})"
    if result.status == "error":
        return f"error ({summary})"
    return summary


def render_block(items: Sequence[HashIntel]) -> str:
    lines = ["<intel_data>"]
    for item in items:
        lines.append(f"sha256 {item.sha256}  ({clean_text(item.role)})")
        for result in item.results:
            lines.append(f"  {clean_text(result.source, 20)}: {_line(result)}")
    lines.append("</intel_data>")
    return "\n".join(lines)


def render_cti_block(cti_record: Dict[str, Any], *, max_chars: int = MAX_CTI_BLOCK_CHARS) -> str:
    """Render sanitized Vareon multi-IOC and D3FEND context inside ``<cti_data>`` with a hard char cap.

    Malicious hits, allowlisted entries, errors, and skipped checks are shown in full detail; ``not_found``
    IOCs are grouped into a single concise line to reduce prompt noise while preserving lookup coverage.
    """
    iocs = cti_record.get("iocs") if isinstance(cti_record, dict) else None
    technique = cti_record.get("technique") if isinstance(cti_record, dict) else None
    has_iocs = isinstance(iocs, list) and bool(iocs)
    has_tech = isinstance(technique, dict) and bool(technique.get("countermeasures"))
    if not has_iocs and not has_tech:
        return ""

    lines: List[str] = ["<cti_data>"]
    not_found_items: List[str] = []
    if has_iocs:
        for entry in iocs:
            if not isinstance(entry, dict):
                continue
            kind = clean_text(entry.get("ioc_type") or "ioc", 16)
            val = clean_text(entry.get("value") or "", 160)
            role = clean_text(entry.get("role") or "", 60)
            source = clean_text(entry.get("source") or "Vareon", 20)
            status = str(entry.get("status") or "")
            summary = clean_text(entry.get("summary") or "", 120)
            if status == "not_found":
                if val:
                    not_found_items.append(f"{kind} {val}")
                continue
            lines.append(f"{kind} {val}  ({role})")
            if status == "skipped":
                lines.append(f"  {source}: not checked ({summary})")
            elif status == "error":
                lines.append(f"  {source}: error ({summary})")
            else:
                lines.append(f"  {source}: {summary}")
            if status == "found":
                data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
                sources = data.get("sources") if isinstance(data.get("sources"), list) else []
                if sources:
                    titles = [
                        clean_text(s.get("context") or s.get("source_name") or "", 80)
                        for s in sources[:2]
                        if isinstance(s, dict) and (s.get("context") or s.get("source_name"))
                    ]
                    if titles:
                        lines.append(f"  {source} articles: " + "; ".join(titles))
        if not_found_items:
            lines.append(f"not found in Vareon ({len(not_found_items)}): " + ", ".join(not_found_items))

    if has_tech:
        tid = clean_text(technique.get("technique_id") or "", 20)
        cms = [
            clean_text(f"{c.get('id', '')} {c.get('name', '')}".strip(), 60)
            for c in (technique.get("countermeasures") or [])[:6]
            if isinstance(c, dict) and c.get("name")
        ]
        if tid and cms:
            lines.append(f"technique {tid}  (Vareon D3FEND countermeasures)")
            lines.append("  D3FEND: " + ", ".join(cms))

    body = "\n".join(lines)
    closing = "\n</cti_data>"
    if len(body) + len(closing) > max_chars:
        body = body[: max(len("<cti_data>"), max_chars - len(closing) - 12)].rstrip() + "\n... (cut)"
    return body + closing


def with_intel_check(skill: Skill, hit: bool) -> Skill:
    """The skill plus the built-in, not mandatory ``intel`` check, when a source found the hash or an IOC.

    Nothing found adds no check: "not found" and "clean" say nothing about the file being allowed, so they are
    no evidence to count, and a check that can never be answered would only lower the percentage. A skill's own
    check of that id is kept.
    """
    if not hit or any(check.id == INTEL_CHECK.id for check in skill.checks):
        return skill
    return dataclasses.replace(skill, checks=(*skill.checks, INTEL_CHECK))


@dataclass
class Enrichment:
    block: str = ""  # what the model is told for file hashes; empty when nothing was looked up
    record: Optional[List[Dict[str, Any]]] = None  # stored in finding.intel; None means no hash lookup was made
    seen: str = ""  # JSON of the hash hits only: the data a quote is checked against
    hit: bool = False  # at least one source found a hash or CTI IOC
    cti_block: str = ""  # sanitized <cti_data> block for multi-IOC & D3FEND context
    cti_record: Optional[Dict[str, Any]] = None  # stored in finding.cti; None means Vareon CTI did not run
    cti_seen: str = ""  # JSON of multi-IOC CTI hits only (never not_found/error/D3FEND)
    cti_hit: bool = False


async def enrich(
    service: Any,
    alert: Dict[str, Any],
    detection: Optional[Dict[str, Any]] = None,
    *,
    ngsiem: Optional[Dict[str, Any]] = None,
    decoded_artifacts: Sequence[Dict[str, str]] = (),
) -> Enrichment:
    """Look up the alert's hashes and (when Vareon is configured) multi-IOC CTI context. Never raises."""
    if service is None:
        return Enrichment()

    refs = hashes_from_alert(alert, detection)
    has_cti = bool(getattr(service, "has_cti", False)) and callable(getattr(service, "lookup_cti", None))
    if not refs and not has_cti:
        return Enrichment()

    hash_block = ""
    hash_record: Optional[List[Dict[str, Any]]] = None
    hash_seen = ""
    hash_hit = False

    if refs:
        try:
            items = await asyncio.to_thread(service.lookup, refs)
            hash_record = [item.to_dict() for item in items]
            # Only hits can be quoted: a quote of "not found" or "0 malicious" must not count as evidence for any check.
            hits = [{**item, "results": [r for r in item["results"] if r["status"] == "found"]} for item in hash_record]
            hits = [item for item in hits if item["results"]]
            hash_block = render_block(items)
            hash_seen = json.dumps(hits, ensure_ascii=False) if hits else ""
            hash_hit = bool(hits)
        except Exception as exc:  # noqa: BLE001 - enrichment is an extra, never a reason to fail a job
            logger.warning("Intel lookup failed: %s", type(exc).__name__)
            hash_record = [{"error": type(exc).__name__}]

    cti_block = ""
    cti_record: Optional[Dict[str, Any]] = None
    cti_seen = ""
    cti_hit = False

    if has_cti:
        extra_refs = iocs_from_context(
            alert,
            detection,
            ngsiem,
            exclude_hashes=[sha for sha, _ in refs],
            decoded_artifacts=decoded_artifacts,
        )
        technique_id = technique_id_from_alert(alert)
        if extra_refs or technique_id:
            try:
                cti_record = await asyncio.to_thread(service.lookup_cti, extra_refs, technique_id)
                cti_block = render_cti_block(cti_record)
                cti_hits = [
                    item
                    for item in (cti_record.get("iocs") or [])
                    if isinstance(item, dict) and item.get("status") == "found"
                ]
                if cti_hits:
                    cti_seen = json.dumps(cti_hits, ensure_ascii=False)
                    cti_hit = True
            except Exception as exc:  # noqa: BLE001 - CTI failure never fails triage
                logger.warning("Vareon CTI lookup failed: %s", type(exc).__name__)
                cti_record = {"source": "Vareon", "error": type(exc).__name__, "iocs": [], "technique": None}

    return Enrichment(
        block=hash_block,
        record=hash_record,
        seen=hash_seen,
        hit=hash_hit or cti_hit,
        cti_block=cti_block,
        cti_record=cti_record,
        cti_seen=cti_seen,
        cti_hit=cti_hit,
    )


def hit_source_quotes(seen_json: str) -> List[str]:
    """Build ``{source: summary}`` JSON entries from hit-only intel or CTI data.

    ``render_block`` / ``render_cti_block`` show ``Source: summary`` to the model, so the model naturally
    quotes ``Source: summary``. Adding these entries alongside ``Enrichment.seen`` / ``Enrichment.cti_seen``
    lets ``scoring`` verify that quote shape for hits while still excluding ``not_found`` and ``clean`` results.
    """
    if not seen_json:
        return []
    try:
        items = json.loads(seen_json)
    except (TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    quotes: List[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("results"), list):
            for result in item.get("results") or []:
                if not isinstance(result, dict) or result.get("status") != "found":
                    continue
                source = str(result.get("source") or "").strip()
                summary = str(result.get("summary") or "").strip()
                if source and summary:
                    quotes.append(json.dumps({source: summary}, ensure_ascii=False))
        elif item.get("status") == "found":
            source = str(item.get("source") or "").strip()
            summary = str(item.get("summary") or "").strip()
            if source and summary:
                quotes.append(json.dumps({source: summary}, ensure_ascii=False))
    return quotes
