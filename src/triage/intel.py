"""
Intel for one alert: which file hashes to look up, what the model is told, and what may count as evidence.

The lookup is plain code run by the runner before the model starts. The model has no tool for it, so a
hostile alert cannot make it send anything anywhere. What comes back is data from outside, like the alert
itself, and is shown inside ``<intel_data>``. "Not found" and "clean" are facts about the sources, not about
the file: the fixed rules in ``prompt`` say so.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.logging import get_logger
from ..integrations.intel.base import clean_text
from ..integrations.intel.service import HashIntel
from .skills import Check, Skill

logger = get_logger("sami.triage.intel")

MAX_HASHES = 5
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

INTEL_CHECK = Check("intel", False, "What do the intel sources say about the hash of this file?")


def _hash(value: Any) -> Optional[str]:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if _SHA256.match(text) else None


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
    seen: set = set()
    refs: List[Tuple[str, str]] = []
    for kind, value, filename in candidates:
        sha256 = _hash(value)
        if sha256 is None or sha256 in seen:
            continue
        seen.add(sha256)
        refs.append((sha256, clean_text(f"{kind} {filename}" if filename else kind)))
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
            lines.append(f"  {clean_text(result.source, 20):<14}: {_line(result)}")
    lines.append("</intel_data>")
    return "\n".join(lines)


def with_intel_check(skill: Skill, hit: bool) -> Skill:
    """The skill plus the built-in, not mandatory ``intel`` check, when a source found the hash.

    Nothing found adds no check: "not found" and "clean" say nothing about the file being allowed, so they are
    no evidence to count, and a check that can never be answered would only lower the percentage. A skill's own
    check of that id is kept.
    """
    if not hit or any(check.id == INTEL_CHECK.id for check in skill.checks):
        return skill
    return dataclasses.replace(skill, checks=(*skill.checks, INTEL_CHECK))


@dataclass
class Enrichment:
    block: str = ""  # what the model is told; empty when nothing was looked up
    record: Optional[List[Dict[str, Any]]] = None  # stored with the finding; None means no lookup was made
    seen: str = ""  # JSON of the hits only: the data a quote is checked against
    hit: bool = False  # at least one source found the hash


async def enrich(service: Any, alert: Dict[str, Any], detection: Optional[Dict[str, Any]] = None) -> Enrichment:
    """Look up the alert's hashes. Never raises: a failure is recorded, and the triage goes on without intel."""
    if service is None:
        return Enrichment()
    refs = hashes_from_alert(alert, detection)
    if not refs:
        return Enrichment()
    try:
        items = await asyncio.to_thread(service.lookup, refs)
        record = [item.to_dict() for item in items]
        # Only hits can be quoted: a quote of "not found" or "0 malicious" must not count as evidence for any check.
        hits = [{**item, "results": [r for r in item["results"] if r["status"] == "found"]} for item in record]
        hits = [item for item in hits if item["results"]]
        return Enrichment(
            block=render_block(items),
            record=record,
            seen=json.dumps(hits, ensure_ascii=False) if hits else "",
            hit=bool(hits),
        )
    except Exception as exc:  # noqa: BLE001 - enrichment is an extra, never a reason to fail a job
        logger.warning("Intel lookup failed: %s", type(exc).__name__)
        return Enrichment(record=[{"error": type(exc).__name__}])


def hit_source_quotes(seen_json: str) -> List[str]:
    """Build ``{source: summary}`` JSON entries from hit-only intel data.

    ``render_block`` shows ``Source : summary`` to the model, so the model naturally quotes
    ``Source: summary``. Adding these entries alongside ``Enrichment.seen`` lets ``scoring``
    verify that quote shape for hits while still excluding ``not_found`` and ``clean`` results.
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
        for result in item.get("results") or []:
            if not isinstance(result, dict) or result.get("status") != "found":
                continue
            source = str(result.get("source") or "").strip()
            summary = str(result.get("summary") or "").strip()
            if source and summary:
                quotes.append(json.dumps({source: summary}, ensure_ascii=False))
    return quotes
