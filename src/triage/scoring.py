"""Confidence from evidence: which of the skill's checks have a quote that really is in the data.

The model says what it answered and quotes the data. This code looks the quote up in the tool results the model
received. It proves the quote exists, not that it proves the answer: an analyst still reads it.

If any mandatory check has no such quote, a definitive verdict is not allowed to stand: the model's own verdict
is kept next to the new one, with the reason.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .skills import Skill

MIN_QUOTE_CHARS = 3
_DOWNGRADE = {"true_positive": "suspicious", "benign": "suspicious", "false_positive": "inconclusive"}
_SPACE = re.compile(r"\s+")
_COLON_SPACE = re.compile(r"\s+:(?=\s)")


@dataclass
class Score:
    verdict: str
    model_verdict: str
    note: Optional[str]
    checks: List[Dict[str, Any]]
    extra_findings: List[Dict[str, Any]]
    answered: int
    total: int
    percent: int
    confidence: str


def _normalise(text: str) -> str:
    """Quote marks, case and spacing do not matter; the words and their order do."""
    return _COLON_SPACE.sub(":", _SPACE.sub(" ", text.replace('"', "")).strip().lower())


def _leaves(node: Any, path: Tuple[str, ...] = ()) -> Iterator[str]:
    """Every value on its own and as "key: value" (plus dotted ancestor paths), never stitching two leaves."""
    if isinstance(node, dict):
        for name, value in node.items():
            yield from _leaves(value, (*path, str(name)))
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value, path)
    else:
        text = node if isinstance(node, str) else json.dumps(node)
        yield text
        if path:
            # Emit leaf key ("unique_hosts: 1") plus dotted/spaced ancestor paths
            # ("same_hash.unique_hosts: 1" / "same_hash unique_hosts: 1") for nested JSON blocks.
            for start in range(len(path)):
                parts = path[start:]
                yield f"{'.'.join(parts)}: {text}"
                if len(parts) > 1:
                    yield f"{' '.join(parts)}: {text}"


def _lines(seen: Sequence[str]) -> List[str]:
    lines: List[str] = []
    for result in seen:
        try:
            data = json.loads(result)
        except (TypeError, ValueError):
            lines.append(_normalise(str(result)))
            continue
        lines.extend(_normalise(leaf) for leaf in _leaves(data))
    return lines


def _in_lines(quote: str, lines: Sequence[str]) -> bool:
    wanted = _normalise(quote or "")
    return len(wanted) >= MIN_QUOTE_CHARS and any(wanted in line for line in lines)


def quote_found(quote: str, seen: Sequence[str]) -> bool:
    """Is ``quote`` inside one value of the tool results in ``seen``?"""
    return _in_lines(quote, _lines(seen))


def _label(percent: int) -> str:
    return "high" if percent >= 80 else "medium" if percent >= 50 else "low"


def score(
    verdict: str,
    answers: Sequence[Mapping[str, str]],
    extra: Sequence[Mapping[str, str]],
    skill: Skill,
    seen: Sequence[str],
) -> Score:
    lines = _lines(seen)
    by_id: Dict[str, Mapping[str, str]] = {}
    for item in answers:
        by_id.setdefault(str(item.get("id", "")), item)  # the first answer for a check wins

    checks: List[Dict[str, Any]] = []
    for check in skill.checks:
        given = by_id.get(check.id) or {}
        answered = given.get("status") == "answered"
        quote = str(given.get("quote") or "")
        status = "unknown" if not answered else "counted" if _in_lines(quote, lines) else "unverified"
        checks.append({
            "id": check.id, "question": check.question, "mandatory": check.mandatory, "status": status,
            "answer": str(given.get("answer") or ""), "quote": quote,
        })

    counted = sum(c["status"] == "counted" for c in checks)
    total = len(checks)
    percent = round(100 * counted / total) if total else 0

    missing = [c["id"] for c in checks if c["mandatory"] and c["status"] != "counted"]
    final, note = verdict, None
    if missing and verdict in _DOWNGRADE:
        final = _DOWNGRADE[verdict]
        note = (
            f"Cek wajib belum ada buktinya: {', '.join(missing)}. "
            f"Verdict model {verdict} diturunkan menjadi {final}."
        )

    findings = [
        {"finding": str(item.get("finding", "")), "quote": str(item.get("quote") or ""),
         "verified": _in_lines(str(item.get("quote") or ""), lines)}
        for item in extra
    ]
    return Score(final, verdict, note, checks, findings, counted, total, percent, _label(percent))
