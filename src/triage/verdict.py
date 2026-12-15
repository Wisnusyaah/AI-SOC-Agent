"""
The answer contract: how the agent's final answer becomes structured data.

The agent must end its answer with one fenced JSON block (the exact shape is told to it by
``prompt.output_instructions``): verdict, summary, assessment, one entry per check of the skill, extra findings
and recommendations. It states no confidence: ``scoring`` computes that from the quotes.

Recommendations are text for an analyst. Nothing here is ever executed.
``parse_verdict`` takes the LAST such block, so reasoning text before it (which may itself quote JSON found in
an alert) cannot override the verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

VERDICTS = ("true_positive", "suspicious", "benign", "false_positive", "inconclusive")
CHECK_STATUSES = ("answered", "unknown")
RULE_FIT_STATUSES = ("matches", "mismatch", "unclear")
RECOMMENDATION_KINDS = (
    "investigate",   # look at something specific
    "monitor",       # watch, no action yet
    "escalate",      # hand to a higher tier or IR
    "contain",       # an analyst should consider isolating or blocking (the agent cannot)
    "close",         # nothing more to do
    "tune",          # adjust the detection or add an exclusion
    "other",
)

MAX_SUMMARY = 2000
MAX_TEXT = 1000
MAX_QUOTE = 500
MAX_UNKNOWNS = 20
MAX_CHECKS = 30
MAX_EXTRA_FINDINGS = 10
MAX_RECOMMENDATIONS = 10


class VerdictError(ValueError):
    """The answer has no usable verdict. The message is safe to show the model so it can fix it."""


@dataclass
class Verdict:
    """What the model said, as it said it. The verdict that gets stored may be a stricter one (see ``scoring``)."""

    verdict: str
    summary: str
    assessment: Dict[str, Any] = field(default_factory=dict)
    checks: List[Dict[str, str]] = field(default_factory=list)
    extra_findings: List[Dict[str, str]] = field(default_factory=list)
    recommendations: List[Dict[str, str]] = field(default_factory=list)


_FENCE_OPEN = re.compile(r"```(?:json|JSON)?[ \t]*\r?\n?")
_JSON_START = re.compile(r"\S")


def _decode_at(decoder: json.JSONDecoder, text: str, index: int):
    """Decode one JSON value starting at the first non-space character from ``index``."""
    match = _JSON_START.search(text, index)
    if match is None:
        raise json.JSONDecodeError("Expecting value", text, len(text))
    return decoder.raw_decode(text, match.start())


def _extract(text: str) -> Any:
    """The verdict object in ``text``: the LAST JSON value that follows a code fence.

    Decoding with a real JSON parser (not a regex up to the next fence) matters: the quotes carry
    attacker-controlled text such as command lines, and those may contain backticks or fences. Text
    inside an object that already decoded is skipped, so a quoted fake verdict cannot win either.
    Without any fence, the last object containing a "verdict" key is used.
    """
    decoder = json.JSONDecoder()
    fenced: List[Any] = []
    last_error: Optional[json.JSONDecodeError] = None
    resume = 0
    for match in _FENCE_OPEN.finditer(text):
        if match.start() < resume:
            continue  # inside an object we already decoded
        try:
            value, end = _decode_at(decoder, text, match.end())
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        fenced.append(value)
        resume = end
    if fenced:
        return fenced[-1]

    bare: List[Dict[str, Any]] = []
    resume = 0
    for index, char in enumerate(text):
        if char != "{" or index < resume:
            continue
        try:
            value, end = decoder.raw_decode(text, index)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "verdict" in value:
            bare.append(value)
            resume = end
    if bare:
        return bare[-1]

    if last_error is not None:
        raise VerdictError(
            f"The JSON block is not valid JSON ({last_error.msg} at position {last_error.pos})."
        ) from None
    raise VerdictError("No JSON verdict block found. End the answer with the fenced ```json block.")


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)).strip()[:limit]


def _objects(data: Dict[str, Any], key: str, required: bool = False) -> List[Dict[str, Any]]:
    if key not in data and not required:
        return []
    items = data.get(key)
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise VerdictError(f'"{key}" must be a list of objects.')
    return items


def _assessment(data: Dict[str, Any]) -> Dict[str, Any]:
    raw = data.get("assessment")
    if not isinstance(raw, dict):
        raise VerdictError('"assessment" must be an object.')
    result: Dict[str, Any] = {}
    for key in ("what_happened", "authorization", "impact"):
        value = raw.get(key)
        if not isinstance(value, str) or not value.strip():
            raise VerdictError(f'"{key}" in "assessment" must be a non-empty string.')
        result[key] = value.strip()[:MAX_TEXT]
    rule_fit = raw.get("rule_fit")
    if not isinstance(rule_fit, dict):
        raise VerdictError('"rule_fit" in "assessment" must be an object.')
    rule_fit_status = str(rule_fit.get("status", "")).strip().lower()
    if rule_fit_status not in RULE_FIT_STATUSES:
        raise VerdictError(f'"rule_fit.status" must be one of {list(RULE_FIT_STATUSES)}.')
    rule_fit_reason = rule_fit.get("reason")
    if not isinstance(rule_fit_reason, str) or not rule_fit_reason.strip():
        raise VerdictError('"rule_fit.reason" must be a non-empty string.')
    result["rule_fit"] = {
        "status": rule_fit_status,
        "reason": rule_fit_reason.strip()[:MAX_TEXT],
    }
    unknowns = raw.get("unknowns", [])
    if not isinstance(unknowns, list) or not all(isinstance(item, str) for item in unknowns):
        raise VerdictError('"unknowns" in "assessment" must be a list of strings.')
    result["unknowns"] = [item.strip()[:MAX_TEXT] for item in unknowns if item.strip()][:MAX_UNKNOWNS]
    return result


def parse_verdict(text: str) -> Verdict:
    """Extract and validate the answer. Raises VerdictError."""
    data = _extract(text or "")
    if not isinstance(data, dict):
        raise VerdictError("The JSON block must be an object.")

    verdict = str(data.get("verdict", "")).strip().lower()
    if verdict not in VERDICTS:
        raise VerdictError(f'"verdict" must be one of {list(VERDICTS)}, got {data.get("verdict")!r}.')
    summary = data.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise VerdictError('"summary" must be a non-empty string.')
    assessment = _assessment(data)

    checks: List[Dict[str, str]] = []
    for item in _objects(data, "checks", required=True)[:MAX_CHECKS]:
        check_id = _text(item.get("id"), 40)
        if not check_id:
            raise VerdictError('Each entry of "checks" needs an "id".')
        status = str(item.get("status", "")).strip().lower()
        if status not in CHECK_STATUSES:
            raise VerdictError(f'"status" of check "{check_id}" must be one of {list(CHECK_STATUSES)}.')
        checks.append({"id": check_id, "status": status, "answer": _text(item.get("answer")),
                       "quote": _text(item.get("quote"), MAX_QUOTE)})

    extra: List[Dict[str, str]] = []
    for item in _objects(data, "extra_findings")[:MAX_EXTRA_FINDINGS]:
        finding = _text(item.get("finding"))
        if not finding:
            raise VerdictError('Each entry of "extra_findings" needs a "finding".')
        extra.append({"finding": finding, "quote": _text(item.get("quote"), MAX_QUOTE)})

    recs_raw = data.get("recommendations", [])
    if not isinstance(recs_raw, list):
        raise VerdictError('"recommendations" must be a list of {"kind", "detail"} objects.')
    recommendations: List[Dict[str, str]] = []
    for item in recs_raw[:MAX_RECOMMENDATIONS]:
        if not isinstance(item, dict) or not str(item.get("detail", "")).strip():
            raise VerdictError('Each recommendation needs a non-empty "detail".')
        kind = str(item.get("kind", "other")).strip().lower()
        recommendations.append(
            {"kind": kind if kind in RECOMMENDATION_KINDS else "other", "detail": str(item["detail"]).strip()[:MAX_TEXT]}
        )

    return Verdict(
        verdict=verdict,
        summary=summary.strip()[:MAX_SUMMARY],
        assessment=assessment,
        checks=checks,
        extra_findings=extra,
        recommendations=recommendations,
    )
