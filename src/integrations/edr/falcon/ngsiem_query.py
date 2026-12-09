"""Validation for the bounded CQL subset used by Falcon NGSIEM searches."""

from __future__ import annotations

import re
from typing import Optional

_SAFE_DEVICE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_AID_PREFIX = re.compile(r'\s*aid\s*=\s*"(?P<aid>[A-Za-z0-9_-]{1,128})"', re.IGNORECASE)
_CONDITION = re.compile(
    r'\s+AND\s+(?P<field>[A-Za-z_][A-Za-z0-9_.]{0,127})\s*=\s*'
    r'"(?P<value>(?:[^"\\\r\n]|\\["\\]){0,512})"',
    re.IGNORECASE,
)
_HEAD_SUFFIX = re.compile(r"\s*\|\s*head\s*\(\s*100\s*\)\s*$", re.IGNORECASE)
_MAX_QUERY_CHARS = 4096
_MAX_FILTERS = 5
MAX_NGSIEM_WINDOW_HOURS = 168


def validate_ngsiem_query(query: str, expected_endpoint_id: Optional[str] = None) -> str:
    """Validate equality filters, enforce endpoint scope, and append the fixed result cap."""
    if not isinstance(query, str) or len(query) > _MAX_QUERY_CHARS:
        raise ValueError("NGSIEM query must be a CQL string under 4096 characters")
    if expected_endpoint_id is not None and not _SAFE_DEVICE_ID.fullmatch(expected_endpoint_id):
        raise ValueError("A valid Falcon endpoint ID is required for NGSIEM search")

    candidate = query.strip()
    if candidate.startswith("```") and candidate.endswith("```"):
        lines = candidate.splitlines()
        if len(lines) >= 3 and lines[0].strip().lower() in {"```", "```cql"} and lines[-1].strip() == "```":
            candidate = "\n".join(lines[1:-1]).strip()
    candidate = _HEAD_SUFFIX.sub("", candidate)
    prefix = _AID_PREFIX.match(candidate)
    if prefix is None:
        if expected_endpoint_id is None:
            raise ValueError('NGSIEM CQL must start with aid="<device_id>"')
        endpoint_id = expected_endpoint_id
        candidate = f'aid="{endpoint_id}"' + (f" AND {candidate}" if candidate else "")
        if len(candidate) > _MAX_QUERY_CHARS:
            raise ValueError("NGSIEM query must be a non-empty CQL string under 4096 characters")
        prefix = _AID_PREFIX.match(candidate)
    else:
        endpoint_id = prefix.group("aid")
        if expected_endpoint_id is not None and endpoint_id != expected_endpoint_id:
            raise ValueError("NGSIEM CQL must use the endpoint ID of the detection being triaged")

    if prefix is None:
        raise ValueError('NGSIEM CQL must start with aid="<device_id>"')

    clauses = [f'aid="{endpoint_id}"']
    remainder = candidate[prefix.end():]
    fields = set()
    while remainder.strip():
        condition = _CONDITION.match(remainder)
        if condition is None:
            raise ValueError("NGSIEM CQL may only use AND-connected field equality filters")
        field = condition.group("field")
        value = condition.group("value")
        normalized_field = field.lower()
        if normalized_field == "aid" or normalized_field in fields:
            raise ValueError("NGSIEM CQL cannot repeat the endpoint filter or a field filter")
        if len(clauses) > _MAX_FILTERS:
            raise ValueError(f"NGSIEM CQL supports at most {_MAX_FILTERS} additional filters")
        fields.add(normalized_field)
        clauses.append(f'{field}="{value}"')
        remainder = remainder[condition.end():]

    return " AND ".join(clauses) + " | head(100)"
