"""The files that shape how the agent works: ``agent/soul.md`` (persona) and ``agent/skills/*.md`` (what to check).

A skill is chosen by code from the alert's fields, never by the model. The files are read at the start of each
job, so an edit applies to the next one. A broken or missing file is an error that names it: silently falling
back would make the agent look as if it had followed instructions it never saw.

Skill file::

    ---
    name: dlp-removal
    match:                      # any one field is enough; case-insensitive wildcards
      rule_group_name: "*DLP*"
    ---
    Short context for this kind of alert.

    ## Checks
    - [wajib] aktor: Who ran it?
    - terkait: Are there other alerts on this host?
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Mapping, Sequence, Tuple

import yaml

DEFAULT_FILE = "default.md"
_FRONT_MATTER = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*\r?\n(.*)\Z", re.DOTALL)
_CHECKS_HEADING = re.compile(r"^##[ \t]+Checks[ \t\r]*$", re.MULTILINE | re.IGNORECASE)  # \r: Windows line endings
_CHECK_LINE = re.compile(r"^-[ \t]+(?P<mandatory>\[wajib\][ \t]+)?(?P<id>[a-z0-9_]{1,40}):[ \t]+(?P<question>\S.*)$")


class SkillError(RuntimeError):
    """A soul or skill file is missing or cannot be used. The message names the file."""


@dataclass(frozen=True)
class Check:
    id: str
    mandatory: bool
    question: str


@dataclass(frozen=True)
class Skill:
    name: str
    match: Mapping[str, str]
    context: str
    checks: Tuple[Check, ...]
    digest: str  # first 12 hex characters of the file's sha256, stored with each finding


def agent_dir() -> Path:
    override = os.getenv("SAMIGPT_AGENT_DIR")
    return Path(override) if override else Path(__file__).resolve().parents[2] / "agent"


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SkillError(f"{path.name}: cannot be read ({exc.__class__.__name__}) at {path}") from exc


def _decode(path: Path, raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")  # Notepad on Windows may add a byte order mark
    except UnicodeDecodeError as exc:
        raise SkillError(f"{path.name}: is not UTF-8 text") from exc


def load_soul(directory: Path) -> str:
    path = Path(directory) / "soul.md"
    text = _decode(path, _read(path)).strip()
    if not text:
        raise SkillError("soul.md: is empty")
    return text


def _load_skill(path: Path) -> Skill:
    return parse_skill(_read(path), path.name)


def parse_skill(raw: bytes, filename: str) -> Skill:
    """The one reader of the skill format: the worker uses it, and so does the console before it writes a file."""
    path = Path(filename)
    parts = _FRONT_MATTER.match(_decode(path, raw))
    if parts is None:
        raise SkillError(f"{path.name}: needs a front matter block between two '---' lines")
    try:
        head = yaml.safe_load(parts.group(1))
    except yaml.YAMLError as exc:
        raise SkillError(f"{path.name}: the front matter is not valid YAML") from exc
    if not isinstance(head, dict) or not str(head.get("name") or "").strip():
        raise SkillError(f"{path.name}: the front matter needs a 'name'")
    match = head.get("match") or {}
    if not isinstance(match, dict) or not all(isinstance(v, str) and v.strip() for v in match.values()):
        raise SkillError(f"{path.name}: 'match' must map alert fields to patterns")
    if path.name != DEFAULT_FILE and not match:
        raise SkillError(f"{path.name}: needs a 'match' block (only {DEFAULT_FILE} may leave it out)")

    body = parts.group(2)
    heading = _CHECKS_HEADING.search(body)
    if heading is None:
        raise SkillError(f"{path.name}: needs a '## Checks' section")
    checks: List[Check] = []
    for line in body[heading.end():].splitlines():
        line = line.strip()
        if not line:
            continue
        found = _CHECK_LINE.match(line)
        if found is None:
            raise SkillError(f"{path.name}: not a check line: {line!r}. Use '- [wajib] id: question' or '- id: question'")
        if any(check.id == found["id"] for check in checks):
            raise SkillError(f"{path.name}: check id '{found['id']}' is used twice")
        checks.append(Check(found["id"], bool(found["mandatory"]), found["question"].strip()))
    if not checks:
        raise SkillError(f"{path.name}: the '## Checks' section is empty")
    return Skill(
        name=str(head["name"]).strip()[:64],
        match={str(k): v.strip() for k, v in match.items()},
        context=body[: heading.start()].strip(),
        checks=tuple(checks),
        digest=hashlib.sha256(raw).hexdigest()[:12],
    )


def load_skills(directory: Path) -> List[Skill]:
    """Every skill in ``<directory>/skills``, in file-name order, with ``default.md`` last."""
    folder = Path(directory) / "skills"
    if not (folder / DEFAULT_FILE).is_file():
        raise SkillError(f"{DEFAULT_FILE}: is missing in {folder}")
    others = sorted((p for p in folder.glob("*.md") if p.name != DEFAULT_FILE), key=lambda p: p.name)
    return [_load_skill(path) for path in [*others, folder / DEFAULT_FILE]]


def select_skill(skills: Sequence[Skill], alert: Mapping[str, Any]) -> Skill:
    """The first skill with a matching field, else the default (the last one)."""
    for skill in skills[:-1]:
        for field_name, pattern in skill.match.items():
            value = alert.get(field_name)
            if isinstance(value, str) and fnmatch.fnmatchcase(value.lower(), pattern.lower()):
                return skill
    return skills[-1]
