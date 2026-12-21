"""
Writing ``agent/soul.md`` and ``agent/skills/*.md`` for the console.

Three promises. Nothing is written that the worker cannot read: a composed file is parsed with the worker's own
parser first. Nothing is overwritten blind: a change names the version it was made from. Nothing is lost: the
previous content is copied to ``agent/history/<name>/`` before a file is changed, renamed or deleted.

The console sends names and version ids, never paths, and both are checked before any path is built.
Messages are shown to the user, in Bahasa Indonesia.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .prompt import build_system_prompt
from .skills import DEFAULT_FILE, Skill, SkillError, agent_dir, load_soul, parse_skill

STALE_MESSAGE = "File sudah berubah, muat ulang."
SOUL = "soul"
DEFAULT = "default"
MATCH_FIELDS = (
    "name", "display_name", "description", "cmdline",
    "rule_group_name", "rule_instance_name", "tactic", "technique", "filename",
)

MAX_SOUL = 8000
MAX_CONTEXT = 4000
MAX_PATTERN = 200
MAX_QUESTION = 300
MAX_CHECKS = 30

_NAME = re.compile(r"[a-z0-9-]{1,40}")
_FIELD = re.compile(r"[a-z0-9_]{1,40}")
_VERSION = re.compile(r"(\d{8}-\d{6})-([0-9a-f]{12})-o(\d{1,2})\.md")
_CHECKS_LINE = re.compile(r"^##[ \t]+Checks[ \t]*$", re.MULTILINE | re.IGNORECASE)
_ORDER_PREFIX = re.compile(r"^(\d{1,2})-")

_LOCK = threading.Lock()


class AgentFileError(ValueError):
    """The change cannot be made. The message is for the user."""


class Conflict(AgentFileError):
    """The file changed since the user opened it."""


class NotFound(AgentFileError):
    """No such skill or version."""


@dataclass
class SkillDraft:
    name: str
    order: Optional[int]
    match: List[Dict[str, str]] = field(default_factory=list)
    context: str = ""
    checks: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class _Entry:
    name: str
    path: Path
    raw: bytes
    skill: Optional[Skill]
    error: Optional[str]

    @property
    def order(self) -> Optional[int]:
        found = _ORDER_PREFIX.match(self.path.name)
        return int(found.group(1)) if found and self.path.name != DEFAULT_FILE else None


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:12]


def _text(value: Any) -> str:
    return str(value or "").replace("\r\n", "\n").replace("\r", "\n").strip()


def _one_line(value: str, what: str, limit: int) -> str:
    text = _text(value)
    if not text or len(text) > limit or len(text.splitlines()) > 1:
        raise AgentFileError(f"{what} harus diisi, satu baris, maksimal {limit} karakter.")
    return text


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise AgentFileError("Nama hanya boleh huruf kecil, angka, dan tanda '-', 1 sampai 40 karakter.")
    return name


def _file_name(name: str, order: Optional[int]) -> str:
    return DEFAULT_FILE if name == DEFAULT else f"{order:02d}-{name}.md"


def compose_skill(draft: SkillDraft) -> str:
    """The file for a draft. Raises AgentFileError naming the part that is wrong."""
    name = _check_name(draft.name)
    head: Dict[str, Any] = {"name": name}
    if name == DEFAULT:
        if draft.match or draft.order is not None:
            raise AgentFileError("Skill default tidak punya urutan maupun kondisi cocok.")
    else:
        if not isinstance(draft.order, int) or isinstance(draft.order, bool) or not 1 <= draft.order <= 99:
            raise AgentFileError("Urutan harus angka 1 sampai 99.")
        if not draft.match:
            raise AgentFileError("Isi minimal satu kondisi cocok.")
        match: Dict[str, str] = {}
        for row in draft.match:
            key = str(row.get("field") or "")
            if not _FIELD.fullmatch(key):
                raise AgentFileError("Field kondisi hanya boleh huruf kecil, angka, dan '_', maksimal 40 karakter.")
            if key in match:
                raise AgentFileError(f"Field '{key}' hanya boleh dipakai sekali.")
            match[key] = _one_line(row.get("pattern"), f"Pola untuk field '{key}'", MAX_PATTERN)
        head["match"] = match

    context = _text(draft.context)
    if len(context) > MAX_CONTEXT:
        raise AgentFileError(f"Konteks maksimal {MAX_CONTEXT} karakter.")
    if any(_CHECKS_LINE.match(line) for line in context.splitlines()):
        raise AgentFileError("Konteks tidak boleh berisi baris '## Checks'.")

    if not 1 <= len(draft.checks) <= MAX_CHECKS:
        raise AgentFileError(f"Daftar cek harus berisi 1 sampai {MAX_CHECKS} cek.")
    lines: List[str] = []
    seen = set()
    for check in draft.checks:
        check_id = str(check.get("id") or "")
        if not _FIELD.fullmatch(check_id):
            raise AgentFileError("Id cek hanya boleh huruf kecil, angka, dan '_', maksimal 40 karakter.")
        if check_id in seen:
            raise AgentFileError(f"Id '{check_id}' dipakai dua kali.")
        seen.add(check_id)
        question = _one_line(check.get("question"), f"Pertanyaan cek '{check_id}'", MAX_QUESTION)
        lines.append(f"- {'[wajib] ' if check.get('mandatory') else ''}{check_id}: {question}")

    front = yaml.safe_dump(head, allow_unicode=True, sort_keys=False, default_flow_style=False, width=10_000)
    return f"---\n{front}---\n{context}\n\n## Checks\n" + "\n".join(lines) + "\n"


class AgentFiles:
    def __init__(self, directory: Optional[Path] = None) -> None:
        self.directory = Path(directory) if directory else agent_dir()

    @property
    def _skills_dir(self) -> Path:
        return self.directory / "skills"

    @property
    def _soul_path(self) -> Path:
        return self.directory / "soul.md"

    # -- reading ------------------------------------------------------------
    def _entries(self) -> List[_Entry]:
        """Every skill file, readable or not, in the order the worker tries them (``default`` last)."""
        paths = sorted(self._skills_dir.glob("*.md"), key=lambda p: (p.name == DEFAULT_FILE, p.name))
        entries: List[_Entry] = []
        taken: Dict[str, str] = {}
        for path in paths:
            skill, error, raw = None, None, b""
            try:
                raw = path.read_bytes()
                skill = parse_skill(raw, path.name)
            except (OSError, SkillError) as exc:
                error = str(exc)
            name = skill.name if skill else _ORDER_PREFIX.sub("", path.stem)
            if name in taken:
                error = error or f"{path.name}: nama skill sama dengan {taken[name]}"
            taken.setdefault(name, path.name)
            entries.append(_Entry(name, path, raw, skill, error))
        return entries

    def _find(self, name: str) -> Optional[_Entry]:
        return next((entry for entry in self._entries() if entry.name == name), None)

    def _require(self, name: str) -> _Entry:
        if name != DEFAULT:
            _check_name(name)
        entry = self._find(name)
        if entry is None:
            raise NotFound(f"Skill '{name}' tidak ada.")
        return entry

    @staticmethod
    def _info(entry: _Entry) -> Dict[str, Any]:
        skill = entry.skill
        return {
            "name": entry.name,
            "file": entry.path.name,
            "order": entry.order,
            "default": entry.path.name == DEFAULT_FILE,
            "match": [{"field": k, "pattern": v} for k, v in skill.match.items()] if skill else [],
            "context": skill.context if skill else "",
            "checks": [{"id": c.id, "mandatory": c.mandatory, "question": c.question} for c in skill.checks] if skill else [],
            "digest": _digest(entry.raw),
            "error": entry.error,
        }

    def overview(self) -> Dict[str, Any]:
        soul: Dict[str, Any] = {"text": "", "digest": "", "error": None}
        try:
            raw = self._soul_path.read_bytes()
            soul["digest"] = _digest(raw)
            soul["text"] = load_soul(self.directory)
        except (OSError, SkillError) as exc:
            soul["error"] = str(exc)
        entries = self._entries()
        names = {entry.name for entry in entries}
        history = self.directory / "history"
        deleted = sorted(
            p.name for p in history.glob("*")
            if p.is_dir() and p.name != SOUL and p.name not in names and _NAME.fullmatch(p.name) and any(p.glob("*.md"))
        )
        return {"soul": soul, "skills": [self._info(e) for e in entries], "deleted": deleted,
                "match_fields": list(MATCH_FIELDS)}

    def prompt(self, name: str) -> str:
        entry = self._require(name)
        if entry.skill is None:
            raise AgentFileError(entry.error or "Skill tidak bisa dibaca.")
        try:
            soul = load_soul(self.directory)
        except SkillError as exc:
            raise AgentFileError(str(exc)) from exc
        return build_system_prompt(soul, entry.skill)

    # -- writing ------------------------------------------------------------
    @staticmethod
    def _write(path: Path, raw: bytes) -> None:
        """Atomic: the worker sees the old file or the new one, never half of it."""
        temp = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False) as handle:
                temp = handle.name
                handle.write(raw)
            os.replace(temp, path)
        except OSError as exc:
            if temp and os.path.exists(temp):
                os.unlink(temp)
            raise AgentFileError(f"File tidak bisa ditulis: {exc}") from exc

    def _keep(self, target: str, raw: bytes, order: Optional[int]) -> None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self._write(self.directory / "history" / target / f"{stamp}-{_digest(raw)}-o{order or 0}.md", raw)

    @staticmethod
    def _unchanged(raw: bytes, digest: str) -> None:
        if _digest(raw) != digest:
            raise Conflict(STALE_MESSAGE)

    @staticmethod
    def _result(target: str, old: Optional[bytes], new: Optional[bytes]) -> Dict[str, Any]:
        return {
            "target": target,
            "old_digest": None if old is None else _digest(old),
            "new_digest": None if new is None else _digest(new),
        }

    def _verified(self, draft: SkillDraft) -> bytes:
        """Compose, then read it back with the worker's parser: what is written is what was typed."""
        raw = compose_skill(draft).encode("utf-8")
        try:
            skill = parse_skill(raw, _file_name(draft.name, draft.order))
        except SkillError as exc:
            raise AgentFileError(f"File hasil isian tidak bisa dibaca: {exc}") from exc
        wanted = [(c["id"], bool(c.get("mandatory")), _text(c["question"])) for c in draft.checks]
        match = {row["field"]: _text(row["pattern"]) for row in draft.match}
        if [(c.id, c.mandatory, c.question) for c in skill.checks] != wanted or dict(skill.match) != match:
            raise AgentFileError("Isian berubah saat ditulis. Periksa karakter khusus di form.")
        return raw

    def save_soul(self, text: str, digest: str) -> Dict[str, Any]:
        text = _text(text)
        if not text or len(text) > MAX_SOUL:
            raise AgentFileError(f"Soul harus diisi, maksimal {MAX_SOUL} karakter.")
        with _LOCK:
            old = self._soul_path.read_bytes() if self._soul_path.is_file() else b""
            if old:
                self._unchanged(old, digest)
                self._keep(SOUL, old, None)
            new = (text + "\n").encode("utf-8")
            self._write(self._soul_path, new)
        return self._result(SOUL, old or None, new)

    def _refuse_taken(self, name: str, path: Path, current: Optional[Path] = None) -> None:
        """No other file may carry this name or sit where this skill is about to be written."""
        for entry in self._entries():
            if entry.path != current and (entry.name == name or entry.path == path):
                raise AgentFileError(f"Nama '{name}' sudah dipakai.")

    def create_skill(self, draft: SkillDraft) -> Dict[str, Any]:
        _check_name(draft.name)
        with _LOCK:
            if draft.name in (SOUL, DEFAULT):
                raise AgentFileError(f"Nama '{draft.name}' sudah dipakai.")
            raw = self._verified(draft)
            path = self._skills_dir / _file_name(draft.name, draft.order)
            self._refuse_taken(draft.name, path)
            self._write(path, raw)
        return self._result(draft.name, None, raw)

    def update_skill(self, name: str, draft: SkillDraft, digest: str) -> Dict[str, Any]:
        with _LOCK:
            entry = self._require(name)
            self._unchanged(entry.raw, digest)
            if entry.skill is None:
                raise AgentFileError(f"Skill '{name}' rusak dan tidak bisa diedit lewat form. {entry.error}")
            if name == DEFAULT and draft.name != DEFAULT:
                raise AgentFileError("Nama skill default tidak bisa diganti.")
            if name != DEFAULT and draft.name in (SOUL, DEFAULT):
                raise AgentFileError(f"Nama '{draft.name}' sudah dipakai.")
            raw = self._verified(draft)
            path = self._skills_dir / _file_name(draft.name, draft.order)
            self._refuse_taken(draft.name, path, current=entry.path)
            self._keep(entry.name, entry.raw, entry.order)
            self._write(path, raw)
            if path != entry.path:
                entry.path.unlink()
        return self._result(draft.name, entry.raw, raw)

    def delete_skill(self, name: str, digest: str) -> Dict[str, Any]:
        if name == DEFAULT:
            raise AgentFileError("Skill default tidak bisa dihapus.")
        with _LOCK:
            entry = self._require(name)
            self._unchanged(entry.raw, digest)
            self._keep(entry.name, entry.raw, entry.order)
            try:
                entry.path.unlink()
            except OSError as exc:
                raise AgentFileError(f"File tidak bisa dihapus: {exc}") from exc
        return self._result(name, entry.raw, None)

    # -- history ------------------------------------------------------------
    def _history_dir(self, target: str) -> Path:
        _check_name(target)  # "soul" and "default" are valid names too
        return self.directory / "history" / target

    def history(self, target: str) -> List[Dict[str, Any]]:
        versions = []
        for path in sorted(self._history_dir(target).glob("*.md"), key=lambda p: p.name, reverse=True):
            found = _VERSION.fullmatch(path.name)
            if found:
                saved = datetime.strptime(found.group(1), "%Y%m%d-%H%M%S")
                versions.append({"version": path.name, "saved_at": saved.strftime("%Y-%m-%d %H:%M:%S"), "digest": found.group(2)})
        return versions

    def _version(self, target: str, version: str) -> Path:
        folder = self._history_dir(target)
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise AgentFileError("Versi tidak valid.")
        path = folder / version
        if not path.is_file():
            raise NotFound("Versi itu tidak ada.")
        return path

    def read_version(self, target: str, version: str) -> str:
        return self._version(target, version).read_bytes().decode("utf-8", errors="replace")

    def restore(self, target: str, version: str) -> Dict[str, Any]:
        """Put an old version back. The current content, if any, goes into the history first."""
        with _LOCK:
            source = self._version(target, version)
            raw = source.read_bytes()
            if target == SOUL:
                if not raw.strip():
                    raise AgentFileError("Versi itu kosong.")
                old = self._soul_path.read_bytes() if self._soul_path.is_file() else None
                if old is not None:
                    self._keep(SOUL, old, None)
                self._write(self._soul_path, raw)
                return self._result(SOUL, old, raw)

            order = int(_VERSION.fullmatch(version).group(3)) or None
            if target != DEFAULT and order is None:
                order = 99
            path = self._skills_dir / _file_name(target, order)
            try:
                skill = parse_skill(raw, path.name)
            except SkillError as exc:
                raise AgentFileError(f"Versi itu tidak bisa dibaca: {exc}") from exc
            if skill.name != target:
                raise AgentFileError("Versi itu milik skill lain.")
            entry = self._find(target)
            self._refuse_taken(target, path, current=entry.path if entry else None)
            if entry is not None:
                self._keep(target, entry.raw, entry.order)
            self._write(path, raw)
            if entry is not None and entry.path != path:
                entry.path.unlink()
        return self._result(target, entry.raw if entry else None, raw)
