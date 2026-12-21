"""Writing soul and skill files from the console: nothing the worker cannot read, nothing outside the folder, nothing lost."""

import os
import shutil
from pathlib import Path

import pytest

from src.triage import agent_files as module
from src.triage.agent_files import (
    STALE_MESSAGE, AgentFileError, AgentFiles, Conflict, NotFound, SkillDraft, compose_skill,
)
from src.triage.skills import load_skills, load_soul, parse_skill, select_skill

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def folder(tmp_path):
    target = tmp_path / "agent"
    shutil.copytree(REPO / "agent", target, ignore=shutil.ignore_patterns("history"))
    return target


@pytest.fixture
def files(folder):
    return AgentFiles(folder)


def draft(name="ransomware", order=20, **changes):
    values = dict(
        name=name, order=order, match=[{"field": "name", "pattern": "*Shadow*"}], context="Konteks.",
        checks=[{"id": "aktor", "mandatory": True, "question": "Siapa?"},
                {"id": "terkait", "mandatory": False, "question": "Alert lain?"}],
    )
    values.update(changes)
    return SkillDraft(**values)


def skill_of(files, name):
    return next(s for s in files.overview()["skills"] if s["name"] == name)


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


AWKWARD = 'Kata "kutip", titik: dua # pagar - strip, C:\\Windows\\x é 中 {kurung} [siku] | > &'


def test_compose_then_load_keeps_awkward_text():
    text = compose_skill(draft(
        context=f"- {AWKWARD}\n\n### Sub judul\nbaris # dua",
        match=[{"field": "rule_group_name", "pattern": "*" + AWKWARD}, {"field": "tactic", "pattern": "- *: #"}],
        checks=[{"id": "c1", "mandatory": True, "question": f"- {AWKWARD}"}],
    ))
    skill = parse_skill(text.encode("utf-8"), "20-ransomware.md")
    assert skill.context == f"- {AWKWARD}\n\n### Sub judul\nbaris # dua"
    assert skill.match == {"rule_group_name": "*" + AWKWARD, "tactic": "- *: #"}
    assert skill.checks[0].question == f"- {AWKWARD}" and skill.checks[0].mandatory


@pytest.mark.parametrize("changes, named", [
    ({"name": ""}, "Nama"), ({"name": "Besar"}, "Nama"), ({"name": "a" * 41}, "Nama"), ({"name": "a b"}, "Nama"),
    ({"order": 0}, "Urutan"), ({"order": 100}, "Urutan"), ({"order": None}, "Urutan"),
    ({"match": []}, "kondisi"),
    ({"match": [{"field": "Name", "pattern": "x"}]}, "Field"),
    ({"match": [{"field": "name", "pattern": ""}]}, "Pola"),
    ({"match": [{"field": "name", "pattern": "x" * 201}]}, "Pola"),
    ({"match": [{"field": "name", "pattern": "a\nb"}]}, "Pola"),
    ({"match": [{"field": "name", "pattern": "a"}, {"field": "name", "pattern": "b"}]}, "sekali"),
    ({"context": "x" * 4001}, "Konteks"),
    ({"context": "satu\n## Checks\ndua"}, "Konteks"),
    ({"context": "## checks  "}, "Konteks"),
    ({"checks": []}, "cek"),
    ({"checks": [{"id": f"c{i}", "mandatory": False, "question": "?"} for i in range(31)]}, "cek"),
    ({"checks": [{"id": "A", "mandatory": False, "question": "?"}]}, "Id"),
    ({"checks": [{"id": "a" * 41, "mandatory": False, "question": "?"}]}, "Id"),
    ({"checks": [{"id": "a", "mandatory": False, "question": "?"}] * 2}, "dua kali"),
    ({"checks": [{"id": "a", "mandatory": False, "question": "  "}]}, "Pertanyaan"),
    ({"checks": [{"id": "a", "mandatory": False, "question": "x" * 301}]}, "Pertanyaan"),
    ({"checks": [{"id": "a", "mandatory": False, "question": "x\ny"}]}, "Pertanyaan"),
    ({"checks": [{"id": "a", "mandatory": False, "question": "x\u2028- b: y"}]}, "Pertanyaan"),
])
def test_each_limit_is_enforced_naming_the_field(changes, named):
    with pytest.raises(AgentFileError, match=named):
        compose_skill(draft(**changes))


def test_create_writes_the_numbered_file_the_worker_selects(files, folder):
    result = files.create_skill(draft(order=5))
    assert result["target"] == "ransomware" and result["old_digest"] is None
    assert (folder / "skills" / "05-ransomware.md").is_file()
    skills = load_skills(folder)
    chosen = select_skill(skills, {"name": "VolumeShadowSnapshotDeleted"})
    assert chosen.name == "ransomware" and chosen.digest == result["new_digest"]
    listed = skill_of(files, "ransomware")
    assert listed["order"] == 5 and listed["match"] == [{"field": "name", "pattern": "*Shadow*"}]
    assert listed["checks"][0] == {"id": "aktor", "mandatory": True, "question": "Siapa?"}


def test_the_overview_lists_the_shipped_files_in_the_loaders_order(files):
    data = files.overview()
    assert [s["name"] for s in data["skills"]] == ["dlp-removal", "sensor-test", "ml-file", "custom-ioa", "default"]
    assert data["skills"][-1]["default"] is True and data["skills"][-1]["order"] is None
    assert data["soul"]["text"] and data["soul"]["error"] is None and "rule_group_name" in data["match_fields"]


@pytest.mark.parametrize("name", ["dlp-removal", "default"])
def test_a_duplicate_or_reserved_name_is_refused(files, folder, name):
    before = snapshot(folder)
    with pytest.raises(AgentFileError, match="sudah dipakai"):
        files.create_skill(draft(name=name))
    assert snapshot(folder) == before


@pytest.mark.parametrize("bad", ["../x", "..", "a/b", "a\\b", "", "X", "a.md", "soul/../.."])
def test_a_name_or_version_that_leaves_the_folder_is_refused(files, folder, bad):
    before = snapshot(folder.parent)
    for call in (
        lambda: files.create_skill(draft(name=bad)),
        lambda: files.update_skill(bad, draft(), "x"),
        lambda: files.delete_skill(bad, "x"),
        lambda: files.history(bad),
        lambda: files.read_version(bad, "20261201-101010-0123456789ab-o10.md"),
        lambda: files.read_version("soul", bad),
        lambda: files.restore("dlp-removal", f"{bad}.md"),
        lambda: files.prompt(bad),
    ):
        with pytest.raises(AgentFileError):
            call()
    assert snapshot(folder.parent) == before


def test_update_renames_when_order_or_name_changes_and_keeps_history(files, folder):
    old = skill_of(files, "dlp-removal")
    original = (folder / "skills" / "10-dlp-removal.md").read_bytes()
    result = files.update_skill("dlp-removal", draft(name="dlp-baru", order=15), old["digest"])
    assert result == {"target": "dlp-baru", "old_digest": old["digest"], "new_digest": skill_of(files, "dlp-baru")["digest"]}
    assert not (folder / "skills" / "10-dlp-removal.md").exists() and (folder / "skills" / "15-dlp-baru.md").is_file()
    (version,) = files.history("dlp-removal")
    assert version["digest"] == old["digest"]
    assert files.read_version("dlp-removal", version["version"]).encode("utf-8") == original


def test_renaming_onto_another_skill_is_refused(files, folder):
    before = snapshot(folder)
    with pytest.raises(AgentFileError, match="sudah dipakai"):
        files.update_skill("dlp-removal", draft(name="custom-ioa"), skill_of(files, "dlp-removal")["digest"])
    assert snapshot(folder) == before


def test_a_stale_digest_is_refused_and_the_file_untouched(files, folder):
    digest = skill_of(files, "dlp-removal")["digest"]
    path = folder / "skills" / "10-dlp-removal.md"
    path.write_bytes(path.read_bytes() + b"- tangan: Ditambah manual?\n")
    before = snapshot(folder)
    soul_digest = files.overview()["soul"]["digest"]
    (folder / "soul.md").write_text("diubah di tempat lain", encoding="utf-8")
    before = snapshot(folder)
    for call in (
        lambda: files.update_skill("dlp-removal", draft(name="dlp-removal", order=10), digest),
        lambda: files.delete_skill("dlp-removal", digest),
        lambda: files.save_soul("baru", soul_digest),
    ):
        with pytest.raises(Conflict) as refused:
            call()
        assert str(refused.value) == STALE_MESSAGE == "File sudah berubah, muat ulang."
    assert snapshot(folder) == before


def test_default_keeps_its_name_and_has_no_match(files, folder):
    digest = skill_of(files, "default")["digest"]
    changed = draft(name="default", order=None, match=[], context="Baru.")
    files.update_skill("default", changed, digest)
    assert load_skills(folder)[-1].context == "Baru."
    digest = skill_of(files, "default")["digest"]
    for bad in (draft(name="lain", order=None, match=[]), draft(name="default", order=3, match=[]),
                draft(name="default", order=None)):
        with pytest.raises(AgentFileError, match="default"):
            files.update_skill("default", bad, digest)


def test_default_cannot_be_deleted(files, folder):
    with pytest.raises(AgentFileError, match="default"):
        files.delete_skill("default", skill_of(files, "default")["digest"])
    assert (folder / "skills" / "default.md").is_file()


def test_delete_then_restore_brings_back_the_same_bytes_and_order(files, folder):
    path = folder / "skills" / "10-dlp-removal.md"
    original = path.read_bytes()
    result = files.delete_skill("dlp-removal", skill_of(files, "dlp-removal")["digest"])
    assert result["new_digest"] is None and not path.exists()
    assert files.overview()["deleted"] == ["dlp-removal"]
    (version,) = files.history("dlp-removal")
    restored = files.restore("dlp-removal", version["version"])
    assert path.read_bytes() == original and restored["old_digest"] is None
    assert files.overview()["deleted"] == []


def test_restore_saves_the_current_version_first(files):
    first = skill_of(files, "custom-ioa")["digest"]
    files.update_skill("custom-ioa", draft(name="custom-ioa", order=50), first)
    second = skill_of(files, "custom-ioa")["digest"]
    (version,) = files.history("custom-ioa")
    result = files.restore("custom-ioa", version["version"])
    assert result == {"target": "custom-ioa", "old_digest": second, "new_digest": first}
    assert {v["digest"] for v in files.history("custom-ioa")} == {first, second}


def test_soul_save_history_and_restore(files, folder):
    original = load_soul(folder)
    digest = files.overview()["soul"]["digest"]
    files.save_soul("Persona baru: tegas.\r\nBaris dua é.", digest)
    assert load_soul(folder) == "Persona baru: tegas.\nBaris dua é."
    (version,) = files.history("soul")
    assert version["digest"] == digest and version["saved_at"]
    files.restore("soul", version["version"])
    assert load_soul(folder) == original
    for bad in ("", "   ", "x" * 8001):
        with pytest.raises(AgentFileError, match="Soul"):
            files.save_soul(bad, files.overview()["soul"]["digest"])


def test_a_hand_broken_file_is_listed_with_its_error_and_others_still_save(files, folder):
    (folder / "skills" / "30-rusak.md").write_text("tanpa front matter", encoding="utf-8")
    broken = skill_of(files, "rusak")
    assert "30-rusak.md" in broken["error"] and broken["order"] == 30 and broken["checks"] == []
    files.update_skill("custom-ioa", draft(name="custom-ioa", order=50), skill_of(files, "custom-ioa")["digest"])
    with pytest.raises(AgentFileError, match="rusak"):
        files.update_skill("rusak", draft(name="rusak", order=30), broken["digest"])
    files.delete_skill("rusak", broken["digest"])
    assert [s["name"] for s in files.overview()["skills"]] == ["dlp-removal", "sensor-test", "ml-file", "custom-ioa", "default"]


def test_a_failed_write_leaves_the_old_file(files, folder, monkeypatch):
    before = snapshot(folder / "skills")
    digest = skill_of(files, "dlp-removal")["digest"]

    def refuse(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(module.os, "replace", refuse)
    with pytest.raises(AgentFileError, match="tidak bisa ditulis"):
        files.update_skill("dlp-removal", draft(name="dlp-removal", order=10), digest)
    assert snapshot(folder / "skills") == before  # no half-written file left behind


def test_the_prompt_preview_contains_the_fixed_rules_soul_and_skill(files, folder):
    text = files.prompt("dlp-removal")
    assert "These rules are fixed" in text and "## Skill: dlp-removal" in text and load_soul(folder) in text
    with pytest.raises(NotFound):
        files.prompt("tidak-ada")


def test_unknown_targets_are_not_found(files):
    with pytest.raises(NotFound):
        files.update_skill("tidak-ada", draft(name="tidak-ada"), "x")
    with pytest.raises(NotFound):
        files.read_version("soul", "20261201-101010-0123456789ab-o0.md")
    assert files.history("tidak-ada") == []


def test_the_folder_defaults_to_the_configured_one(monkeypatch, folder):
    monkeypatch.setenv("SAMIGPT_AGENT_DIR", str(folder))
    assert AgentFiles().directory == folder
    assert os.path.isdir(AgentFiles().directory)


def test_restore_never_overwrites_another_skill_that_took_the_file_name(files, folder):
    files.delete_skill("dlp-removal", skill_of(files, "dlp-removal")["digest"])
    (version,) = files.history("dlp-removal")
    other = (folder / "skills" / "50-custom-ioa.md").read_bytes()
    (folder / "skills" / "10-dlp-removal.md").write_bytes(other.replace(b"name: custom-ioa", b"name: lain"))
    before = snapshot(folder / "skills")
    with pytest.raises(AgentFileError, match="sudah dipakai"):
        files.restore("dlp-removal", version["version"])
    assert snapshot(folder / "skills") == before


def test_a_deleted_default_file_can_be_restored(files, folder):
    files.update_skill("default", draft(name="default", order=None, match=[]), skill_of(files, "default")["digest"])
    (version,) = files.history("default")
    (folder / "skills" / "default.md").unlink()  # removed by hand
    files.restore("default", version["version"])
    assert load_skills(folder)[-1].name == "default"
