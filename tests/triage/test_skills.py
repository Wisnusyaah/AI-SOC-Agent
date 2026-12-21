"""soul.md and the skill files: loading, errors, and how a skill is chosen for an alert."""

from pathlib import Path

import pytest

from src.triage.skills import SkillError, agent_dir, load_skills, load_soul, select_skill

REPO = Path(__file__).resolve().parents[2]


def skill_text(name, match=None, checks="- [wajib] aktor: Siapa?\n- terkait: Ada alert lain?\n"):
    head = f"---\nname: {name}\n"
    if match:
        head += "match:\n" + "".join(f'  {key}: "{value}"\n' for key, value in match.items())
    return head + "---\nKonteks singkat.\n\n## Checks\n" + checks


def build(tmp_path, files, soul="Jawab singkat."):
    (tmp_path / "skills").mkdir()
    for name, text in files.items():
        (tmp_path / "skills" / name).write_text(text, encoding="utf-8")
    if soul is not None:
        (tmp_path / "soul.md").write_text(soul, encoding="utf-8")
    return tmp_path


DEFAULT = {"default.md": skill_text("default")}


def test_loads_checks_with_their_mandatory_flag(tmp_path):
    skill = load_skills(build(tmp_path, DEFAULT))[0]
    assert skill.name == "default" and skill.context == "Konteks singkat."
    assert [(c.id, c.mandatory, c.question) for c in skill.checks] == [
        ("aktor", True, "Siapa?"), ("terkait", False, "Ada alert lain?")]
    assert load_soul(tmp_path) == "Jawab singkat."


def test_files_are_matched_in_name_order_and_default_is_last(tmp_path):
    folder = build(tmp_path, {
        **DEFAULT,
        "50-generic.md": skill_text("generic", {"name": "*Custom*"}),
        "10-dlp.md": skill_text("dlp", {"rule_group_name": "*DLP*"}),
    })
    skills = load_skills(folder)
    assert [s.name for s in skills] == ["dlp", "generic", "default"]
    both = {"name": "MacCustomTemplate", "rule_group_name": "Block DLP removal"}
    assert select_skill(skills, both).name == "dlp"


def test_matching_is_case_insensitive_and_any_field_is_enough(tmp_path):
    skills = load_skills(build(tmp_path, {
        **DEFAULT, "10-dlp.md": skill_text("dlp", {"rule_group_name": "*DLP*", "rule_instance_name": "*dlpvendor*"}),
    }))
    assert select_skill(skills, {"rule_group_name": "mac dlp guard"}).name == "dlp"
    assert select_skill(skills, {"rule_instance_name": "DlpVendor removal"}).name == "dlp"


def test_nothing_matches_or_no_fields_gives_default(tmp_path):
    skills = load_skills(build(tmp_path, {**DEFAULT, "10-dlp.md": skill_text("dlp", {"rule_group_name": "*DLP*"})}))
    assert select_skill(skills, {"rule_group_name": "Example Group"}).name == "default"
    assert select_skill(skills, {}).name == "default"
    assert select_skill(skills, {"rule_group_name": None}).name == "default"


@pytest.mark.parametrize("text", [
    "no front matter at all\n## Checks\n- a: b\n",
    "---\nmatch:\n  name: \"x\"\n---\n## Checks\n- a: b\n",                      # no name
    "---\nname: x\nmatch:\n  name: \"x\"\n---\nnothing to check\n",               # no checks
    skill_text("x", {"name": "x"}, "- a: satu\n- a: dua\n"),                       # duplicate id
    skill_text("x", {"name": "x"}, "- Not A Valid Line\n"),                        # unparsable check
    skill_text("x"),                                                               # not default, no match
    "---\nname: [broken\n---\n## Checks\n- a: b\n",                                # bad YAML
])
def test_a_broken_file_is_an_error_naming_it(tmp_path, text):
    folder = build(tmp_path, {**DEFAULT, "20-broken.md": text})
    with pytest.raises(SkillError, match="20-broken.md"):
        load_skills(folder)


def test_missing_default_or_soul_is_an_error(tmp_path):
    folder = build(tmp_path, {"10-dlp.md": skill_text("dlp", {"name": "x"})}, soul=None)
    with pytest.raises(SkillError, match="default.md"):
        load_skills(folder)
    with pytest.raises(SkillError, match="soul.md"):
        load_soul(folder)


def test_the_digest_changes_with_the_file(tmp_path):
    folder = build(tmp_path, DEFAULT)
    first = load_skills(folder)[0].digest
    (folder / "skills" / "default.md").write_text(skill_text("default") + "- baru: Apa lagi?\n", encoding="utf-8")
    second = load_skills(folder)[0].digest
    assert len(first) == 12 and first != second


def test_the_agent_folder_can_be_moved(monkeypatch, tmp_path):
    monkeypatch.delenv("SAMIGPT_AGENT_DIR", raising=False)
    assert agent_dir() == REPO / "agent"
    monkeypatch.setenv("SAMIGPT_AGENT_DIR", str(tmp_path))
    assert agent_dir() == tmp_path


def test_the_shipped_files_load_and_route_real_alert_fields():
    from src.triage.agent_files import AgentFiles, SkillDraft, compose_skill

    skills = load_skills(REPO / "agent")
    soul = load_soul(REPO / "agent")
    assert soul
    assert "confidence score" not in soul.lower()
    route = lambda alert: select_skill(skills, alert).name  # noqa: E731
    assert route({"name": "MacCustomTemplateCriticalPattern", "rule_group_name": "Example DLP Rule Group"}) == "dlp-removal"
    assert route({"name": "DemoMediumPattern", "display_name": "TestTriggerMedium"}) == "sensor-test"
    assert route({"display_name": "TestTriggerCritical"}) == "sensor-test"
    assert route({"cmdline": "bash -c crowdstrike_test_high"}) == "sensor-test"
    assert route({"description": "A low level detection was triggered on this process for testing purposes."}) == "sensor-test"
    assert route({"filename": "eicar.com", "tactic": "Machine Learning"}) == "sensor-test"
    assert route({"name": "MacCustomTemplateInformationalPattern", "rule_group_name": "Example Group"}) == "custom-ioa"
    assert route({"name": "VolumeShadowSnapshotDeleted"}) == "default"
    assert route({"name": "MLSensorFPMLowest", "tactic": "Machine Learning", "technique": "Sensor-based ML"}) == "ml-file"
    mandatory = {s.name: [c.id for c in s.checks if c.mandatory] for s in skills}
    assert mandatory["ml-file"] == ["file", "asal", "tindakan_falcon"]
    assert mandatory["sensor-test"] == ["pemicu", "aktor", "anomali"]
    assert mandatory["dlp-removal"] == ["aktor", "aksi"]
    assert mandatory["custom-ioa"] == ["rule", "tindakan_falcon", "keabsahan"]
    assert mandatory["default"] == ["aktor", "aksi"]
    default = next(skill for skill in skills if skill.name == "default")
    assert [check.id for check in default.checks] == ["aktor", "aksi", "dampak", "terkait", "reputasi"]
    dlp = next(skill for skill in skills if skill.name == "dlp-removal")
    dlp_izin = next(check for check in dlp.checks if check.id == "izin")
    assert not dlp_izin.mandatory
    assert "bukan bukti tindakan tidak diizinkan" in dlp.context
    assert "Jangan memilih `suspicious` hanya karena bukti izin tidak tersedia" in dlp.context

    # Every shipped skill must stay editable via the Agent UI limits (check length, context length, match fields).
    for item in AgentFiles(REPO / "agent").overview()["skills"]:
        assert item["error"] is None
        compose_skill(SkillDraft(
            name=item["name"], order=item["order"], match=item["match"],
            context=item["context"], checks=item["checks"],
        ))


def test_sensor_test_skill_classifies_clean_tests_as_false_positive_and_forbids_tuning():
    skills = load_skills(REPO / "agent")
    skill = select_skill(skills, {"name": "DemoCriticalPattern"})

    assert skill.name == "sensor-test"
    assert "false_positive" in skill.context
    assert "JANGAN PERNAH merekomendasikan exclusion" in skill.context
    assert "TestTrigger*" in skill.context
    anomali = next(check for check in skill.checks if check.id == "anomali")
    assert anomali.mandatory and "answered" in anomali.question


def test_ml_file_skill_treats_build_tools_as_examples_and_requires_positive_benign_context():
    skills = load_skills(REPO / "agent")
    skill = select_skill(skills, {"tactic": "Machine Learning"})

    assert skill.name == "ml-file"
    assert "daftar tool ini hanya contoh" in skill.context
    assert "artefak legitimate yang konsisten dengan asal dan konteks pembuatannya" in skill.context
    assert "Ketiadaan hit threat intel saja tidak cukup" in skill.context
    assert "MalwareBazaar" in skill.context
    assert "proses penulis" in skill.context
    perilaku = next(check for check in skill.checks if check.id == "perilaku")
    assert "status answered" in perilaku.question
    reputasi = next(check for check in skill.checks if check.id == "reputasi")
    assert "proses penulis" in reputasi.question
