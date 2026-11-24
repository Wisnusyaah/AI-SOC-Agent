"""Secrets in config.json are sealed with Windows DPAPI, opened transparently, and migrated from plain text."""

import json
import sys

import pytest

from src.core import config_storage, protected
from src.core.config_storage import load_raw_config, read_config_file, save_raw_config, update_raw_section

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is a Windows feature")

CLIENT_ID = "0123456789abcdef0123456789abcdef"
SECRET = "S3cretS3cretS3cretS3cretS3cretS3cret0"
CONFIG = {
    "edr": {"base_url": "https://api.us-2.crowdstrike.com", "api_key": CLIENT_ID,
            "additional_params": {"client_secret": SECRET, "read_only": True}},
    "llm": {"provider": "openai", "openai": {"base_url": "https://api.openai.com/v1", "api_key": "sk-real-key-value", "model": "gpt-4o"},
            "custom": {"api_key": ""}, "openrouter": {"api_key": "your-openrouter-key-here"}},
    "mcp": {"port": 8082, "api_token": "mcp-token-value-1234567890"},
    "web": {"username": "admin", "password": "$argon2id$v=19$m=65536,t=3,p=4$abc$def", "session_secret": "s" * 48},
    "database": {"url": "postgresql://samigpt:db-password@localhost:5432/samigpt"},
}


@pytest.fixture
def on(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMIGPT_SECRET_PROTECTION", "auto")
    path = tmp_path / "config.json"
    monkeypatch.setattr(config_storage, "CONFIG_FILE", str(path))
    return path


def on_disk(path):
    return json.loads(path.read_text(encoding="utf-8"))


@windows_only
def test_values_round_trip_and_are_not_readable_in_the_file(on):
    save_raw_config(json.loads(json.dumps(CONFIG)))
    text = on.read_text(encoding="utf-8")
    for secret in (CLIENT_ID, SECRET, "sk-real-key-value", "mcp-token-value-1234567890", "db-password", "s" * 48):
        assert secret not in text
    assert on_disk(on)["edr"]["api_key"].startswith(protected.PREFIX)
    assert load_raw_config() == CONFIG  # the app sees plain values


@windows_only
def test_only_secrets_are_sealed(on):
    save_raw_config(json.loads(json.dumps(CONFIG)))
    disk = on_disk(on)
    assert disk["edr"]["base_url"] == "https://api.us-2.crowdstrike.com"  # not a secret: stays readable
    assert disk["edr"]["additional_params"]["read_only"] is True
    assert disk["web"]["password"] == CONFIG["web"]["password"]  # already an Argon2 hash
    assert disk["llm"]["custom"]["api_key"] == ""  # empty
    assert disk["llm"]["openrouter"]["api_key"] == "your-openrouter-key-here"  # a placeholder
    assert disk["llm"]["openai"]["model"] == "gpt-4o"


@windows_only
def test_a_plain_text_file_is_sealed_the_first_time_it_is_read(on):
    on.write_text(json.dumps(CONFIG), encoding="utf-8")
    assert SECRET in on.read_text(encoding="utf-8")
    assert load_raw_config() == CONFIG
    text = on.read_text(encoding="utf-8")
    assert SECRET not in text and CLIENT_ID not in text  # migrated by that read alone
    assert load_raw_config() == CONFIG  # and still opens


@windows_only
def test_updating_one_section_keeps_the_other_secrets(on):
    save_raw_config(json.loads(json.dumps(CONFIG)))
    update_raw_section("general", {"debug": False})
    assert load_raw_config() == {**CONFIG, "general": {"debug": False}}
    assert SECRET not in on.read_text(encoding="utf-8")


@windows_only
def test_a_value_that_cannot_be_opened_becomes_empty_instead_of_breaking_start_up(on, caplog):
    save_raw_config(json.loads(json.dumps(CONFIG)))
    disk = on_disk(on)
    disk["edr"]["api_key"] = protected.PREFIX + "AAAA"  # damaged, or from another Windows account
    on.write_text(json.dumps(disk), encoding="utf-8")
    loaded = load_raw_config()
    assert loaded["edr"]["api_key"] == "" and loaded["edr"]["additional_params"]["client_secret"] == SECRET
    assert "Could not open the protected value at edr.api_key" in caplog.text


@windows_only
def test_the_mcp_factory_reads_sealed_files(on, monkeypatch):
    from src.mcp.factory import load_runtime_config

    monkeypatch.setenv("SAMIGPT_CONFIG_FILE", str(on))  # the factory has its own path lookup
    save_raw_config(json.loads(json.dumps(CONFIG)))
    config = load_runtime_config()
    # Not the file text: the Falcon credentials the client would use.
    assert config.edr.api_key == CLIENT_ID
    assert config.edr.additional_params["client_secret"] == SECRET


def test_protection_can_be_turned_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMIGPT_SECRET_PROTECTION", "off")
    path = tmp_path / "config.json"
    monkeypatch.setattr(config_storage, "CONFIG_FILE", str(path))
    save_raw_config(json.loads(json.dumps(CONFIG)))
    assert on_disk(path) == CONFIG
    assert protected.describe()["mode"] == "plaintext"


def test_a_sealed_value_from_windows_is_reported_not_crashed_elsewhere(monkeypatch):
    monkeypatch.setattr(protected.sys, "platform", "linux")
    assert protected.unprotect_tree({"api_key": protected.PREFIX + "AAAA"}) == {"api_key": ""}


def test_masked_display_values_are_never_sealed():
    """The UI shows 'abcd...wxyz'. If that ever came back, sealing it would destroy the real secret."""
    assert not protected.has_plaintext_secrets({"edr": {"api_key": "0123...cdef"}})
    assert not protected.has_plaintext_secrets({"edr": {"api_key": "••••••••"}})


def test_the_old_second_copy_of_the_secrets_is_off_by_default(tmp_path):
    import inspect

    assert inspect.signature(config_storage.save_config_to_file).parameters["save_both"].default is False
    assert inspect.signature(config_storage.update_config_dict).parameters["save_both"].default is False


@windows_only
def test_writes_do_not_leave_temporary_files_and_replace_atomically(on):
    for index in range(5):
        save_raw_config({"general": {"n": index}, **json.loads(json.dumps(CONFIG))})
    assert [p.name for p in on.parent.iterdir()] == ["config.json"]
    assert read_config_file(on)["general"]["n"] == 4
