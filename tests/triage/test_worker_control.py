import pytest

from src.triage.worker_control import WorkerControlStore


def test_control_state_defaults_to_enabled_and_persists_components_independently():
    store = WorkerControlStore()

    controls = store.get()
    assert controls["poller_enabled"] is True and controls["worker_enabled"] is True
    assert controls["poll_interval_seconds"] == 120
    assert controls["hours_back"] == 24 and controls["include_closed"] is False
    assert controls["max_alerts"] == 200 and controls["concurrency"] == 2
    assert controls["ngsiem_max_window_hours"] == 168
    assert controls["settings_configured"] is False
    assert store.set_enabled("poller", False)["poller_enabled"] is False
    assert store.set_enabled("worker", False)["worker_enabled"] is False
    assert store.set_enabled("poller", True)["poller_enabled"] is True
    assert store.get()["worker_enabled"] is False


def test_settings_are_saved_and_cli_defaults_do_not_overwrite_dashboard_settings():
    store = WorkerControlStore()
    initial = {
        "poll_interval_seconds": 300,
        "hours_back": 72,
        "include_closed": True,
        "max_alerts": 10,
        "concurrency": 3,
        "ngsiem_max_window_hours": 72,
    }

    saved = store.update_settings(initial)
    assert {key: saved[key] for key in initial} == initial
    assert saved["settings_configured"] is True

    store.initialize_settings({
        "poll_interval_seconds": 120,
        "hours_back": 24,
        "include_closed": False,
        "max_alerts": 200,
        "concurrency": 2,
        "ngsiem_max_window_hours": 168,
    })
    assert {key: store.get()[key] for key in initial} == initial


def test_settings_reject_ngsiem_window_above_the_hard_maximum():
    store = WorkerControlStore()
    with pytest.raises(ValueError, match="ngsiem_max_window_hours"):
        store.update_settings({
            "poll_interval_seconds": 120,
            "hours_back": 24,
            "include_closed": False,
            "max_alerts": 200,
            "concurrency": 2,
            "ngsiem_max_window_hours": 720,
        })


def test_settings_reject_invalid_ngsiem_window_values():
    store = WorkerControlStore()
    settings = {
        "poll_interval_seconds": 120,
        "hours_back": 24,
        "include_closed": False,
        "max_alerts": 200,
        "concurrency": 2,
        "ngsiem_max_window_hours": 24,
    }
    for invalid in (0, 1.5, True):
        with pytest.raises(ValueError, match="ngsiem_max_window_hours"):
            store.update_settings({**settings, "ngsiem_max_window_hours": invalid})


def test_control_store_rejects_unknown_components_and_non_boolean_values():
    store = WorkerControlStore()

    with pytest.raises(ValueError, match="Unknown triage component"):
        store.set_enabled("api", True)
    with pytest.raises(ValueError, match="must be a boolean"):
        store.set_enabled("worker", "false")
