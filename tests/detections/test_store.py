"""Detection store: ingest, dedupe, read side. Runs on SQLite, and on PostgreSQL when one is reachable."""

import os
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from src.db import engine as db_engine
from src.db.engine import session_scope
from src.db.models import Detection
from src.detections.store import DetectionStore, get_store

BASE = datetime(2026, 11, 19, 2, 0, tzinfo=timezone.utc)


def _iso(offset_minutes=0):
    return (BASE + timedelta(minutes=offset_minutes)).isoformat()


def det(det_id, *, endpoint="dev-001", minutes=0, severity="High", command="powershell.exe -enc AAAA",
        pid=4242, description="Suspicious PowerShell - [Execution / PowerShell]", file_hash="abc123"):
    """A detection shaped like what list_detections returns."""
    return {
        "id": det_id,
        "endpoint_id": endpoint,
        "created_at": _iso(minutes),
        "detection_type": "suspicious_activity",
        "severity": severity,
        "description": description,
        "file_hash": file_hash,
        "process": {"pid": pid, "name": "powershell.exe", "command_line": command, "user": "jdoe"},
    }


def _postgres_url():
    url = os.getenv("SAMIGPT_TEST_PG_URL") or db_engine._url_from_dotenv()
    if url and url.startswith(("postgres://", "postgresql")):
        return db_engine.normalize_url(url)
    return None


@pytest.fixture(params=["sqlite", "postgres"])
def make_store(request, tmp_path):
    """Build stores on the backend under test. PostgreSQL runs in a throwaway schema."""
    cleanups = []

    def factory(**kwargs):
        if request.param == "sqlite":
            engine = db_engine._create_engine(f"sqlite:///{(tmp_path / 'store.db').as_posix()}")
        else:
            url = _postgres_url()
            if not url:
                pytest.skip("no PostgreSQL available (set SAMIGPT_TEST_PG_URL or DATABASE_URL in .env)")
            db_engine._ensure_libpq_on_windows()
            schema = f"test_{uuid.uuid4().hex[:12]}"
            try:
                admin = sa.create_engine(url)
                with admin.begin() as conn:
                    conn.execute(sa.text(f'CREATE SCHEMA "{schema}"'))
            except Exception as exc:
                pytest.skip(f"PostgreSQL not reachable: {type(exc).__name__}")
            engine = sa.create_engine(url, connect_args={"options": f"-c search_path={schema}"})

            def drop(admin=admin, schema=schema):
                with admin.begin() as conn:
                    conn.execute(sa.text(f'DROP SCHEMA "{schema}" CASCADE'))
                admin.dispose()

            cleanups.append(drop)
        cleanups.append(engine.dispose)
        return DetectionStore(engine, **kwargs)

    yield factory
    for cleanup in reversed(cleanups):
        cleanup()


@pytest.fixture
def store(make_store):
    return make_store()


# -- ingest ---------------------------------------------------------------
def test_a_new_detection_waits_for_triage(store):
    result = store.ingest([det("d1")])
    assert (result.new, result.duplicates, result.known) == (1, 0, 0)
    record = store.get("d1")
    assert record["state"] == "new"
    assert record["endpoint_id"] == "dev-001"
    assert record["severity_rank"] == 3
    assert record["created_at"] == "2026-11-19T02:00:00Z"
    assert record["payload"]["process"]["command_line"] == "powershell.exe -enc AAAA"


def test_the_same_falcon_id_is_stored_once(store):
    store.ingest([det("d1")])
    again = store.ingest([det("d1")], source="webhook")
    assert (again.new, again.duplicates, again.known) == (0, 0, 1)
    assert store.summary()["total"] == 1
    assert store.get("d1")["source"] == "poll"  # the first report wins


def test_a_repeat_of_the_same_incident_folds_into_the_original(store):
    store.ingest([det("d1", minutes=0)])
    result = store.ingest([
        det("d2", minutes=10, pid=9999),                                   # new PID
        det("d3", minutes=20, command="  PowerShell.exe   -ENC  AAAA "),   # case and spacing
    ])
    assert (result.new, result.duplicates) == (0, 2)
    original = store.get("d1")
    assert original["state"] == "new" and original["duplicate_count"] == 2
    for dup_id in ("d2", "d3"):
        dup = store.get(dup_id)
        assert dup["state"] == "duplicate" and dup["duplicate_of"] == "d1"
    summary = store.summary()
    assert summary["states"]["new"] == 1 and summary["states"]["duplicate"] == 2
    assert summary["duplicates_folded"] == 2


def test_a_repeat_after_the_window_is_a_new_incident(make_store):
    store = make_store(dedupe_window=timedelta(hours=24))
    store.ingest([det("d1", minutes=0)])
    result = store.ingest([det("d2", minutes=25 * 60)])
    assert (result.new, result.duplicates) == (1, 0)


def test_a_different_host_or_command_is_not_a_repeat(store):
    store.ingest([det("d1")])
    result = store.ingest([
        det("d2", endpoint="dev-002"),
        det("d3", command="powershell.exe -enc BBBB"),
        det("d4", file_hash="other-hash"),
    ])
    assert (result.new, result.duplicates) == (3, 0)


def test_the_oldest_of_a_batch_becomes_the_original(store):
    result = store.ingest([det("late", minutes=30), det("early", minutes=0), det("mid", minutes=15)])
    assert (result.new, result.duplicates) == (1, 2)
    assert store.get("early")["state"] == "new"
    assert store.get("late")["duplicate_of"] == "early"
    assert store.get("early")["duplicate_count"] == 2


def test_a_more_severe_repeat_raises_a_waiting_original(store):
    store.ingest([det("d1", severity="Low", minutes=0)])
    store.ingest([det("d2", severity="Critical", minutes=5)])
    original = store.get("d1")
    assert original["severity"] == "Critical" and original["severity_rank"] == 4


def _set_state(store, det_id, state):
    """What the job queue does when it picks a detection up or finishes it."""
    with session_scope(store.engine) as session:
        session.execute(sa.update(Detection).where(Detection.id == det_id).values(state=state))


def test_a_repeat_does_not_change_an_original_already_being_triaged(store):
    store.ingest([det("d1", severity="Low", minutes=0)])
    _set_state(store, "d1", "queued")
    store.ingest([det("d2", severity="Critical", minutes=5)])
    assert store.get("d1")["severity_rank"] == 1


def test_invalid_detections_are_counted_not_stored(store):
    result = store.ingest([{"id": "", "endpoint_id": "x"}, {"id": "d1"}, {"endpoint_id": "x"}, det("ok")])
    assert (result.new, result.invalid) == (1, 3)
    assert store.summary()["total"] == 1


def test_timestamps_are_normalised_to_utc(store):
    detection = det("d1")
    detection["created_at"] = "2026-11-19T09:00:00+07:00"  # 02:00 UTC
    store.ingest([detection])
    assert store.get("d1")["created_at"] == "2026-11-19T02:00:00Z"
    other = det("d2", endpoint="dev-009")
    other["created_at"] = "2026-11-19T02:00:00Z"
    store.ingest([other])
    assert store.get("d2")["created_at"] == "2026-11-19T02:00:00Z"


# -- repeats of a triaged incident -----------------------------------------
def test_a_triaged_incident_is_not_triaged_again_when_it_repeats(store):
    store.ingest([det("d1", minutes=0)])
    _set_state(store, "d1", "done")
    again = store.ingest([det("d2", minutes=30)])
    assert (again.new, again.duplicates) == (0, 1)
    assert store.get("d1")["duplicate_count"] == 1
    assert store.get("d1")["state"] == "done"


# -- concurrency ----------------------------------------------------------
def test_concurrent_ingest_of_the_same_detection_stores_it_once(store):
    batch = [det("same", minutes=0)]
    outcomes, errors = [], []

    def worker():
        try:
            outcomes.append(store.ingest(batch))
        except Exception as exc:  # pragma: no cover
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors, errors
    assert sum(o.new for o in outcomes) == 1
    assert store.summary()["total"] == 1


# -- read side ------------------------------------------------------------
def test_list_filters_and_summary(store):
    store.ingest([det("a", endpoint="h1", minutes=0), det("a2", endpoint="h1", minutes=2),
                  det("b", endpoint="h2", minutes=5)])
    assert {d["id"] for d in store.list()} == {"a", "a2", "b"}
    assert [d["id"] for d in store.list(state="duplicate")] == ["a2"]
    assert [d["id"] for d in store.list(endpoint_id="h2")] == ["b"]
    assert store.list(limit=1)[0]["id"] == "b"  # newest first
    assert store.get("missing") is None

    summary = store.summary()
    assert summary["states"] == {"new": 2, "queued": 0, "done": 0, "failed": 0, "duplicate": 1}
    assert summary["total"] == 3
    assert summary["oldest_waiting"] == "2026-11-19T02:00:00Z"


def test_polling_a_known_alert_again_refreshes_its_status_and_resolution(store):
    store.ingest([dict(det("d1"), status="new")])
    again = store.ingest([dict(det("d1"), status="closed", resolution="false_positive")])
    assert (again.known, again.new) == (1, 0)
    row = store.get("d1")
    assert row["payload"]["status"] == "closed" and row["payload"]["resolution"] == "false_positive"
    assert row["state"] == "new" and row["attempts"] == 0
    assert store.summary()["total"] == 1  # refreshed, not duplicated


def test_a_poll_that_lacks_the_fields_does_not_erase_what_is_known(store):
    store.ingest([dict(det("d1"), status="closed", resolution="false_positive")])
    store.ingest([det("d1")])
    assert store.get("d1")["payload"]["resolution"] == "false_positive"


def _on(det_id, created_at, command):
    return {**det(det_id, command=command), "created_at": created_at}


def test_daily_counts_cover_every_day_and_fold_repeats(make_store):
    store = make_store()
    now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    assert [day["count"] for day in store.daily_counts(now=now)] == [0] * 7
    store.ingest([
        _on("a", "2026-12-06T01:00:00+00:00", "one"),
        _on("a-again", "2026-12-06T01:05:00+00:00", "one"),  # a repeat of "a"
        _on("b", "2026-12-06T23:59:00+00:00", "two"),
        _on("c", "2026-12-07T00:00:00+00:00", "three"),
        _on("old", "2026-11-29T10:00:00+00:00", "four"),
        _on("first-day", "2026-12-01T00:00:00+00:00", "five"),
    ])
    days = store.daily_counts(now=now)
    assert [day["date"] for day in days] == [f"2026-12-0{n}" for n in range(1, 8)]
    assert [day["count"] for day in days] == [1, 0, 0, 0, 0, 2, 1]
    assert len(store.daily_counts(days=2, now=now)) == 2


def test_the_process_tree_id_is_kept_and_filled_in_later():
    store = get_store()
    store.ingest([det("d1")])
    assert store.get("d1")["payload"].get("aggregate_id") is None
    store.ingest([dict(det("d1"), aggregate_id="aggind:dev-001:1")])
    assert store.get("d1")["payload"]["aggregate_id"] == "aggind:dev-001:1"


def test_refresh_updates_what_falcon_says_and_ignores_unknown_ids():
    store = get_store()
    store.ingest([det("d1")])
    found = store.refresh([{"id": "d1", "status": "closed", "resolution": "false_positive"}, {"id": "nope"}])
    assert found == 1
    payload = store.get("d1")["payload"]
    assert (payload["status"], payload["resolution"]) == ("closed", "false_positive")


def test_what_falcon_did_is_kept_and_refreshed():
    store = get_store()
    store.ingest([det("d1")])
    store.refresh([{"id": "d1", "disposition": "Prevention, process was blocked from execution."}])
    assert store.get("d1")["payload"]["disposition"] == "Prevention, process was blocked from execution."
