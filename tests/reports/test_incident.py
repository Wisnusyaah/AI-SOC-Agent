"""Which stored alerts make up one incident."""

from types import SimpleNamespace

import pytest

from src.detections.store import get_store
from src.reports.incident import load_incident, refresh_from_falcon, telemetry_events
from tests.reports.helpers import alert, engine, triage, triage_all


def ids(incident):
    return [item.record["id"] for item in incident.members], [r["id"] for r in incident.related]


def test_alerts_of_one_process_tree_are_one_incident():
    get_store().ingest([alert("a", "T"), alert("b", "T", minutes=5), alert("c", "U", minutes=10),
                        alert("d", "T", endpoint="dev-002")])
    assert ids(load_incident(engine(), "a")) == (["a", "b"], ["c"])


def test_related_means_same_host_within_24_hours():
    get_store().ingest([alert("a", "T"), alert("c", "U", minutes=1440), alert("e", "V", minutes=1441)])
    assert ids(load_incident(engine(), "a"))[1] == ["c"]


def test_ticked_related_alerts_join_and_others_are_refused():
    get_store().ingest([alert("a", "T"), alert("c", "U", minutes=10), alert("d", "T", endpoint="dev-002")])
    assert ids(load_incident(engine(), "a", ["c"])) == (["a", "c"], [])
    with pytest.raises(ValueError):
        load_incident(engine(), "a", ["d"])


def test_an_alert_without_a_tree_id_stands_alone():
    get_store().ingest([alert("a"), alert("b", minutes=5)])
    assert ids(load_incident(engine(), "a")) == (["a"], ["b"])
    assert load_incident(engine(), "nope") is None


def test_a_repeat_is_counted_not_listed():
    get_store().ingest([alert("a", "T", command="same")])
    get_store().ingest([alert("a2", "T", command="same", minutes=1)])
    incident = load_incident(engine(), "a")
    assert ids(incident) == (["a"], [])
    assert incident.members[0].record["duplicate_count"] == 1


def test_a_repeat_from_another_tree_uses_the_originals_finding():
    get_store().ingest([alert("a", "U", command="same")])
    triage("a")
    get_store().ingest([alert("a2", "T", command="same", minutes=1), alert("b", "T", minutes=2)])
    incident = load_incident(engine(), "b")
    assert ids(incident)[0] == ["a2", "b"]
    assert incident.members[0].finding["detection_id"] == "a"
    assert incident.members[0].finding["recommendations"][0]["detail"] == "Decode it"
    assert incident.members[1].finding is None


class FakeFalcon:
    def __init__(self, error=None, **raws):
        self.raws, self.error = raws, error

    def get_detections_by_ids(self, detection_ids):
        if self.error:
            raise self.error
        return [SimpleNamespace(id=i, raw=self.raws[i]) for i in detection_ids if i in self.raws]


def test_refresh_fills_the_tree_id_from_falcon():
    get_store().ingest([alert("a"), alert("b", minutes=5)])
    client = FakeFalcon(a={"aggregate_id": "T", "status": "closed", "pattern_disposition_description": "Detection."},
                        b={"aggregate_id": "T"})
    assert refresh_from_falcon(get_store(), client, "a") is True
    assert ids(load_incident(engine(), "a"))[0] == ["a", "b"]
    assert get_store().get("a")["payload"]["status"] == "closed"
    assert get_store().get("a")["payload"]["disposition"] == "Detection."


def test_refresh_without_falcon_changes_nothing():
    get_store().ingest([alert("a")])
    before = get_store().get("a")
    assert refresh_from_falcon(get_store(), None, "a") is False
    assert refresh_from_falcon(get_store(), FakeFalcon(error=RuntimeError("down")), "a") is False
    assert get_store().get("a") == before


def test_events_are_numbered_in_time_order_and_capped():
    base = 1_795_000_000_000  # epoch milliseconds
    events = [{"@id": "late", "@timestamp": str(base + 5000)}, {"@id": "early", "timestamp": base},
              {"@id": "none"}]
    get_store().ingest([alert("a", "T"), alert("b", "T", minutes=1)])
    # The second finding carries the first event again: it is listed once.
    triage_all({"a": {"ngsiem": {"events": events}}, "b": {"ngsiem": {"events": events[:1]}}})
    members = load_incident(engine(), "a").members
    found = telemetry_events(members)
    assert [(e.id, e.fields["@id"]) for e in found] == [("E1", "early"), ("E2", "late")]
    assert found[0].alert_id == "a" and found[0].at.tzinfo is not None
    assert len(telemetry_events(members, limit=1)) == 1


def test_ticking_an_alert_that_is_already_a_member_is_not_an_error():
    # The page listed it as related; a later read from Falcon showed it belongs to the same tree.
    get_store().ingest([alert("a", "T"), alert("b", "T", minutes=5)])
    assert ids(load_incident(engine(), "a", ["b"]))[0] == ["a", "b"]
