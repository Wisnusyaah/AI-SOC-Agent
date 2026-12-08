from datetime import datetime, timezone

from src.detections.store import get_store
from src.triage.queue import get_queue
from src.triage.reconciliation import ReconciliationScheduler


def test_reconciliation_enqueues_stored_detections_without_a_falcon_poll():
    get_store().ingest([{
        "id": "alert-recovery-1",
        "endpoint_id": "endpoint-1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "severity": "High",
        "description": "Recovery test",
    }])

    expired, queued = ReconciliationScheduler(get_queue()).run_once()

    assert expired == 0
    assert queued == 1
    assert get_queue().summary()["states"]["queued"] == 1
