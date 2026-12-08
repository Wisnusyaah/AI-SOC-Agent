from datetime import datetime, timezone

import pytest

from src.integrations.edr.falcon.ngsiem_query import validate_ngsiem_query
from src.triage.ngsiem import build_ngsiem_query_prompt, build_ngsiem_window


def test_query_keeps_llm_filters_host_scoped_and_adds_fixed_result_cap():
    assert validate_ngsiem_query(
        'aid="dev-001" AND event_simpleName="ProcessRollup2" AND FileName="powershell.exe"',
        expected_endpoint_id="dev-001",
    ) == (
        'aid="dev-001" AND event_simpleName="ProcessRollup2" AND FileName="powershell.exe" | head(100)'
    )


@pytest.mark.parametrize(
    "query,expected_endpoint_id",
    [
        ('aid="dev-001" OR aid="*"', "dev-001"),
        ('aid="dev-002" AND FileName="powershell.exe"', "dev-001"),
        ('aid="dev-001" | select(*)', "dev-001"),
        ('aid="dev-001"; delete()', "dev-001"),
        ('aid="dev-001" AND FileName="x" OR aid="*"', "dev-001"),
        ('aid="dev-001" AND aid="dev-002"', "dev-001"),
        ('aid="dev-001" AND FileName="a" AND FileName="b"', "dev-001"),
    ],
)
def test_query_rejects_unscoped_or_unsupported_cql(query, expected_endpoint_id):
    with pytest.raises(ValueError):
        validate_ngsiem_query(query, expected_endpoint_id=expected_endpoint_id)


@pytest.mark.parametrize("endpoint_id", ["", "dev' OR aid=*", "device id", "aid=*", "x" * 129])
def test_query_rejects_invalid_endpoint_ids(endpoint_id):
    with pytest.raises(ValueError, match="valid Falcon endpoint ID"):
        validate_ngsiem_query('aid="dev-001"', expected_endpoint_id=endpoint_id)


def test_query_prompt_marks_alert_content_as_untrusted_and_requires_exact_endpoint():
    prompt = build_ngsiem_query_prompt("dev-001", '{"endpoint_id": "dev-001"}', "{}", "{}")
    assert 'Backend-validated endpoint ID (use this exact value in the leading aid filter): "dev-001"' in prompt
    assert "<alert_data>" in prompt and "<host_summary>" in prompt


def test_query_accepts_up_to_five_filters_and_rejects_more():
    filters = " AND ".join(f'Field{index}="value{index}"' for index in range(5))
    query = validate_ngsiem_query(f'aid="dev-001" AND {filters}', expected_endpoint_id="dev-001")
    assert query.endswith(" | head(100)")

    too_many = f'aid="dev-001" AND {filters} AND LastField="value"'
    with pytest.raises(ValueError, match="at most 5"):
        validate_ngsiem_query(too_many, expected_endpoint_id="dev-001")


def test_window_is_24_hours_centered_on_alert_timestamp_and_normalized_to_utc():
    start, end = build_ngsiem_window(
        "2026-11-19T02:14:09-05:00",
        datetime(2026, 11, 20, tzinfo=timezone.utc),
    )
    assert (start, end) == ("2026-11-18T19:14:09Z", "2026-11-19T19:14:09Z")


def test_window_accepts_naive_timestamps_as_utc():
    start, end = build_ngsiem_window(
        datetime(2026, 11, 19, 2, 14, 9),
        datetime(2026, 11, 20, tzinfo=timezone.utc),
    )
    assert (start, end) == ("2026-11-18T14:14:09Z", "2026-11-19T14:14:09Z")


def test_window_clips_future_end_at_now():
    start, end = build_ngsiem_window(
        "2026-11-19T02:14:09Z",
        datetime(2026, 11, 19, 2, 14, 9, tzinfo=timezone.utc),
    )
    assert (start, end) == ("2026-11-18T14:14:09Z", "2026-11-19T02:14:09Z")


def test_invalid_timestamp_uses_a_current_utc_window():
    start, end = build_ngsiem_window(
        "invalid",
        datetime(2026, 11, 19, 2, 14, 9, tzinfo=timezone.utc),
    )
    parsed_start = datetime.fromisoformat(start.replace("Z", "+00:00"))
    parsed_end = datetime.fromisoformat(end.replace("Z", "+00:00"))
    assert parsed_start.tzinfo == timezone.utc
    assert (parsed_end - parsed_start).total_seconds() == 43200
