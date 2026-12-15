"""Redactor: what the model must not see (analyst decisions) and must not receive (e-mail addresses)."""

import copy
import time

from src.triage.redact import ANALYST_DECISION_KEYS, Redactor


def test_emails_are_replaced_by_numbered_tokens():
    redactor = Redactor()
    assert redactor.text("A@x.com and a@X.COM and c@y.org") == "<email-1> and <email-1> and <email-2>"  # case-insensitive
    assert redactor.report()["emails_masked"] == 2


def test_a_non_json_error_string_is_masked_too():
    assert "@" not in Redactor().text("Falcon error for jane.doe@corp.id: 403")


def test_the_same_address_keeps_its_token_across_calls_and_jobs_number_independently():
    first = Redactor()
    assert first.text("x@a.io") == "<email-1>"
    assert first.text("y@a.io then x@a.io") == "<email-2> then <email-1>"
    assert Redactor().text("y@a.io") == "<email-1>"


def test_analyst_keys_are_removed_from_alert_like_objects_only():
    data = {
        "detection": {"status": "closed", "comments": [{"value": "ok"}], "severity": "High"},
        "detections": [{"id": "1", "status": "closed", "resolution": "false_positive"}],
        "falcon_alert": {"status": "closed", "tags": ["x"], "device": {"status": "contained", "hostname": "H"}},
        "endpoint": {"status": "normal"},
    }
    redactor = Redactor()
    out = redactor.tool_result(data)
    assert out["detection"] == {"severity": "High"}
    assert out["detections"] == [{"id": "1"}]
    assert out["falcon_alert"] == {"device": {"status": "contained", "hostname": "H"}}  # host state survives
    assert out["endpoint"] == {"status": "normal"}
    assert redactor.report()["fields_hidden"] == 6
    assert {"status", "resolution", "comments", "tags"} <= ANALYST_DECISION_KEYS


def test_emails_inside_nested_values_are_masked_and_the_input_is_not_mutated():
    data = {"falcon_alert": {"comments": [{"value": "see a@x.com"}], "user": "b@y.org", "n": [1, "c@z.net"]}}
    before = copy.deepcopy(data)
    out = Redactor().tool_result(data)
    assert data == before
    assert "@" not in str(out)


def test_switches_off_pass_data_through():
    redactor = Redactor(hide_analyst_decisions=False, mask_emails=False)
    data = {"detection": {"status": "closed", "who": "a@x.com"}}
    assert redactor.tool_result(data) == data
    assert redactor.text("a@x.com") == "a@x.com"
    assert redactor.blind is False
    assert redactor.report() == {"emails_masked": 0, "fields_hidden": 0, "masking": False}


def test_large_text_is_fast():
    text = " ".join(f"user{i}@corp.id filler words" for i in range(20000))
    assert len(text) > 500_000
    started = time.monotonic()
    out = Redactor().text(text)
    assert time.monotonic() - started < 2.0
    assert "@" not in out


def test_the_report_says_whether_masking_was_on():
    """Zero masked addresses must not look the same as 'masking was off'."""
    assert Redactor().report()["masking"] is True
    assert Redactor(mask_emails=False).report()["masking"] is False


# -- review fix #3: forms of address the first version missed --------------------------------------
import pytest  # noqa: E402


@pytest.mark.parametrize("text, expected", [
    ("josé.garcía@corp.id", "<email-1>"),
    ("see josé.garcía@corp.id now", "see <email-1> now"),
    ("a@bücher.de", "<email-1>"),
    ("bob%40corp.com", "<email-1>"),
    ("BOB%40CORP.COM", "<email-1>"),
    ("mailto:x@y.co?subject=1", "mailto:<email-1>?subject=1"),
])
def test_more_address_forms_are_masked_completely(text, expected):
    assert Redactor().text(text) == expected


def test_an_address_and_its_url_encoded_form_share_a_token():
    assert Redactor().text("bob@corp.com and bob%40corp.com") == "<email-1> and <email-1>"


def test_a_huge_word_without_an_at_sign_is_not_quadratic():
    started = time.monotonic()
    Redactor().text("a" * 1_000_000)
    assert time.monotonic() - started < 2.0


def test_the_singular_comment_field_is_removed_too():
    """A real closed Falcon alert carries the analyst's note twice: a comments[] list AND a plain comment string.
    Removing only the list let the note reach the model (seen in a real run)."""
    data = {"detection": {"falcon_alert": {
        "comment": "Reinstall laptop", "comments": [{"value": "Reinstall laptop"}], "severity": 90,
    }}}
    out = Redactor().tool_result(data)
    assert out == {"detection": {"falcon_alert": {"severity": 90}}}
    assert "Reinstall" not in str(out)


def test_restore_puts_the_first_spelling_back():
    redactor = Redactor()
    assert redactor.text("Jane@Corp.id and jane@corp.id") == "<email-1> and <email-1>"
    assert redactor.restore("akun <email-1>, lain <email-7>") == "akun Jane@Corp.id, lain <email-7>"
