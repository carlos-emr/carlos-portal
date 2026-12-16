"""The footer audit store's refusals: a folder, a date or a stored outcome it will not accept.

`tests/test_footer_audit.py` shows the store working and its main failure modes; this file adds the
smaller checks, each paired with an input that passes. All data is FAKE.
"""

import json

import pytest

from carlos_patient_portal.footer_audit import (
    FooterAuditAttempt,
    FooterAuditStore,
    FooterAuditUnavailableError,
)


@pytest.fixture
def store(tmp_path):
    tmp_path.chmod(0o700)
    return FooterAuditStore(str(tmp_path), "default")


def outcome_file(tmp_path, attempt):
    return tmp_path / attempt.date / attempt.hour / (attempt.attempt_id + ".outcome.json")


def test_the_audit_folder_must_be_an_absolute_path(tmp_path):
    with pytest.raises(FooterAuditUnavailableError):
        FooterAuditStore("relative/audit-folder", "default")
    assert FooterAuditStore(str(tmp_path), "default") is not None
    # No folder at all is allowed: the store then has nothing to write to or list.
    assert FooterAuditStore(None, "default") is not None


@pytest.mark.parametrize("day", ["20261216", "2026-W51-3", "2026-12-6", "2026-12-16T00:00"])
def test_a_day_that_is_not_the_canonical_date_text_is_refused(store, day):
    with pytest.raises(FooterAuditUnavailableError):
        store.list_attempts(day=day)
    assert store.list_attempts(day="2026-12-16")["attempts"] == []


def test_an_attempt_id_that_is_not_an_attempt_id_has_no_hour_folder(store):
    attempt = store.prepare_skipped("mfa", "freshness")
    assert len(attempt.hour) == 2 and attempt.hour.isdigit()
    for bad in ["", "not-an-attempt", attempt.attempt_id + "x", "../" + attempt.attempt_id]:
        with pytest.raises(FooterAuditUnavailableError):
            _hour = FooterAuditAttempt(attempt.date, bad).hour


def corrupted_outcome(store, tmp_path, **changes):
    """A skipped-footer attempt whose stored outcome is changed the way the test asks."""
    attempt = store.prepare_skipped("mfa", "freshness")
    store.record_outcome(attempt, "accepted")
    path = outcome_file(tmp_path, attempt)
    value = json.loads(path.read_text())
    value.update(changes)
    path.write_text(json.dumps(value))
    return attempt


def test_a_stored_outcome_is_read_back_as_written(store, tmp_path):
    attempt = corrupted_outcome(store, tmp_path)
    item = store.list_attempts(day=attempt.date)["attempts"][0]
    assert item["status"] == "accepted"
    assert item["status_at"].endswith("Z")


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "delivered"},  # not one of accepted, failed or unknown
        {"status": 7},
        {"status_at": "yesterday"},  # not a time
        {"status_at": "2026-12-16T10:00:00+00:00"},  # a time, but not written in UTC with a Z
        {"status_at": "2026-12-16T10:00:00"},  # no zone at all
        {"status_at": None},
        {"schema": 2},
        {"attempt_id": "00000000000000000000-FAKE"},
    ],
    ids=[
        "unknown-status",
        "status-not-text",
        "status-at-not-a-time",
        "status-at-without-z",
        "status-at-no-zone",
        "status-at-missing",
        "wrong-schema",
        "other-attempt",
    ],
)
def test_a_stored_outcome_that_is_not_exactly_what_the_store_writes_is_refused(
    store, tmp_path, changes
):
    attempt = corrupted_outcome(store, tmp_path, **changes)
    with pytest.raises(FooterAuditUnavailableError):
        store.list_attempts(day=attempt.date)
