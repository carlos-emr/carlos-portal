# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.

"""The footer audit's record checks, one field at a time, each beside an accepted control.

The audit is the clinic's evidence of which footer each email carried. A record that is not
exactly what the store wrote (a changed field, a stray file, a folder others can read) makes the
whole listing unavailable, never a shorter or quietly corrected one: CARLOS shows "unavailable"
rather than an audit with a hole in it. `test_footer_audit` covers the store's main paths; these
reach the field checks it leaves. FAKE footer only.
"""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from carlos_patient_portal import footer_audit
from carlos_patient_portal.footer_audit import FooterAuditStore, FooterAuditUnavailableError
from tests.footer_support import fake_footer


@pytest.fixture
def store(tmp_path):
    tmp_path.chmod(0o700)
    return FooterAuditStore(str(tmp_path), "default")


def record(tmp_path, attempt, suffix=".prepared.json"):
    return tmp_path / attempt.date / attempt.hour / (attempt.attempt_id + suffix)


def footer_file(tmp_path, revision):
    return tmp_path / footer_audit.FOOTERS_DIRECTORY / (revision + ".json")


def rewrite(path, change):
    """Change one stored record in place, keeping its private mode."""
    value = json.loads(path.read_text())
    change(value)
    path.write_text(json.dumps(value))


def unavailable(store, day):
    with pytest.raises(FooterAuditUnavailableError):
        store.list_attempts(day=day)


def at(monkeypatch, *instants):
    """Prepare attempts at the given UTC (hour, minute) of 28 Oct 2026, one clock read each."""
    values = iter(
        int(datetime(2026, 10, 28, hour, minute, tzinfo=UTC).timestamp()) * 1_000_000_000 + n
        for n, (hour, minute) in enumerate(instants)
    )
    monkeypatch.setattr(footer_audit, "time", SimpleNamespace(time_ns=lambda: next(values)))


# --- what the store is given ------------------------------------------------------------------


def test_a_relative_directory_is_refused_and_an_absolute_one_kept(tmp_path):
    with pytest.raises(FooterAuditUnavailableError):
        FooterAuditStore("relative/audit", "default")
    FooterAuditStore(str(tmp_path), "default")


def test_a_day_must_be_written_the_one_iso_way(store):
    # Python reads "20261028" as the same day; the store names folders one way only.
    unavailable(store, "20261028")
    assert store.list_attempts(day="2026-10-28")["attempts"] == []


@pytest.mark.parametrize(("kind", "clinic"), [("newsletter", "default"), ("mfa", "another-clinic")])
def test_an_unknown_kind_or_another_clinics_footer_writes_nothing(store, tmp_path, kind, clinic):
    with pytest.raises(FooterAuditUnavailableError):
        store.prepare(fake_footer(clinic_id=clinic), kind)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", ["sent", "", None])
def test_an_outcome_must_be_one_of_the_three_and_nothing_else_is_written(store, tmp_path, status):
    attempt = store.prepare(fake_footer(), "mfa")
    with pytest.raises(FooterAuditUnavailableError):
        store.record_outcome(attempt, status)
    assert not record(tmp_path, attempt, ".outcome.json").exists()
    store.record_outcome(attempt, "unknown")
    assert store.list_attempts(day=attempt.date)["attempts"][0]["status"] == "unknown"


def test_a_record_too_large_to_store_is_refused_before_anything_is_published(
    store, tmp_path, monkeypatch
):
    # The clinic marker (a few bytes) fits; the footer record does not.
    monkeypatch.setattr(footer_audit, "MAX_FOOTER_PAYLOAD_BYTES", 64)
    with pytest.raises(FooterAuditUnavailableError):
        store.prepare(fake_footer(), "mfa")
    footers = tmp_path / footer_audit.FOOTERS_DIRECTORY
    assert list(footers.iterdir()) == []
    assert not any(path.name.startswith(".tmp-") for path in tmp_path.rglob("*"))


# --- what the store finds on disk -------------------------------------------------------------


def test_a_folder_others_can_read_is_refused(store, tmp_path):
    attempt = store.prepare(fake_footer(), "mfa")
    assert len(store.list_attempts(day=attempt.date)["attempts"]) == 1
    hour = record(tmp_path, attempt).parent
    hour.chmod(0o750)
    unavailable(store, attempt.date)


def test_a_stray_prepared_record_that_names_no_attempt_is_refused(store, tmp_path):
    attempt = store.prepare(fake_footer(), "mfa")
    folder = record(tmp_path, attempt).parent
    (folder / "notes.txt").write_text("FAKE")  # not a record: passed over
    assert len(store.list_attempts(day=attempt.date)["attempts"]) == 1
    stray = folder / "copy-of-attempt.prepared.json"
    stray.write_text("{}")
    stray.chmod(0o600)
    unavailable(store, attempt.date)


def test_a_record_that_is_not_json_is_refused(store, tmp_path):
    attempt = store.prepare(fake_footer(), "mfa")
    record(tmp_path, attempt).write_text("FAKE, not JSON")
    unavailable(store, attempt.date)


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v.update(extra="FAKE"),
        lambda v: v.update(schema=True),  # a bool is not the schema number
        lambda v: v.update(schema=1),  # the old day-level shape
        lambda v: v.update(attempt_id="0" * 20 + "-" + "0" * 32),  # another attempt's id
        lambda v: v.update(kind=7),
        lambda v: v.update(kind="newsletter"),
        lambda v: v.update(prepared_at=7),
        lambda v: v.update(footer_skipped="signature"),  # skipped yet names a footer
        lambda v: v.update(footer_revision=None, footer_skipped=7),
        lambda v: v.update(footer_revision=None, footer_skipped="not-a-reason"),
        lambda v: v.update(footer_revision=123),
        lambda v: v.update(footer_revision="ABC"),
    ],
)
def test_a_prepared_record_changed_in_any_field_is_refused(store, tmp_path, change):
    attempt = store.prepare(fake_footer(), "contact_change")
    assert len(store.list_attempts(day=attempt.date)["attempts"]) == 1
    rewrite(record(tmp_path, attempt), change)
    unavailable(store, attempt.date)


def test_a_prepared_time_must_be_its_ids_own_instant_not_just_its_day(store, tmp_path, monkeypatch):
    at(monkeypatch, (9, 5))
    attempt = store.prepare(fake_footer(), "mfa")
    path = record(tmp_path, attempt)
    assert json.loads(path.read_text())["prepared_at"] == "2026-10-28T09:05:00.000000Z"
    rewrite(path, lambda v: v.update(prepared_at="2026-10-28T09:06:00.000000Z"))
    unavailable(store, attempt.date)


def test_a_skip_is_only_believed_for_a_kind_that_may_skip(store, tmp_path):
    attempt = store.prepare_skipped("mfa", "transport")
    assert store.list_attempts(day=attempt.date)["attempts"][0]["footer_skipped"] == "transport"
    rewrite(record(tmp_path, attempt), lambda v: v.update(kind="contact_change"))
    unavailable(store, attempt.date)


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v.update(extra="FAKE"),
        lambda v: v.update(schema=True),
        lambda v: v.update(schema=2),
        lambda v: v.update(footer="FAKE"),
    ],
)
def test_a_stored_footer_changed_in_shape_is_refused(store, tmp_path, change):
    attempt = store.prepare(fake_footer(), "mfa")
    rewrite(footer_file(tmp_path, fake_footer().revision), change)
    unavailable(store, attempt.date)


def test_a_stored_footer_from_another_clinic_is_refused(store, tmp_path):
    attempt = store.prepare(fake_footer(), "mfa")
    # The revision hashes the footer's content, not its clinic: another clinic's identical
    # footer has the same name, so the clinic inside it is what tells them apart.
    path = footer_file(tmp_path, fake_footer().revision)
    rewrite(path, lambda v: v["footer"].update(clinic_id="another-clinic"))
    unavailable(store, attempt.date)


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v.update(extra="FAKE"),
        lambda v: v.update(schema=True),
        lambda v: v.update(schema=2),
        lambda v: v.update(attempt_id="0" * 20 + "-" + "0" * 32),
        lambda v: v.update(status=1),
        lambda v: v.update(status="sent"),
        lambda v: v.update(status_at=1),
        lambda v: v.update(status_at="FAKE, not a time"),
        lambda v: v.update(status_at="2026-10-28T09:05:00.000000+00:00"),  # UTC, not written "Z"
        lambda v: v.update(status_at="2026-10-28T09:05:00.000000+01:00"),  # not UTC
        lambda v: v.update(status_at="2026-10-28T09:05:00.000000"),  # no zone at all
    ],
)
def test_an_outcome_record_changed_in_any_field_is_refused(store, tmp_path, change):
    attempt = store.prepare(fake_footer(), "mfa")
    store.record_outcome(attempt, "accepted")
    assert store.list_attempts(day=attempt.date)["attempts"][0]["status"] == "accepted"
    rewrite(record(tmp_path, attempt, ".outcome.json"), change)
    unavailable(store, attempt.date)


def test_an_outcome_written_with_z_is_read_back(store, tmp_path):
    attempt = store.prepare(fake_footer(), "mfa")
    store.record_outcome(attempt, "failed")
    rewrite(
        record(tmp_path, attempt, ".outcome.json"),
        lambda v: v.update(status_at="2026-10-28T09:05:00.000000Z"),
    )
    item = store.list_attempts(day=attempt.date)["attempts"][0]
    assert (item["status"], item["status_at"]) == ("failed", "2026-10-28T09:05:00.000000Z")


# --- the response size bound --------------------------------------------------------------------


def page_size(page):
    return len(json.dumps(page, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def test_a_page_stops_before_the_response_bound_and_its_cursor_reaches_the_rest(store, monkeypatch):
    at(monkeypatch, (9, 5), (9, 6))
    first, second = store.prepare(fake_footer(), "mfa"), store.prepare(fake_footer(), "mfa")
    one = store.list_attempts(day=first.date, limit=1)
    assert [item["attempt_id"] for item in one["attempts"]] == [second.attempt_id]
    # Exactly one item fits; a second would not.
    monkeypatch.setattr(footer_audit, "MAX_FOOTER_RESPONSE_BYTES", page_size(one))
    page = store.list_attempts(day=first.date, limit=100)
    assert page == {**one, "next_before": second.attempt_id}
    rest = store.list_attempts(day=first.date, limit=100, before=page["next_before"])
    assert [item["attempt_id"] for item in rest["attempts"]] == [first.attempt_id]
    assert rest["next_before"] is None


def test_an_attempt_too_large_for_any_page_makes_the_listing_unavailable(store, monkeypatch):
    attempt = store.prepare(fake_footer(), "mfa")
    one = store.list_attempts(day=attempt.date)
    # The bound is checked with the item's own id as the cursor, before the page is known to end.
    largest = page_size({**one, "next_before": attempt.attempt_id})
    monkeypatch.setattr(footer_audit, "MAX_FOOTER_RESPONSE_BYTES", largest)
    assert store.list_attempts(day=attempt.date) == one
    monkeypatch.setattr(footer_audit, "MAX_FOOTER_RESPONSE_BYTES", largest - 1)
    unavailable(store, attempt.date)
