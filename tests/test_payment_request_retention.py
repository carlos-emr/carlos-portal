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

"""Paid, withdrawn and expired payment requests are deleted after seven years (#229).

The window, the day a request counts as ended for each state, the open requests that are never
touched, the batch limit, the one audit row of counts, the repeat run, the setting's bounds, the
command's output and the migration's downgrade guard. Every row is FAKE data.
"""

from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from carlos_patient_portal import cli
from carlos_patient_portal.config import (
    DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS,
    Settings,
)
from carlos_patient_portal.database import create_portal_engine
from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import (
    AUDIT_EVENT_PAYMENT_REQUEST_PURGE,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.payment_request_retention import (
    payment_request_cutoff,
    purge_retained_payment_requests,
)
from tests.support import alembic_config_for_tests, upgrade_to_head

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
CUTOFF = datetime(2019, 12, 15, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)

# (stored status, what the request counts as for retention)
ENDED_KINDS = [
    pytest.param("paid", "paid", id="paid"),
    pytest.param("withdrawn", "withdrawn", id="withdrawn"),
    pytest.param("sent", "expired", id="expired-unread"),
    pytest.param("read", "expired", id="expired-read"),
]


@pytest.fixture
def portal(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'retention.db'}"
    engine = create_portal_engine(database_url)
    upgrade_to_head(engine)
    with Session(engine) as session, session.begin():
        account = PatientPortalAccount(
            clinic_id="clinic-a",
            demographic_no=1234,
            username="fake.retention",
            email="fake.retention@example.test",
            password_hash="FAKE-unused-password-hash",
            status="active",
        )
        session.add(account)
        session.flush()
        account_id = account.id
    try:
        yield engine, database_url, account_id
    finally:
        engine.dispose()


def add_request(
    session: Session,
    account_id: int,
    serial: int,
    status: str,
    ended: datetime,
    *,
    replaces_request_id: int | None = None,
) -> int:
    """A request in `status` that ended at `ended`: paid, withdrawn or (sent/read) expired then.

    `replaces_request_id` names the withdrawn request the settlement job replaced with this one."""
    created = ended - timedelta(days=30)
    values: dict[str, object] = {
        "clinic_id": "clinic-a",
        "demographic_no": 1234,
        "account_id": account_id,
        "operation_id": f"FAKE-op-{serial}",
        "invoice_ref": f"FAKE-inv-{serial}",
        "category": "other",
        "payment_method": "clinic_instructions",
        "currency": "CAD",
        "amount_cents": 100,
        "tax_cents": 0,
        "status": status,
        "created_by": "Front Desk",
        "created_at": created,
        "due_on": created.date(),
        "expires_at": created + timedelta(days=90),
        "confirmed_at": created,
        "replaces_request_id": replaces_request_id,
    }
    if status == "paid":
        values["paid_at"] = ended
    elif status == "withdrawn":
        values.update(withdrawn_at=ended, withdrawn_by="Front Desk")
    else:
        values["expires_at"] = ended
        if status == "read":
            values["read_at"] = created + DAY
    request = PatientPortalPaymentRequest(**values)
    session.add(request)
    session.flush()
    return request.id


def remaining_ids(engine) -> set[int]:
    with Session(engine) as session:
        return set(session.scalars(select(PatientPortalPaymentRequest.id)))


def purge_events(engine) -> list[PatientPortalAuditEvent]:
    with Session(engine) as session:
        return list(
            session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == AUDIT_EVENT_PAYMENT_REQUEST_PURGE)
                .order_by(PatientPortalAuditEvent.id)
            )
        )


def purge(engine, **overrides):
    values = {"retention_years": 7, "batch_size": 1000, "now": NOW, "clinic_id": "clinic-a"}
    with Session(engine) as session, session.begin():
        return purge_retained_payment_requests(session, **{**values, **overrides})


# --- the window ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("status", "kind"), ENDED_KINDS)
def test_a_request_is_deleted_a_day_after_the_window_and_kept_a_day_before_it(
    portal, status: str, kind: str
) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        a_day_past = add_request(session, account_id, 1, status, CUTOFF - DAY)
        a_day_inside = add_request(session, account_id, 2, status, CUTOFF + DAY)

    result = purge(engine)

    assert remaining_ids(engine) == {a_day_inside}
    assert a_day_past not in remaining_ids(engine)
    assert (result.paid, result.withdrawn, result.expired) == tuple(
        1 if kind == name else 0 for name in ("paid", "withdrawn", "expired")
    )


@pytest.mark.parametrize(("status", "kind"), ENDED_KINDS)
def test_a_request_that_ended_exactly_at_the_window_is_kept(portal, status: str, kind: str) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        on_the_line = add_request(session, account_id, 1, status, CUTOFF)

    result = purge(engine)

    assert result.total == 0
    assert remaining_ids(engine) == {on_the_line}


def test_the_window_follows_the_configured_years(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        ten_years_and_a_day = add_request(
            session, account_id, 1, "paid", datetime(2016, 12, 14, 12, tzinfo=UTC)
        )
        nine_years_and_a_day = add_request(
            session, account_id, 2, "paid", datetime(2017, 12, 14, 12, tzinfo=UTC)
        )
        eight_years_and_a_day = add_request(
            session, account_id, 3, "paid", datetime(2018, 12, 14, 12, tzinfo=UTC)
        )

    after_fifteen = purge(engine, retention_years=15)
    after_ten = purge(engine, retention_years=10)
    after_nine = purge(engine, retention_years=9)
    after_eight = purge(engine, retention_years=8)

    assert after_fifteen.total == 0
    assert (after_ten.paid, after_nine.paid, after_eight.paid) == (1, 1, 1)
    assert remaining_ids(engine) == set()
    assert len({ten_years_and_a_day, nine_years_and_a_day, eight_years_and_a_day}) == 3


def test_the_cutoff_counts_calendar_years_and_a_leap_day_falls_back_to_the_28th() -> None:
    assert payment_request_cutoff(7, now=NOW) == CUTOFF
    assert payment_request_cutoff(7, now=datetime(2028, 2, 29, 9, 30, tzinfo=UTC)) == datetime(
        2021, 2, 28, 9, 30, tzinfo=UTC
    )
    assert payment_request_cutoff(8, now=datetime(2028, 2, 29, 9, 30, tzinfo=UTC)) == datetime(
        2020, 2, 29, 9, 30, tzinfo=UTC
    )
    assert payment_request_cutoff(7, now=datetime(2026, 12, 15, 12, 0)) == CUTOFF


# --- open requests are never touched ------------------------------------------------------------


def test_an_open_request_is_never_deleted_however_old_it_is(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        ancient_sent = add_request(session, account_id, 1, "sent", NOW + 30 * DAY)
        ancient_read = add_request(session, account_id, 2, "read", NOW + 30 * DAY)
        for request_id in (ancient_sent, ancient_read):
            request = session.get(PatientPortalPaymentRequest, request_id)
            request.created_at = NOW - timedelta(days=366 * 12)
            request.due_on = (NOW - timedelta(days=366 * 12)).date()
            if request.read_at is not None:
                request.read_at = request.created_at + DAY
        # Not yet confirmed by CARLOS, still before its expiry: open as far as retention goes.
        unconfirmed = add_request(session, account_id, 3, "sent", NOW + 5 * DAY)
        session.get(PatientPortalPaymentRequest, unconfirmed).confirmed_at = None

    result = purge(engine)

    assert result.total == 0
    assert remaining_ids(engine) == {ancient_sent, ancient_read, unconfirmed}
    assert purge_events(engine) == []


def test_a_request_that_expired_inside_the_window_is_kept_and_one_never_confirmed_is_deleted(
    portal,
) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        expired_recently = add_request(session, account_id, 1, "sent", NOW - 400 * DAY)
        never_confirmed = add_request(session, account_id, 2, "sent", CUTOFF - 5 * DAY)
        session.get(PatientPortalPaymentRequest, never_confirmed).confirmed_at = None

    result = purge(engine)

    assert result.expired == 1
    assert remaining_ids(engine) == {expired_recently}


def test_each_state_is_counted_under_its_own_name(portal) -> None:
    engine, _, account_id = portal
    old = CUTOFF - 10 * DAY
    with Session(engine) as session, session.begin():
        serial = 0
        for status, count in (("paid", 3), ("withdrawn", 2), ("sent", 1), ("read", 1)):
            for _ in range(count):
                serial += 1
                add_request(session, account_id, serial, status, old)

    result = purge(engine)

    assert (result.paid, result.withdrawn, result.expired) == (3, 2, 2)
    assert result.total == 7
    assert remaining_ids(engine) == set()


# --- a replaced request -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "ended"),
    [
        pytest.param("sent", NOW + 30 * DAY, id="open-replacement"),
        pytest.param("paid", NOW - DAY, id="recently-paid-replacement"),
    ],
)
def test_a_withdrawn_request_the_job_replaced_is_deleted_and_its_replacement_kept(
    portal, status: str, ended: datetime
) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        predecessor = add_request(session, account_id, 1, "withdrawn", CUTOFF - 10 * DAY)
        replacement = add_request(
            session, account_id, 2, status, ended, replaces_request_id=predecessor
        )

    result = purge(engine)

    assert (result.paid, result.withdrawn, result.expired) == (0, 1, 0)
    assert remaining_ids(engine) == {replacement}
    with Session(engine) as session:
        kept = session.get(PatientPortalPaymentRequest, replacement)
        assert kept is not None
        assert kept.status == status
        # The database cleared the link to the deleted request (ON DELETE SET NULL).
        assert kept.replaces_request_id is None
    assert purge(engine).total == 0


# --- batches ------------------------------------------------------------------------------------


def test_a_run_deletes_at_most_one_batch_lowest_id_first(portal) -> None:
    # Lowest id first is creation order, not the order the requests ended in.
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        ids = [
            add_request(session, account_id, serial, "paid", CUTOFF - (serial + 1) * DAY)
            for serial in range(5)
        ]

    first = purge(engine, batch_size=2)
    after_first = remaining_ids(engine)
    second = purge(engine, batch_size=2)
    third = purge(engine, batch_size=2)
    fourth = purge(engine, batch_size=2)

    assert first.total == 2
    assert after_first == set(ids[2:])
    assert (second.total, third.total, fourth.total) == (2, 1, 0)
    assert remaining_ids(engine) == set()
    assert [event.reason for event in purge_events(engine)] == [
        "paid=2 withdrawn=0 expired=0",
        "paid=2 withdrawn=0 expired=0",
        "paid=1 withdrawn=0 expired=0",
    ]


def test_the_batch_limit_covers_all_three_states_together(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - 3 * DAY)
        add_request(session, account_id, 2, "withdrawn", CUTOFF - 3 * DAY)
        add_request(session, account_id, 3, "sent", CUTOFF - 3 * DAY)

    result = purge(engine, batch_size=2)

    assert result.total == 2
    assert len(remaining_ids(engine)) == 1


def test_a_batch_size_below_one_is_refused(portal) -> None:
    engine, _, _ = portal
    with pytest.raises(ValueError, match="batch_size"):
        purge(engine, batch_size=0)


# --- the audit row ------------------------------------------------------------------------------


def test_a_run_that_deletes_writes_one_audit_row_of_counts_only(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY)
        add_request(session, account_id, 2, "withdrawn", CUTOFF - 4 * DAY)
        add_request(session, account_id, 3, "read", CUTOFF - 4 * DAY)
        add_request(session, account_id, 4, "paid", CUTOFF + 4 * DAY)

    purge(engine)

    (event,) = purge_events(engine)
    assert event.outcome == "success"
    assert event.actor_type == "system"
    assert event.actor == "retention"
    assert event.clinic_id == "clinic-a"
    assert event.resource_type == "payment_request"
    assert event.reason == "paid=1 withdrawn=1 expired=1"
    # Counts only: nothing that points back at a patient, an invoice or a request.
    assert event.resource_id is None
    assert event.demographic_no is None
    assert event.account_id is None
    assert event.invite_id is None
    assert event.client_reference_hash is None


def test_a_run_that_deletes_nothing_writes_no_audit_row(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF + 4 * DAY)

    result = purge(engine)

    assert result.total == 0
    assert purge_events(engine) == []


def test_a_dry_run_reports_what_would_go_and_changes_and_audits_nothing(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        ids = {
            add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY),
            add_request(session, account_id, 2, "withdrawn", CUTOFF - 4 * DAY),
        }

    dry = purge(engine, dry_run=True)

    assert (dry.paid, dry.withdrawn, dry.expired) == (1, 1, 0)
    assert remaining_ids(engine) == ids
    assert purge_events(engine) == []


def test_the_audit_row_rolls_back_with_the_deletes(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        keep = add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY)

    with pytest.raises(RuntimeError, match="FAKE failure after the purge"):
        with Session(engine) as session, session.begin():
            purge_retained_payment_requests(
                session, retention_years=7, batch_size=10, clinic_id="clinic-a", now=NOW
            )
            raise RuntimeError("FAKE failure after the purge")

    assert remaining_ids(engine) == {keep}
    assert purge_events(engine) == []


# --- repeating a run ----------------------------------------------------------------------------


def test_a_second_run_changes_nothing_and_writes_nothing(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY)
        survivor = add_request(session, account_id, 2, "paid", CUTOFF + 4 * DAY)

    first = purge(engine)
    second = purge(engine)

    assert (first.total, second.total) == (1, 0)
    assert remaining_ids(engine) == {survivor}
    assert len(purge_events(engine)) == 1


# --- through the cleanup job --------------------------------------------------------------------


def test_the_cleanup_job_deletes_old_requests_only_when_given_the_window(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY)
    before = NOW - timedelta(days=30)

    with Session(engine) as session, session.begin():
        without = cleanup_transient_auth_rows(session, before=before, now=NOW)
    with Session(engine) as session, session.begin():
        dry = cleanup_transient_auth_rows(
            session, before=before, now=NOW, dry_run=True, payment_request_retention_years=7
        )
    with Session(engine) as session, session.begin():
        live = cleanup_transient_auth_rows(
            session, before=before, now=NOW, payment_request_retention_years=7
        )

    assert without.payment_requests == 0
    assert dry.payment_requests == 1
    assert live.payment_requests == 1
    assert live.total == 1
    assert remaining_ids(engine) == set()


def test_the_cleanup_command_uses_the_configured_window_and_reports_the_count(
    portal, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    engine, database_url, account_id = portal
    monkeypatch.setattr(
        cli,
        "get_settings",
        lambda: Settings(
            environment="development",
            database_url=database_url,
            payment_request_retention_years=9,
        ),
    )
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        eight_years = add_request(session, account_id, 1, "paid", now - timedelta(days=366 * 8))
        ten_years = add_request(session, account_id, 2, "paid", now - timedelta(days=366 * 10))
    capsys.readouterr()

    cli.maintenance(["cleanup-transient-auth", "--dry-run"])
    dry_output = capsys.readouterr().out
    cli.maintenance(["cleanup-transient-auth"])
    live_output = capsys.readouterr().out

    assert "payment_requests=1" in dry_output
    assert "payment_requests=1" in live_output
    assert remaining_ids(engine) == {eight_years}
    assert ten_years not in remaining_ids(engine)


# --- the setting --------------------------------------------------------------------------------


def test_the_default_window_is_seven_years() -> None:
    assert DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS == 7
    assert Settings(environment="development").payment_request_retention_years == 7


@pytest.mark.parametrize("years", [7, 8, 25, 50])
def test_a_window_from_seven_to_fifty_years_is_accepted(years: int) -> None:
    settings = Settings(environment="development", payment_request_retention_years=years)

    assert settings.payment_request_retention_years == years


@pytest.mark.parametrize("years", [-1, 0, 1, 6, 51, 1000])
def test_a_window_outside_seven_to_fifty_years_is_refused(years: int) -> None:
    with pytest.raises(ValidationError):
        Settings(environment="development", payment_request_retention_years=years)


def test_the_window_is_read_from_its_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PATIENT_PORTAL_PAYMENT_REQUEST_RETENTION_YEARS", "10")
    assert Settings(environment="development").payment_request_retention_years == 10

    monkeypatch.setenv("PATIENT_PORTAL_PAYMENT_REQUEST_RETENTION_YEARS", "6")
    with pytest.raises(ValidationError):
        Settings(environment="development")


@pytest.mark.parametrize("years", [0, 6, 51])
def test_the_purge_itself_refuses_a_window_the_setting_would_refuse(portal, years: int) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        keep = add_request(session, account_id, 1, "paid", NOW - timedelta(days=366 * 20))

    with pytest.raises(ValueError, match="retention_years"):
        purge(engine, retention_years=years)

    assert remaining_ids(engine) == {keep}


# --- the migration ------------------------------------------------------------------------------


def test_downgrade_refuses_while_a_purge_audit_event_exists_and_then_works(portal) -> None:
    engine, _, account_id = portal
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - 4 * DAY)
    purge(engine)
    assert len(purge_events(engine)) == 1

    def migrate(direction, revision: str) -> None:
        # The live connection is how these in-process migrations reach this database (see
        # `upgrade_to_head`).
        with engine.begin() as connection:
            config = alembic_config_for_tests()
            config.attributes["connection"] = connection
            direction(config, revision)

    parent = ScriptDirectory.from_config(alembic_config_for_tests()).get_revision(
        "0039_payment_request_purge_audit"
    )
    assert parent is not None
    before = parent.down_revision
    assert isinstance(before, str)

    with pytest.raises(RuntimeError, match="purge"):
        migrate(command.downgrade, before)
    with Session(engine) as session, session.begin():
        session.query(PatientPortalAuditEvent).delete()
    migrate(command.downgrade, before)
    migrate(command.upgrade, "head")
