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

"""The mailbox hold length (hold-length design, stage 2). All data is FAKE.

- every listing records what its own device takes: `hold=Nd` (cut to 90 days), or 7 days without;
- an upload is refused when it would outlive what the device takes or the clinic's hold;
- the codec and the database take a copy of up to 90 days, never longer;
- the migration's downgrade refuses while a copy lives longer than the old 7-day bound;
- (stage 3) the delivery job reads the clinic's hold and each active device's own, and every 404
  on that read is also a 404 on the upload, so CARLOS's 7-day fallback can never get a copy in.
"""

from uuid import uuid4

import pytest
from alembic import command
from pydantic import ValidationError
from sqlalchemy import event, inspect, select, text
from sqlalchemy.exc import IntegrityError

from carlos_patient_portal.mailbox import device_max_hold
from carlos_patient_portal.mailbox_codec import (
    FALLBACK_HOLD_SECONDS,
    MAX_HOLD_SECONDS,
    MailboxRefusal,
    json_bytes,
    parse_upload,
    validate_outer,
)
from carlos_patient_portal.mailbox_models import MailboxCopy, MailboxDevice
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalAuditEvent
from carlos_patient_portal.mycarlos_devices import remove_device
from carlos_patient_portal.routes import mycarlos_mailbox
from tests.support import alembic_config_for_tests
from tests.test_internal_api import internal_app
from tests.test_mycarlos_mailbox_http import (
    BODY,
    DEVICE,
    LIST_PATH,
    NOW,
    OUTER,
    UPLOAD_PATH,
    build_http_mailbox,
    device_headers,
    job_headers,
)

DAY = 24 * 60 * 60
HOLD_EXCEEDED = {"code": "hold_exceeded"}
SEALED = parse_upload(BODY).sealed
CHECKS = {
    "patient_portal_mycarlos_mailbox_copies": {
        "ck_pp_mailbox_copy_state",
        "ck_pp_mailbox_copy_bindings",
        "ck_pp_mailbox_copy_terminal",
    },
    "patient_portal_mycarlos_mailbox_devices": {
        "ck_pp_mailbox_device_counters",
        "ck_pp_mailbox_device_max_hold",
    },
}


def upload_body(lifetime: int, delivery_id: str | None = None) -> bytes:
    """The fixture's sealed copy under a new delivery ID, living `lifetime` seconds."""
    outer = {
        **OUTER,
        "delivery_id": delivery_id or str(uuid4()),
        "expires_at": OUTER["created_at"] + lifetime,
    }
    encoded = json_bytes(outer)
    return len(encoded).to_bytes(8, "big") + encoded + len(SEALED).to_bytes(8, "big") + SEALED


def upload(client, body: bytes):
    return client.post(UPLOAD_PATH, content=body, headers=job_headers(body=body))


def listing(client, query: str = ""):
    path = LIST_PATH + ("?" + query if query else "")
    return client.get(path, headers=device_headers(path))


def recorded_hold(app) -> int | None:
    with app.state.session_factory() as session:
        return session.scalars(select(MailboxDevice.max_hold_seconds)).one_or_none()


@pytest.fixture
def mailbox(monkeypatch):
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: NOW)
    app, client, _proxy = build_http_mailbox()  # the clinic's hold: 30 days (the default)
    return app, client


# ---------------------------------------------------------------------------------------------
# What a listing records


@pytest.mark.parametrize(
    ("hold_days", "seconds"),
    [
        (None, 604800),
        (1, 86400),
        (30, 2592000),
        (89, 7689600),
        (90, 7776000),
        (91, 7776000),
        (120, 7776000),
        (999, 7776000),
    ],
)
def test_a_device_takes_what_its_hold_says_cut_to_90_days_and_7_without(hold_days, seconds):
    assert device_max_hold(hold_days) == seconds


def test_every_listing_records_its_own_hold_up_and_down(mailbox):
    app, client = mailbox
    for query, seconds in (
        ("limit=50&accept=reading-aid/1&hold=90d", MAX_HOLD_SECONDS),
        ("hold=30d", 30 * DAY),  # a shorter hold is taken as said, never rounded up
        ("", FALLBACK_HOLD_SECONDS),  # an older build again (a restore): back to 7 days
        ("hold=120d", MAX_HOLD_SECONDS),  # a later build's longer hold: cut to 90
    ):
        assert listing(client, query).status_code == 200, query
        assert recorded_hold(app) == seconds, query


def test_a_refused_listing_records_nothing(mailbox):
    app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    assert listing(client, "hold=0d").status_code == 400
    assert recorded_hold(app) == MAX_HOLD_SECONDS


# ---------------------------------------------------------------------------------------------
# What an upload may be


def test_a_7_day_reader_is_sent_7_days_and_a_longer_copy_is_refused(mailbox):
    _app, client = mailbox
    # The device has never listed with a hold: today's 7-day copies are taken, longer ones not.
    assert upload(client, upload_body(7 * DAY)).status_code == 201
    for lifetime in (7 * DAY + 1, 30 * DAY):
        refused = upload(client, upload_body(lifetime))
        assert (refused.status_code, refused.json()) == (400, HOLD_EXCEEDED), lifetime


def test_a_90_day_reader_is_sent_up_to_the_clinics_hold(mailbox):
    _app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    assert upload(client, upload_body(30 * DAY)).status_code == 201
    # The clinic's hold (30 days) caps a device that takes more.
    refused = upload(client, upload_body(30 * DAY + 1))
    assert (refused.status_code, refused.json()) == (400, HOLD_EXCEEDED)
    # Past the codec's 90 days the outer record itself is wrong: invalid_delivery, not the hold.
    beyond = upload(client, upload_body(MAX_HOLD_SECONDS + 1))
    assert (beyond.status_code, beyond.json()) == (400, {"code": "invalid_delivery"})


def test_the_clinics_hold_is_a_setting(monkeypatch):
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: NOW)
    _app, client, _proxy = build_http_mailbox(mycarlos_mailbox_hold_days=90)
    assert listing(client, "hold=90d").status_code == 200
    assert upload(client, upload_body(90 * DAY)).status_code == 201


@pytest.mark.parametrize("hold_days", [6, 91])
def test_the_clinics_hold_is_7_to_90_days_until_carlos_writes_it_per_device(hold_days):
    """Today's CARLOS seals every copy for 7 days: a shorter clinic hold would refuse them all."""
    with pytest.raises(ValidationError):
        build_http_mailbox(mycarlos_mailbox_hold_days=hold_days)


def test_a_device_saying_less_than_the_clinic_is_held_to_its_own(mailbox):
    _app, client = mailbox
    assert listing(client, "hold=10d").status_code == 200
    assert upload(client, upload_body(10 * DAY)).status_code == 201
    refused = upload(client, upload_body(10 * DAY + 1))
    assert (refused.status_code, refused.json()) == (400, HOLD_EXCEEDED)


def test_a_repeated_upload_of_a_stored_copy_is_answered_after_the_device_goes_back(mailbox):
    _app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    body = upload_body(30 * DAY)
    assert upload(client, body).status_code == 201
    assert listing(client).status_code == 200  # the phone went back to a 7-day build
    repeated = upload(client, body)
    assert (repeated.status_code, repeated.json()["status"]) == (200, "waiting")


@pytest.mark.parametrize("lifetime", [30 * DAY + 1, 90 * DAY])
def test_a_repeat_cannot_lengthen_a_stored_copys_hold(mailbox, lifetime):
    """The same delivery ID with a later expires_at is a different body: a conflict, never stored.

    Checked before the hold limit, so a longer repeat inside or past the limit is refused alike.
    """
    app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    delivery_id = str(uuid4())
    assert upload(client, upload_body(7 * DAY, delivery_id)).status_code == 201
    longer = upload(client, upload_body(lifetime, delivery_id))
    assert (longer.status_code, longer.json()) == (409, {"code": "delivery_conflict"})
    with app.state.session_factory() as session:
        copy = session.scalars(select(MailboxCopy)).one()
        assert copy.expires_at - copy.created_at == 7 * DAY


# ---------------------------------------------------------------------------------------------
# The codec and the database bound


def test_the_codec_takes_a_copy_of_up_to_90_days():
    validate_outer({**OUTER, "expires_at": OUTER["created_at"] + MAX_HOLD_SECONDS})
    with pytest.raises(MailboxRefusal):
        validate_outer({**OUTER, "expires_at": OUTER["created_at"] + MAX_HOLD_SECONDS + 1})


def test_the_database_refuses_a_copy_longer_than_90_days_and_a_hold_outside_its_bounds(mailbox):
    app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    assert upload(client, upload_body(30 * DAY)).status_code == 201
    engine = app.state.database_engine
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "update patient_portal_mycarlos_mailbox_copies set expires_at=created_at+:lifetime"
            ),
            {"lifetime": MAX_HOLD_SECONDS + 1},
        )
    for seconds in (86399, MAX_HOLD_SECONDS + 1):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(
                text("update patient_portal_mycarlos_mailbox_devices set max_hold_seconds=:s"),
                {"s": seconds},
            )


# ---------------------------------------------------------------------------------------------
# The migration


def migrate(app, direction: str, revision: str) -> None:
    # Not begin(): the migration opens its own transaction, so on SQLite it can switch foreign keys
    # off before it (env.py), as it must to rebuild the copies table while copies exist.
    with app.state.database_engine.connect() as connection:
        config = alembic_config_for_tests()
        config.attributes["connection"] = connection
        getattr(command, direction)(config, revision)


def test_the_downgrade_refuses_while_a_copy_lives_longer_than_7_days(mailbox):
    app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    assert upload(client, upload_body(30 * DAY)).status_code == 201
    with pytest.raises(RuntimeError, match="7-day copy bound"):
        migrate(app, "downgrade", "0031_payment_request_confirm")
    with app.state.session_factory() as session:
        assert session.scalars(select(MailboxCopy.status)).all() == ["waiting"]
    # Its own session: one SQLite connection cannot hold two transactions at once.
    assert recorded_hold(app) == MAX_HOLD_SECONDS


def test_a_downgrade_and_upgrade_start_every_device_again_at_7_days(mailbox):
    app, client = mailbox
    assert listing(client, "hold=90d").status_code == 200
    assert upload(client, upload_body(7 * DAY)).status_code == 201
    migrate(app, "downgrade", "0031_payment_request_confirm")
    migrate(app, "upgrade", "head")
    # The column is new again: what the device takes is unknown until it lists, so 7 days.
    assert recorded_hold(app) == FALLBACK_HOLD_SECONDS
    # Both rebuilds kept the copy its blob and proof rows point at, and keys are enforced again.
    with app.state.session_factory() as session:
        assert session.scalars(select(MailboxCopy.status)).all() == ["waiting"]
        assert session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        assert session.execute(text("PRAGMA foreign_key_check")).all() == []


def test_the_tables_rebuilt_by_the_migration_keep_every_check_both_ways(mailbox):
    """SQLite rebuilds a table to change a CHECK (batch mode): none of the others may be lost."""
    app, _client = mailbox
    for direction, revision in (
        ("downgrade", "0031_payment_request_confirm"),
        ("upgrade", "head"),
    ):
        migrate(app, direction, revision)
        inspector = inspect(app.state.database_engine)
        for table, names in CHECKS.items():
            expected = names - (
                {"ck_pp_mailbox_device_max_hold"} if direction == "downgrade" else set()
            )
            found = {check["name"] for check in inspector.get_check_constraints(table)}
            assert found == expected, (direction, table)


# ---------------------------------------------------------------------------------------------
# What CARLOS reads before it seals a copy (hold design, stage 3)

HOLDS_PATH = "/internal/carlos/patients/6001/mycarlos/device-holds"
HOLDS_READ = "portal.mycarlos.delivery.holds.read"


def read_holds(client, path: str = HOLDS_PATH, permission: str = HOLDS_READ):
    return client.get(
        path, headers=job_headers(path, body=b"", permission=permission, method="GET")
    )


def test_the_delivery_job_reads_the_clinics_hold_and_each_devices_own(mailbox):
    _app, client = mailbox
    # Exactly the two holds: no names, keys or dates. 7 days before the device has said a hold.
    expected = {
        "hold_days": 30,
        "devices": [{"device_key_id": DEVICE.device_key_id, "max_hold_seconds": 604800}],
    }
    first = read_holds(client)
    assert (first.status_code, first.json()) == (200, expected)
    for query, seconds in (("hold=10d", 864000), ("hold=90d", 7776000), ("", 604800)):
        assert listing(client, query).status_code == 200
        answer = read_holds(client)
        assert answer.status_code == 200
        assert answer.json()["devices"] == [
            {"device_key_id": DEVICE.device_key_id, "max_hold_seconds": seconds}
        ]


def test_the_holds_answer_carries_the_clinics_setting(monkeypatch):
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: NOW)
    _app, client, _proxy = build_http_mailbox(mycarlos_mailbox_hold_days=45)
    assert read_holds(client).json()["hold_days"] == 45


def test_a_removed_device_is_not_listed(mailbox):
    app, client = mailbox
    with app.state.session_factory() as session, session.begin():
        account_id = session.scalars(
            select(PatientPortalAccount.id).where(PatientPortalAccount.demographic_no == 6001)
        ).one()
        assert remove_device(
            session, account_id=account_id, device_key_id=DEVICE.device_key_id, removed_by="patient"
        )
    answer = read_holds(client)
    assert (answer.status_code, answer.json()) == (200, {"hold_days": 30, "devices": []})


def test_every_404_on_the_holds_read_is_also_a_404_on_the_upload(mailbox):
    """CARLOS seals 7 days on any 404 here, so a 404 here must never let an upload through."""
    _app, client = mailbox
    unknown = "/internal/carlos/patients/6002/mycarlos/device-holds"
    answer = read_holds(client, unknown)
    assert (answer.status_code, answer.json()) == (404, {"detail": "portal account not found"})
    other_upload = "/internal/carlos/patients/6002/mycarlos/deliveries"
    body = upload_body(7 * DAY)
    refused = client.post(other_upload, content=body, headers=job_headers(other_upload, body=body))
    assert refused.status_code == 404


@pytest.mark.parametrize("number", [0, -1, 2147483648, 99999999999])
def test_a_patient_number_outside_the_database_range_is_a_404_without_looking_it_up(
    mailbox, number
):
    """A number a 32-bit column cannot hold must not reach the query (PostgreSQL would answer
    with an error, not a 404, and CARLOS would read that as something other than "unknown")."""
    app, client = mailbox
    seen: list[str] = []

    def record(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        # Only reads: the job-request log insert names the patient number as a column on every call.
        if statement.lstrip().upper().startswith("SELECT"):
            seen.append(statement)

    event.listen(app.state.database_engine, "before_cursor_execute", record)
    try:
        in_range = read_holds(client, "/internal/carlos/patients/6002/mycarlos/device-holds")
        in_range_lookups = [each for each in seen if "demographic_no" in each]
        seen.clear()
        out_of_range = read_holds(
            client, f"/internal/carlos/patients/{number}/mycarlos/device-holds"
        )
        out_of_range_lookups = [each for each in seen if "demographic_no" in each]
    finally:
        event.remove(app.state.database_engine, "before_cursor_execute", record)

    expected = (404, {"detail": "portal account not found"})
    assert (in_range.status_code, in_range.json()) == expected
    assert (out_of_range.status_code, out_of_range.json()) == expected
    # Control: an in-range unknown number is looked up; an out-of-range one never is.
    assert in_range_lookups
    assert out_of_range_lookups == []


def test_another_clinics_patient_is_not_found_on_the_holds_read(mailbox):
    """The same demographic number under another clinic is another patient: the job's clinic is
    the route's only tenant boundary."""
    app, client = mailbox
    assert read_holds(client).status_code == 200
    with app.state.session_factory() as session, session.begin():
        account = session.scalars(
            select(PatientPortalAccount).where(PatientPortalAccount.demographic_no == 6001)
        ).one()
        account.clinic_id = "clinic-b"
    answer = read_holds(client)
    assert (answer.status_code, answer.json()) == (404, {"detail": "portal account not found"})


def test_a_refused_job_assertion_is_a_404_on_both_the_holds_read_and_the_upload(mailbox):
    """The second cause: the same delivery job's assertion, refused (here replayed), on both."""
    app, client = mailbox
    holds = job_headers(HOLDS_PATH, body=b"", permission=HOLDS_READ, method="GET")
    assert client.get(HOLDS_PATH, headers=holds).status_code == 200
    replayed = client.get(HOLDS_PATH, headers=holds)
    assert (replayed.status_code, replayed.json()) == (404, {"detail": "not found"})
    body = upload_body(7 * DAY)
    upload_headers = job_headers(body=body)
    assert client.post(UPLOAD_PATH, content=body, headers=upload_headers).status_code == 201
    replayed = client.post(UPLOAD_PATH, content=body, headers=upload_headers)
    assert (replayed.status_code, replayed.json()) == (404, {"detail": "not found"})
    with app.state.session_factory() as session:
        assert len(session.scalars(select(MailboxCopy)).all()) == 1


def test_each_holds_read_writes_one_system_audit_row_and_an_unknown_patient_none(mailbox):
    app, client = mailbox
    assert read_holds(client).status_code == 200
    assert (
        read_holds(client, "/internal/carlos/patients/6002/mycarlos/device-holds").status_code
        == 404
    )
    with app.state.session_factory() as session:
        rows = list(
            session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.resource_type == "mycarlos_device_holds"
                )
            )
        )
        account_id = session.scalars(
            select(PatientPortalAccount.id).where(PatientPortalAccount.demographic_no == 6001)
        ).one()
    assert [
        (r.event_type, r.outcome, r.actor_type, r.demographic_no, r.account_id) for r in rows
    ] == [("mycarlos.device_list", "success", "system", 6001, account_id)]
    assert rows[0].assertion_id and rows[0].assertion_key_id


def test_only_the_delivery_jobs_holds_read_may_read_holds(mailbox):
    _app, client = mailbox
    # The delivery job claiming another of its permissions: told it lacks the right (403).
    wrong = read_holds(client, permission="portal.mycarlos.delivery.upload")
    assert wrong.status_code == 403
    # No assertion at all: the generic 404.
    assert client.get(HOLDS_PATH).status_code == 404


def test_the_holds_route_is_absent_with_the_mailbox_off():
    app = internal_app(mycarlos_delivery_enabled=True, mycarlos_mailbox_enabled=False)
    paths = {route.path for route in app.routes}
    assert "/internal/carlos/patients/{demographic_no}/mycarlos/device-holds" not in paths
    assert "/internal/carlos/patients/{demographic_no}/mycarlos/deliveries" not in paths
