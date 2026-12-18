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

"""Sends from myCarlos to the clinic (`mycarlos-send/1`), slice 2b: the per-minute caps and the
waiting quotas (429 `quota_exceeded` with Retry-After), the cleanup of sends nobody collected,
and the database check that a reserved request names its send."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from time import time as wall_time

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from carlos_patient_portal import mycarlos_sends
from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import (
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosSend,
    PatientPortalMyCarlosSendRate,
)
from carlos_patient_portal.mycarlos_sends import (
    RATE_CALLS,
    RATE_PARTS,
    RATE_PER_MINUTE,
    charge_rate,
    expire_uncollected_sends,
)
from carlos_patient_portal.routes import mycarlos_send as send_routes
from tests.test_mycarlos_sends import (
    CLINIC,
    A,
    B,
    Message,
    ack_for,
    add_request,
    cancel,
    claim,
    complete,
    create,
    parts_held,
    put_chunk,
    put_envelope,
    request_row,
    result,
    seed,
    send_app,
    send_row,
    sender_of,
    signed,
    status_of,
    upload_all,
)

SECOND_REF = "Rq0123456789AbCdEfGh02"
CAPABILITIES_PATH = "/api/mycarlos/send-capabilities"
DEVICE_LIST_PATH = "/api/mycarlos/upload-requests"


@pytest.fixture
def portal() -> Iterator[tuple[object, TestClient, int, int]]:
    app = send_app()
    first = seed(app, 7001, A)
    second = seed(app, 7002, B)
    with TestClient(app, base_url="https://portal.example.test") as client:
        yield app, client, first, second


@pytest.fixture
def frozen(monkeypatch) -> int:  # noqa: ANN001
    """The routes' clock held at one second, so a test never straddles a minute."""
    now = int(wall_time())
    monkeypatch.setattr(send_routes, "time", lambda: now)
    return now


def stored_sends(app) -> int:  # noqa: ANN001
    with app.state.session_factory() as session:
        return len(session.scalars(select(PatientPortalMyCarlosSend.id)).all())


def sweep(app, now: int, **options: object) -> mycarlos_sends.SendCleanup:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        return expire_uncollected_sends(session, now=now, limit=100, **options)


def set_send(app, message: Message, **fields: object) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        row = session.scalars(
            select(PatientPortalMyCarlosSend).where(
                PatientPortalMyCarlosSend.message_id == message.message_id
            )
        ).one()
        for name, value in fields.items():
            setattr(row, name, value)


# --- the per-minute caps -------------------------------------------------------------------------


def test_a_cap_counts_per_device_and_bucket_in_fixed_minutes_and_not_a_refused_use(portal) -> None:  # noqa: ANN001
    app, _client, _first, _second = portal
    minute_start = 1_800_000_000 - 1_800_000_000 % 60
    a = sender_of(app, A).device_id
    b = sender_of(app, B).device_id
    with app.state.session_factory() as session, session.begin():
        for _ in range(RATE_PER_MINUTE[RATE_PARTS]):
            assert charge_rate(session, device_id=a, bucket=RATE_PARTS, now=minute_start) is None
        refused = charge_rate(session, device_id=a, bucket=RATE_PARTS, now=minute_start + 59)
        assert refused is not None
        assert (refused.status, refused.body, refused.retry_after) == (
            429,
            {"code": "quota_exceeded"},
            1,
        )
        # Another bucket and another device count apart.
        assert charge_rate(session, device_id=a, bucket=RATE_CALLS, now=minute_start + 59) is None
        assert charge_rate(session, device_id=b, bucket=RATE_PARTS, now=minute_start + 59) is None
        # A new minute starts the count again.
        assert charge_rate(session, device_id=a, bucket=RATE_PARTS, now=minute_start + 60) is None
        row = session.get(PatientPortalMyCarlosSendRate, (a, RATE_PARTS))
        assert row is not None
        # The refused use was not counted: the row is the new minute's first.
        assert (row.minute, row.count) == (minute_start // 60 + 1, 1)


def test_the_parts_cap_answers_429_with_retry_after_and_stores_nothing(
    portal,  # noqa: ANN001
    frozen: int,
    monkeypatch,  # noqa: ANN001
) -> None:
    app, client, account, _second = portal
    monkeypatch.setitem(RATE_PER_MINUTE, RATE_PARTS, 2)
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    assert put_envelope(client, A, message).status_code == 200
    assert put_chunk(client, A, message, 0).status_code == 200
    refused = put_chunk(client, A, message, 1)
    assert (refused.status_code, refused.json()) == (429, {"code": "quota_exceeded"})
    assert refused.headers["Retry-After"] == str(60 - frozen % 60)
    assert refused.headers["Cache-Control"] == "no-store"
    assert parts_held(app, message) == 2
    # The other routes keep their own cap: `complete` is answered, for the part it lacks.
    assert complete(client, A, message).json() == {"code": "chain_mismatch"}
    # The next minute uploads again.
    monkeypatch.setattr(send_routes, "time", lambda: frozen + 60)
    assert put_chunk(client, A, message, 1).status_code == 200
    assert complete(client, A, message).status_code == 200


@pytest.mark.usefixtures("frozen")
def test_the_calls_cap_covers_the_reads_and_every_other_send_route(
    portal,  # noqa: ANN001
    monkeypatch,  # noqa: ANN001
) -> None:
    app, client, account, _second = portal
    monkeypatch.setitem(RATE_PER_MINUTE, RATE_CALLS, 3)
    add_request(app, account)
    message = Message(A)
    capabilities = client.get(CAPABILITIES_PATH, headers=signed(A, "GET", CAPABILITIES_PATH))
    assert capabilities.status_code == 200
    listing = client.get(DEVICE_LIST_PATH, headers=signed(A, "GET", DEVICE_LIST_PATH))
    assert listing.status_code == 200
    assert create(client, A, message).status_code == 201
    for refused in (
        status_of(client, A, message),
        client.get(CAPABILITIES_PATH, headers=signed(A, "GET", CAPABILITIES_PATH)),
        client.get(DEVICE_LIST_PATH, headers=signed(A, "GET", DEVICE_LIST_PATH)),
        cancel(client, A, message),
    ):
        assert (refused.status_code, refused.json()) == (429, {"code": "quota_exceeded"})
        assert int(refused.headers["Retry-After"]) >= 1
    # Uploads are not calls, and another device has its own count.
    assert put_envelope(client, A, message).status_code == 200
    other = client.get(CAPABILITIES_PATH, headers=signed(B, "GET", CAPABILITIES_PATH))
    assert other.status_code == 200


# --- the waiting quotas --------------------------------------------------------------------------


def _quota(name: str, size: int) -> int:
    # One send fits and a second does not.
    return 1 if name.startswith("WAITING_SENDS") else 2 * size - 1


@pytest.mark.parametrize(
    ("name", "second_device"),
    [
        ("WAITING_SENDS_PER_DEVICE", A),
        ("WAITING_SENDS_PER_ACCOUNT", A),
        ("WAITING_SENDS_PER_CLINIC", B),
        ("WAITING_BYTES_PER_DEVICE", A),
        ("WAITING_BYTES_PER_ACCOUNT", A),
        ("WAITING_BYTES_PER_CLINIC", B),
    ],
)
def test_a_create_past_a_waiting_quota_is_429_and_takes_no_window(
    portal,  # noqa: ANN001
    monkeypatch,  # noqa: ANN001
    name: str,
    second_device,  # noqa: ANN001
) -> None:
    app, client, first_account, second_account = portal
    first = Message(A)
    monkeypatch.setattr(mycarlos_sends, name, _quota(name, first.outer["total_size"]))
    add_request(app, first_account)
    owner = first_account if second_device is A else second_account
    second_request = add_request(app, owner, request_ref=SECOND_REF)
    second = Message(second_device, request_ref=SECOND_REF)
    assert create(client, A, first).status_code == 201

    refused = create(client, second_device, second)
    assert (refused.status_code, refused.json()) == (429, {"code": "quota_exceeded"})
    assert refused.headers["Retry-After"] == str(mycarlos_sends.QUOTA_RETRY_AFTER_SECONDS)
    assert stored_sends(app) == 1
    assert request_row(app, second_request).state == "open"
    # The same send again is never refused by a quota: it is already counted.
    assert create(client, A, first).status_code == 200
    # Room comes back when the first send stops waiting.
    assert cancel(client, A, first).status_code == 200
    assert create(client, second_device, second).status_code == 201


def test_a_send_past_its_own_time_or_finished_no_longer_counts(portal, monkeypatch) -> None:  # noqa: ANN001
    app, client, account, _second = portal
    monkeypatch.setattr(mycarlos_sends, "WAITING_SENDS_PER_DEVICE", 1)
    add_request(app, account)
    add_request(app, account, request_ref=SECOND_REF)
    first = Message(A)
    assert create(client, A, first).status_code == 201
    upload_all(client, A, first)
    assert complete(client, A, first).status_code == 200
    second = Message(A, request_ref=SECOND_REF)
    assert create(client, A, second).status_code == 429
    # Received and not collected it still waits; once its time passed it does not, whether or
    # not the cleanup has run.
    set_send(app, first, expires_at=int(wall_time()) - 1)
    assert create(client, A, second).status_code == 201


# --- the cleanup of sends nobody collected -------------------------------------------------------


def test_a_queued_send_past_its_time_expires_frees_its_window_and_is_a_tombstone(portal) -> None:  # noqa: ANN001
    app, client, account, _second = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    assert put_envelope(client, A, message).status_code == 200
    expires_at = send_row(app, message).expires_at

    assert sweep(app, expires_at - 1) == mycarlos_sends.SendCleanup(expired=0, emptied=0)
    assert sweep(app, expires_at) == mycarlos_sends.SendCleanup(expired=1, emptied=0)
    assert send_row(app, message).state == "expired"
    assert parts_held(app, message) == 0
    row = request_row(app, request_id)
    assert (row.state, row.reserved_send_id, row.reserved_at) == ("open", None, None)
    # The app learns it at its next call; the id is never used again.
    assert status_of(client, A, message).json()["state"] == "expired"
    assert put_chunk(client, A, message, 0).status_code == 404
    gone = create(client, A, message)
    assert (gone.status_code, gone.json()) == (410, {"code": "gone"})
    assert send_row(app, message).state == "expired"
    assert sweep(app, expires_at) == mycarlos_sends.SendCleanup(expired=0, emptied=0)


def test_a_received_send_nobody_collected_expires_and_its_request_stays_used(portal) -> None:  # noqa: ANN001
    app, client, account, _second = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    assert complete(client, A, message).status_code == 200
    expires_at = send_row(app, message).expires_at

    assert sweep(app, expires_at) == mycarlos_sends.SendCleanup(expired=1, emptied=0)
    row = send_row(app, message)
    assert (row.state, row.lease_token_sha256, row.lease_expires_at) == ("expired", None, None)
    assert parts_held(app, message) == 0
    assert request_row(app, request_id).state == "submitted"


def test_a_send_under_a_live_lease_is_left_to_its_job(portal) -> None:  # noqa: ANN001
    app, client, account, _second = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    assert complete(client, A, message).status_code == 200
    (item,) = claim(client).json()["sends"]
    now = int(wall_time())
    # Its time runs out while CARLOS holds the lease.
    set_send(app, message, expires_at=now)
    assert sweep(app, now) == mycarlos_sends.SendCleanup(expired=0, emptied=0)
    assert parts_held(app, message) == 3
    assert sweep(app, item["lease_expires_at"]) == mycarlos_sends.SendCleanup(expired=1, emptied=0)


def test_a_collected_send_past_its_time_keeps_its_state_and_loses_its_parts(portal) -> None:  # noqa: ANN001
    app, client, account, _second = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    assert complete(client, A, message).status_code == 200
    (item,) = claim(client).json()["sends"]
    ack = ack_for(message, A, "collected")
    assert result(client, item["id"], item["lease_token"], "collected", ack).status_code == 200
    after = max(send_row(app, message).expires_at, item["lease_expires_at"])

    assert sweep(app, after, dry_run=True) == mycarlos_sends.SendCleanup(expired=0, emptied=1)
    assert parts_held(app, message) == 3
    assert sweep(app, after) == mycarlos_sends.SendCleanup(expired=0, emptied=1)
    assert (send_row(app, message).state, parts_held(app, message)) == ("collected", 0)
    assert sweep(app, after) == mycarlos_sends.SendCleanup(expired=0, emptied=0)


def test_the_maintenance_cleanup_runs_the_send_cleanup_and_a_dry_run_changes_nothing(
    portal,  # noqa: ANN001
) -> None:
    app, client, account, _second = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    when = datetime.fromtimestamp(send_row(app, message).expires_at, UTC)
    for dry_run in (True, False):
        with app.state.session_factory() as session, session.begin():
            counts = cleanup_transient_auth_rows(
                session, before=when, clinic_id=CLINIC, dry_run=dry_run, now=when
            )
        assert (counts.mycarlos_sends_expired, counts.mycarlos_sends_emptied) == (1, 0)
        assert counts.total >= 1
        assert send_row(app, message).state == ("queued" if dry_run else "expired")
    # Another clinic's cleanup leaves this clinic's sends alone.
    assert sweep(app, int(when.timestamp()), clinic_id="clinic-b").expired == 0


# --- the reservation check -----------------------------------------------------------------------


def test_the_database_refuses_a_reserved_request_without_its_send(portal) -> None:  # noqa: ANN001
    app, _client, account, _second = portal
    with pytest.raises(IntegrityError):
        add_request(app, account, state="reserved")
    with pytest.raises(IntegrityError):
        add_request(app, account, state="reserved", reserved_send_id=1)
    assert add_request(app, account, state="reserved", reserved_send_id=1, reserved_at=1) > 0


def test_migration_0043_fills_the_sealed_size_adds_the_checks_and_downgrades(tmp_path) -> None:  # noqa: ANN001
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    database_url = f"sqlite+pysqlite:///{tmp_path / 'budgets.db'}"
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "0042_mycarlos_request_close")
    engine = sa.create_engine(database_url)
    outer = Message(A).outer
    # The send's account in plain SQL: a later revision (0044, the account's last language) adds an
    # account column this database does not have yet, so the account model cannot write it here.
    created = datetime.now(UTC)
    with engine.begin() as connection:
        connection.execute(
            sa.text(
                "insert into patient_portal_accounts (id, clinic_id, demographic_no, username, "
                "email, preferred_mfa_method, password_hash, status, failed_login_count, "
                "force_password_reset, created_at, updated_at, password_updated_at) values "
                "(1, :clinic, 7001, :username, :email, 'email', 'FAKE-unused', 'active', 0, "
                "false, :created, :created, :created)"
            ),
            {
                "clinic": CLINIC,
                "username": A.username,
                "email": f"{A.username}@example.test",
                "created": created,
            },
        )
    # The send's device, through the model: its table does not change in 0043 or later.
    with Session(engine) as session, session.begin():
        device = PatientPortalMyCarlosDevice(
            account_id=1,
            device_key_id=A.keys.device_key_id,
            ed25519_public_key=A.keys.ed25519_public,
            x25519_public_key=A.keys.x25519_public,
            device_name="FAKE send device",
            status="active",
            linked_at=datetime.now(UTC),
        )
        session.add(device)
        session.flush()
        owner = (1, device.id)
    with engine.begin() as connection:
        connection.execute(
            sa.text(
                "insert into patient_portal_mycarlos_sends (id, clinic_id, account_id, device_id, "
                "message_id, outer_record, chain_head, attachment_count, created_at, "
                "expires_at, state, stored_at) values (1, :clinic, :account, :device, "
                ":message_id, :outer, :head, 1, 1, 2, 'queued', :stored)"
            ),
            {
                "account": owner[0],
                "device": owner[1],
                "clinic": CLINIC,
                "message_id": outer["message_id"],
                "outer": json.dumps(outer, separators=(",", ":"), sort_keys=True).encode(),
                "head": outer["chain_head"],
                "stored": datetime.now(UTC),
            },
        )
    command.upgrade(config, "0043_mycarlos_send_budgets")
    with engine.begin() as connection:
        filled = connection.scalar(
            sa.text("select sealed_bytes from patient_portal_mycarlos_sends where id = 1")
        )
        assert filled == outer["total_size"]
        tables = sa.inspect(connection).get_table_names()
        assert "patient_portal_mycarlos_send_rates" in tables
        checks = {
            check["name"]
            for check in sa.inspect(connection).get_check_constraints(
                "patient_portal_mycarlos_upload_requests"
            )
        }
        assert "ck_pp_upload_requests_reserved_send" in checks
    command.downgrade(config, "0042_mycarlos_request_close")
    with engine.begin() as connection:
        columns = {
            column["name"]
            for column in sa.inspect(connection).get_columns("patient_portal_mycarlos_sends")
        }
        assert "sealed_bytes" not in columns
        assert "patient_portal_mycarlos_send_rates" not in sa.inspect(connection).get_table_names()
    engine.dispose()
