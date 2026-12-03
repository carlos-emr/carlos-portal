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

"""Proposed-table tests in owned migrated PG schemas; NOT executed or rollout DDL."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from threading import Event
from time import monotonic, sleep

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import sessionmaker

from carlos_patient_portal.mailbox import (
    DAY_SECONDS,
    MailboxLimits,
    accept_receipt,
    acknowledge_events,
    admit_upload,
    clinic_lock,
    copy_lock,
    mailbox_lock,
    prune_collected_events,
    prune_terminal_copies,
    record_request_anchor,
    summarize_mailbox_backlog,
    terminate,
)
from carlos_patient_portal.mailbox_codec import MailboxRefusal
from carlos_patient_portal.mailbox_models import (
    MailboxBase,
    MailboxBlob,
    MailboxClinic,
    MailboxCopy,
    MailboxEvent,
    MailboxProof,
)
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosRecipient,
)
from carlos_patient_portal.mycarlos_devices import remove_device
from tests import delivery_contract_reference as ref
from tests.test_mycarlos_mailbox import ASSERTION, NOW, RECEIPT, VALUE
from tests.test_mycarlos_postgresql import migrated_postgresql_engine  # noqa: F401
from tests.test_postgresql_integration import POSTGRES_URL

pytestmark = pytest.mark.skipif(POSTGRES_URL is None, reason="owned PostgreSQL URL required")
LIMITS = MailboxLimits()


@pytest.fixture
def pg_mailboxes(request):
    engine = request.getfixturevalue("migrated_postgresql_engine")
    with engine.connect() as connection:
        assert connection.scalar(text("select current_schema()")).startswith("mycarlos_test_")
    # Future separately authorized PG runtime ONLY. No protected/versioned migration here.
    MailboxBase.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    targets = []
    for index in range(2):
        device = ref.DeviceKeys("device 1" if index == 0 else "FAKE M4 PG other account")
        recipient = VALUE.outer["recipient_id"] if index == 0 else "FAKE_m4_pg_second_recipient"
        with factory() as session, session.begin():
            account = PatientPortalAccount(
                clinic_id="clinic-a",
                demographic_no=6001 + index,
                username=f"fake.m4.pg.{index}",
                email=f"fake.m4.pg.{index}@example.test",
                password_hash="FAKE-unused",
                status="active",
            )
            session.add(account)
            session.flush()
            session.add(
                PatientPortalMyCarlosRecipient(account_id=account.id, recipient_id=recipient)
            )
            session.add(
                PatientPortalMyCarlosDevice(
                    account_id=account.id,
                    device_key_id=device.device_key_id,
                    x25519_public_key=device.x25519_public,
                    ed25519_public_key=device.ed25519_public,
                    device_name="FAKE PG M4 device",
                    status="active",
                    linked_at=datetime.fromtimestamp(NOW, tz=UTC),
                )
            )
            targets.append((account.id, device))
    return engine, factory, targets


def observe_block(engine, holder_pid, request_pid, completed):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        with engine.connect() as observer:
            blocked = observer.scalar(
                text("select :holder = any(pg_blocking_pids(:request))"),
                {"holder": holder_pid, "request": request_pid},
            )
        if blocked:
            return
        assert not completed.done(), "request completed before actual required lock wait"
        sleep(0.02)
    pytest.fail("request never actually waited on the held transaction")


def test_first_clinic_quota_and_counter_mutex_serializes_different_accounts(pg_mailboxes):
    engine, factory, targets = pg_mailboxes
    connected = Event()
    request_pid = []
    first_account, first_device = targets[0]
    second_account, second_device = targets[1]

    def second_writer():
        try:
            with factory() as session, session.begin():
                request_pid.append(session.scalar(text("select pg_backend_pid()")))
                connected.set()
                m = mailbox_lock(
                    session, account_id=second_account, device_key_id=second_device.device_key_id
                )
                from carlos_patient_portal.mailbox_codec import json_bytes, parse_upload

                outer = json_bytes(
                    dict(
                        VALUE.outer,
                        device_key_id=second_device.device_key_id,
                        recipient_id=m.recipient,
                    )
                )
                other = parse_upload(ref.frame(outer, VALUE.sealed))
                admit_upload(session, m, other, now=NOW, limits=replace(LIMITS, clinic_copies=1))
        except MailboxRefusal as exc:
            return exc.code
        return "stored"

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            m = mailbox_lock(
                holder, account_id=first_account, device_key_id=first_device.device_key_id
            )
            holder_pid = holder.scalar(text("select pg_backend_pid()"))
            admit_upload(holder, m, VALUE, now=NOW, limits=replace(LIMITS, clinic_copies=1))
            pending = pool.submit(second_writer)
            assert connected.wait(5)
            observe_block(engine, holder_pid, request_pid[0], pending)
        assert pending.result(timeout=5) == "mailbox_quota_exceeded"
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(MailboxCopy)) == 1
        assert session.scalar(select(func.count()).select_from(MailboxBlob)) == 1
        assert session.scalar(select(MailboxClinic.waiting_count)) == 1


def test_event_counter_has_no_published_prefix_past_an_uncommitted_lower_writer(pg_mailboxes):
    engine, factory, targets = pg_mailboxes
    connected = Event()
    upper_written = Event()
    release_upper = Event()
    request_pid = []

    def anchor_writer(index, *, pause=False):
        account_id, device = targets[index]
        with factory() as session, session.begin():
            request_pid.append(session.scalar(text("select pg_backend_pid()")))
            connected.set()
            m = mailbox_lock(session, account_id=account_id, device_key_id=device.device_key_id)
            # Bytes are test-only retained compact stand-ins; real route verifies before service.
            record_request_anchor(
                session, m, compact=f"FAKE.PGProof{index}", anchor="11" * 32, now=NOW, limits=LIMITS
            )
            session.flush()
            if pause:
                upper_written.set()
                assert release_upper.wait(5)

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            with factory() as holder, holder.begin():
                first_account, first_device = targets[0]
                m = mailbox_lock(
                    holder, account_id=first_account, device_key_id=first_device.device_key_id
                )
                holder_pid = holder.scalar(text("select pg_backend_pid()"))
                record_request_anchor(
                    holder, m, compact="FAKE.PGProof0", anchor="11" * 32, now=NOW, limits=LIMITS
                )
                holder.flush()
                pending = pool.submit(anchor_writer, 1, pause=True)
                assert connected.wait(5)
                observe_block(engine, holder_pid, request_pid[0], pending)
                with engine.connect() as observer:
                    assert observer.scalar(select(func.count()).select_from(MailboxEvent)) == 0
            assert upper_written.wait(5)
            with engine.connect() as observer:
                assert list(
                    observer.scalars(select(MailboxEvent.sequence).order_by(MailboxEvent.sequence))
                ) == [1]
        finally:
            release_upper.set()
        pending.result(timeout=5)
    with factory() as session:
        assert list(
            session.scalars(select(MailboxEvent.sequence).order_by(MailboxEvent.sequence))
        ) == [1, 2]


def test_removal_commits_before_waiting_upload_cannot_create_or_resurrect_blob(pg_mailboxes):
    engine, factory, targets = pg_mailboxes
    account_id, device = targets[0]
    connected = Event()
    request_pid = []

    def late_upload():
        try:
            with factory() as session, session.begin():
                request_pid.append(session.scalar(text("select pg_backend_pid()")))
                connected.set()
                m = mailbox_lock(
                    session,
                    account_id=account_id,
                    device_key_id=device.device_key_id,
                    removed_status=409,
                )
                admit_upload(session, m, VALUE, now=NOW, limits=LIMITS)
        except MailboxRefusal as exc:
            return exc.code, exc.status
        return "stored", 201

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            m = mailbox_lock(holder, account_id=account_id, device_key_id=device.device_key_id)
            holder_pid = holder.scalar(text("select pg_backend_pid()"))
            admit_upload(holder, m, VALUE, now=NOW, limits=LIMITS)
            remove_device(
                holder,
                account_id=account_id,
                device_key_id=device.device_key_id,
                removed_by="staff",
                now=datetime.fromtimestamp(NOW, tz=UTC),
                mailbox_enabled=True,
            )
            pending = pool.submit(late_upload)
            assert connected.wait(5)
            observe_block(engine, holder_pid, request_pid[0], pending)
        assert pending.result(timeout=5) == ("device_removed", 409)
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(MailboxBlob)) == 0
        assert session.scalar(select(MailboxCopy.status)) == "removed"
        assert list(session.scalars(select(MailboxEvent.kind).order_by(MailboxEvent.sequence))) == [
            "device_removed",
            "removed",
        ]


def test_terminal_retention_waits_for_inflight_idempotent_receipt_transaction(pg_mailboxes):
    engine, factory, targets = pg_mailboxes
    account_id, device = targets[0]
    with factory() as session, session.begin():
        m = mailbox_lock(session, account_id=account_id, device_key_id=device.device_key_id)
        admit_upload(session, m, VALUE, now=NOW, limits=LIMITS)
        accept_receipt(
            session,
            m,
            delivery_id=VALUE.outer["delivery_id"],
            compact=RECEIPT,
            request_assertion=ASSERTION,
            request_anchor=None,
            clock=lambda: NOW,
            limits=LIMITS,
        )
        clinic = clinic_lock(session, "clinic-a")
        acknowledge_events(session, clinic, through=clinic.event_sequence)
        assert prune_collected_events(session, clinic) == 1
    with factory() as session:
        original_proofs = list(
            session.execute(select(MailboxProof.id, MailboxProof.compact).order_by(MailboxProof.id))
        )
    connected = Event()
    request_pid = []

    def cleanup():
        # Both service sessions share this owned connection/backend. The PID is
        # observed before beginning either transaction, without an extra open txn.
        with engine.connect() as connection:
            request_pid.append(connection.scalar(text("select pg_backend_pid()")))
            connection.rollback()
            cleanup_factory = sessionmaker(connection, expire_on_commit=False)
            connected.set()
            return prune_terminal_copies(
                cleanup_factory,
                retention_days=1,
                clock=lambda: VALUE.outer["expires_at"] + 86400,
            )

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            m = mailbox_lock(holder, account_id=account_id, device_key_id=device.device_key_id)
            holder_pid = holder.scalar(text("select pg_backend_pid()"))
            assert accept_receipt(
                holder,
                m,
                delivery_id=VALUE.outer["delivery_id"],
                compact=RECEIPT,
                request_assertion=ASSERTION,
                request_anchor=None,
                clock=lambda: VALUE.outer["expires_at"] + 86400,
                limits=LIMITS,
            ) == {"status": "picked_up"}
            pending = pool.submit(cleanup)
            assert connected.wait(5)
            observe_block(engine, holder_pid, request_pid[0], pending)
            with engine.connect() as observer:
                assert observer.scalar(select(func.count()).select_from(MailboxCopy)) == 1
        assert pending.result(timeout=5) == 1
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(MailboxCopy)) == 0
        assert session.scalar(select(func.count()).select_from(MailboxBlob)) == 0
        assert (
            list(
                session.execute(
                    select(MailboxProof.id, MailboxProof.compact).order_by(MailboxProof.id)
                )
            )
            == original_proofs
        )
        assert session.scalar(select(MailboxClinic.waiting_count)) == 0
        assert session.scalar(select(MailboxClinic.terminal_event_bytes)) == 0
        assert session.scalar(select(MailboxClinic.reserved_terminal_bytes)) == 0


def test_readiness_backlog_counts_a_real_upload_and_expiry_on_postgresql(pg_mailboxes):
    # The readiness block's aggregate queries on PostgreSQL, over rows the real mailbox wrote.
    engine, factory, targets = pg_mailboxes
    account_id, device = targets[0]
    with factory() as session, session.begin():
        m = mailbox_lock(session, account_id=account_id, device_key_id=device.device_key_id)
        admit_upload(session, m, VALUE, now=NOW, limits=LIMITS)
    with factory() as session:
        waiting = summarize_mailbox_backlog(session, now=NOW + 60)
        stored = session.scalars(select(MailboxCopy)).one()
    assert (waiting.waiting, waiting.oldest_waiting_created_at) == (1, stored.created_at)
    last_day = stored.expires_at <= NOW + 60 + DAY_SECONDS
    assert (waiting.expiring_within_24h, waiting.expired_unpicked_24h) == (int(last_day), 0)
    assert waiting.overdue_unswept == 0
    # Past its expiry and not yet swept: overdue, no longer "expiring".
    with factory() as session:
        late = summarize_mailbox_backlog(session, now=stored.expires_at + 60)
    assert (late.waiting, late.expiring_within_24h, late.overdue_unswept) == (1, 0, 1)

    expires = NOW + 7 * DAY_SECONDS
    with factory() as session, session.begin():
        m = mailbox_lock(session, account_id=account_id, device_key_id=device.device_key_id)
        copy = copy_lock(session, m, VALUE.outer["delivery_id"])
        terminate(session, m, copy, status="expired", now=expires)
    with factory() as session:
        backlog = summarize_mailbox_backlog(session, now=expires + 60)
        events = session.scalar(select(func.count()).select_from(MailboxEvent))
        acked = session.scalar(select(MailboxClinic.acked_through))
    assert (backlog.waiting, backlog.oldest_waiting_created_at) == (0, None)
    assert backlog.expired_unpicked_24h == 1
    # Nothing was acknowledged, so every event the upload and the expiry appended is outstanding.
    assert acked == 0 and backlog.unacked_events == events >= 1
    assert backlog.oldest_unacked_event_at is not None
