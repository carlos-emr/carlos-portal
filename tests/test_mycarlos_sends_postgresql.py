# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""Sends on PostgreSQL (#282 slice 1c): a cancel and a complete of one send are ordered by the
send's row lock, so the one that waited sees the other's result, and two claims lease different
sends without waiting on each other (FOR UPDATE SKIP LOCKED). FAKE data, owned schema.

Slice 2: a complete and a staff withdrawal, and a complete and the patient's decline, are ordered
by the request's row lock, in both orders; two reads of the closed requests are one at a time
and never number a request twice; and a request whose row another transaction holds is skipped
by the read, not waited for, and numbered by the next one.
"""

import itertools
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Event
from time import time as wall_time
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosRecipient,
    PatientPortalMyCarlosSend,
    PatientPortalMyCarlosUploadRequest,
)
from carlos_patient_portal.mycarlos_sends import (
    SendAnswer,
    Sender,
    cancel_send,
    claim_sends,
    complete_send,
    create_send,
    store_part,
)
from carlos_patient_portal.upload_request_closing import (
    UploadRequestAlreadySubmittedError,
    closed_upload_requests,
    decline_upload_request,
    withdraw_upload_request,
)
from tests.test_mycarlos_availability_dispatch_postgresql import (  # noqa: F401
    migrated_postgresql_engine,
    observe_block,
    pg,
)
from tests.test_mycarlos_sends import CLINIC, Device, Message
from tests.test_postgresql_integration import POSTGRES_URL

pytestmark = pytest.mark.skipif(POSTGRES_URL is None, reason="owned PostgreSQL URL required")

_DEMOGRAPHIC_NUMBERS = itertools.count(9101)


def uploaded(factory, label: str, count: int = 1) -> tuple[Sender, list[Message]]:  # noqa: ANN001
    """One FAKE patient with one device, and `count` sends, each holding its own request's window
    with every part stored: all that `complete` needs."""
    device = Device(f"pg-{label}")
    now = int(wall_time())
    demographic_no = next(_DEMOGRAPHIC_NUMBERS)
    with factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id=CLINIC,
            demographic_no=demographic_no,
            username=device.username,
            email=f"{device.username}@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        session.add(
            PatientPortalMyCarlosRecipient(account_id=account.id, recipient_id=device.recipient_id)
        )
        row = PatientPortalMyCarlosDevice(
            account_id=account.id,
            device_key_id=device.keys.device_key_id,
            ed25519_public_key=device.keys.ed25519_public,
            x25519_public_key=device.keys.x25519_public,
            device_name="FAKE send device",
            status="active",
            linked_at=datetime.now(UTC),
        )
        session.add(row)
        session.flush()
        sender = Sender(account.id, row.id, device.keys.device_key_id, device.recipient_id)
        messages = []
        for index in range(count):
            request_ref = "Pg" + uuid4().hex[:20]  # 22 characters, as CARLOS issues them
            session.add(
                PatientPortalMyCarlosUploadRequest(
                    clinic_id=CLINIC,
                    demographic_no=demographic_no,
                    account_id=account.id,
                    request_ref=request_ref,
                    body_sha256="0" * 64,
                    state="open",
                    created_at=now - 3600,
                    expires_at=now + 6 * 86_400,
                    max_files=3,
                    max_bytes=64 * 1024 * 1024,
                    created_by="FAKE Staff",
                    stored_at=datetime.now(UTC),
                )
            )
            session.flush()
            message = Message(
                device, request_ref=request_ref, now=now, chunks=(40,), seed_byte=0xB0 + index
            )
            created = create_send(
                session,
                clinic_id=CLINIC,
                sender=sender,
                raw_outer=message.raw,
                requested=True,
                anytime=False,
                now=now,
            )
            assert created.status == 201, created.body
            for attachment, data in ((-1, message.envelope), (0, message.chunks[0])):
                stored = store_part(
                    session,
                    sender=sender,
                    message_id=message.message_id,
                    attachment=attachment,
                    chunk=0,
                    data=data,
                    declared_sha256=None,
                    now=now,
                )
                assert stored.status == 200, stored.body
            messages.append(message)
    return sender, messages


def waits_then(
    engine,  # noqa: ANN001
    factory,  # noqa: ANN001
    hold: Callable[[Session], SendAnswer],
    request: Callable[[Session], SendAnswer],
) -> tuple[SendAnswer, SendAnswer]:
    """Runs `request` while `hold`'s transaction is open, proves it waited on that transaction,
    then lets `hold` commit. Returns both answers."""
    connected = Event()
    request_pid: list[int] = []

    def run() -> SendAnswer:
        with factory() as session, session.begin():
            request_pid.append(session.scalar(text("select pg_backend_pid()")))
            connected.set()
            return request(session)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            holder_pid = holder.scalar(text("select pg_backend_pid()"))
            first = hold(holder)
            waiting = pool.submit(run)
            assert connected.wait(5)
            observe_block(engine, holder_pid, request_pid, waiting)
        return first, waiting.result(timeout=5)


def stored(factory, message: Message) -> tuple[str, str]:  # noqa: ANN001
    """The send's state and its request's state."""
    with factory() as session:
        send = session.scalars(
            select(PatientPortalMyCarlosSend).where(
                PatientPortalMyCarlosSend.message_id == message.message_id
            )
        ).one()
        request = session.scalars(
            select(PatientPortalMyCarlosUploadRequest).where(
                PatientPortalMyCarlosUploadRequest.request_ref == message.outer["request_ref"]
            )
        ).one()
        return send.state, request.state


def test_a_complete_waits_for_a_cancel_of_its_send_and_is_refused_as_cancelled(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "cancel-first")
    now = int(wall_time())
    cancelled, completed = waits_then(
        engine,
        factory,
        lambda holder: cancel_send(holder, sender=sender, message_id=message.message_id),
        lambda session: complete_send(
            session, sender=sender, message_id=message.message_id, now=now
        ),
    )
    assert (cancelled.status, cancelled.body["state"]) == (200, "cancelled")
    assert (completed.status, completed.body) == (409, {"code": "cancelled"})
    # Nothing was received, and the request is open for another send.
    assert stored(factory, message) == ("cancelled", "open")


def test_a_cancel_waits_for_a_complete_of_its_send_and_is_told_to_recall(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "complete-first")
    now = int(wall_time())
    completed, cancelled = waits_then(
        engine,
        factory,
        lambda holder: complete_send(holder, sender=sender, message_id=message.message_id, now=now),
        lambda session: cancel_send(session, sender=sender, message_id=message.message_id),
    )
    assert (completed.status, completed.body["state"]) == (200, "received")
    assert (cancelled.status, cancelled.body) == (409, {"code": "use_recall"})
    assert stored(factory, message) == ("received", "submitted")


def test_two_claims_lease_different_sends_without_waiting_on_each_other(pg) -> None:  # noqa: F811
    _engine, factory = pg
    sender, messages = uploaded(factory, "claims", count=2)
    now = int(wall_time())
    with factory() as session, session.begin():
        for message in messages:
            answer = complete_send(session, sender=sender, message_id=message.message_id, now=now)
            assert answer.body.get("state") == "received", answer.body

    def claim(session: Session) -> list[dict[str, object]]:
        return claim_sends(
            session,
            clinic_id=CLINIC,
            limit=2,
            lease_seconds=300,
            actor="FAKE job",
            actor_id="job:upload-sync",
            now=now,
        )

    def second_claim() -> list[dict[str, object]]:
        with factory() as session, session.begin():
            return claim(session)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            # The first claim takes one send and keeps its row lock until it commits.
            [first] = claim_sends(
                holder,
                clinic_id=CLINIC,
                limit=1,
                lease_seconds=300,
                actor="FAKE job",
                actor_id="job:upload-sync",
                now=now,
            )
            # Answered while the first claim is still open: the locked row is skipped, not
            # waited for, and the other send is leased.
            others = pool.submit(second_claim).result(timeout=5)
        assert [item["id"] for item in others] != [first["id"]]
        assert len(others) == 1
        assert others[0]["lease_token"] != first["lease_token"]
    # Both leases are live now, so a third claim finds nothing.
    with factory() as session, session.begin():
        assert claim(session) == []


# --- slice 2: requests closing without a send ----------------------------------------------------


def withdrawal(request_ref: str) -> Callable[[Session], SendAnswer]:
    """A staff withdrawal, answered as the route answers it."""

    def run(session: Session) -> SendAnswer:
        try:
            request = withdraw_upload_request(
                session,
                clinic_id=CLINIC,
                request_ref=request_ref,
                actor="FAKE Staff",
                actor_id="provider-42",
                now=int(wall_time()),
            )
        except UploadRequestAlreadySubmittedError:
            return SendAnswer(409, {"detail": "already_submitted"})
        return SendAnswer(200, {"state": request.state})

    return run


def test_a_withdrawal_waits_for_a_complete_and_is_already_submitted(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "complete-then-withdraw")
    now = int(wall_time())
    completed, withdrawn = waits_then(
        engine,
        factory,
        lambda holder: complete_send(holder, sender=sender, message_id=message.message_id, now=now),
        withdrawal(message.outer["request_ref"]),
    )
    assert (completed.status, completed.body["state"]) == (200, "received")
    assert (withdrawn.status, withdrawn.body) == (409, {"detail": "already_submitted"})
    # The send goes on to the clinic; the window stays used.
    assert stored(factory, message) == ("received", "submitted")


def test_a_complete_waits_for_a_withdrawal_and_loses_the_window(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "withdraw-then-complete")
    now = int(wall_time())
    withdrawn, completed = waits_then(
        engine,
        factory,
        withdrawal(message.outer["request_ref"]),
        lambda session: complete_send(
            session, sender=sender, message_id=message.message_id, now=now
        ),
    )
    assert (withdrawn.status, withdrawn.body) == (200, {"state": "withdrawn"})
    assert (completed.status, completed.body) == (404, {"code": "not_found"})
    # The one closed-window answer: the send is cancelled and never a second completed send.
    assert stored(factory, message) == ("cancelled", "withdrawn")


def declining(sender: Sender, request_ref: str) -> Callable[[Session], SendAnswer]:
    """The patient's decline of a request, as the route answers it."""
    return lambda session: decline_upload_request(
        session,
        account_id=sender.account_id,
        recipient_id=sender.recipient_id,
        request_ref=request_ref,
        requested=True,
        now=int(wall_time()),
    )


def test_a_decline_waits_for_a_complete_and_finds_the_window_used(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "complete-then-decline")
    now = int(wall_time())
    completed, declined = waits_then(
        engine,
        factory,
        lambda holder: complete_send(holder, sender=sender, message_id=message.message_id, now=now),
        declining(sender, message.outer["request_ref"]),
    )
    assert (completed.status, completed.body["state"]) == (200, "received")
    # A used window is the one closed-window 404 to a decline, and nothing about it changes.
    assert (declined.status, declined.body) == (404, {"code": "not_found"})
    assert stored(factory, message) == ("received", "submitted")


def test_a_complete_waits_for_a_refused_decline_and_still_completes(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, [message] = uploaded(factory, "decline-then-complete")
    now = int(wall_time())
    declined, completed = waits_then(
        engine,
        factory,
        declining(sender, message.outer["request_ref"]),
        lambda session: complete_send(
            session, sender=sender, message_id=message.message_id, now=now
        ),
    )
    # The send holds the window, so the decline is refused and writes nothing; the complete that
    # waited for its lock then completes as if it had not been there.
    assert (declined.status, declined.body) == (409, {"code": "send_in_progress"})
    assert (completed.status, completed.body["state"]) == (200, "received")
    assert stored(factory, message) == ("received", "submitted")


def open_request(factory, sender: Sender, *, expires_at: int | None = None) -> str:  # noqa: ANN001
    """An open FAKE request for the sender's account, ending in six days or at `expires_at`."""
    now = int(wall_time())
    request_ref = "Pg" + uuid4().hex[:20]
    with factory() as session, session.begin():
        demographic_no = session.scalar(
            select(PatientPortalAccount.demographic_no).where(
                PatientPortalAccount.id == sender.account_id
            )
        )
        end = now + 6 * 86_400 if expires_at is None else expires_at
        session.add(
            PatientPortalMyCarlosUploadRequest(
                clinic_id=CLINIC,
                demographic_no=demographic_no,
                account_id=sender.account_id,
                request_ref=request_ref,
                body_sha256="0" * 64,
                state="open",
                created_at=min(now, end) - 3600,
                expires_at=end,
                max_files=3,
                max_bytes=64 * 1024 * 1024,
                created_by="FAKE Staff",
                stored_at=datetime.now(UTC),
            )
        )
    return request_ref


def closed_read(session: Session) -> SendAnswer:
    page = closed_upload_requests(
        session,
        clinic_id=CLINIC,
        after=0,
        limit=100,
        actor="FAKE job",
        actor_id="job:upload-sync",
        now=int(wall_time()),
    )
    return SendAnswer(200, {"page": [(item.request_ref, item.seq) for item in page]})


def test_two_closed_reads_take_turns_and_number_a_request_once(pg) -> None:  # noqa: F811
    engine, factory = pg
    sender, _none = uploaded(factory, "closed-turns", count=0)
    request_ref = open_request(factory, sender)
    with factory() as session, session.begin():
        declined = decline_upload_request(
            session,
            account_id=sender.account_id,
            recipient_id=sender.recipient_id,
            request_ref=request_ref,
            requested=True,
            now=int(wall_time()),
        )
        assert declined.status == 200
    first, second = waits_then(engine, factory, closed_read, closed_read)
    numbered = [seq for ref_value, seq in first.body["page"] if ref_value == request_ref]
    assert len(numbered) == 1
    # The second read waited for the first to commit, then read the same number: it numbered
    # nothing again, and no number was given twice.
    assert [seq for ref_value, seq in second.body["page"] if ref_value == request_ref] == numbered
    seqs = [seq for _ref, seq in second.body["page"]]
    assert len(seqs) == len(set(seqs))


def test_a_read_skips_a_request_locked_elsewhere_and_the_next_read_numbers_it(pg) -> None:  # noqa: F811
    _engine, factory = pg
    sender, _none = uploaded(factory, "closed-skip", count=0)
    now = int(wall_time())
    request_ref = open_request(factory, sender, expires_at=now - 60)

    def read_alone() -> list[tuple[str, int]]:
        with factory() as session, session.begin():
            return closed_read(session).body["page"]

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory() as holder, holder.begin():
            # Another transaction holds the request's row (a complete or a withdrawal in flight).
            holder.scalars(
                select(PatientPortalMyCarlosUploadRequest)
                .where(PatientPortalMyCarlosUploadRequest.request_ref == request_ref)
                .with_for_update()
            ).one()
            # Answered while that transaction is open: skipped, not waited for, not numbered.
            during = pool.submit(read_alone).result(timeout=5)
        assert request_ref not in [ref_value for ref_value, _seq in during]
    after = read_alone()
    assert request_ref in [ref_value for ref_value, _seq in after]
    with factory() as session:
        row = session.scalars(
            select(PatientPortalMyCarlosUploadRequest).where(
                PatientPortalMyCarlosUploadRequest.request_ref == request_ref
            )
        ).one()
        assert (row.state, row.closed_seq is not None) == ("expired", True)
