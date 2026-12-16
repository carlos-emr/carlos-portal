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

"""Sends from myCarlos to the clinic (`mycarlos-send/1`), slice 1c: the store.

A device creates a send with its outer record (create), uploads the sealed envelope and chunks
(parts), and closes it (complete). CARLOS's upload-sync job claims completed sends under a lease,
reads their parts and answers with the clinic's signed acknowledgement (result).

Locks, in this order and only this order: the device's account row (the route takes it), the
send row, then the upload request row. `complete`, a staff withdrawal, the patient's decline and
the expiry sweep all contend on the request row's lock, so exactly one of them wins; the window
rules themselves are `send_contract`'s, held to the contract's reference case by case. The
withdrawal, the decline and the sweep take the request row and never a send row: a send that lost
its window finds out at its next part or `complete`, under its own lock first. A later change
that has them touch send rows (to cancel one, or delete its parts) would invert the order against
`complete` and `cancel` and can deadlock on PostgreSQL: take the send first there too.

Each device operation answers with a `SendAnswer` rather than raising, because some refusals
write: a create retried after its window was lost, a part stored after it, and a `complete`
without the window all cancel the send (a tombstone for good) and answer the one closed-window
404. The route commits whatever the answer is.

Nothing here logs or returns anything personal: the portal holds sizes, hashes and random ids.
"""

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from carlos_patient_portal import send_contract as contract
from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_MYCARLOS_SEND_CLAIM,
    AUDIT_EVENT_MYCARLOS_SEND_COMPLETE,
    AUDIT_EVENT_MYCARLOS_SEND_RESULT,
    AUDIT_OUTCOME_SUCCESS,
    SEND_ENVELOPE_PART,
    SEND_STATE_CANCELLED,
    SEND_STATE_COLLECTED,
    SEND_STATE_EXPIRED,
    SEND_STATE_FILED,
    SEND_STATE_QUEUED,
    SEND_STATE_RECEIVED,
    SEND_STATE_REFUSED,
    UPLOAD_REQUEST_STATE_RESERVED,
    PatientPortalMyCarlosSend,
    PatientPortalMyCarlosSendPart,
    PatientPortalMyCarlosUploadRequest,
    utc_now,
)

# The claim's lease (docs/architecture/mycarlos-send.md, internal routes): 300 s unless CARLOS
# asks for 30 to 3,600.
LEASE_DEFAULT_SECONDS = 300
LEASE_MIN_SECONDS = 30
LEASE_MAX_SECONDS = 3600
CLAIM_MAX = 20
LEASE_TOKEN_BYTES = 32

# The results CARLOS may record, and from which state. A finished send takes no other.
RESULT_OUTCOMES = (SEND_STATE_COLLECTED, SEND_STATE_FILED, SEND_STATE_REFUSED)
_RESULT_FROM = {
    SEND_STATE_RECEIVED: frozenset(RESULT_OUTCOMES),
    SEND_STATE_COLLECTED: frozenset({SEND_STATE_FILED, SEND_STATE_REFUSED}),
}
# Parts are kept only until the clinic has them for good or the send is over.
_PARTS_DELETED_ON = frozenset({SEND_STATE_FILED, SEND_STATE_REFUSED, SEND_STATE_CANCELLED})

# Compared against when no send matches, so an unknown id and a wrong token take the same time.
_ABSENT_LEASE_HASH = hashlib.sha256(b"no such lease").hexdigest()

NOT_FOUND_BODY: dict[str, object] = {"code": "not_found"}


@dataclass(frozen=True)
class SendAnswer:
    """What a device or job route answers: the status and the JSON body."""

    status: int
    body: dict[str, object] = field(default_factory=dict)


def _refusal(status: int, code: str) -> SendAnswer:
    return SendAnswer(status, {"code": code})


NOT_FOUND = SendAnswer(404, NOT_FOUND_BODY)


@dataclass(frozen=True)
class Sender:
    """The verified device a request came from, and the recipient its account is linked as."""

    account_id: int
    device_id: int
    device_key_id: str
    recipient_id: str


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def window_of(request: PatientPortalMyCarlosUploadRequest, recipient_id: str) -> contract.Window:
    """The request row as the window rules see it. The holder is the send row's id, which a
    retry of the same send keeps, so a reservation belongs to (device, message_id)."""
    return contract.Window(
        request_ref=request.request_ref,
        recipient_id=recipient_id,
        expires_at=request.expires_at,
        max_files=request.max_files,
        max_bytes=request.max_bytes,
        state=request.state,
        reserved_by=None if request.reserved_send_id is None else str(request.reserved_send_id),
        reserved_at=request.reserved_at,
    )


def _apply_window(request: PatientPortalMyCarlosUploadRequest, window: contract.Window) -> None:
    if (request.state, request.reserved_at) != (window.state, window.reserved_at) or str(
        request.reserved_send_id
    ) != str(window.reserved_by):
        if request.state != window.state:
            request.state_changed_at = utc_now()
        request.state = window.state
        request.reserved_send_id = None if window.reserved_by is None else int(window.reserved_by)
        request.reserved_at = window.reserved_at


def _lock_request(session: Session, request_id: int) -> PatientPortalMyCarlosUploadRequest | None:
    return session.scalar(
        select(PatientPortalMyCarlosUploadRequest)
        .where(PatientPortalMyCarlosUploadRequest.id == request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _lock_send(
    session: Session, sender: Sender, message_id: str
) -> PatientPortalMyCarlosSend | None:
    return session.scalar(
        select(PatientPortalMyCarlosSend)
        .where(
            PatientPortalMyCarlosSend.device_id == sender.device_id,
            PatientPortalMyCarlosSend.message_id == message_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _cancel(session: Session, send: PatientPortalMyCarlosSend) -> None:
    """The send is over: its parts go and its id stays as a tombstone (a later create is 410)."""
    send.state = SEND_STATE_CANCELLED
    send.state_changed_at = utc_now()
    send.lease_token_sha256 = None
    send.lease_expires_at = None
    session.execute(
        delete(PatientPortalMyCarlosSendPart).where(
            PatientPortalMyCarlosSendPart.send_id == send.id
        )
    )


def _run_out(session: Session, send: PatientPortalMyCarlosSend, sender: Sender) -> SendAnswer:
    """The send's own `expires_at` passed before `complete`. Its parts go, a request it still
    holds is open again (the patient's window is not spent on a message no job will claim, since
    claims take only unexpired sends), and the answer is the create's own for a past
    `expires_at`: 422 `expired`, so the app knows to start a new send rather than retry."""
    if send.request_id is not None:
        request = _lock_request(session, send.request_id)
        if (
            request is not None
            and request.state == UPLOAD_REQUEST_STATE_RESERVED
            and request.reserved_send_id == send.id
        ):
            _apply_window(request, contract.release(window_of(request, sender.recipient_id)))
    _cancel(session, send)
    send.state = SEND_STATE_EXPIRED
    return _refusal(422, "expired")


def _holds_window(
    session: Session, send: PatientPortalMyCarlosSend, sender: Sender, now: int
) -> tuple[PatientPortalMyCarlosUploadRequest | None, bool]:
    """The send's request under its lock, and whether this send still holds its reservation.
    An any-time send (no request) always holds."""
    if send.request_id is None:
        return None, True
    request = _lock_request(session, send.request_id)
    if request is None:
        return None, False
    window = window_of(request, sender.recipient_id)
    holds = contract.state_now(window, now) == "reserved" and window.reserved_by == str(send.id)
    return request, holds


# --- the device's side ---------------------------------------------------------------------------


def create_send(
    session: Session,
    *,
    clinic_id: str,
    sender: Sender,
    raw_outer: bytes,
    requested: bool,
    anytime: bool,
    now: int,
) -> SendAnswer:
    """POST /api/mycarlos/sends. The body must be the outer record's canonical bytes (the device
    assertion's hash covers exactly what is stored)."""
    outer, problem = contract.parse_canonical(raw_outer)
    if problem:
        return _refusal(422, problem)
    reason = contract.check_outer(outer, now=now, anytime=anytime)
    if reason:
        return _refusal(422, reason)
    assert isinstance(outer, dict)  # noqa: S101 - check_outer refused anything else
    if outer["recipient_id"] != sender.recipient_id:
        return _refusal(403, "recipient_mismatch")
    if outer["device_key_id"] != sender.device_key_id or outer["clinic_id"] != clinic_id:
        return _refusal(422, "id_mismatch")

    existing = _lock_send(session, sender, outer["message_id"])
    if existing is not None:
        return _retried_create(session, existing, sender, raw_outer, requested, anytime, now)

    request = None
    window = None
    if outer["request_ref"] is not None:
        request = session.scalar(
            select(PatientPortalMyCarlosUploadRequest)
            .where(
                PatientPortalMyCarlosUploadRequest.clinic_id == clinic_id,
                PatientPortalMyCarlosUploadRequest.request_ref == outer["request_ref"],
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if request is not None:
            # Another account's request reads as no request: the one 404.
            owner = sender.recipient_id if request.account_id == sender.account_id else ""
            window = window_of(request, owner)
    answer = contract.admit(
        outer,
        window,
        now,
        sender="",  # a new send holds nothing yet
        recipient_id=sender.recipient_id,
        requested=requested,
        anytime=anytime,
        tombstoned=False,
    )
    if answer == "not_found":
        return NOT_FOUND
    if answer in ("request_required", "request_limit"):
        return _refusal(422, answer)
    send = PatientPortalMyCarlosSend(
        clinic_id=clinic_id,
        account_id=sender.account_id,
        device_id=sender.device_id,
        message_id=outer["message_id"],
        request_id=None if request is None else request.id,
        outer_record=raw_outer,
        chain_head=outer["chain_head"],
        attachment_count=outer["attachment_count"],
        created_at=outer["created_at"],
        expires_at=outer["expires_at"],
        state=SEND_STATE_QUEUED,
        stored_at=utc_now(),
    )
    session.add(send)
    session.flush()
    if request is not None and window is not None:
        _apply_window(request, contract.reserve(window, str(send.id), now))
    return SendAnswer(201, {"message_id": send.message_id, "state": SEND_STATE_QUEUED})


def _retried_create(
    session: Session,
    send: PatientPortalMyCarlosSend,
    sender: Sender,
    raw_outer: bytes,
    requested: bool,
    anytime: bool,
    now: int,
) -> SendAnswer:
    if send.state == SEND_STATE_CANCELLED:
        return _refusal(410, "gone")
    if not hmac.compare_digest(send.outer_record, raw_outer):
        return _refusal(409, "send_conflict")
    same = SendAnswer(200, {"message_id": send.message_id, "state": send.state})
    if send.request_id is None:
        return same
    request = _lock_request(session, send.request_id)
    if request is None:
        _cancel(session, send)
        return NOT_FOUND
    window = window_of(request, sender.recipient_id)
    outer, _ = contract.parse_canonical(raw_outer)
    assert isinstance(outer, dict)  # noqa: S101 - it was stored only after it parsed
    answer = contract.admit(
        outer,
        window,
        now,
        sender=str(send.id),
        recipient_id=sender.recipient_id,
        requested=requested,
        anytime=anytime,
        tombstoned=False,
    )
    if answer == "same_record":
        if contract.state_now(window, now) == "open":
            # Its own reservation lapsed and nobody took the window: take it again. That is
            # the only write; a retry while the reservation holds refreshes nothing.
            _apply_window(request, contract.reserve(window, str(send.id), now))
        return same
    # Another send took the window, or the request ran out: the one 404, and this send is over.
    _cancel(session, send)
    return NOT_FOUND


def _expected_part(outer: dict, attachment: int, chunk: int) -> tuple[int, str | None] | None:
    """(sealed size, required SHA-256 or None) for a place in the send, or None if there is no
    such place. The envelope's hash is in the outer record; a chunk's is only in the chain."""
    if attachment == SEND_ENVELOPE_PART:
        return (outer["envelope_size"], outer["envelope_sha256"]) if chunk == 0 else None
    if not 0 <= attachment < outer["attachment_count"]:
        return None
    item = outer["attachments"][attachment]
    if not 0 <= chunk < item["chunk_count"]:
        return None
    return contract.chunk_sealed_size(item["size"], item["chunk_count"], chunk), None


def store_part(
    session: Session,
    *,
    sender: Sender,
    message_id: str,
    attachment: int,
    chunk: int,
    data: bytes,
    declared_sha256: str | None,
    now: int,
) -> SendAnswer:
    """PUT the envelope (attachment -1, chunk 0) or one chunk. The same bytes again are 200 and
    write nothing; other bytes for a place already held are 409 chunk_conflict.

    The send's own time and its window are checked before the part is (rule 3): any part after
    the reservation lapsed is the closed-window 404 and ends the send, a bad part included, and
    any part after the send's `expires_at` is 422 `expired` (`_run_out`)."""
    send = _lock_send(session, sender, message_id)
    if send is None:
        return NOT_FOUND
    if send.state in (SEND_STATE_CANCELLED, SEND_STATE_EXPIRED):
        return NOT_FOUND
    request = None
    if send.state == SEND_STATE_QUEUED:
        if now >= send.expires_at:
            return _run_out(session, send, sender)
        request, holds = _holds_window(session, send, sender, now)
        if not holds:
            # The reservation lapsed or was taken: the closed-window 404, and the send is over.
            _cancel(session, send)
            return NOT_FOUND
    outer, _ = contract.parse_canonical(send.outer_record)
    assert isinstance(outer, dict)  # noqa: S101 - stored only after it parsed
    expected = _expected_part(outer, attachment, chunk)
    if expected is None:
        return NOT_FOUND
    digest = _sha256_hex(data)
    if declared_sha256 is not None and not hmac.compare_digest(declared_sha256, digest):
        return _refusal(422, "hash_mismatch")
    size, required = expected
    if len(data) != size:
        return _refusal(422, "bad_size")
    if required is not None and not hmac.compare_digest(required, digest):
        return _refusal(422, "hash_mismatch")
    held = session.scalar(
        select(PatientPortalMyCarlosSendPart).where(
            PatientPortalMyCarlosSendPart.send_id == send.id,
            PatientPortalMyCarlosSendPart.attachment_index == attachment,
            PatientPortalMyCarlosSendPart.chunk_index == chunk,
        )
    )
    if send.state != SEND_STATE_QUEUED:
        # Completed: every part is held and fixed. The same bytes are a harmless retry.
        if held is not None and hmac.compare_digest(held.sha256, digest):
            return SendAnswer(200, {"stored": False})
        return _refusal(409, "chunk_conflict")
    if held is not None:
        if hmac.compare_digest(held.sha256, digest):
            return SendAnswer(200, {"stored": False})
        return _refusal(409, "chunk_conflict")
    session.add(
        PatientPortalMyCarlosSendPart(
            send_id=send.id,
            attachment_index=attachment,
            chunk_index=chunk,
            sha256=digest,
            data=data,
            stored_at=utc_now(),
        )
    )
    if request is not None:
        # Every stored part keeps the reservation alive.
        request.reserved_at = now
    return SendAnswer(200, {"stored": True})


def _parts(session: Session, send_id: int) -> dict[tuple[int, int], str]:
    rows = session.execute(
        select(
            PatientPortalMyCarlosSendPart.attachment_index,
            PatientPortalMyCarlosSendPart.chunk_index,
            PatientPortalMyCarlosSendPart.sha256,
        ).where(PatientPortalMyCarlosSendPart.send_id == send_id)
    ).all()
    return {(row[0], row[1]): row[2] for row in rows}


def _chain_matches(outer: dict, parts: dict[tuple[int, int], str]) -> bool:
    """Every part is held and the heads recomputed from the held ciphertext equal the outer
    record's. This finds corruption and loss; it does not protect against the portal."""
    envelope = parts.get((SEND_ENVELOPE_PART, 0))
    if envelope is None:
        return False
    heads = []
    for item in outer["attachments"]:
        hashes = []
        for chunk in range(item["chunk_count"]):
            held = parts.get((item["index"], chunk))
            if held is None:
                return False
            hashes.append(bytes.fromhex(held))
        head = contract.head_from_hashes(outer["message_id"], item["attachment_id"], hashes)
        if head.hex() != item["chain_head"]:
            return False
        heads.append(head)
    head = contract.message_head(outer["message_id"], bytes.fromhex(envelope), heads)
    return head.hex() == outer["chain_head"]


def complete_send(session: Session, *, sender: Sender, message_id: str, now: int) -> SendAnswer:
    """POST …/complete: only while the request is reserved by this send and the reservation has
    not lapsed. Without the window it is the closed-window 404 and the send is cancelled."""
    send = _lock_send(session, sender, message_id)
    if send is None:
        return NOT_FOUND
    if send.state == SEND_STATE_CANCELLED:
        return _refusal(409, "cancelled")
    if send.state == SEND_STATE_EXPIRED:
        return _refusal(422, "expired")
    if send.state != SEND_STATE_QUEUED:
        return SendAnswer(200, {"message_id": send.message_id, "state": send.state})
    if now >= send.expires_at:
        # Completed now, it would be received and then never claimed (claims take only unexpired
        # sends): the window spent on a message no one reads. It runs out here instead.
        return _run_out(session, send, sender)
    request = None
    after = None
    if send.request_id is not None:
        request = _lock_request(session, send.request_id)
        window = None if request is None else window_of(request, sender.recipient_id)
        answer, after = contract.complete(window, str(send.id), now)
        if answer == "window_lost":
            _cancel(session, send)
            return NOT_FOUND
    outer, _ = contract.parse_canonical(send.outer_record)
    assert isinstance(outer, dict)  # noqa: S101 - stored only after it parsed
    if not _chain_matches(outer, _parts(session, send.id)):
        # Nothing changes: the app may send the missing or corrected part and complete again.
        return _refusal(422, "chain_mismatch")
    if request is not None and after is not None:
        _apply_window(request, after)
    send.state = SEND_STATE_RECEIVED
    send.received_at = send.state_changed_at = utc_now()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MYCARLOS_SEND_COMPLETE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor_id=str(sender.account_id),
        clinic_id=send.clinic_id,
        account_id=sender.account_id,
        resource_type="mycarlos_send",
        resource_id=str(send.id),
    )
    return SendAnswer(200, {"message_id": send.message_id, "state": SEND_STATE_RECEIVED})


def cancel_send(session: Session, *, sender: Sender, message_id: str) -> SendAnswer:
    """POST …/cancel: the app stops an upload before `complete` (the patient cancelled, or a lock
    interrupted it). Everything is deleted, the id stays a tombstone, and a request this send
    still holds is open again. After `complete` it is 409 `use_recall`; a cancel again is 200.

    Same lock order as `complete` (the send, then its request), so a concurrent cancel and
    complete are ordered by the send's row lock: the first wins and the other sees its result."""
    send = _lock_send(session, sender, message_id)
    if send is None:
        return NOT_FOUND
    if send.state == SEND_STATE_EXPIRED:
        # Already over, its window released when it ran out: nothing left to cancel.
        return SendAnswer(200, {"message_id": send.message_id, "state": SEND_STATE_EXPIRED})
    if send.state not in (SEND_STATE_QUEUED, SEND_STATE_CANCELLED):
        return _refusal(409, "use_recall")
    if send.state == SEND_STATE_QUEUED:
        if send.request_id is not None:
            request = _lock_request(session, send.request_id)
            if (
                request is not None
                and request.state == UPLOAD_REQUEST_STATE_RESERVED
                and request.reserved_send_id == send.id
            ):
                # Released even when the reservation had lapsed: the stored row then still names
                # this send, and nothing else may hold it until it is open again.
                _apply_window(request, contract.release(window_of(request, sender.recipient_id)))
        _cancel(session, send)
    return SendAnswer(200, {"message_id": send.message_id, "state": SEND_STATE_CANCELLED})


def send_status(session: Session, *, sender: Sender, message_id: str) -> SendAnswer:
    """GET …/sends/{message_id}: the state, each part held with its SHA-256 (so a resumed send
    re-sends the same bytes for what is missing) and the clinic's acknowledgement once there."""
    send = session.scalar(
        select(PatientPortalMyCarlosSend).where(
            PatientPortalMyCarlosSend.device_id == sender.device_id,
            PatientPortalMyCarlosSend.message_id == message_id,
        )
    )
    if send is None:
        return NOT_FOUND
    parts = _parts(session, send.id)
    return SendAnswer(
        200,
        {
            "message_id": send.message_id,
            "state": send.state,
            "envelope": parts.get((SEND_ENVELOPE_PART, 0)),
            "chunks": [
                {"attachment": place[0], "chunk": place[1], "sha256": digest}
                for place, digest in sorted(parts.items())
                if place[0] != SEND_ENVELOPE_PART
            ],
            "ack": send.ack,
        },
    )


# --- CARLOS's upload-sync job --------------------------------------------------------------------


def claim_sends(
    session: Session,
    *,
    clinic_id: str,
    limit: int,
    lease_seconds: int,
    actor: str,
    actor_id: str,
    now: int,
) -> list[dict[str, object]]:
    """Completed, unexpired sends not under a live lease, oldest first, each with a fresh lease
    token (returned once; only its SHA-256 is kept). Rows another claim holds are skipped."""
    sends = session.scalars(
        select(PatientPortalMyCarlosSend)
        .where(
            PatientPortalMyCarlosSend.clinic_id == clinic_id,
            PatientPortalMyCarlosSend.state.in_((SEND_STATE_RECEIVED, SEND_STATE_COLLECTED)),
            PatientPortalMyCarlosSend.expires_at > now,
            or_(
                PatientPortalMyCarlosSend.lease_expires_at.is_(None),
                PatientPortalMyCarlosSend.lease_expires_at <= now,
            ),
        )
        .order_by(PatientPortalMyCarlosSend.received_at, PatientPortalMyCarlosSend.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    ).all()
    claimed: list[dict[str, object]] = []
    for send in sends:
        # The job gets the token as base64url text and presents that text back, so the stored
        # hash is of the text: hashing the raw bytes here would match no presented token.
        token = _b64url(secrets.token_bytes(LEASE_TOKEN_BYTES))
        send.lease_token_sha256 = _sha256_hex(token.encode("ascii"))
        send.lease_expires_at = now + lease_seconds
        claimed.append(
            {
                "id": send.id,
                "state": send.state,
                "outer": _b64url(send.outer_record),
                "lease_token": token,
                "lease_expires_at": send.lease_expires_at,
            }
        )
    if claimed:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MYCARLOS_SEND_CLAIM,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
            actor=actor,
            actor_id=actor_id,
            clinic_id=clinic_id,
            resource_type="mycarlos_sends",
            resource_id=",".join(str(item["id"]) for item in claimed)[:128],
        )
    return claimed


def _leased_send(
    session: Session, *, clinic_id: str, send_id: int, lease_token: str
) -> PatientPortalMyCarlosSend | None:
    """The send if `lease_token` is its current lease's token, else None. The comparison runs
    even when there is no such send, so an unknown id and a wrong token look the same."""
    send = session.scalar(
        select(PatientPortalMyCarlosSend)
        .where(
            PatientPortalMyCarlosSend.id == send_id,
            PatientPortalMyCarlosSend.clinic_id == clinic_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    presented = _sha256_hex(lease_token.encode("ascii", "replace"))
    held = (
        _ABSENT_LEASE_HASH
        if send is None or send.lease_token_sha256 is None
        else send.lease_token_sha256
    )
    if not hmac.compare_digest(presented, held) or send is None:
        return None
    return send


def read_leased_part(
    session: Session,
    *,
    clinic_id: str,
    send_id: int,
    lease_token: str,
    attachment: int,
    chunk: int,
    now: int,
) -> bytes | None:
    """One sealed part, only under a live lease; None (the route's 404) otherwise."""
    send = _leased_send(session, clinic_id=clinic_id, send_id=send_id, lease_token=lease_token)
    if send is None or send.lease_expires_at is None or send.lease_expires_at <= now:
        return None
    return session.scalar(
        select(PatientPortalMyCarlosSendPart.data).where(
            PatientPortalMyCarlosSendPart.send_id == send.id,
            PatientPortalMyCarlosSendPart.attachment_index == attachment,
            PatientPortalMyCarlosSendPart.chunk_index == chunk,
        )
    )


def _ack_matches(ack: str, send: PatientPortalMyCarlosSend, outcome: str) -> bool:
    """The acknowledgement's shape and binding, as far as the portal can see: compact signed
    form, a canonical payload naming this send's message, clinic, chain head and the outcome.
    Its ES256 signature is the app's to verify, against the clinic keys its link pinned."""
    payload_text, dot, signature = ack.partition(".")
    if not dot or not payload_text or not signature:
        return False
    try:
        raw = base64.urlsafe_b64decode(payload_text + "=" * (-len(payload_text) % 4))
    except ValueError:
        return False
    if len(raw) > 4096 or _b64url(raw) != payload_text:
        return False
    payload, problem = contract.parse_canonical(raw)
    if problem or not isinstance(payload, dict):
        return False
    outer, _ = contract.parse_canonical(send.outer_record)
    assert isinstance(outer, dict)  # noqa: S101 - stored only after it parsed
    return (
        payload.get("typ") == "mycarlos-send-ack"
        and payload.get("message_id") == send.message_id
        and payload.get("clinic_id") == send.clinic_id
        and payload.get("recipient_id") == outer["recipient_id"]
        and payload.get("device_key_id") == outer["device_key_id"]
        and payload.get("chain_head") == send.chain_head
        and payload.get("state") == outcome
    )


def record_result(
    session: Session,
    *,
    clinic_id: str,
    send_id: int,
    lease_token: str,
    outcome: str,
    ack: str,
    actor: str,
    actor_id: str,
    now: int,
) -> SendAnswer:
    """POST …/sends/{id}/result: store the clinic's signed acknowledgement and relay it."""
    send = _leased_send(session, clinic_id=clinic_id, send_id=send_id, lease_token=lease_token)
    if send is None:
        return NOT_FOUND
    if send.state == outcome and send.ack is not None and hmac.compare_digest(send.ack, ack):
        return SendAnswer(200, {"state": send.state, "recorded": False})
    if send.state not in _RESULT_FROM:
        # Filed or refused: over for good, whatever the lease says (it ended with that result).
        return _refusal(409, "conflict")
    if send.lease_expires_at is None or send.lease_expires_at <= now:
        # The lease ran out before the answer: free it, so the send can be claimed again.
        send.lease_token_sha256 = None
        send.lease_expires_at = None
        return _refusal(409, "lease_expired")
    if outcome not in _RESULT_FROM[send.state]:
        return _refusal(409, "conflict")
    if not _ack_matches(ack, send, outcome):
        return _refusal(422, "bad_ack")
    send.state = outcome
    send.ack = ack
    send.state_changed_at = utc_now()
    if outcome in _PARTS_DELETED_ON:
        # The lease is left as it is: CARLOS re-sends the exact same result on a repeat (a lost
        # answer) and must get `recorded: false`, not the 404 of an unknown lease. It leases
        # nothing more: a filed or refused send is never claimed again, and its parts go here.
        session.execute(
            delete(PatientPortalMyCarlosSendPart).where(
                PatientPortalMyCarlosSendPart.send_id == send.id
            )
        )
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MYCARLOS_SEND_RESULT,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=actor,
        actor_id=actor_id,
        clinic_id=clinic_id,
        account_id=send.account_id,
        resource_type="mycarlos_send",
        resource_id=str(send.id),
        reason=outcome,
    )
    return SendAnswer(200, {"state": send.state, "recorded": True})
