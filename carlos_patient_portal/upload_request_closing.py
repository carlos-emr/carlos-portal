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

"""Upload requests that close without a send (`mycarlos-send/1`, slice 2).

Three ways a window closes besides a send: a staff withdrawal, the patient's decline, and the
request running out. Each takes the request row's lock first, the lock `complete` also takes, so
exactly one of them wins (rule 4 of docs/architecture/mycarlos-send.md). The rules themselves are
`send_contract.withdraw`, `send_contract.decline` and `send_contract.state_now`, held to the
contract fixture's cases; this module applies them to the stored rows.

CARLOS is the authority on withdrawal (it asked for it), so a withdrawal is never reported back.
Declines and expiries are: `POST /internal/carlos/mycarlos/upload-requests/closed` numbers each
request that closed without a send (`closed_seq`) and pages them by that number. Only that call
numbers requests, one call at a time per clinic, so a number is never handed out while a lower
one is still uncommitted, and a reader's `after` cursor never skips a request that closed late.
The same call is the expiry sweep: it writes `expired` on the requests whose time ran out, which
every reader already treats as expired (`upload_request_state`).
"""

from dataclasses import dataclass
from hashlib import sha256

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from carlos_patient_portal import send_contract as contract
from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.invites import (
    normalize_clinic_id,
    normalize_staff_actor,
    normalize_staff_actor_id,
)
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_STAFF,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_DECLINE,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW,
    AUDIT_OUTCOME_SUCCESS,
    UPLOAD_REQUEST_STATE_DECLINED,
    UPLOAD_REQUEST_STATE_EXPIRED,
    UPLOAD_REQUEST_STATE_OPEN,
    UPLOAD_REQUEST_STATE_RESERVED,
    UPLOAD_REQUEST_STATE_WITHDRAWN,
    PatientPortalMyCarlosUploadRequest,
    utc_now,
)
from carlos_patient_portal.mycarlos_sends import NOT_FOUND, SendAnswer
from carlos_patient_portal.upload_requests import REQUEST_REF_PATTERN

CLOSED_PAGE_MAX = 100
CLOSED_PAGE_DEFAULT = 50
# How many newly closed requests one call numbers. The rest wait for the next call, which CARLOS
# makes anyway while a page comes back full.
CLOSED_NUMBERED_PER_CALL_MAX = 500


class UploadRequestNotFoundError(Exception):
    """No request with that reference for this clinic."""


class UploadRequestAlreadySubmittedError(Exception):
    """A send already used the window: it goes on to the clinic, so nothing is withdrawn."""


@dataclass(frozen=True)
class ClosedRequest:
    """A request that closed without a send, as CARLOS reads it."""

    request_ref: str
    state: str
    closed_at: int
    seq: int


def _window(request: PatientPortalMyCarlosUploadRequest, recipient_id: str) -> contract.Window:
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


def _close(request: PatientPortalMyCarlosUploadRequest, state: str) -> None:
    """The request is over: a send that still thought it held the window loses it at its next
    part or at `complete` (the one closed-window 404, the send cancelled)."""
    request.state = state
    request.state_changed_at = utc_now()
    request.reserved_send_id = None
    request.reserved_at = None


def withdraw_upload_request(
    session: Session,
    *,
    clinic_id: str,
    request_ref: str,
    actor: str,
    actor_id: str | None,
    now: int,
) -> PatientPortalMyCarlosUploadRequest:
    """A staff withdrawal (`POST /internal/carlos/upload-requests/{request_ref}/withdraw`).

    Returns the request, whose state now says what happened: `withdrawn` (now or already),
    `declined` (the patient declined it first: nothing to withdraw) or `expired` (it ran out).
    Raises UploadRequestNotFoundError and UploadRequestAlreadySubmittedError. The requested
    switch does not matter: a clinic can always take back a request it made.
    """
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    if not REQUEST_REF_PATTERN.fullmatch(request_ref):
        raise UploadRequestNotFoundError()
    request = session.scalar(
        select(PatientPortalMyCarlosUploadRequest)
        .where(
            PatientPortalMyCarlosUploadRequest.clinic_id == normalized_clinic_id,
            PatientPortalMyCarlosUploadRequest.request_ref == request_ref,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # The recipient plays no part in a withdrawal: staff name the request by its reference.
    answer, _after = contract.withdraw(None if request is None else _window(request, ""), now)
    if answer == "not_found" or request is None:
        raise UploadRequestNotFoundError()
    if answer == "already_submitted":
        raise UploadRequestAlreadySubmittedError()
    if answer == "withdrawn":
        _close(request, UPLOAD_REQUEST_STATE_WITHDRAWN)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_STAFF,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            clinic_id=normalized_clinic_id,
            demographic_no=request.demographic_no,
            account_id=request.account_id,
            resource_type="mycarlos_upload_request",
            resource_id=request.request_ref,
        )
    # `nothing_to_do` (it ran out first) writes nothing: the expiry sweep closes it and numbers it
    # for CARLOS. `withdrawn_again` and `already_declined` write nothing either.
    return request


def decline_upload_request(
    session: Session,
    *,
    account_id: int,
    recipient_id: str,
    request_ref: str,
    requested: bool,
    now: int,
) -> SendAnswer:
    """The patient's decline (`POST /api/mycarlos/upload-requests/{request_ref}/decline`), with
    the device's account already locked. 200 `declined` (now or again), 409 `send_in_progress`
    while a send holds the reservation (the app cancels its upload first), or the one
    closed-window 404 for anything else, the requested switch off included. No reason is asked
    or kept."""
    if not REQUEST_REF_PATTERN.fullmatch(request_ref):
        return NOT_FOUND
    # Only this account's requests are read, so another account's is the same 404 as none.
    request = session.scalar(
        select(PatientPortalMyCarlosUploadRequest)
        .where(
            PatientPortalMyCarlosUploadRequest.account_id == account_id,
            PatientPortalMyCarlosUploadRequest.request_ref == request_ref,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    answer, _after = contract.decline(
        None if request is None else _window(request, recipient_id),
        now,
        recipient_id=recipient_id,
        requested=requested,
    )
    if answer == "send_in_progress":
        return SendAnswer(409, {"code": "send_in_progress"})
    if request is None or answer not in ("declined", "declined_again"):
        return NOT_FOUND
    if answer == "declined":
        _close(request, UPLOAD_REQUEST_STATE_DECLINED)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_DECLINE,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor_id=str(account_id),
            clinic_id=request.clinic_id,
            account_id=account_id,
            resource_type="mycarlos_upload_request",
            resource_id=request.request_ref,
        )
    return SendAnswer(200, {"request_ref": request.request_ref, "state": "declined"})


def _closed_at(request: PatientPortalMyCarlosUploadRequest) -> int:
    """When the window closed, in Unix seconds: the decline's time, or the request's own end."""
    if request.state == UPLOAD_REQUEST_STATE_DECLINED and request.state_changed_at is not None:
        return int(request.state_changed_at.timestamp())
    return request.expires_at


def _one_numbering_call_at_a_time(session: Session, clinic_id: str) -> None:
    # SQLite runs one writer at a time already; PostgreSQL needs the lock said out loud.
    if session.get_bind().dialect.name != "postgresql":
        return
    digest = sha256(f"portal-upload-requests-closed:{clinic_id}".encode()).digest()
    key = int.from_bytes(digest[:8], byteorder="big", signed=True)
    session.execute(select(func.pg_advisory_xact_lock(key))).scalar_one()


def closed_upload_requests(
    session: Session,
    *,
    clinic_id: str,
    after: int,
    limit: int,
    actor: str,
    actor_id: str,
    now: int,
) -> list[ClosedRequest]:
    """One page of this clinic's requests that closed without a send, by `closed_seq` after
    `after`, numbering the newly declined and the newly expired first (the expiry sweep).

    A request whose row another transaction holds (a decline or a `complete` in flight) is
    skipped and numbered by a later call, once its outcome is committed. A reservation still
    holding is never expired under its upload.
    """
    if not 1 <= limit <= CLOSED_PAGE_MAX or after < 0:
        raise ValueError("bad page")
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    _one_numbering_call_at_a_time(session, normalized_clinic_id)
    model = PatientPortalMyCarlosUploadRequest
    candidates = list(
        session.scalars(
            select(model)
            .where(
                model.clinic_id == normalized_clinic_id,
                model.closed_seq.is_(None),
                model.state.in_(
                    (
                        UPLOAD_REQUEST_STATE_DECLINED,
                        UPLOAD_REQUEST_STATE_OPEN,
                        UPLOAD_REQUEST_STATE_RESERVED,
                    )
                ),
                or_(model.state == UPLOAD_REQUEST_STATE_DECLINED, model.expires_at <= now),
            )
            .order_by(model.id)
            .limit(CLOSED_NUMBERED_PER_CALL_MAX)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
    )
    closing = []
    for request in candidates:
        if request.state != UPLOAD_REQUEST_STATE_DECLINED:
            if contract.state_now(_window(request, ""), now) != "expired":
                continue  # a reservation still holding past the request's end
            _close(request, UPLOAD_REQUEST_STATE_EXPIRED)
        closing.append(request)
    closing.sort(key=lambda request: (_closed_at(request), request.id))
    last = session.scalar(
        select(func.max(model.closed_seq)).where(model.clinic_id == normalized_clinic_id)
    )
    seq = last or 0
    for request in closing:
        seq += 1
        request.closed_seq = seq
    session.flush()
    page = [
        ClosedRequest(
            request_ref=request.request_ref,
            state=request.state,
            closed_at=_closed_at(request),
            seq=request.closed_seq or 0,
        )
        for request in session.scalars(
            select(model)
            .where(model.clinic_id == normalized_clinic_id, model.closed_seq > after)
            .order_by(model.closed_seq)
            .limit(limit)
        )
    ]
    if closing or page:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
            actor=actor,
            actor_id=actor_id,
            clinic_id=normalized_clinic_id,
            resource_type="mycarlos_upload_requests",
            resource_id=f"numbered={len(closing)} listed={len(page)} after={after}",
        )
    return page
