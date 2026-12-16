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

"""Upload requests and the inbox key statement for sending to the clinic (`mycarlos-send/1`).

The clinic asks first (docs/architecture/mycarlos-send.md, "Upload requests"). CARLOS makes and
signs each request, seals one copy of it to each of the patient's accepted devices, and hands the
portal those copies with the request's opaque fields: the random 22-character `request_ref`, the
signed request's times, the most files and bytes. The words (who asks, what is needed, why) are
only inside the sealed copies, which the portal cannot open. A request is a window for exactly
one send; this module stores it and lists it (slice 1b). Reserving, submitting, declining,
withdrawing and the expiry sweep come with the sends themselves.

The inbox key statement is the clinic-signed naming of the key a device seals to. The portal
relays it in the send capabilities and never vouches for it: myCarlos verifies it against the
clinic keys its link pinned. The portal checks only its shape, its clinic and that its serial
never goes down, so it does not hand out a statement CARLOS has already replaced.
"""

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.invites import (
    normalize_clinic_id,
    normalize_staff_actor,
    normalize_staff_actor_id,
    validate_demographic_no,
)
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    AUDIT_ACTOR_TYPE_STAFF,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_MYCARLOS_INBOX_KEY_PUBLISH,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_LIST,
    AUDIT_OUTCOME_SUCCESS,
    MAX_INBOX_KEY_STATEMENT_LENGTH,
    MYCARLOS_DEVICE_STATUS_ACTIVE,
    UPLOAD_REQUEST_MAX_BYTES,
    UPLOAD_REQUEST_MAX_DAYS,
    UPLOAD_REQUEST_MAX_FILES,
    UPLOAD_REQUEST_MAX_SEALED_LENGTH,
    UPLOAD_REQUEST_MIN_SEALED_LENGTH,
    UPLOAD_REQUEST_STATE_EXPIRED,
    UPLOAD_REQUEST_STATE_OPEN,
    UPLOAD_REQUEST_STATE_RESERVED,
    PatientPortalAccount,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosInboxKeyStatement,
    PatientPortalMyCarlosRecipient,
    PatientPortalMyCarlosUploadRequest,
    PatientPortalMyCarlosUploadRequestCopy,
    utc_now,
)
from carlos_patient_portal.send_contract import RESERVATION_IDLE_SECONDS

# The whole text, never `re.match` with `$`, which also takes a trailing line feed.
REQUEST_REF_PATTERN = re.compile(r"[A-Za-z0-9_-]{22}")
COMPACT_SIGNED_PATTERN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
ID_TEXT_PATTERN = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
# The contract's ceilings: a signed object's canonical payload, and the clock skew it allows.
INBOX_KEY_STATEMENT_MAX_PAYLOAD_BYTES = 2048
CREATED_AT_SKEW_SECONDS = 300
# Copies in one create: one per accepted device. More than any patient links.
MAX_REQUEST_COPIES = 20
MAX_STAFF_REQUEST_LIST = 50
MAX_DEVICE_REQUEST_PAGE = 50


class UploadRequestAccountUnavailableError(Exception):
    """The patient has no active portal account in this clinic: nothing was stored."""


class UploadRequestConflictError(Exception):
    """The `request_ref` is already a request with other values (`request_conflict`)."""


class UploadRequestInvalidError(ValueError):
    """The create cannot be stored; `code` says why, and carries none of the request's values."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class InboxKeyStatementError(ValueError):
    """A statement the portal will not relay. `status` is the answer: 422 for one it cannot read
    or that names another clinic, 409 for one whose serial is lower than the stored one's, or
    equal to it while naming another key."""

    def __init__(self, code: str, status: int = 422) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class RequestCopySpec:
    """One device's sealed copy, as CARLOS sent it."""

    device_key_id: str
    sealed: bytes


@dataclass(frozen=True)
class CreatedUploadRequest:
    request: PatientPortalMyCarlosUploadRequest
    created: bool


@dataclass(frozen=True)
class DeviceRequestCopy:
    """What one device is shown of a request: its sealed copy, the opaque fields and the state."""

    request: PatientPortalMyCarlosUploadRequest
    sealed: bytes


def upload_request_state(request: PatientPortalMyCarlosUploadRequest, now: int) -> str:
    """The state as the portal claims it now. A reservation whose send went quiet for the idle
    period is open again, and an open request whose time ran out is `expired`, before any sweep
    writes either; a reservation still holding never expires under its upload."""
    state = request.state
    if (
        state == UPLOAD_REQUEST_STATE_RESERVED
        and request.reserved_at is not None
        and now - request.reserved_at > RESERVATION_IDLE_SECONDS
    ):
        state = UPLOAD_REQUEST_STATE_OPEN
    if state == UPLOAD_REQUEST_STATE_OPEN and request.expires_at <= now:
        return UPLOAD_REQUEST_STATE_EXPIRED
    return state


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _request_digest(
    *,
    demographic_no: int,
    request_ref: str,
    recipient_id: str,
    created_at: int,
    expires_at: int,
    max_files: int,
    max_bytes: int,
    copies: list[RequestCopySpec],
) -> str:
    """The SHA-256 of a create's values, so the same create again is told apart from another."""
    values = {
        "demographic_no": demographic_no,
        "request_ref": request_ref,
        "recipient_id": recipient_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "max_files": max_files,
        "max_bytes": max_bytes,
        "copies": sorted(
            [copy.device_key_id, hashlib.sha256(copy.sealed).hexdigest()] for copy in copies
        ),
    }
    encoded = json.dumps(values, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _check_request_values(
    *,
    request_ref: str,
    created_at: int,
    expires_at: int,
    max_files: int,
    max_bytes: int,
    copies: list[RequestCopySpec],
) -> None:
    """The request's own shape: what is wrong with it whenever it is sent. The clock rules are
    `_check_request_times`, for a new request only."""
    if not isinstance(request_ref, str) or not REQUEST_REF_PATTERN.fullmatch(request_ref):
        raise UploadRequestInvalidError("bad_request_ref")
    if not all(_is_int(value) for value in (created_at, expires_at, max_files, max_bytes)):
        raise UploadRequestInvalidError("bad_number")
    if not 1 <= max_files <= UPLOAD_REQUEST_MAX_FILES:
        raise UploadRequestInvalidError("bad_max_files")
    if not 1 <= max_bytes <= UPLOAD_REQUEST_MAX_BYTES:
        raise UploadRequestInvalidError("bad_max_bytes")
    if expires_at <= created_at or expires_at - created_at > UPLOAD_REQUEST_MAX_DAYS * 86_400:
        raise UploadRequestInvalidError("bad_window")
    if not 1 <= len(copies) <= MAX_REQUEST_COPIES:
        raise UploadRequestInvalidError("bad_copies")
    if len({copy.device_key_id for copy in copies}) != len(copies):
        raise UploadRequestInvalidError("duplicate_device")
    for copy in copies:
        if not (
            UPLOAD_REQUEST_MIN_SEALED_LENGTH <= len(copy.sealed) <= UPLOAD_REQUEST_MAX_SEALED_LENGTH
        ):
            raise UploadRequestInvalidError("bad_sealed_copy")


def _check_request_times(*, created_at: int, expires_at: int, now: int) -> None:
    """The clock rules, for a request not stored yet. A stored request sent again is the same
    request whenever it comes (200, nothing written), so CARLOS retrying after an outage that
    outlasted the request is not told that a request it made was refused."""
    if created_at > now + CREATED_AT_SKEW_SECONDS:
        raise UploadRequestInvalidError("bad_time")
    if expires_at <= now:
        raise UploadRequestInvalidError("expired")


def _request_for_ref(
    session: Session, *, clinic_id: str, request_ref: str
) -> PatientPortalMyCarlosUploadRequest | None:
    return session.scalar(
        select(PatientPortalMyCarlosUploadRequest).where(
            PatientPortalMyCarlosUploadRequest.clinic_id == clinic_id,
            PatientPortalMyCarlosUploadRequest.request_ref == request_ref,
        )
    )


def _retry_result(
    existing: PatientPortalMyCarlosUploadRequest, digest: str
) -> CreatedUploadRequest:
    if existing.body_sha256 != digest:
        raise UploadRequestConflictError()
    return CreatedUploadRequest(request=existing, created=False)


def create_upload_request(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    request_ref: str,
    recipient_id: str,
    created_at: int,
    expires_at: int,
    max_files: int,
    max_bytes: int,
    copies: list[RequestCopySpec],
    created_by: str,
    created_by_id: str | None,
    now: datetime | None = None,
) -> CreatedUploadRequest:
    """Store a clinic's upload request and its sealed copies in one transaction.

    The same create again (the same values and copies) returns the stored request and writes
    nothing. A `request_ref` already used with other values is `UploadRequestConflictError`: a
    request is fixed once made, never extended. Every copy must name an active device of this
    patient's account, and `recipient_id` must be the account's, since each copy is sealed to
    that recipient and device. A patient without an active account gets nothing stored.
    """
    validate_demographic_no(demographic_no)
    moment = now or utc_now()
    now_seconds = int(moment.timestamp())
    _check_request_values(
        request_ref=request_ref,
        created_at=created_at,
        expires_at=expires_at,
        max_files=max_files,
        max_bytes=max_bytes,
        copies=copies,
    )
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_created_by = normalize_staff_actor(created_by)
    normalized_created_by_id = normalize_staff_actor_id(created_by_id, normalized_created_by)
    digest = _request_digest(
        demographic_no=demographic_no,
        request_ref=request_ref,
        recipient_id=recipient_id,
        created_at=created_at,
        expires_at=expires_at,
        max_files=max_files,
        max_bytes=max_bytes,
        copies=copies,
    )

    # Serialize this patient's creates before reading the reference, as payment requests do.
    account = session.scalar(
        select(PatientPortalAccount)
        .where(
            PatientPortalAccount.clinic_id == normalized_clinic_id,
            PatientPortalAccount.demographic_no == demographic_no,
            PatientPortalAccount.status == ACCOUNT_STATUS_ACTIVE,
        )
        .with_for_update()
    )
    existing = _request_for_ref(session, clinic_id=normalized_clinic_id, request_ref=request_ref)
    if existing is not None:
        return _retry_result(existing, digest)
    _check_request_times(created_at=created_at, expires_at=expires_at, now=now_seconds)
    if account is None:
        raise UploadRequestAccountUnavailableError()
    stored_recipient = session.scalar(
        select(PatientPortalMyCarlosRecipient.recipient_id).where(
            PatientPortalMyCarlosRecipient.account_id == account.id
        )
    )
    if stored_recipient is None or stored_recipient != recipient_id:
        raise UploadRequestInvalidError("recipient_mismatch")
    devices = {
        device.device_key_id: device
        for device in session.scalars(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.account_id == account.id,
                PatientPortalMyCarlosDevice.status == MYCARLOS_DEVICE_STATUS_ACTIVE,
                PatientPortalMyCarlosDevice.device_key_id.in_(
                    [copy.device_key_id for copy in copies]
                ),
            )
        )
    }
    if len(devices) != len(copies):
        raise UploadRequestInvalidError("device_not_accepted")

    request = PatientPortalMyCarlosUploadRequest(
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        account_id=account.id,
        request_ref=request_ref,
        body_sha256=digest,
        state=UPLOAD_REQUEST_STATE_OPEN,
        created_at=created_at,
        expires_at=expires_at,
        max_files=max_files,
        max_bytes=max_bytes,
        created_by=normalized_created_by,
        created_by_id=normalized_created_by_id,
        stored_at=moment,
        state_changed_at=None,
    )
    try:
        with session.begin_nested():
            session.add(request)
            session.flush()
            session.add_all(
                PatientPortalMyCarlosUploadRequestCopy(
                    request_id=request.id,
                    device_id=devices[copy.device_key_id].id,
                    sealed=copy.sealed,
                )
                for copy in copies
            )
            session.flush()
    except IntegrityError:
        # A retry sent while the first create was in flight loses the insert; it answers as a
        # retry of the request the first one stored.
        raced = _request_for_ref(session, clinic_id=normalized_clinic_id, request_ref=request_ref)
        if raced is None:
            raise
        return _retry_result(raced, digest)

    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_created_by,
        actor_id=normalized_created_by_id,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        account_id=account.id,
        resource_type="mycarlos_upload_request",
        resource_id=str(request.id),
    )
    return CreatedUploadRequest(request=request, created=True)


def list_upload_requests(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    actor: str,
    actor_id: str | None,
) -> list[PatientPortalMyCarlosUploadRequest]:
    """The patient's latest requests, newest first, for the staff screen. The listing is audited."""
    validate_demographic_no(demographic_no)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    requests = list(
        session.scalars(
            select(PatientPortalMyCarlosUploadRequest)
            .where(
                PatientPortalMyCarlosUploadRequest.clinic_id == normalized_clinic_id,
                PatientPortalMyCarlosUploadRequest.demographic_no == demographic_no,
            )
            .order_by(
                PatientPortalMyCarlosUploadRequest.stored_at.desc(),
                PatientPortalMyCarlosUploadRequest.id.desc(),
            )
            .limit(MAX_STAFF_REQUEST_LIST)
        )
    )
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_LIST,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        resource_type="mycarlos_upload_requests",
        resource_id=str(demographic_no),
    )
    return requests


def device_upload_requests(
    session: Session,
    *,
    device_id: int,
    after: int,
    limit: int,
) -> tuple[list[DeviceRequestCopy], int | None]:
    """One page of the requests sealed to this device, oldest first, after the cursor `after`
    (a request id). Returns the page and the next cursor, or None on the last page. Only copies
    of this device are read, so no device learns of another's requests."""
    if not 1 <= limit <= MAX_DEVICE_REQUEST_PAGE or after < 0:
        raise ValueError("bad page")
    # The cursor is the request id, which is safe only because every create takes this patient's
    # account row FOR UPDATE before it inserts (`create_upload_request`): one account's requests
    # commit in id order, so no request can commit later with an id a device's cursor has passed.
    # A create path without that lock would bring back the watermark problem the mailbox solves
    # with a per-device sequence.
    rows = list(
        session.execute(
            select(
                PatientPortalMyCarlosUploadRequest, PatientPortalMyCarlosUploadRequestCopy.sealed
            )
            .join(
                PatientPortalMyCarlosUploadRequestCopy,
                PatientPortalMyCarlosUploadRequestCopy.request_id
                == PatientPortalMyCarlosUploadRequest.id,
            )
            .where(
                PatientPortalMyCarlosUploadRequestCopy.device_id == device_id,
                PatientPortalMyCarlosUploadRequest.id > after,
            )
            .order_by(PatientPortalMyCarlosUploadRequest.id)
            .limit(limit + 1)
        )
    )
    page = [DeviceRequestCopy(request=request, sealed=sealed) for request, sealed in rows[:limit]]
    next_cursor = page[-1].request.id if len(rows) > limit else None
    return page, next_cursor


def _b64url_decode(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise InboxKeyStatementError("bad_statement") from exc


def _reject_duplicate_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InboxKeyStatementError("bad_statement")
        result[key] = value
    return result


def read_inbox_key_statement(statement: str, *, clinic_id: str) -> dict[str, object]:
    """The statement's payload, after the checks the portal makes before relaying it: the compact
    signed form, a payload within the contract's 2 KiB, one JSON object of the statement's type
    for this clinic, an integer serial from 1 and integer validity times. The signature and the
    key itself are the app's to check."""
    if (
        not isinstance(statement, str)
        or len(statement) > MAX_INBOX_KEY_STATEMENT_LENGTH
        or not COMPACT_SIGNED_PATTERN.fullmatch(statement)
    ):
        raise InboxKeyStatementError("bad_statement")
    encoded_payload = statement.split(".", 1)[0]
    if len(encoded_payload) % 4 == 1:
        raise InboxKeyStatementError("bad_statement")
    payload = _b64url_decode(encoded_payload)
    if len(payload) > INBOX_KEY_STATEMENT_MAX_PAYLOAD_BYTES:
        raise InboxKeyStatementError("object_too_large")
    try:
        obj = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_members)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InboxKeyStatementError("bad_statement") from exc
    if not isinstance(obj, dict) or obj.get("typ") != "mycarlos-send-inbox-key":
        raise InboxKeyStatementError("bad_type")
    kid = obj.get("kid")
    if not isinstance(kid, str) or not ID_TEXT_PATTERN.fullmatch(kid):
        raise InboxKeyStatementError("bad_id")
    if obj.get("clinic_id") != clinic_id:
        raise InboxKeyStatementError("clinic_mismatch")
    serial = obj.get("serial")
    if not _is_int(serial) or serial < 1:
        raise InboxKeyStatementError("bad_serial")
    if not _is_int(obj.get("not_before")) or not _is_int(obj.get("not_after")):
        raise InboxKeyStatementError("bad_number")
    return obj


def store_inbox_key_statement(
    session: Session,
    *,
    clinic_id: str,
    statement: str,
    actor: str,
    actor_id: str | None,
    now: datetime | None = None,
) -> tuple[PatientPortalMyCarlosInboxKeyStatement, bool]:
    """Keep the clinic's latest statement; returns it and whether anything changed.

    A lower serial than the stored one is refused (`serial_rollback`), and so is the stored serial
    naming another key (`serial_reused`): CARLOS raises the serial for every new key. The same
    serial and key again is a renewal and replaces the stored statement.
    """
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    obj = read_inbox_key_statement(statement, clinic_id=normalized_clinic_id)
    serial = int(obj["serial"])  # type: ignore[call-overload]
    not_after = int(obj["not_after"])  # type: ignore[call-overload]
    moment = now or utc_now()
    stored = session.scalar(
        select(PatientPortalMyCarlosInboxKeyStatement)
        .where(PatientPortalMyCarlosInboxKeyStatement.clinic_id == normalized_clinic_id)
        .with_for_update()
    )
    if stored is not None:
        if stored.statement == statement:
            return stored, False
        if serial < stored.serial:
            raise InboxKeyStatementError("serial_rollback", 409)
        if serial == stored.serial:
            previous = read_inbox_key_statement(stored.statement, clinic_id=normalized_clinic_id)
            if previous["kid"] != obj["kid"]:
                raise InboxKeyStatementError("serial_reused", 409)
        stored.statement = statement
        stored.serial = serial
        stored.not_after = not_after
        stored.published_at = moment
    else:
        stored = PatientPortalMyCarlosInboxKeyStatement(
            clinic_id=normalized_clinic_id,
            statement=statement,
            serial=serial,
            not_after=not_after,
            published_at=moment,
        )
        session.add(stored)
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MYCARLOS_INBOX_KEY_PUBLISH,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=actor,
        actor_id=actor_id,
        clinic_id=normalized_clinic_id,
        resource_type="mycarlos_inbox_key_statement",
        resource_id=str(serial),
    )
    return stored, True


def current_inbox_key_statement(session: Session, *, clinic_id: str, now: int) -> str | None:
    """The statement to relay, or None when there is none or it has run out."""
    stored = session.scalar(
        select(PatientPortalMyCarlosInboxKeyStatement).where(
            PatientPortalMyCarlosInboxKeyStatement.clinic_id == normalize_clinic_id(clinic_id)
        )
    )
    if stored is None or stored.not_after <= now:
        return None
    return stored.statement
