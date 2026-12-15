# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""A linked myCarlos device enrolls, lists and revokes its availability destinations (P1, P4).

Registered only while both PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED and
PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED are on. Every request carries the device's signed
assertion, checked and used once exactly as the mailbox routes do. Enrolling stores what the
device reports: the platform, an opaque destination id, the remote switch, remote consent v1
and an OS permission it observed. A revocation names the device's own destination id and is
answered only once its tombstone is committed, so the device may then drop it from its queue
(P4). Nothing here sends; the dispatch worker (P2) does, and only with credentials.
Responses carry the device's own subscription ids and settings, nothing about the patient.

The push handle (iPhone push, piece 6): `POST /api/mycarlos/availability/handles`
`{destination_id, platform: "ios_apns", environment: "sandbox"|"production", token}` binds the
device's Apple token (64 to 200 hex characters) to a destination it enrolled. 201 `{}` new, 200 `{}`
replaced, 404 an unknown, other, revoked or other-platform destination, 400 `invalid_handle`,
`invalid_environment` or `invalid_platform`, 503 `handles_unavailable` (no encryption keyring
configured), 413 a body over 1 KiB. The token is stored encrypted and never returned.

What each revocation answer means for the device's queued entry (myCarlos
`pending_revocations`, which shares 64 places with its active destinations, so an entry that can
never be cleared must be dropped):
- Final, drop the entry:
  - 200 `{"destination_id", "revoked": true}`: the tombstone is committed, or the id was
    already revoked, whichever device it was filed under.
  - 409 `destination_taken`: another device's live destination; this device never enrolled it.
  - 400 `invalid_enrollment`, `invalid_destination` or `invalid_platform`: never accepted.
  - 403 `device_removed`: the worker never sends to a removed device.
- Retry later, keep the entry (nothing is known to have been committed):
  - 404: the assertion was refused (unsigned, replayed, expired, or signed for another request).
  - 403 `device_inactive`: the device was not active when its row was locked.
  - 403 `recipient_mismatch`: retry once the device's link is repaired.
  - 413: a body over 1 KiB, which a well-formed entry never is.
  - 5xx, or no answer.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from time import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from carlos_patient_portal.device_identity import (
    DEVICE_ASSERTION_HEADER,
    DevicePrincipal,
    DeviceRefusal,
    consume_device_assertion,
    find_device_record,
    lock_active_device_account,
    verify_device_assertion,
)
from carlos_patient_portal.models import PatientPortalMyCarlosAvailabilitySubscription
from carlos_patient_portal.mycarlos_availability import AvailabilityError, Owner
from carlos_patient_portal.mycarlos_availability_store import (
    EnrollmentRefusal,
    EnrollmentRequest,
    RevocationRequest,
    acknowledge_revocation,
    enroll,
    revoke,
    subscriptions_for_owner,
)
from carlos_patient_portal.mycarlos_push_handles import (
    HandleKeys,
    HandleRefusal,
    HandleRequest,
    bind,
)
from carlos_patient_portal.mycarlos_waiting import (
    WAITING_ASSERTION_HEADER,
    WAITING_EXPIRY_HEADER,
    WAITING_KEYS_PATH,
    WAITING_PATH,
    TooSoon,
    WaitingPrincipal,
    WaitingRefusal,
    answer,
    consume_waiting_assertion,
    find_waiting_key,
    parse_check,
    parse_registration,
    register,
    revoke_for_device,
    revoke_self,
    verify_waiting_assertion,
)
from carlos_patient_portal.routes.mycarlos import signed_path
from carlos_patient_portal.runtime import PortalRuntime
from carlos_patient_portal.staff_identity import staff_request_hash

SUBSCRIPTIONS_PATH = "/api/mycarlos/availability/subscriptions"
REVOCATIONS_PATH = "/api/mycarlos/availability/revocations"
HANDLES_PATH = "/api/mycarlos/availability/handles"
MAX_ENROLLMENT_BODY = 1024
MAX_HANDLE_BODY = 1024
MAX_REVOCATION_BODY = 1024
MAX_WAITING_BODY = 256
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
ENROLLMENT_FIELDS = frozenset(
    {
        "platform",
        "destination_id",
        "remote_enabled",
        "remote_consent_version",
        "permission_observed",
    }
)
REVOCATION_FIELDS = frozenset({"platform", "destination_id"})
HANDLE_FIELDS = frozenset({"destination_id", "platform", "environment", "token"})
REFUSAL_STATUS = {
    "invalid_enrollment": 400,
    "invalid_platform": 400,
    "invalid_destination": 400,
    "consent_required": 422,
    "destination_revoked": 409,
    "destination_taken": 409,
    "destination_capacity": 409,
    "device_inactive": 403,
    "not_found": 404,
    # The push handle route (iPhone push piece 6).
    "invalid_handle": 400,
    "invalid_environment": 400,
    "handles_unavailable": 503,
}


class _TooLarge(Exception):
    pass


def _response(content: dict[str, object], status: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status, headers=NO_STORE)


def _refused(code: str) -> JSONResponse:
    status = REFUSAL_STATUS.get(code, 400)
    if status == 404:
        return _response({"detail": "not found"}, 404)
    return _response({"code": code}, status)


# The waiting key's refusals (carlos-portal#87). Everything about the waiting check itself is 404.
WAITING_REFUSAL_STATUS = {
    "invalid_waiting_key": 400,
    "waiting_key_taken": 409,
    "device_inactive": 403,
    "not_found": 404,
}
NOT_FOUND = {"detail": "not found"}


def _waiting_refused(code: str) -> JSONResponse:
    status = WAITING_REFUSAL_STATUS.get(code, 400)
    if status == 404:
        return _response(NOT_FOUND, 404)
    return _response({"code": code}, status)


def _enrolled_at(value: datetime) -> str:
    return value.isoformat()


def subscription_record(row: PatientPortalMyCarlosAvailabilitySubscription) -> dict[str, object]:
    """What the device is told about one of its subscriptions: its own ids and settings."""
    return {
        "subscription_id": row.subscription_id,
        "epoch": row.epoch,
        "destination_id": row.destination_id,
        "platform": row.platform,
        "remote_enabled": bool(row.remote_enabled),
        "remote_consent_version": row.remote_consent_version,
        "permission_observed": bool(row.permission_observed),
        "enrolled_at": _enrolled_at(row.created_at),
        "revoked": row.revoked_at is not None,
    }


def parse_enrollment(body: bytes) -> EnrollmentRequest:
    """The exact five fields, with their exact types; anything else is refused."""
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise EnrollmentRefusal("invalid_enrollment") from None
    if not isinstance(value, dict) or set(value) != ENROLLMENT_FIELDS:
        raise EnrollmentRefusal("invalid_enrollment")
    if (
        type(value["platform"]) is not str
        or type(value["destination_id"]) is not str
        or type(value["remote_enabled"]) is not bool
        or type(value["remote_consent_version"]) is not int
        or type(value["permission_observed"]) is not bool
    ):
        raise EnrollmentRefusal("invalid_enrollment")
    return EnrollmentRequest(
        platform=value["platform"],
        destination_id=value["destination_id"],
        remote_enabled=value["remote_enabled"],
        remote_consent_version=value["remote_consent_version"],
        permission_observed=value["permission_observed"],
    )


def parse_revocation(body: bytes) -> RevocationRequest:
    """The exact two fields, both strings; anything else is refused."""
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise EnrollmentRefusal("invalid_enrollment") from None
    if not isinstance(value, dict) or set(value) != REVOCATION_FIELDS:
        raise EnrollmentRefusal("invalid_enrollment")
    if type(value["platform"]) is not str or type(value["destination_id"]) is not str:
        raise EnrollmentRefusal("invalid_enrollment")
    return RevocationRequest(platform=value["platform"], destination_id=value["destination_id"])


def parse_handle_request(body: bytes) -> HandleRequest:
    """The exact four fields, all strings; anything else is refused (the token is never echoed)."""
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise HandleRefusal("invalid_handle") from None
    if not isinstance(value, dict) or set(value) != HANDLE_FIELDS:
        raise HandleRefusal("invalid_handle")
    if any(type(value[name]) is not str for name in HANDLE_FIELDS):
        raise HandleRefusal("invalid_handle")
    return HandleRequest(
        destination_id=value["destination_id"],
        platform=value["platform"],
        environment=value["environment"],
        token=value["token"],
    )


async def _bounded_body(request: Request, maximum: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > maximum:
            raise _TooLarge
        body.extend(chunk)
    return bytes(body)


def register_mycarlos_availability_routes(app: FastAPI, runtime: PortalRuntime) -> None:
    def execute(
        request: Request,
        body: bytes,
        operation: Callable[[Session, Owner], Response],
    ) -> Response:
        assertion = request.headers.get(DEVICE_ASSERTION_HEADER)
        request_hash = staff_request_hash(
            request.method,
            signed_path(runtime, request),
            request.scope.get("query_string", b""),
            body,
        )
        try:
            with runtime.session_factory() as lookup:
                principal: DevicePrincipal = verify_device_assertion(
                    assertion,
                    find_device=lambda kid: find_device_record(lookup, kid),
                    expected_request_hash=request_hash,
                    now=int(time()),
                )
            consume_device_assertion(runtime.session_factory, principal, now=int(time()))
        except DeviceRefusal as exc:
            if exc.code in {"device_removed", "recipient_mismatch"}:
                return _response({"code": exc.code}, 403)
            return _response({"detail": "not found"}, 404)
        owner = Owner(principal.account_id, principal.device_id)
        try:
            with runtime.session_factory() as session, session.begin():
                if not lock_active_device_account(session, owner.account_id):
                    raise EnrollmentRefusal("not_found")
                content = operation(session, owner)
            return content  # Context exited/COMMIT succeeded before exposing success.
        except EnrollmentRefusal as exc:
            return _refused(exc.code)
        except WaitingRefusal as exc:
            return _waiting_refused(exc.code)
        except AvailabilityError:
            return _refused("invalid_enrollment")

    async def call(
        request: Request,
        maximum: int,
        operation: Callable[[Session, Owner, bytes], Response],
    ) -> Response:
        try:
            body = await _bounded_body(request, maximum)
        except _TooLarge:
            return _response({"detail": "request too large"}, 413)
        if request.scope.get("query_string", b""):
            return _response({"detail": "not found"}, 404)
        return await run_in_threadpool(
            execute,
            request,
            body,
            lambda session, owner: operation(session, owner, body),
        )

    @app.get(SUBSCRIPTIONS_PATH, include_in_schema=runtime.settings.is_development)
    async def list_subscriptions(request: Request) -> Response:
        def operation(session: Session, owner: Owner, _body: bytes) -> Response:
            rows = subscriptions_for_owner(session, owner, include_revoked=True)
            return _response({"subscriptions": [subscription_record(row) for row in rows]})

        return await call(request, 0, operation)

    @app.post(SUBSCRIPTIONS_PATH, include_in_schema=runtime.settings.is_development)
    async def enroll_subscription(request: Request) -> Response:
        def operation(session: Session, owner: Owner, body: bytes) -> Response:
            row, created = enroll(session, owner, parse_enrollment(body))
            return _response(subscription_record(row), 201 if created else 200)

        return await call(request, MAX_ENROLLMENT_BODY, operation)

    @app.delete(
        SUBSCRIPTIONS_PATH + "/{subscription_id}",
        include_in_schema=runtime.settings.is_development,
    )
    async def revoke_subscription(request: Request, subscription_id: str) -> Response:
        def operation(session: Session, owner: Owner, _body: bytes) -> Response:
            row = revoke(session, owner, subscription_id, by="device")
            return _response(subscription_record(row))

        return await call(request, 0, operation)

    @app.post(REVOCATIONS_PATH, include_in_schema=runtime.settings.is_development)
    async def acknowledge_device_revocation(request: Request) -> Response:
        # The answer names only the destination the device sent: a tombstone the portal had to
        # create was never enrolled, so it has no enrollment to report.
        def operation(session: Session, owner: Owner, body: bytes) -> Response:
            row = acknowledge_revocation(session, owner, parse_revocation(body))
            return _response({"destination_id": row.destination_id, "revoked": True})

        return await call(request, MAX_REVOCATION_BODY, operation)

    @app.post(HANDLES_PATH, include_in_schema=runtime.settings.is_development)
    async def bind_push_handle(request: Request) -> Response:
        # Binds the device's Apple token to a destination it enrolled. Nothing sensitive comes
        # back: 201 with {} for a new token, 200 with {} when it replaced one, 404 for a
        # destination that is unknown, another device's, revoked or of another platform.
        def operation(session: Session, owner: Owner, body: bytes) -> Response:
            keyring = runtime.settings.resolved_outbox_keyring
            if not keyring:
                raise HandleRefusal("handles_unavailable")
            created = bind(
                session,
                owner,
                parse_handle_request(body),
                HandleKeys(keyring, runtime.settings.outbox_active_key_id),
            )
            return _response({}, 201 if created else 200)

        return await call(request, MAX_HANDLE_BODY, operation)

    # --- The waiting key (carlos-portal#87) -------------------------------------------------
    # Registered and given up with the device key, like every device route.

    @app.post(WAITING_KEYS_PATH, include_in_schema=runtime.settings.is_development)
    async def register_waiting_key(request: Request) -> Response:
        def operation(session: Session, owner: Owner, body: bytes) -> Response:
            key_id, public_key = parse_registration(body)
            row, created = register(session, owner, key_id, public_key)
            return _response({"key_id": row.key_id, "registered": True}, 201 if created else 200)

        return await call(request, MAX_WAITING_BODY, operation)

    @app.delete(WAITING_KEYS_PATH + "/{key_id}", include_in_schema=runtime.settings.is_development)
    async def revoke_waiting_key(request: Request, key_id: str) -> Response:
        def operation(session: Session, owner: Owner, _body: bytes) -> Response:
            row = revoke_for_device(session, owner, key_id)
            return _response({"key_id": row.key_id, "revoked": True})

        return await call(request, 0, operation)

    # Signed with the waiting key itself. Every refusal is the same 404, and both answers are
    # 17 bytes: the check tells a caller nothing but "waiting" or not.

    def execute_waiting(
        request: Request,
        body: bytes,
        operation: Callable[[Session, WaitingPrincipal], Response],
    ) -> Response:
        request_hash = staff_request_hash(
            request.method,
            signed_path(runtime, request),
            request.scope.get("query_string", b""),
            body,
        )
        try:
            claimed = parse_check(body)
            with runtime.session_factory() as lookup:
                principal = verify_waiting_assertion(
                    request.headers.get(WAITING_ASSERTION_HEADER),
                    find_key=lambda kid: find_waiting_key(lookup, kid),
                    expected_request_hash=request_hash,
                    now=int(time()),
                )
            if claimed != principal.key_id:
                raise WaitingRefusal("not_found")
            consume_waiting_assertion(runtime.session_factory, principal, now=int(time()))
            with runtime.session_factory() as session, session.begin():
                content = operation(session, principal)
            return content
        except TooSoon as exc:
            return JSONResponse(
                content={"detail": "too soon"},
                status_code=429,
                headers={**NO_STORE, "Retry-After": str(exc.retry_after)},
            )
        except (DeviceRefusal, WaitingRefusal, AvailabilityError):
            return _response(NOT_FOUND, 404)

    async def call_waiting(
        request: Request, operation: Callable[[Session, WaitingPrincipal], Response]
    ) -> Response:
        try:
            body = await _bounded_body(request, MAX_WAITING_BODY)
        except _TooLarge:
            return _response({"detail": "request too large"}, 413)
        if request.scope.get("query_string", b""):
            return _response(NOT_FOUND, 404)
        return await run_in_threadpool(execute_waiting, request, body, operation)

    @app.post(WAITING_PATH, include_in_schema=runtime.settings.is_development)
    async def anything_waiting(request: Request) -> Response:
        def operation(session: Session, principal: WaitingPrincipal) -> Response:
            content = answer(
                session,
                principal,
                now=datetime.fromtimestamp(time(), tz=UTC),
                with_expiry=request.headers.get(WAITING_EXPIRY_HEADER) == "1",
            )
            return Response(content=content, media_type="application/json", headers=NO_STORE)

        return await call_waiting(request, operation)

    @app.delete(WAITING_PATH, include_in_schema=runtime.settings.is_development)
    async def give_up_waiting_key(request: Request) -> Response:
        def operation(session: Session, principal: WaitingPrincipal) -> Response:
            revoke_self(session, principal, now=datetime.fromtimestamp(time(), tz=UTC))
            return _response({"revoked": True})

        return await call_waiting(request, operation)
