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

"""Sending to the clinic from myCarlos (`mycarlos-send/1`): requests, capabilities and sends.

Registered only while PATIENT_PORTAL_MYCARLOS_SEND_ENABLED (the deployment's ceiling) and
myCarlos delivery are on; otherwise every path here is a plain 404 and the app offers no Send.

Device routes (the device assertion, as for the mailbox):
- `GET /api/mycarlos/send-capabilities`: what the clinic can receive, its two switches and the
  clinic's signed inbox key statement. Not signed: a dishonest portal can only deny service.
- `GET /api/mycarlos/upload-requests?after&limit`: this device's sealed copies of the clinic's
  upload requests, with each request's state and expiry. Behind the clinic's
  `patient_send_requested` switch: off, it is the unknown path's 404.
- Sends (slice 1c, `mycarlos_sends.py` is the store): `POST /api/mycarlos/sends` (the outer
  record's canonical bytes; 201, 200 the same again, 404 the one closed-window answer, 409
  `send_conflict`, 410 `gone`, 422 with the reason), `PUT …/sends/{message_id}/envelope` and
  `PUT …/attachments/{a}/chunks/{n}` (`X-Chunk-SHA256`; 200, 404 window lost, 409
  `chunk_conflict`, 413, 422), `GET …/sends/{message_id}` (state, parts held, the clinic's
  acknowledgement) and `POST …/complete` (200, 404 window lost, 409 `cancelled`, 422
  `chain_mismatch`), `POST …/cancel` (before `complete`: 200, everything deleted and the request
  open again; after it 409 `use_recall`). Every send 404 has the one body
  `{"code": "not_found"}`.
- `POST /api/mycarlos/upload-requests/{request_ref}/decline` (slice 2; no body, no reason): 200
  `declined` (now or again), 409 `send_in_progress` while a send holds the window, or the one
  closed-window 404 for anything else, the requested switch off included.

CARLOS routes:
- `POST /internal/carlos/patients/{demographic_no}/upload-requests` (staff,
  `portal.upload_request.manage`): store a request and one sealed copy per accepted device;
  201 new, 200 the same again, 409 `request_conflict` or `module_disabled`, 404, 422.
- `GET /internal/carlos/patients/{demographic_no}/upload-requests` (staff): the latest requests.
- `POST /internal/carlos/upload-requests/{request_ref}/withdraw` (staff, slice 2): 200 with the
  request's state (`withdrawn`, or `declined`/`expired` when there was nothing to withdraw), 409
  `already_submitted`, 404. Not behind the requested switch.
- `PUT /internal/carlos/mycarlos/send/inbox-key-statement` (job `key-publish`): store the
  clinic's signed inbox key statement; 200, 409 `serial_rollback` or `serial_reused`, 422.

Every answer to a device carries `Cache-Control: no-store`. Nothing here logs or returns a
request's words: the portal never has them.
"""

import base64
import binascii
import re
from collections.abc import Callable
from time import time
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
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
from carlos_patient_portal.internal_routes import (
    COMMON_INTERNAL_RESPONSES,
    INTERNAL_ACCOUNT_NOT_FOUND_DETAIL,
    INTERNAL_CONFLICT_RESPONSES,
    MAX_DEMOGRAPHIC_NO,
    MYCARLOS_KEY_ID_PATTERN,
    InternalRouteDependencies,
    InternalRuntime,
    StaffPrincipal,
)
from carlos_patient_portal.job_identity import JobPrincipal
from carlos_patient_portal.models import (
    SEND_ENVELOPE_PART,
    UPLOAD_REQUEST_MAX_BYTES,
    UPLOAD_REQUEST_MAX_FILES,
    PatientPortalMyCarlosRecipient,
    PatientPortalMyCarlosUploadRequest,
)
from carlos_patient_portal.modules import PortalModule, effective_switches
from carlos_patient_portal.mycarlos_sends import (
    NOT_FOUND_BODY,
    RATE_CALLS,
    RATE_PARTS,
    SendAnswer,
    Sender,
    cancel_send,
    charge_rate,
    complete_send,
    create_send,
    send_status,
    store_part,
)
from carlos_patient_portal.routes.mycarlos import signed_path
from carlos_patient_portal.runtime import PortalRuntime
from carlos_patient_portal.send_contract import (
    CHUNK_SEALED_MAX,
    ENVELOPE_SEALED_MAX,
    OUTER_MAX_BYTES,
)
from carlos_patient_portal.staff_identity import staff_request_hash
from carlos_patient_portal.system_jobs import JOB_KEY_PUBLISH, PERMISSION_INBOX_KEY_PUBLISH
from carlos_patient_portal.upload_request_closing import (
    UploadRequestAlreadySubmittedError,
    UploadRequestNotFoundError,
    decline_upload_request,
    withdraw_upload_request,
)
from carlos_patient_portal.upload_requests import (
    MAX_DEVICE_REQUEST_PAGE,
    MAX_REQUEST_COPIES,
    InboxKeyStatementError,
    RequestCopySpec,
    UploadRequestAccountUnavailableError,
    UploadRequestConflictError,
    UploadRequestInvalidError,
    create_upload_request,
    current_inbox_key_statement,
    device_upload_requests,
    list_upload_requests,
    store_inbox_key_statement,
    upload_request_state,
)

# The staff assertion permission, which only CARLOS's `_portal.upload_request` right can obtain.
PERMISSION_UPLOAD_REQUEST_MANAGE = "portal.upload_request.manage"

# The phase 1 limits (database blobs): a deployment advertises these or smaller, never larger.
SEND_VERSIONS = ["mycarlos-send/1"]
SEND_PHASE = "phase1"
MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024
MAX_MESSAGE_BYTES = UPLOAD_REQUEST_MAX_BYTES
CHUNK_SIZE = 4 * 1024 * 1024
MEDIA_TYPES = ["application/pdf", "image/jpeg", "image/png", "image/heic"]
RETENTION_DAYS = 7

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
QUERY_NUMBER = re.compile(r"0|[1-9][0-9]{0,17}")
# A sealed copy is at most 4,096 bytes; as unpadded base64url that is at most 5,462 characters.
MAX_SEALED_TEXT_LENGTH = 5462

# Every 404 on a device route of this contract has this one body, the contract's `{"code": ...}`
# shape: an unknown or foreign id, a failed assertion, a disabled account and a closed window
# answer the same, so a refusal never says which.
SEND_NOT_FOUND = NOT_FOUND_BODY
CHUNK_SHA256_HEADER = "X-Chunk-SHA256"
_MESSAGE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# An attachment (0 to 9) or chunk (0 to 127) index as the path carries it: no sign, no padding.
_SMALL_INDEX = re.compile(r"0|[1-9][0-9]{0,2}")

# `detail` texts CARLOS tells outcomes apart by; none carries a request's values.
UPLOAD_REQUEST_CONFLICT_DETAIL = "request_conflict"
UPLOAD_REQUEST_MODULE_DISABLED_DETAIL = "module_disabled"
UPLOAD_REQUEST_NOT_FOUND_DETAIL = "upload request not found"
UPLOAD_REQUEST_ALREADY_SUBMITTED_DETAIL = "already_submitted"
_REQUEST_REF = re.compile(r"[A-Za-z0-9_-]{22}")


def _response(content: dict[str, object], status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status_code, headers=NO_STORE)


def _answer(answer: SendAnswer) -> JSONResponse:
    response = _response(answer.body, answer.status)
    if answer.retry_after is not None:
        response.headers["Retry-After"] = str(answer.retry_after)
    return response


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class _BadQuery(Exception):
    pass


def _page_query(request: Request) -> tuple[int, int]:
    """`after` (a cursor) and `limit` (1 to 50, default 50); anything else is refused."""
    try:
        raw = request.scope.get("query_string", b"").decode("ascii")
    except UnicodeError as exc:
        raise _BadQuery from exc
    values: dict[str, str] = {}
    for part in raw.split("&") if raw else []:
        key, separator, value = part.partition("=")
        if not separator or key not in {"after", "limit"} or key in values:
            raise _BadQuery
        if not QUERY_NUMBER.fullmatch(value):
            raise _BadQuery
        values[key] = value
    after = int(values.get("after", "0"))
    limit = int(values.get("limit", str(MAX_DEVICE_REQUEST_PAGE)))
    if not 1 <= limit <= MAX_DEVICE_REQUEST_PAGE:
        raise _BadQuery
    return after, limit


def register_mycarlos_send_device_routes(app: FastAPI, runtime: PortalRuntime) -> None:
    """The device routes. Call only while the send ceiling and myCarlos delivery are on."""

    def execute(
        request: Request,
        operation: Callable[[Session, DevicePrincipal], Response],
    ) -> Response:
        assertion = request.headers.get(DEVICE_ASSERTION_HEADER)
        request_hash = staff_request_hash(
            request.method,
            signed_path(runtime, request),
            request.scope.get("query_string", b""),
            b"",
        )
        try:
            with runtime.session_factory() as lookup:
                principal = verify_device_assertion(
                    assertion,
                    find_device=lambda kid: find_device_record(lookup, kid),
                    expected_request_hash=request_hash,
                    now=int(time()),
                )
            consume_device_assertion(runtime.session_factory, principal, now=int(time()))
        except DeviceRefusal as exc:
            if exc.code in {"device_removed", "recipient_mismatch"}:
                return _response({"code": exc.code}, 403)
            return _response(SEND_NOT_FOUND, 404)
        with runtime.session_factory() as session, session.begin():
            if not lock_active_device_account(session, principal.account_id):
                return _response(SEND_NOT_FOUND, 404)
            limited = charge_rate(
                session, device_id=principal.device_id, bucket=RATE_CALLS, now=int(time())
            )
            content = _answer(limited) if limited else operation(session, principal)
        return content  # Context exited/COMMIT succeeded before exposing success.

    async def call(
        request: Request,
        operation: Callable[[Session, DevicePrincipal], Response],
    ) -> Response:
        # Both routes are GETs: a body is never signed for them, so one is refused unread.
        async for chunk in request.stream():
            if chunk:
                return _response(SEND_NOT_FOUND, 404)
        return await run_in_threadpool(execute, request, operation)

    @app.get("/api/mycarlos/send-capabilities", include_in_schema=runtime.settings.is_development)
    async def send_capabilities(request: Request) -> Response:
        # The clinic's two switches, read once for this request (fail closed: a switch that
        # cannot be read is off). Under the ceiling, both false still answers 200, so the app
        # says the clinic is not accepting messages rather than that it cannot receive.
        switches = effective_switches(app, request.scope)
        requested = switches[PortalModule.PATIENT_SEND_REQUESTED]
        any_time = switches[PortalModule.PATIENT_SEND_ANY_TIME]
        if request.scope.get("query_string", b""):
            return _response(SEND_NOT_FOUND, 404)

        def operation(session: Session, _principal: DevicePrincipal) -> Response:
            statement = current_inbox_key_statement(
                session, clinic_id=runtime.settings.clinic_id, now=int(time())
            )
            return _response(
                {
                    "versions": SEND_VERSIONS,
                    "enabled": True,
                    "phase": SEND_PHASE,
                    "max_attachment_bytes": MAX_ATTACHMENT_BYTES,
                    "max_message_bytes": MAX_MESSAGE_BYTES,
                    "max_attachments": UPLOAD_REQUEST_MAX_FILES,
                    "chunk_size": CHUNK_SIZE,
                    "media_types": MEDIA_TYPES,
                    # None until the clinic's key-publish job stores one, or once it ran out:
                    # the app then does not send and says the clinic's key could not be checked.
                    "inbox_key_statement": statement,
                    "retention_days": RETENTION_DAYS,
                    "requested_send": requested,
                    "anytime_send": any_time,
                }
            )

        return await call(request, operation)

    @app.get("/api/mycarlos/upload-requests", include_in_schema=runtime.settings.is_development)
    async def list_device_upload_requests(request: Request) -> Response:
        try:
            after, limit = _page_query(request)
        except _BadQuery:
            return _response({"code": "invalid_cursor"}, 400)

        def operation(session: Session, principal: DevicePrincipal) -> Response:
            now = int(time())
            page, next_cursor = device_upload_requests(
                session, device_id=principal.device_id, after=after, limit=limit
            )
            return _response(
                {
                    "requests": [
                        {
                            "request_ref": item.request.request_ref,
                            "state": upload_request_state(item.request, now),
                            "created_at": item.request.created_at,
                            "expires_at": item.request.expires_at,
                            "max_files": item.request.max_files,
                            "max_bytes": item.request.max_bytes,
                            "sealed": _b64url(item.sealed),
                        }
                        for item in page
                    ],
                    "next_cursor": None if next_cursor is None else str(next_cursor),
                }
            )

        return await call(request, operation)

    # --- sends (slice 1c) ----------------------------------------------------------------------

    def execute_send(
        request: Request,
        body: bytes,
        bucket: str,
        operation: Callable[[Session, Sender, bytes], SendAnswer],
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
                principal = verify_device_assertion(
                    assertion,
                    find_device=lambda kid: find_device_record(lookup, kid),
                    expected_request_hash=request_hash,
                    now=int(time()),
                )
            consume_device_assertion(runtime.session_factory, principal, now=int(time()))
        except DeviceRefusal as exc:
            if exc.code in {"device_removed", "recipient_mismatch"}:
                return _response({"code": exc.code}, 403)
            return _response(SEND_NOT_FOUND, 404)
        with runtime.session_factory() as session, session.begin():
            if not lock_active_device_account(session, principal.account_id):
                return _response(SEND_NOT_FOUND, 404)
            recipient_id = session.scalar(
                select(PatientPortalMyCarlosRecipient.recipient_id).where(
                    PatientPortalMyCarlosRecipient.account_id == principal.account_id
                )
            )
            if recipient_id is None:
                return _response(SEND_NOT_FOUND, 404)
            sender = Sender(
                account_id=principal.account_id,
                device_id=principal.device_id,
                device_key_id=principal.device_key_id,
                recipient_id=recipient_id,
            )
            # Some refusals write (a lost window cancels the send), so every answer commits; a
            # 429 commits the count of the minute it refused in, which it did not raise.
            limited = charge_rate(
                session, device_id=sender.device_id, bucket=bucket, now=int(time())
            )
            answer = limited or operation(session, sender, body)
        return _answer(answer)  # COMMIT succeeded before answering.

    async def call_send(
        request: Request,
        maximum: int,
        operation: Callable[[Session, Sender, bytes], SendAnswer],
        bucket: str = RATE_CALLS,
    ) -> Response:
        if request.scope.get("query_string", b""):
            return _response(SEND_NOT_FOUND, 404)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > maximum:
                return _response({"code": "too_large"}, 413)
            body.extend(chunk)
        if request.method == "GET" and body:
            return _response(SEND_NOT_FOUND, 404)
        return await run_in_threadpool(execute_send, request, bytes(body), bucket, operation)

    @app.post("/api/mycarlos/sends", include_in_schema=runtime.settings.is_development)
    async def create_send_route(request: Request) -> Response:
        switches = effective_switches(app, request.scope)
        requested = switches[PortalModule.PATIENT_SEND_REQUESTED]
        any_time = switches[PortalModule.PATIENT_SEND_ANY_TIME]

        def operation(session: Session, sender: Sender, body: bytes) -> SendAnswer:
            return create_send(
                session,
                clinic_id=runtime.settings.clinic_id,
                sender=sender,
                raw_outer=body,
                requested=requested,
                anytime=any_time,
                now=int(time()),
            )

        return await call_send(request, OUTER_MAX_BYTES, operation)

    @app.put(
        "/api/mycarlos/sends/{message_id}/envelope",
        include_in_schema=runtime.settings.is_development,
    )
    async def put_envelope(request: Request, message_id: str) -> Response:
        if not _MESSAGE_ID.fullmatch(message_id):
            return _response(SEND_NOT_FOUND, 404)
        declared = request.headers.get(CHUNK_SHA256_HEADER)
        if declared is not None and not _HEX64.fullmatch(declared):
            return _response({"code": "bad_chunk_hash"}, 422)

        def operation(session: Session, sender: Sender, body: bytes) -> SendAnswer:
            return store_part(
                session,
                sender=sender,
                message_id=message_id,
                attachment=SEND_ENVELOPE_PART,
                chunk=0,
                data=body,
                declared_sha256=declared,
                now=int(time()),
            )

        return await call_send(request, ENVELOPE_SEALED_MAX, operation, RATE_PARTS)

    @app.put(
        "/api/mycarlos/sends/{message_id}/attachments/{attachment}/chunks/{chunk}",
        include_in_schema=runtime.settings.is_development,
    )
    async def put_chunk(request: Request, message_id: str, attachment: str, chunk: str) -> Response:
        if (
            not _MESSAGE_ID.fullmatch(message_id)
            or not _SMALL_INDEX.fullmatch(attachment)
            or not _SMALL_INDEX.fullmatch(chunk)
        ):
            return _response(SEND_NOT_FOUND, 404)
        declared = request.headers.get(CHUNK_SHA256_HEADER)
        if declared is None or not _HEX64.fullmatch(declared):
            return _response({"code": "bad_chunk_hash"}, 422)

        def operation(session: Session, sender: Sender, body: bytes) -> SendAnswer:
            return store_part(
                session,
                sender=sender,
                message_id=message_id,
                attachment=int(attachment),
                chunk=int(chunk),
                data=body,
                declared_sha256=declared,
                now=int(time()),
            )

        return await call_send(request, CHUNK_SEALED_MAX, operation, RATE_PARTS)

    @app.get("/api/mycarlos/sends/{message_id}", include_in_schema=runtime.settings.is_development)
    async def get_send(request: Request, message_id: str) -> Response:
        if not _MESSAGE_ID.fullmatch(message_id):
            return _response(SEND_NOT_FOUND, 404)

        def operation(session: Session, sender: Sender, _body: bytes) -> SendAnswer:
            return send_status(session, sender=sender, message_id=message_id)

        return await call_send(request, 0, operation)

    @app.post(
        "/api/mycarlos/sends/{message_id}/complete",
        include_in_schema=runtime.settings.is_development,
    )
    async def complete_send_route(request: Request, message_id: str) -> Response:
        if not _MESSAGE_ID.fullmatch(message_id):
            return _response(SEND_NOT_FOUND, 404)

        def operation(session: Session, sender: Sender, _body: bytes) -> SendAnswer:
            return complete_send(session, sender=sender, message_id=message_id, now=int(time()))

        # `complete` has no body: anything sent is over the limit of zero bytes.
        return await call_send(request, 0, operation)

    @app.post(
        "/api/mycarlos/sends/{message_id}/cancel",
        include_in_schema=runtime.settings.is_development,
    )
    async def cancel_send_route(request: Request, message_id: str) -> Response:
        if not _MESSAGE_ID.fullmatch(message_id):
            return _response(SEND_NOT_FOUND, 404)

        def operation(session: Session, sender: Sender, _body: bytes) -> SendAnswer:
            return cancel_send(session, sender=sender, message_id=message_id)

        # No body either, as for `complete`.
        return await call_send(request, 0, operation)

    @app.post(
        "/api/mycarlos/upload-requests/{request_ref}/decline",
        include_in_schema=runtime.settings.is_development,
    )
    async def decline_upload_request_route(request: Request, request_ref: str) -> Response:
        # The requested switch is checked in the store, so with it off a decline is the one
        # closed-window 404, the same as for a send naming a request.
        requested = effective_switches(app, request.scope)[PortalModule.PATIENT_SEND_REQUESTED]
        if not _REQUEST_REF.fullmatch(request_ref):
            return _response(SEND_NOT_FOUND, 404)

        def operation(session: Session, sender: Sender, _body: bytes) -> SendAnswer:
            return decline_upload_request(
                session,
                account_id=sender.account_id,
                recipient_id=sender.recipient_id,
                request_ref=request_ref,
                requested=requested,
                now=int(time()),
            )

        # No body and no reason: anything sent is over the limit of zero bytes.
        return await call_send(request, 0, operation)


class UploadRequestCopyPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_key_id: str = Field(pattern=MYCARLOS_KEY_ID_PATTERN)
    # The sealed copy as unpadded base64url: `enc`, then the ciphertext with its tag.
    sealed: str = Field(
        min_length=1, max_length=MAX_SEALED_TEXT_LENGTH, pattern=r"^[A-Za-z0-9_-]+$"
    )


class InternalUploadRequestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_ref: str = Field(pattern=r"^[A-Za-z0-9_-]{22}$")
    recipient_id: str = Field(min_length=1, max_length=64)
    created_at: int = Field(strict=True, gt=0)
    expires_at: int = Field(strict=True, gt=0)
    max_files: int = Field(strict=True, ge=1, le=UPLOAD_REQUEST_MAX_FILES)
    max_bytes: int = Field(strict=True, ge=1, le=UPLOAD_REQUEST_MAX_BYTES)
    copies: list[UploadRequestCopyPayload] = Field(min_length=1, max_length=MAX_REQUEST_COPIES)


class InternalUploadRequestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_ref: str
    demographic_no: int
    state: str
    created_at: int
    expires_at: int
    max_files: int
    max_bytes: int
    created_by: str


class InternalUploadRequestCreateResponse(InternalUploadRequestResponse):
    created: bool


class InternalInboxKeyStatementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=3, max_length=4096)


class InternalInboxKeyStatementResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    serial: int
    not_after: int
    changed: bool


def upload_request_payload(
    request: PatientPortalMyCarlosUploadRequest, now: int
) -> dict[str, object]:
    return {
        "request_ref": request.request_ref,
        "demographic_no": request.demographic_no,
        "state": upload_request_state(request, now),
        "created_at": request.created_at,
        "expires_at": request.expires_at,
        "max_files": request.max_files,
        "max_bytes": request.max_bytes,
        "created_by": request.created_by,
    }


def _decode_sealed(text: str) -> bytes:
    if len(text) % 4 == 1:
        raise UploadRequestInvalidError("bad_sealed_copy")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise UploadRequestInvalidError("bad_sealed_copy") from exc


def register_internal_mycarlos_send_routes(
    app: FastAPI,
    runtime: InternalRuntime,
    deps: InternalRouteDependencies,
) -> None:
    """The CARLOS routes. Call only while the send ceiling and myCarlos delivery are on."""

    def requested_switch_on() -> bool:
        # Internal routes are not gated by the router: while the clinic's switch is off they
        # answer 409 module_disabled, which CARLOS tells apart from "not deployed" (404).
        # A reader that fails, or does not answer a bool, means off.
        try:
            value = app.state.module_switch_reader().get(PortalModule.PATIENT_SEND_REQUESTED)
        except Exception:  # noqa: BLE001 - fail closed, as effective_switches does
            return False
        return value is True

    @app.post(
        "/internal/carlos/patients/{demographic_no}/upload-requests",
        status_code=status.HTTP_201_CREATED,
        response_model=InternalUploadRequestCreateResponse,
        responses=INTERNAL_CONFLICT_RESPONSES,
    )
    def internal_create_upload_request(
        demographic_no: Annotated[int, Path(gt=0, le=MAX_DEMOGRAPHIC_NO)],
        payload: InternalUploadRequestRequest,
        principal: Annotated[
            StaffPrincipal,
            Depends(deps.staff_principal_requiring(PERMISSION_UPLOAD_REQUEST_MANAGE)),
        ],
        session: Annotated[Session, deps.session_dependency],
        response: Response,
    ) -> dict[str, object]:
        if not requested_switch_on():
            raise HTTPException(status_code=409, detail=UPLOAD_REQUEST_MODULE_DISABLED_DETAIL)
        try:
            copies = [
                RequestCopySpec(
                    device_key_id=copy.device_key_id, sealed=_decode_sealed(copy.sealed)
                )
                for copy in payload.copies
            ]
            result = create_upload_request(
                session,
                clinic_id=principal.clinic_id,
                demographic_no=demographic_no,
                request_ref=payload.request_ref,
                recipient_id=payload.recipient_id,
                created_at=payload.created_at,
                expires_at=payload.expires_at,
                max_files=payload.max_files,
                max_bytes=payload.max_bytes,
                copies=copies,
                created_by=principal.display_name,
                created_by_id=principal.provider_id,
            )
        except UploadRequestAccountUnavailableError as exc:
            raise HTTPException(status_code=404, detail=INTERNAL_ACCOUNT_NOT_FOUND_DETAIL) from exc
        except UploadRequestConflictError as exc:
            raise HTTPException(status_code=409, detail=UPLOAD_REQUEST_CONFLICT_DETAIL) from exc
        except UploadRequestInvalidError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=exc.code
            ) from exc
        if not result.created:
            response.status_code = status.HTTP_200_OK
        return {**upload_request_payload(result.request, int(time())), "created": result.created}

    @app.get(
        "/internal/carlos/patients/{demographic_no}/upload-requests",
        response_model=list[InternalUploadRequestResponse],
        responses=COMMON_INTERNAL_RESPONSES,
    )
    def internal_list_upload_requests(
        demographic_no: Annotated[int, Path(gt=0, le=MAX_DEMOGRAPHIC_NO)],
        principal: Annotated[
            StaffPrincipal,
            Depends(deps.staff_principal_requiring(PERMISSION_UPLOAD_REQUEST_MANAGE)),
        ],
        session: Annotated[Session, deps.session_dependency],
    ) -> list[dict[str, object]]:
        requests = list_upload_requests(
            session,
            clinic_id=principal.clinic_id,
            demographic_no=demographic_no,
            actor=principal.display_name,
            actor_id=principal.provider_id,
        )
        now = int(time())
        return [upload_request_payload(request, now) for request in requests]

    @app.post(
        "/internal/carlos/upload-requests/{request_ref}/withdraw",
        response_model=InternalUploadRequestResponse,
        responses=INTERNAL_CONFLICT_RESPONSES,
    )
    def internal_withdraw_upload_request(
        request_ref: Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{22}$")],
        principal: Annotated[
            StaffPrincipal,
            Depends(deps.staff_principal_requiring(PERMISSION_UPLOAD_REQUEST_MANAGE)),
        ],
        session: Annotated[Session, deps.session_dependency],
    ) -> dict[str, object]:
        # Not behind the requested switch: a clinic can always take back a request it made, and
        # one whose answer was lost needs exactly this to stop counting against its limits.
        now = int(time())
        try:
            withdrawn = withdraw_upload_request(
                session,
                clinic_id=principal.clinic_id,
                request_ref=request_ref,
                actor=principal.display_name,
                actor_id=principal.provider_id,
                now=now,
            )
        except UploadRequestNotFoundError as exc:
            raise HTTPException(status_code=404, detail=UPLOAD_REQUEST_NOT_FOUND_DETAIL) from exc
        except UploadRequestAlreadySubmittedError as exc:
            raise HTTPException(
                status_code=409, detail=UPLOAD_REQUEST_ALREADY_SUBMITTED_DETAIL
            ) from exc
        # The state says what happened: withdrawn, or declined or expired (nothing to withdraw).
        return upload_request_payload(withdrawn, now)

    @app.put(
        "/internal/carlos/mycarlos/send/inbox-key-statement",
        response_model=InternalInboxKeyStatementResponse,
        responses=INTERNAL_CONFLICT_RESPONSES,
    )
    def internal_publish_inbox_key_statement(
        payload: InternalInboxKeyStatementRequest,
        principal: Annotated[
            JobPrincipal,
            Depends(deps.job_principal_requiring(JOB_KEY_PUBLISH, PERMISSION_INBOX_KEY_PUBLISH)),
        ],
        session: Annotated[Session, deps.session_dependency],
    ) -> dict[str, object]:
        try:
            stored, changed = store_inbox_key_statement(
                session,
                clinic_id=principal.clinic_id,
                statement=payload.statement,
                actor=principal.display_name,
                actor_id=principal.actor_id,
            )
        except InboxKeyStatementError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.code) from exc
        return {"serial": stored.serial, "not_after": stored.not_after, "changed": changed}
