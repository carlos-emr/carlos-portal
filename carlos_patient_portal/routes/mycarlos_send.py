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

"""Sending to the clinic from myCarlos (`mycarlos-send/1`), slice 1b: requests and capabilities.

Registered only while PATIENT_PORTAL_MYCARLOS_SEND_ENABLED (the deployment's ceiling) and
myCarlos delivery are on; otherwise every path here is a plain 404 and the app offers no Send.

Device routes (the device assertion, as for the mailbox):
- `GET /api/mycarlos/send-capabilities`: what the clinic can receive, its two switches and the
  clinic's signed inbox key statement. Not signed: a dishonest portal can only deny service.
- `GET /api/mycarlos/upload-requests?after&limit`: this device's sealed copies of the clinic's
  upload requests, with each request's state and expiry. Behind the clinic's
  `patient_send_requested` switch: off, it is the unknown path's 404.

CARLOS routes:
- `POST /internal/carlos/patients/{demographic_no}/upload-requests` (staff,
  `portal.upload_request.manage`): store a request and one sealed copy per accepted device;
  201 new, 200 the same again, 409 `request_conflict` or `module_disabled`, 404, 422.
- `GET /internal/carlos/patients/{demographic_no}/upload-requests` (staff): the latest requests.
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
    UPLOAD_REQUEST_MAX_BYTES,
    UPLOAD_REQUEST_MAX_FILES,
    PatientPortalMyCarlosUploadRequest,
)
from carlos_patient_portal.modules import PortalModule, effective_switches
from carlos_patient_portal.routes.mycarlos import signed_path
from carlos_patient_portal.runtime import PortalRuntime
from carlos_patient_portal.staff_identity import staff_request_hash
from carlos_patient_portal.system_jobs import JOB_KEY_PUBLISH, PERMISSION_INBOX_KEY_PUBLISH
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
NOT_FOUND = {"detail": "not found"}
QUERY_NUMBER = re.compile(r"0|[1-9][0-9]{0,17}")
# A sealed copy is at most 4,096 bytes; as unpadded base64url that is at most 5,462 characters.
MAX_SEALED_TEXT_LENGTH = 5462

# `detail` texts CARLOS tells outcomes apart by; none carries a request's values.
UPLOAD_REQUEST_CONFLICT_DETAIL = "request_conflict"
UPLOAD_REQUEST_MODULE_DISABLED_DETAIL = "module_disabled"


def _response(content: dict[str, object], status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status_code, headers=NO_STORE)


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
            return _response(NOT_FOUND, 404)
        with runtime.session_factory() as session, session.begin():
            if not lock_active_device_account(session, principal.account_id):
                return _response(NOT_FOUND, 404)
            content = operation(session, principal)
        return content  # Context exited/COMMIT succeeded before exposing success.

    async def call(
        request: Request,
        operation: Callable[[Session, DevicePrincipal], Response],
    ) -> Response:
        # Both routes are GETs: a body is never signed for them, so one is refused unread.
        async for chunk in request.stream():
            if chunk:
                return _response(NOT_FOUND, 404)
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
            return _response(NOT_FOUND, 404)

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
