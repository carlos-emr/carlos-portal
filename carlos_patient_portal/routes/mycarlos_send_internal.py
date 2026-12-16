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

"""CARLOS's upload-sync job routes for sends (`mycarlos-send/1`), slice 1c.

Registered only while PATIENT_PORTAL_MYCARLOS_SEND_ENABLED (and so myCarlos delivery) is on. Each
route takes the job `upload-sync` claiming `portal.upload_request.collect`, and nothing else:

- `POST /internal/carlos/mycarlos/sends/claim` `{"limit": 1..20, "lease_seconds": 30..3600}`:
  completed, unexpired sends not under a live lease, oldest first, each with its outer record and
  a lease token returned once (`FOR UPDATE SKIP LOCKED`, so two claims never take the same send);
- `GET /internal/carlos/mycarlos/sends/{id}/envelope` and
  `GET /internal/carlos/mycarlos/sends/{id}/attachments/{a}/chunks/{n}`: one sealed part as
  `application/octet-stream`, only under the lease (`X-MyCarlos-Lease-Token`);
- `POST /internal/carlos/mycarlos/sends/{id}/result` `{lease_token, outcome, ack}`: the clinic's
  signed acknowledgement, stored and relayed to the device byte for byte;
- `POST /internal/carlos/mycarlos/upload-requests/closed` `{"after", "limit"}` (slice 2): the
  requests that closed without a send (declined or expired), in `seq` order after `after`; the
  call is also the expiry sweep. The answer's `after` is the next call's cursor: the last `seq`
  in the page, or, on an empty page, the request's `after` unchanged (0 when it was left out).

An unknown id, another clinic's send, a wrong token and a lapsed lease on a read are the same 404.
"""

from time import time
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from carlos_patient_portal.internal_routes import (
    COMMON_INTERNAL_RESPONSES,
    INTERNAL_CONFLICT_RESPONSES,
    InternalRouteDependencies,
    InternalRuntime,
)
from carlos_patient_portal.job_identity import JobPrincipal
from carlos_patient_portal.models import SEND_ACK_MAX_LENGTH, SEND_ENVELOPE_PART
from carlos_patient_portal.mycarlos_sends import (
    CLAIM_MAX,
    LEASE_DEFAULT_SECONDS,
    LEASE_MAX_SECONDS,
    LEASE_MIN_SECONDS,
    claim_sends,
    read_leased_part,
    record_result,
)
from carlos_patient_portal.system_jobs import JOB_UPLOAD_SYNC, PERMISSION_UPLOAD_REQUEST_COLLECT
from carlos_patient_portal.upload_request_closing import (
    CLOSED_PAGE_DEFAULT,
    CLOSED_PAGE_MAX,
    closed_upload_requests,
)

LEASE_TOKEN_HEADER = "X-MyCarlos-Lease-Token"
# A lease token is 32 random bytes as unpadded base64url: 43 characters.
LEASE_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{43}$"
MAX_SEND_ID = 2**31 - 1
SEND_NOT_FOUND_DETAIL = "not_found"


class ClaimSendsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(strict=True, ge=1, le=CLAIM_MAX)
    lease_seconds: int = Field(
        default=LEASE_DEFAULT_SECONDS, strict=True, ge=LEASE_MIN_SECONDS, le=LEASE_MAX_SECONDS
    )


class ClaimedSend(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    state: str
    # The outer record exactly as the device signed it, as unpadded base64url of its bytes.
    outer: str
    lease_token: str
    lease_expires_at: int


class ClaimSendsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sends: list[ClaimedSend]


class SendResultRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_token: str = Field(pattern=LEASE_TOKEN_PATTERN)
    outcome: Literal["collected", "filed", "refused"]
    # The clinic's acknowledgement in compact signed form: b64url(payload).b64url(signature).
    ack: str = Field(
        min_length=3,
        max_length=SEND_ACK_MAX_LENGTH,
        pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$",
    )


class SendResultResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: str
    recorded: bool


# The largest `closed_seq` a request can be given (a BigInteger column), so a cursor past it is
# refused rather than read.
MAX_CLOSED_SEQ = 2**63 - 1


class ClosedRequestsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The last `seq` CARLOS recorded (0 to start).
    after: int = Field(default=0, strict=True, ge=0, le=MAX_CLOSED_SEQ)
    limit: int = Field(default=CLOSED_PAGE_DEFAULT, strict=True, ge=1, le=CLOSED_PAGE_MAX)


class ClosedRequestItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_ref: str
    state: Literal["declined", "expired"]
    closed_at: int
    seq: int


class ClosedRequestsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requests: list[ClosedRequestItem]
    # The cursor for the next call: the last `seq` in this page, or `after` unchanged.
    after: int


def register_internal_mycarlos_send_job_routes(
    app: FastAPI,
    runtime: InternalRuntime,
    deps: InternalRouteDependencies,
) -> None:
    """The upload-sync job's routes. Call only while the send ceiling and delivery are on."""

    collector = Depends(
        deps.job_principal_requiring(JOB_UPLOAD_SYNC, PERMISSION_UPLOAD_REQUEST_COLLECT)
    )

    @app.post(
        "/internal/carlos/mycarlos/sends/claim",
        response_model=ClaimSendsResponse,
        responses=COMMON_INTERNAL_RESPONSES,
    )
    def internal_claim_sends(
        payload: ClaimSendsRequest,
        principal: Annotated[JobPrincipal, collector],
        session: Annotated[Session, deps.session_dependency],
    ) -> dict[str, object]:
        sends = claim_sends(
            session,
            clinic_id=principal.clinic_id,
            limit=payload.limit,
            lease_seconds=payload.lease_seconds,
            actor=principal.display_name,
            actor_id=principal.actor_id,
            now=int(time()),
        )
        return {"sends": sends}

    @app.post(
        "/internal/carlos/mycarlos/upload-requests/closed",
        response_model=ClosedRequestsResponse,
        responses=COMMON_INTERNAL_RESPONSES,
    )
    def internal_closed_upload_requests(
        payload: ClosedRequestsRequest,
        principal: Annotated[JobPrincipal, collector],
        session: Annotated[Session, deps.session_dependency],
    ) -> dict[str, object]:
        page = closed_upload_requests(
            session,
            clinic_id=principal.clinic_id,
            after=payload.after,
            limit=payload.limit,
            actor=principal.display_name,
            actor_id=principal.actor_id,
            now=int(time()),
        )
        return {
            "requests": [
                {
                    "request_ref": item.request_ref,
                    "state": item.state,
                    "closed_at": item.closed_at,
                    "seq": item.seq,
                }
                for item in page
            ],
            "after": page[-1].seq if page else payload.after,
        }

    def part(
        session: Session, principal: JobPrincipal, send_id: int, token: str | None, a: int, n: int
    ) -> Response:
        data = read_leased_part(
            session,
            clinic_id=principal.clinic_id,
            send_id=send_id,
            lease_token=token or "",
            attachment=a,
            chunk=n,
            now=int(time()),
        )
        if data is None:
            raise HTTPException(status_code=404, detail=SEND_NOT_FOUND_DETAIL)
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get(
        "/internal/carlos/mycarlos/sends/{send_id}/envelope",
        responses=COMMON_INTERNAL_RESPONSES,
    )
    def internal_send_envelope(
        send_id: Annotated[int, Path(gt=0, le=MAX_SEND_ID)],
        principal: Annotated[JobPrincipal, collector],
        session: Annotated[Session, deps.session_dependency],
        lease_token: Annotated[str | None, Header(alias=LEASE_TOKEN_HEADER)] = None,
    ) -> Response:
        return part(session, principal, send_id, lease_token, SEND_ENVELOPE_PART, 0)

    @app.get(
        "/internal/carlos/mycarlos/sends/{send_id}/attachments/{attachment}/chunks/{chunk}",
        responses=COMMON_INTERNAL_RESPONSES,
    )
    def internal_send_chunk(
        send_id: Annotated[int, Path(gt=0, le=MAX_SEND_ID)],
        attachment: Annotated[int, Path(ge=0, le=9)],
        chunk: Annotated[int, Path(ge=0, le=127)],
        principal: Annotated[JobPrincipal, collector],
        session: Annotated[Session, deps.session_dependency],
        lease_token: Annotated[str | None, Header(alias=LEASE_TOKEN_HEADER)] = None,
    ) -> Response:
        return part(session, principal, send_id, lease_token, attachment, chunk)

    @app.post(
        "/internal/carlos/mycarlos/sends/{send_id}/result",
        response_model=SendResultResponse,
        responses=INTERNAL_CONFLICT_RESPONSES,
    )
    def internal_send_result(
        send_id: Annotated[int, Path(gt=0, le=MAX_SEND_ID)],
        payload: SendResultRequest,
        principal: Annotated[JobPrincipal, collector],
        session: Annotated[Session, deps.session_dependency],
    ) -> dict[str, object] | JSONResponse:
        answer = record_result(
            session,
            clinic_id=principal.clinic_id,
            send_id=send_id,
            lease_token=payload.lease_token,
            outcome=payload.outcome,
            ack=payload.ack,
            actor=principal.display_name,
            actor_id=principal.actor_id,
            now=int(time()),
        )
        if answer.status == status.HTTP_409_CONFLICT and answer.body.get("code") == "lease_expired":
            # The lease was freed in this transaction. Answering (not raising) lets the session
            # dependency commit that, so the send is claimable again.
            return JSONResponse(status_code=409, content={"detail": "lease_expired"})
        if answer.status != status.HTTP_200_OK:
            raise HTTPException(status_code=answer.status, detail=answer.body.get("code"))
        return answer.body
