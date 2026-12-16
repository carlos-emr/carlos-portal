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

"""Upload requests that close without a send (#282, slice 2): the staff withdrawal, the patient's
decline and CARLOS's read of the closed requests, which is also the expiry sweep.

The fixture's withdraw and decline cases run against the real store on the cases' own clocks;
the routes are driven end to end with FAKE devices and FAKE requests only.
"""

import json
from datetime import UTC, datetime
from time import time as wall_time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.models import (
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_DECLINE,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalMyCarlosSend,
    PatientPortalMyCarlosUploadRequest,
)
from carlos_patient_portal.modules import PortalModule
from carlos_patient_portal.mycarlos_sends import NOT_FOUND_BODY
from carlos_patient_portal.upload_request_closing import (
    UploadRequestAlreadySubmittedError,
    UploadRequestNotFoundError,
    decline_upload_request,
    withdraw_upload_request,
)
from carlos_patient_portal.upload_requests import upload_request_state
from tests import send_contract_reference as send_ref
from tests.support import carlos_staff_headers
from tests.test_mycarlos_sends import (
    CLINIC,
    REQUEST_REF,
    A,
    B,
    Message,
    add_request,
    complete,
    create,
    job,
    portal,  # noqa: F401 - the fixture, used by name
    put_envelope,
    request_row,
    send_app,
    signed,
    upload_all,
)

FIXTURE = json.loads(send_ref.OUTPUT.read_bytes())
CLOSED_PATH = "/internal/carlos/mycarlos/upload-requests/closed"
MANAGE = "portal.upload_request.manage"
OTHER_REF = "Rq9876543210ZyXwVuTsRq"
THIRD_REF = "RqThird00000000000000a"


def withdraw(client: TestClient, request_ref: str, *permissions: str):  # noqa: ANN201
    return client.post(
        f"/internal/carlos/upload-requests/{request_ref}/withdraw",
        headers=carlos_staff_headers(*(permissions or (MANAGE,)), clinic_id=CLINIC),
    )


def decline(client: TestClient, device, request_ref: str):  # noqa: ANN001, ANN201
    path = f"/api/mycarlos/upload-requests/{request_ref}/decline"
    return client.post(path, headers=signed(device, "POST", path))


def closed(client: TestClient, after: int = 0, limit: int = 50):  # noqa: ANN201
    body = json.dumps({"after": after, "limit": limit}).encode()
    return client.post(CLOSED_PATH, content=body, headers=job("POST", CLOSED_PATH, body))


def events(app, event_type: str) -> list[PatientPortalAuditEvent]:  # noqa: ANN001
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.event_type == event_type
                )
            )
        )


def stored_state(app, request_id: int) -> str:  # noqa: ANN001
    return request_row(app, request_id).state


# --- the fixture's cases against the real store --------------------------------------------------


@pytest.fixture(scope="module")
def store_app() -> object:
    return send_app()


def case_rows(app, index: int, kind: str, case: dict) -> tuple[int, int | None]:  # noqa: ANN001
    """Two accounts on the case's own clinic, and the case's request row (on the other account
    when the case says the request is someone else's). Returns (own account, request id)."""
    clinic = f"clinic-{kind}-{index}"
    with app.state.session_factory() as session, session.begin():
        accounts = []
        for label in ("own", "other"):
            account = PatientPortalAccount(
                clinic_id=clinic,
                demographic_no=8000 + index * 2 + len(accounts) + (100 if kind == "dec" else 0),
                username=f"fake.{kind}.{index}.{label}",
                email=f"fake.{kind}.{index}.{label}@example.test",
                password_hash="FAKE-unused",
                status="active",
            )
            session.add(account)
            session.flush()
            accounts.append(account.id)
        row = case["row"]
        if row is None:
            return accounts[0], None
        owner = accounts[1] if row["recipient_id"] != send_ref.RECIPIENT_ID else accounts[0]
        request = PatientPortalMyCarlosUploadRequest(
            clinic_id=clinic,
            demographic_no=8999,
            account_id=owner,
            request_ref=row["request_ref"],
            body_sha256="0" * 64,
            state=row["state"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            max_files=row["max_files"],
            max_bytes=row["max_bytes"],
            created_by="FAKE Staff",
            stored_at=datetime.now(UTC),
            # The store keys a reservation by its send row; any id stands in for the case's send.
            reserved_send_id=None if row["reserved_by"] is None else 1,
            reserved_at=row["reserved_at"],
        )
        session.add(request)
        session.flush()
        return accounts[0], request.id


@pytest.mark.parametrize(
    ("index", "case"),
    list(enumerate(FIXTURE["withdraw_cases"])),
    ids=[case["name"] for case in FIXTURE["withdraw_cases"]],
)
def test_every_withdraw_case_gets_its_answer_from_the_real_store(
    store_app,  # noqa: ANN001
    index: int,
    case: dict,
) -> None:
    app = store_app
    _account, request_id = case_rows(app, index, "wd", case)
    before = None if case["row"] is None else case["row"]["state"]
    with app.state.session_factory() as session, session.begin():
        try:
            request = withdraw_upload_request(
                session,
                clinic_id=f"clinic-wd-{index}",
                request_ref=REQUEST_REF,
                actor="FAKE Staff",
                actor_id="provider-42",
                now=case["now"],
            )
        except UploadRequestNotFoundError:
            answer = "not_found"
        except UploadRequestAlreadySubmittedError:
            answer = "already_submitted"
        else:
            # The route answers the request with its state now; read the answer from that.
            seen = upload_request_state(request, case["now"])
            if seen == "withdrawn":
                answer = "withdrawn_again" if before == "withdrawn" else "withdrawn"
            elif seen == "declined":
                answer = "already_declined"
            elif seen == "expired" and request.state == before:
                answer = "nothing_to_do"
            else:
                answer = f"unexpected {seen}"
    assert answer == case["expect"]
    if request_id is None:
        assert case["request_state_after"] is None
    else:
        assert stored_state(app, request_id) == case["request_state_after"]


@pytest.mark.parametrize(
    ("index", "case"),
    list(enumerate(FIXTURE["decline_cases"])),
    ids=[case["name"] for case in FIXTURE["decline_cases"]],
)
def test_every_decline_case_gets_its_answer_from_the_real_store(
    store_app,  # noqa: ANN001
    index: int,
    case: dict,
) -> None:
    app = store_app
    account, request_id = case_rows(app, index, "dec", case)
    with app.state.session_factory() as session, session.begin():
        answer = decline_upload_request(
            session,
            account_id=account,
            recipient_id=send_ref.RECIPIENT_ID,
            request_ref=REQUEST_REF,
            requested=case["requested"],
            now=case["now"],
        )
    expected = {
        "declined": (200, {"request_ref": REQUEST_REF, "state": "declined"}),
        "declined_again": (200, {"request_ref": REQUEST_REF, "state": "declined"}),
        "send_in_progress": (409, {"code": "send_in_progress"}),
        "not_found": (404, NOT_FOUND_BODY),
    }[case["expect"]]
    assert (answer.status, answer.body) == expected
    if request_id is None:
        assert case["request_state_after"] is None
    else:
        row = request_row(app, request_id)
        assert row.state == case["request_state_after"]
        if row.state == "declined":
            # A declined window holds no reservation, not even a lapsed one.
            assert (row.reserved_send_id, row.reserved_at) == (None, None)


# --- the staff withdrawal ------------------------------------------------------------------------


def test_a_withdrawal_closes_an_open_request_once_and_is_audited(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    first = withdraw(client, REQUEST_REF)
    assert first.status_code == 200
    assert (first.json()["request_ref"], first.json()["state"]) == (REQUEST_REF, "withdrawn")
    again = withdraw(client, REQUEST_REF)
    assert (again.status_code, again.json()["state"]) == (200, "withdrawn")
    assert stored_state(app, request_id) == "withdrawn"
    (event,) = events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW)
    assert (event.resource_id, event.actor_type) == (REQUEST_REF, "staff")
    # The device sees the request closed, and a send against it is the one closed-window 404.
    refused = create(client, A, Message(A))
    assert (refused.status_code, refused.json()) == (404, NOT_FOUND_BODY)


def test_a_withdrawal_cancels_a_send_still_uploading_at_its_complete(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    assert withdraw(client, REQUEST_REF).json()["state"] == "withdrawn"
    lost = complete(client, A, message)
    assert (lost.status_code, lost.json()) == (404, NOT_FOUND_BODY)
    with app.state.session_factory() as session:
        send = session.scalar(
            select(PatientPortalMyCarlosSend).where(
                PatientPortalMyCarlosSend.message_id == message.message_id
            )
        )
        assert send is not None and send.state == "cancelled"
    assert stored_state(app, request_id) == "withdrawn"


def test_a_part_after_a_withdrawal_is_the_one_404(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    assert withdraw(client, REQUEST_REF).status_code == 200
    late = put_envelope(client, A, message)
    assert (late.status_code, late.json()) == (404, NOT_FOUND_BODY)


def test_a_submitted_request_is_already_submitted_and_its_send_goes_on(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    assert complete(client, A, message).status_code == 200
    refused = withdraw(client, REQUEST_REF)
    assert (refused.status_code, refused.json()) == (409, {"detail": "already_submitted"})
    assert stored_state(app, request_id) == "submitted"
    assert events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW) == []


def test_a_declined_or_run_out_request_has_nothing_to_withdraw(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    declined_id = add_request(app, account, state="declined")
    now = int(wall_time())
    ran_out_id = add_request(
        app, account, request_ref=OTHER_REF, created_at=now - 7200, expires_at=now - 60
    )
    assert withdraw(client, REQUEST_REF).json()["state"] == "declined"
    assert withdraw(client, OTHER_REF).json()["state"] == "expired"
    assert (stored_state(app, declined_id), stored_state(app, ran_out_id)) == (
        "declined",
        "open",  # left for the expiry sweep, which numbers it for CARLOS
    )
    assert events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW) == []


def test_a_withdrawal_works_with_the_requested_switch_off(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    add_request(app, account)
    app.state.module_switch_reader = lambda: {
        **dict.fromkeys(PortalModule, True),
        PortalModule.PATIENT_SEND_REQUESTED: False,
    }
    assert withdraw(client, REQUEST_REF).json()["state"] == "withdrawn"


def test_an_unknown_or_another_clinics_request_is_404(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    add_request(app, account, clinic_id="clinic-elsewhere")
    for ref_value in (REQUEST_REF, "RqUnknown0000000000000"):
        answer = withdraw(client, ref_value)
        assert (answer.status_code, answer.json()) == (404, {"detail": "upload request not found"})


def test_a_withdrawal_needs_the_manage_permission(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    answer = withdraw(client, REQUEST_REF, "portal.unrelated.permission")
    assert (answer.status_code, answer.json()) == (403, {"detail": "permission denied"})
    assert stored_state(app, request_id) == "open"


# --- the patient's decline -----------------------------------------------------------------------


def test_a_decline_closes_an_open_request_and_again_writes_nothing(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    first = decline(client, A, REQUEST_REF)
    assert (first.status_code, first.json()) == (
        200,
        {"request_ref": REQUEST_REF, "state": "declined"},
    )
    assert first.headers["cache-control"] == "no-store"
    again = decline(client, A, REQUEST_REF)
    assert (again.status_code, again.json()) == (200, first.json())
    assert stored_state(app, request_id) == "declined"
    (event,) = events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_DECLINE)
    assert (event.actor_type, event.resource_id) == ("patient", REQUEST_REF)
    # The window is closed: a send against it is the one 404, and staff have nothing to withdraw.
    refused = create(client, A, Message(A))
    assert (refused.status_code, refused.json()) == (404, NOT_FOUND_BODY)
    assert withdraw(client, REQUEST_REF).json()["state"] == "declined"


def test_a_decline_while_a_send_uploads_is_send_in_progress(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    assert create(client, A, Message(A)).status_code == 201
    answer = decline(client, A, REQUEST_REF)
    assert (answer.status_code, answer.json()) == (409, {"code": "send_in_progress"})
    assert stored_state(app, request_id) == "reserved"


def test_another_accounts_or_a_closed_request_is_the_one_404(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    with app.state.session_factory() as session:
        other = session.scalar(
            select(PatientPortalAccount.id).where(PatientPortalAccount.username == B.username)
        )
    add_request(app, other)
    add_request(app, account, request_ref=OTHER_REF, state="withdrawn")
    for ref_value in (REQUEST_REF, OTHER_REF, "RqUnknown0000000000000", "not-a-request-ref"):
        answer = decline(client, A, ref_value)
        assert (answer.status_code, answer.json()) == (404, NOT_FOUND_BODY), ref_value


def test_a_decline_with_the_requested_switch_off_is_the_one_404(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    app.state.module_switch_reader = lambda: {
        **dict.fromkeys(PortalModule, True),
        PortalModule.PATIENT_SEND_REQUESTED: False,
    }
    answer = decline(client, A, REQUEST_REF)
    assert (answer.status_code, answer.json()) == (404, NOT_FOUND_BODY)
    assert stored_state(app, request_id) == "open"


def test_a_decline_with_a_body_is_refused_unread(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    request_id = add_request(app, account)
    path = f"/api/mycarlos/upload-requests/{REQUEST_REF}/decline"
    body = b'{"reason": "FAKE"}'
    answer = client.post(path, content=body, headers=signed(A, "POST", path, body))
    assert answer.status_code == 413
    assert stored_state(app, request_id) == "open"


# --- CARLOS's read of the closed requests (and the expiry sweep) --------------------------------


def test_declined_and_expired_requests_are_listed_once_in_order_and_nothing_else(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    now = int(wall_time())
    # Made in this order, so the request that closes last has the lowest id.
    late_id = add_request(app, account, request_ref=THIRD_REF)
    expired_id = add_request(
        app, account, request_ref=OTHER_REF, created_at=now - 7200, expires_at=now - 60
    )
    declined_id = add_request(app, account)
    add_request(app, account, request_ref="RqWithdrawn0000000000a", state="withdrawn")
    # A reservation still holding past the request's end is never expired under its upload.
    add_request(
        app,
        account,
        request_ref="RqHolding000000000000a",
        created_at=now - 7200,
        expires_at=now - 60,
        state="reserved",
        reserved_send_id=1,
        reserved_at=now - 10,
    )
    assert decline(client, A, REQUEST_REF).status_code == 200

    first = closed(client)
    assert first.status_code == 200
    body = first.json()
    assert [(item["request_ref"], item["state"]) for item in body["requests"]] == [
        (OTHER_REF, "expired"),  # its end came before the decline
        (REQUEST_REF, "declined"),
    ]
    assert [item["seq"] for item in body["requests"]] == [1, 2]
    assert body["requests"][0]["closed_at"] == request_row(app, expired_id).expires_at
    assert body["after"] == 2
    assert stored_state(app, expired_id) == "expired"
    assert stored_state(app, declined_id) == "declined"

    # Nothing new: the same cursor answers an empty page and keeps the cursor.
    assert closed(client, after=2).json() == {"requests": [], "after": 2}

    # A request with a lower id that closes later comes after the cursor, not before it.
    assert decline(client, A, THIRD_REF).status_code == 200
    later = closed(client, after=2).json()
    assert [(item["request_ref"], item["seq"]) for item in later["requests"]] == [(THIRD_REF, 3)]
    assert stored_state(app, late_id) == "declined"
    # And from the start again, everything in order, one page at a time.
    assert [item["seq"] for item in closed(client, after=0, limit=2).json()["requests"]] == [1, 2]
    # Audited when a call numbers or lists anything: not the empty second call.
    assert len(events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED)) == 3


def test_the_closed_read_answers_an_empty_page_without_an_audit_event(portal) -> None:  # noqa: ANN001, F811
    app, client, account = portal
    add_request(app, account)
    assert closed(client).json() == {"requests": [], "after": 0}
    assert events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED) == []


@pytest.mark.parametrize(
    "body",
    [
        {"after": -1},
        {"limit": 0},
        {"limit": 101},
        {"after": "1"},
        {"after": 0, "limit": 5, "more": True},
    ],
    ids=["negative after", "limit 0", "limit over 100", "after as text", "unknown field"],
)
def test_a_bad_closed_read_is_422(portal, body: dict) -> None:  # noqa: ANN001, F811
    _app, client, _account = portal
    raw = json.dumps(body).encode()
    answer = client.post(CLOSED_PATH, content=raw, headers=job("POST", CLOSED_PATH, raw))
    assert answer.status_code == 422


def test_only_the_upload_sync_job_may_read_the_closed_requests(portal) -> None:  # noqa: ANN001, F811
    _app, client, _account = portal
    raw = json.dumps({"after": 0}).encode()
    by_staff = client.post(
        CLOSED_PATH,
        content=raw,
        headers={
            **carlos_staff_headers(MANAGE, clinic_id=CLINIC),
            "Content-Type": "application/json",
        },
    )
    assert (by_staff.status_code, by_staff.json()) == (403, {"detail": "permission denied"})
