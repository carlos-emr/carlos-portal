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

"""Sending to the clinic, slice 1b: upload requests and the send capabilities (#282).

The staff create is idempotent on the request's reference (201, 200 the same again, 409
`request_conflict` for other values, 409 `module_disabled` while the clinic's switch is off), each
device lists only its own sealed copies, and the portal never stores a request's words. With the
deployment ceiling off, none of the routes exists. Everything here is FAKE.
"""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from time import time as wall_time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.models import (
    AUDIT_EVENT_MYCARLOS_INBOX_KEY_PUBLISH,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE,
    AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_LIST,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosRecipient,
    PatientPortalMyCarlosUploadRequest,
    PatientPortalMyCarlosUploadRequestCopy,
)
from carlos_patient_portal.modules import PortalModule
from carlos_patient_portal.system_jobs import JOB_KEY_PUBLISH, PERMISSION_INBOX_KEY_PUBLISH
from carlos_patient_portal.upload_requests import upload_request_state
from tests import delivery_contract_reference as ref
from tests import send_contract_reference as send_ref
from tests.support import INTERNAL_API_TOKEN, carlos_job_headers, carlos_staff_headers
from tests.test_internal_api import internal_app
from tests.test_mycarlos_internal_routes import (
    JOB_KEYRING,
    KEY_PUBLISH_KID,
    KEY_PUBLISH_PRIVATE_KEY,
)

CLINIC = "clinic-a"
MANAGE = "portal.upload_request.manage"
STAFF_PATH = "/internal/carlos/patients/{}/upload-requests"
STATEMENT_PATH = "/internal/carlos/mycarlos/send/inbox-key-statement"
CAPABILITIES_PATH = "/api/mycarlos/send-capabilities"
DEVICE_LIST_PATH = "/api/mycarlos/upload-requests"
# Words a clinic might put in a request. They exist only inside the sealed copies (made here from
# them, as CARLOS would) and must never appear in anything the portal stores or answers.
FAKE_WORDS = "FAKE: please send your FAKE blood test result"


class Device:
    def __init__(self, label: str, patient: str | None = None) -> None:
        self.keys = ref.DeviceKeys(f"FAKE send {label}")
        # Every device of one patient carries that patient's one recipient id.
        self.recipient_id = f"FAKE-recipient-{patient or label}"
        self.username = f"fake.send.{label}"


A = Device("a")
A2 = Device("a2", patient="a")  # the same patient's second phone
B = Device("b")


def send_app(**overrides: object):  # noqa: ANN201
    # The key-publish job's own test key, so the statement publish reaches its route.
    return internal_app(
        mycarlos_delivery_enabled=True,
        mycarlos_send_enabled=True,
        public_base_url="https://portal.example.test",
        internal_job_assertion_public_keyring=JOB_KEYRING,
        **overrides,
    )


def seed(app, demographic_no: int, *devices: Device) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id=CLINIC,
            demographic_no=demographic_no,
            username=devices[0].username,
            email=f"{devices[0].username}@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        session.add(
            PatientPortalMyCarlosRecipient(
                account_id=account.id, recipient_id=devices[0].recipient_id
            )
        )
        for device in devices:
            session.add(
                PatientPortalMyCarlosDevice(
                    account_id=account.id,
                    device_key_id=device.keys.device_key_id,
                    ed25519_public_key=device.keys.ed25519_public,
                    x25519_public_key=device.keys.x25519_public,
                    device_name="FAKE send device",
                    status="active",
                    linked_at=datetime.now(UTC),
                )
            )


@pytest.fixture
def portal() -> Iterator[tuple[object, TestClient]]:
    app = send_app()
    seed(app, 7001, A, A2)
    seed(app, 7002, B)
    with TestClient(app, base_url="https://portal.example.test") as client:
        yield app, client


def staff(*permissions: str, clinic_id: str = CLINIC) -> dict[str, str]:
    return carlos_staff_headers(
        *(permissions or (MANAGE,)), clinic_id=clinic_id, token=INTERNAL_API_TOKEN
    )


def device_headers(device: Device, path: str, *, recipient_id: str | None = None) -> dict[str, str]:
    raw, _, query = path.partition("?")
    now = int(wall_time())
    claims = {
        "aud": ref.DEVICE_AUDIENCE,
        "iss": "mycarlos",
        "kid": device.keys.device_key_id,
        "recipient_id": device.recipient_id if recipient_id is None else recipient_id,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + 60,
        "request_hash": ref.request_hash("GET", raw.encode(), query.encode(), b""),
    }
    return {"X-MyCarlos-Device-Assertion": ref.compact_ed25519(device.keys.ed25519, claims)}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sealed_for(device: Device, salt: str = "") -> str:
    # Stand-in bytes for one HPKE copy: the portal cannot open a copy, so it neither can nor does
    # check what is inside. They carry the words, to show the words never come back in the clear.
    return b64u(b"\x01" * 32 + f"{FAKE_WORDS} {device.keys.device_key_id}{salt}".encode())


@dataclass(frozen=True)
class FromNow:
    """A time in a parametrized case, as seconds from when the test runs (not when it is
    collected)."""

    seconds: int


def create_body(*devices: Device, **changes: object) -> dict[str, object]:
    created_at = int(wall_time()) - 60
    return {
        "request_ref": "Rq0123456789AbCdEfGhIj",
        "recipient_id": devices[0].recipient_id,
        "created_at": created_at,
        "expires_at": created_at + 7 * 86_400,
        "max_files": 3,
        "max_bytes": 64 * 1024 * 1024,
        "copies": [
            {"device_key_id": device.keys.device_key_id, "sealed": sealed_for(device)}
            for device in devices
        ],
        **changes,
    }


def audit_events(app, event_type: str) -> list[PatientPortalAuditEvent]:  # noqa: ANN001
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.event_type == event_type
                )
            )
        )


def stored_rows(app) -> tuple[list, list]:  # noqa: ANN001
    with app.state.session_factory() as session:
        return (
            list(session.scalars(select(PatientPortalMyCarlosUploadRequest))),
            list(session.scalars(select(PatientPortalMyCarlosUploadRequestCopy))),
        )


def switches(**values: bool):  # noqa: ANN201
    answer = dict.fromkeys(PortalModule, True)
    answer[PortalModule.PATIENT_SEND_ANY_TIME] = False
    answer.update({PortalModule(name): value for name, value in values.items()})
    return lambda: answer


# --- the deployment ceiling ----------------------------------------------------------------------


def test_with_the_ceiling_off_no_send_route_exists() -> None:
    app = internal_app(
        mycarlos_delivery_enabled=True, public_base_url="https://portal.example.test"
    )
    seed(app, 7001, A)
    with TestClient(app, base_url="https://portal.example.test") as client:
        assert (
            client.get(CAPABILITIES_PATH, headers=device_headers(A, CAPABILITIES_PATH)).status_code
            == 404
        )
        assert (
            client.get(DEVICE_LIST_PATH, headers=device_headers(A, DEVICE_LIST_PATH)).status_code
            == 404
        )
        created = client.post(STAFF_PATH.format(7001), json=create_body(A), headers=staff())
        assert created.status_code == 404
        assert client.get(STAFF_PATH.format(7001), headers=staff()).status_code == 404
        # Read while the app is open: closing it closes the in-memory database.
        assert stored_rows(app) == ([], [])


def test_the_ceiling_needs_mycarlos_delivery() -> None:
    with pytest.raises(ValueError, match="myCarlos sending requires myCarlos delivery"):
        internal_app(mycarlos_send_enabled=True)


# --- the staff create ---------------------------------------------------------------------------


def test_creating_a_request_stores_the_opaque_fields_and_one_copy_per_device(portal) -> None:  # noqa: ANN001
    app, client = portal
    response = client.post(STAFF_PATH.format(7001), json=create_body(A, A2), headers=staff())
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["created"] is True
    assert payload["request_ref"] == "Rq0123456789AbCdEfGhIj"
    assert payload["state"] == "open"
    assert payload["max_files"] == 3
    requests, copies = stored_rows(app)
    assert len(requests) == 1 and len(copies) == 2
    assert requests[0].demographic_no == 7001
    assert requests[0].created_by == "CarlosDoc"
    assert len(audit_events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE)) == 1
    # The words are inside the sealed copies only: not in any column, answer or audit row.
    assert FAKE_WORDS not in response.text
    for column in PatientPortalMyCarlosUploadRequest.__table__.columns:
        assert FAKE_WORDS not in str(getattr(requests[0], column.key))
    for event in audit_events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE):
        assert FAKE_WORDS not in repr(
            {column.key: getattr(event, column.key) for column in event.__table__.columns}
        )


def test_the_same_create_again_is_a_200_and_stores_nothing_more(portal) -> None:  # noqa: ANN001
    app, client = portal
    body = create_body(A)
    assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    again = client.post(STAFF_PATH.format(7001), json=body, headers=staff())
    assert again.status_code == 200
    assert again.json()["created"] is False
    requests, copies = stored_rows(app)
    assert len(requests) == 1 and len(copies) == 1
    assert len(audit_events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE)) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"max_files": 4},
        {"max_bytes": 1024},
        {"copies": [{"device_key_id": A.keys.device_key_id, "sealed": sealed_for(A, " other")}]},
    ],
)
def test_the_same_reference_with_other_values_is_request_conflict(portal, changes) -> None:  # noqa: ANN001
    app, client = portal
    body = create_body(A)
    assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    conflict = client.post(STAFF_PATH.format(7001), json={**body, **changes}, headers=staff())
    assert conflict.status_code == 409
    assert conflict.json()["detail"] == "request_conflict"
    assert len(stored_rows(app)[0]) == 1


def test_with_requested_sending_off_the_create_is_module_disabled_and_stores_nothing(
    portal,
) -> None:  # noqa: ANN001
    app, client = portal
    app.state.module_switch_reader = switches(patient_send_requested=False)
    refused = client.post(STAFF_PATH.format(7001), json=create_body(A), headers=staff())
    assert refused.status_code == 409
    assert refused.json()["detail"] == "module_disabled"
    assert stored_rows(app) == ([], [])


def test_a_switch_reader_that_fails_is_module_disabled(portal) -> None:  # noqa: ANN001
    app, client = portal

    def broken() -> dict[str, bool]:
        raise RuntimeError("FAKE switch store down")

    app.state.module_switch_reader = broken
    refused = client.post(STAFF_PATH.format(7001), json=create_body(A), headers=staff())
    assert refused.status_code == 409
    assert refused.json()["detail"] == "module_disabled"
    assert stored_rows(app) == ([], [])


def test_a_patient_without_an_account_is_a_404(portal) -> None:  # noqa: ANN001
    app, client = portal
    missing = client.post(STAFF_PATH.format(7999), json=create_body(A), headers=staff())
    assert missing.status_code == 404
    assert stored_rows(app) == ([], [])


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"recipient_id": "FAKE-recipient-other"}, "recipient_mismatch"),
        (
            {"copies": [{"device_key_id": B.keys.device_key_id, "sealed": sealed_for(B)}]},
            "device_not_accepted",
        ),
        ({"expires_at": FromNow(-10), "created_at": FromNow(-100)}, "expired"),
        ({"created_at": FromNow(3600), "expires_at": FromNow(7200)}, "bad_time"),
        ({"expires_at": FromNow(31 * 86_400)}, "bad_window"),
        (
            {"copies": [{"device_key_id": A.keys.device_key_id, "sealed": b64u(b"x" * 48)}]},
            "bad_sealed_copy",
        ),
        (
            {
                "copies": [
                    {"device_key_id": A.keys.device_key_id, "sealed": sealed_for(A)},
                    {"device_key_id": A.keys.device_key_id, "sealed": sealed_for(A, "2")},
                ]
            },
            "duplicate_device",
        ),
    ],
)
def test_a_create_the_portal_cannot_honour_is_a_422_with_its_reason(portal, changes, code) -> None:  # noqa: ANN001
    app, client = portal
    # Times are read here, as the test runs: a case list read at collection is an hour or more
    # old by the time a full suite reaches it, and "an hour from now" is no longer ahead.
    now = int(wall_time())
    changes = {
        key: now + value.seconds if isinstance(value, FromNow) else value
        for key, value in changes.items()
    }
    refused = client.post(STAFF_PATH.format(7001), json=create_body(A, **changes), headers=staff())
    assert refused.status_code == 422, refused.text
    assert refused.json()["detail"] == code
    assert stored_rows(app) == ([], [])


@pytest.mark.parametrize(
    "changes",
    [
        {"request_ref": "Rq0123456789AbCdEfGhI"},
        {"request_ref": "Rq0123456789AbCdEfGhIj\n"},
        {"request_ref": "Rq0123456789AbCdEfGh+j"},
        {"max_files": 0},
        {"max_files": 11},
        {"max_bytes": 64 * 1024 * 1024 + 1},
        {"created_at": "1792450800"},
        {"copies": []},
        {"words": FAKE_WORDS},
    ],
)
def test_a_malformed_create_is_refused_by_the_schema(portal, changes) -> None:  # noqa: ANN001
    app, client = portal
    refused = client.post(STAFF_PATH.format(7001), json=create_body(A, **changes), headers=staff())
    assert refused.status_code == 422
    assert stored_rows(app) == ([], [])


def test_staff_without_the_permission_are_refused(portal) -> None:  # noqa: ANN001
    app, client = portal
    refused = client.post(
        STAFF_PATH.format(7001), json=create_body(A), headers=staff("portal.payment.manage")
    )
    assert refused.status_code == 403
    assert (
        client.get(STAFF_PATH.format(7001), headers=staff("portal.payment.manage")).status_code
        == 403
    )
    assert stored_rows(app) == ([], [])


def test_the_staff_listing_is_newest_first_and_audited(portal) -> None:  # noqa: ANN001
    app, client = portal
    first = create_body(A)
    second = create_body(A, request_ref="Rq9876543210ZyXwVuTsRq")
    assert client.post(STAFF_PATH.format(7001), json=first, headers=staff()).status_code == 201
    assert client.post(STAFF_PATH.format(7001), json=second, headers=staff()).status_code == 201
    listed = client.get(STAFF_PATH.format(7001), headers=staff())
    assert listed.status_code == 200
    assert [row["request_ref"] for row in listed.json()] == [
        "Rq9876543210ZyXwVuTsRq",
        "Rq0123456789AbCdEfGhIj",
    ]
    assert client.get(STAFF_PATH.format(7002), headers=staff()).json() == []
    assert len(audit_events(app, AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_LIST)) == 2


# --- the device listing --------------------------------------------------------------------------


def test_each_device_lists_only_its_own_sealed_copy(portal) -> None:  # noqa: ANN001
    _app, client = portal
    body = create_body(A, A2)
    assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    for device in (A, A2):
        listed = client.get(DEVICE_LIST_PATH, headers=device_headers(device, DEVICE_LIST_PATH))
        assert listed.status_code == 200, listed.text
        assert listed.headers["cache-control"] == "no-store"
        payload = listed.json()
        assert payload["next_cursor"] is None
        [row] = payload["requests"]
        assert row["request_ref"] == body["request_ref"]
        assert row["state"] == "open"
        assert row["sealed"] == sealed_for(device)
    other = client.get(DEVICE_LIST_PATH, headers=device_headers(B, DEVICE_LIST_PATH))
    assert other.json() == {"requests": [], "next_cursor": None}


def test_the_device_listing_pages_by_cursor(portal) -> None:  # noqa: ANN001
    _app, client = portal
    refs = ["Rq0123456789AbCdEfGhI" + suffix for suffix in "abc"]
    for request_ref in refs:
        body = create_body(A, request_ref=request_ref)
        assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    first_path = DEVICE_LIST_PATH + "?limit=2"
    first = client.get(first_path, headers=device_headers(A, first_path)).json()
    assert [row["request_ref"] for row in first["requests"]] == refs[:2]
    next_path = DEVICE_LIST_PATH + f"?after={first['next_cursor']}&limit=2"
    rest = client.get(next_path, headers=device_headers(A, next_path)).json()
    assert [row["request_ref"] for row in rest["requests"]] == refs[2:]
    assert rest["next_cursor"] is None


@pytest.mark.parametrize(
    "query", ["?limit=0", "?limit=51", "?after=-1", "?after=1&after=2", "?page=1"]
)
def test_a_bad_cursor_is_refused(portal, query) -> None:  # noqa: ANN001
    _app, client = portal
    path = DEVICE_LIST_PATH + query
    assert client.get(path, headers=device_headers(A, path)).status_code == 400


def test_an_open_request_past_its_expiry_is_claimed_expired_before_any_sweep(portal) -> None:  # noqa: ANN001
    app, client = portal
    body = create_body(A)
    assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    [request], _copies = stored_rows(app)
    assert request.state == "open"
    assert upload_request_state(request, body["expires_at"] - 1) == "open"
    assert upload_request_state(request, body["expires_at"]) == "expired"
    # A reserved request is mid-upload: its time running out never takes it from the patient.
    request.state = "reserved"
    assert upload_request_state(request, body["expires_at"] + 1) == "reserved"


def test_with_requested_sending_off_the_device_listing_is_the_unknown_path(portal) -> None:  # noqa: ANN001
    app, client = portal
    app.state.module_switch_reader = switches(patient_send_requested=False)
    listed = client.get(DEVICE_LIST_PATH, headers=device_headers(A, DEVICE_LIST_PATH))
    assert listed.status_code == 404


def test_an_unsigned_or_foreign_listing_is_a_404(portal) -> None:  # noqa: ANN001
    _app, client = portal
    assert client.get(DEVICE_LIST_PATH).status_code == 404
    signed_for_other_path = device_headers(A, CAPABILITIES_PATH)
    assert client.get(DEVICE_LIST_PATH, headers=signed_for_other_path).status_code == 404


@pytest.mark.parametrize("path", [CAPABILITIES_PATH, DEVICE_LIST_PATH])
def test_every_404_these_device_routes_answer_has_the_send_routes_one_body(
    portal,  # noqa: ANN001
    path: str,
) -> None:
    # The same `{"code": "not_found"}` as every send route (the contract's error shape): no
    # assertion, one signed for another path, and a body on a GET all answer it.
    _app, client = portal
    other = DEVICE_LIST_PATH if path == CAPABILITIES_PATH else CAPABILITIES_PATH
    refused = [
        client.get(path),
        client.get(path, headers=device_headers(A, other)),
        client.request("GET", path, content=b"{}", headers=device_headers(A, path)),
    ]
    if path == CAPABILITIES_PATH:
        refused.append(
            client.get(path + "?x=1", headers=device_headers(A, path + "?x=1")),
        )
    for answer in refused:
        assert (answer.status_code, answer.json()) == (404, {"code": "not_found"})
        assert answer.headers["Cache-Control"] == "no-store"


def test_both_listings_answer_an_open_request_past_its_expiry_as_expired(portal) -> None:  # noqa: ANN001
    """The routes, not only `upload_request_state`: a listing that answered the stored state
    would still say `open` here."""
    app, client = portal
    assert (
        client.post(STAFF_PATH.format(7001), json=create_body(A), headers=staff()).status_code
        == 201
    )
    now = int(wall_time())
    with app.state.session_factory() as session, session.begin():
        request = session.scalars(select(PatientPortalMyCarlosUploadRequest)).one()
        request.created_at, request.expires_at = now - 7200, now - 60
    (listed,) = client.get(DEVICE_LIST_PATH, headers=device_headers(A, DEVICE_LIST_PATH)).json()[
        "requests"
    ]
    assert listed["state"] == "expired"
    (by_staff,) = client.get(STAFF_PATH.format(7001), headers=staff()).json()
    assert by_staff["state"] == "expired"
    [stored], _copies = stored_rows(app)
    assert stored.state == "open"  # nothing wrote it: the answer is computed


def test_the_same_create_after_its_request_ran_out_is_the_same_request(portal, monkeypatch) -> None:  # noqa: ANN001
    """CARLOS retrying after an outage that outlasted the request is told it exists (200), not
    that it was refused; another body under the reference is still a conflict, and a new request
    that has run out is still refused."""
    import carlos_patient_portal.upload_requests as store

    app, client = portal
    body = create_body(A)
    assert client.post(STAFF_PATH.format(7001), json=body, headers=staff()).status_code == 201
    later = datetime.fromtimestamp(body["expires_at"] + 3600, tz=UTC)
    monkeypatch.setattr(store, "utc_now", lambda: later)
    again = client.post(STAFF_PATH.format(7001), json=body, headers=staff())
    assert (again.status_code, again.json()["created"]) == (200, False), again.text
    other = client.post(STAFF_PATH.format(7001), json={**body, "max_files": 2}, headers=staff())
    assert (other.status_code, other.json()["detail"]) == (409, "request_conflict")
    new = client.post(
        STAFF_PATH.format(7001),
        json={**body, "request_ref": "Rq9876543210ZyXwVuTsRq"},
        headers=staff(),
    )
    assert (new.status_code, new.json()["detail"]) == (422, "expired")
    assert len(stored_rows(app)[0]) == 1


@pytest.mark.parametrize("path", [CAPABILITIES_PATH, DEVICE_LIST_PATH])
def test_the_device_routes_refuse_a_removed_device_another_recipient_and_a_disabled_account(
    portal,  # noqa: ANN001
    path: str,
) -> None:
    app, client = portal
    # Another recipient in the assertion: 403, as the contract says, with only the code.
    mismatch = client.get(path, headers=device_headers(A, path, recipient_id="rcp-FAKE-other"))
    assert (mismatch.status_code, mismatch.json()) == (403, {"code": "recipient_mismatch"})
    # A removed device: 403 device_removed.
    with app.state.session_factory() as session, session.begin():
        device = session.scalars(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == A2.keys.device_key_id
            )
        ).one()
        # The removal CHECK needs all three together.
        device.status = "removed"
        device.removed_at = datetime.now(UTC)
        device.removed_by = "patient"
    removed = client.get(path, headers=device_headers(A2, path))
    assert (removed.status_code, removed.json()) == (403, {"code": "device_removed"})
    # A disabled account: the one 404 of every send device route, whatever its device's
    # assertion says.
    with app.state.session_factory() as session, session.begin():
        account = session.scalars(
            select(PatientPortalAccount).where(PatientPortalAccount.demographic_no == 7001)
        ).one()
        # The disable CHECK needs all three together.
        account.status = "disabled"
        account.disabled_at = datetime.now(UTC)
        account.disabled_by = "FAKE staff"
    disabled = client.get(path, headers=device_headers(A, path))
    assert (disabled.status_code, disabled.json()) == (404, {"code": "not_found"})


# --- the capabilities and the inbox key statement ------------------------------------------------


def statement_text(**changes: object) -> str:
    now = int(wall_time())
    obj = send_ref.inbox_key_statement(not_before=now - 60, not_after=now + 20 * 86_400)
    obj.update({"clinic_id": CLINIC, **changes})
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return send_ref.b64u(payload) + "." + send_ref.b64u(send_ref.FAKE_DEVICE_SIGNATURE)


def publish(client: TestClient, statement: str):  # noqa: ANN201
    body = json.dumps({"statement": statement}, separators=(",", ":")).encode()
    signed = carlos_job_headers(
        JOB_KEY_PUBLISH,
        PERMISSION_INBOX_KEY_PUBLISH,
        method="PUT",
        path=STATEMENT_PATH,
        body=body,
        clinic_id=CLINIC,
        key_id=KEY_PUBLISH_KID,
        signing_key=KEY_PUBLISH_PRIVATE_KEY,
    )
    return client.put(
        STATEMENT_PATH, content=body, headers={**signed, "Content-Type": "application/json"}
    )


def test_capabilities_report_the_limits_switches_and_statement(portal) -> None:  # noqa: ANN001
    app, client = portal
    before = client.get(CAPABILITIES_PATH, headers=device_headers(A, CAPABILITIES_PATH))
    assert before.status_code == 200, before.text
    assert before.headers["cache-control"] == "no-store"
    payload = before.json()
    assert payload["versions"] == ["mycarlos-send/1"]
    assert payload["enabled"] is True
    assert payload["max_attachment_bytes"] == 20 * 1024 * 1024
    assert payload["max_message_bytes"] == 64 * 1024 * 1024
    assert payload["max_attachments"] == 10
    assert payload["chunk_size"] == 4 * 1024 * 1024
    assert payload["media_types"] == ["application/pdf", "image/jpeg", "image/png", "image/heic"]
    assert payload["retention_days"] == 7
    assert payload["inbox_key_statement"] is None
    # With no stored switches: requests on, any-time sending off until the clinic chooses it.
    assert payload["requested_send"] is True
    assert payload["anytime_send"] is False

    statement = statement_text()
    published = publish(client, statement)
    assert published.status_code == 200, published.text
    assert published.json()["changed"] is True
    assert publish(client, statement).json()["changed"] is False
    assert len(audit_events(app, AUDIT_EVENT_MYCARLOS_INBOX_KEY_PUBLISH)) == 1
    after = client.get(CAPABILITIES_PATH, headers=device_headers(A, CAPABILITIES_PATH)).json()
    assert after["inbox_key_statement"] == statement

    app.state.module_switch_reader = switches(patient_send_requested=False)
    both_off = client.get(CAPABILITIES_PATH, headers=device_headers(A, CAPABILITIES_PATH))
    assert both_off.status_code == 200
    assert both_off.json()["requested_send"] is False
    assert both_off.json()["anytime_send"] is False


def test_the_statement_serial_never_goes_down_and_is_never_reused_for_another_key(portal) -> None:  # noqa: ANN001
    _app, client = portal
    assert publish(client, statement_text(serial=2)).status_code == 200
    rollback = publish(client, statement_text(serial=1))
    assert rollback.status_code == 409 and rollback.json()["detail"] == "serial_rollback"
    reused = publish(client, statement_text(serial=2, kid=send_ref.inbox_key_kid(b"\x02" * 32)))
    assert reused.status_code == 409 and reused.json()["detail"] == "serial_reused"
    renewed = publish(client, statement_text(serial=2, not_after=int(wall_time()) + 25 * 86_400))
    assert renewed.status_code == 200 and renewed.json()["changed"] is True
    assert publish(client, statement_text(serial=3)).status_code == 200


@pytest.mark.parametrize(
    ("statement", "code"),
    [
        ("not-a-statement", "bad_statement"),
        (statement_text() + "\n", "bad_statement"),
        (statement_text(clinic_id="clinic-other"), "clinic_mismatch"),
        (statement_text(typ="mycarlos-send-request"), "bad_type"),
        (statement_text(serial=0), "bad_serial"),
        (statement_text(serial=True), "bad_serial"),
        (statement_text(not_after="soon"), "bad_number"),
    ],
)
def test_a_statement_the_portal_cannot_relay_is_a_422(portal, statement, code) -> None:  # noqa: ANN001
    _app, client = portal
    refused = publish(client, statement)
    assert refused.status_code == 422, refused.text
    assert refused.json()["detail"] == code


def test_staff_cannot_publish_the_statement(portal) -> None:  # noqa: ANN001
    _app, client = portal
    refused = client.put(
        STATEMENT_PATH,
        json={"statement": statement_text()},
        headers=staff(PERMISSION_INBOX_KEY_PUBLISH),
    )
    assert refused.status_code in {401, 403}
