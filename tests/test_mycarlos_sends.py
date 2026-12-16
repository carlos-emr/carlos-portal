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

"""Sends from myCarlos to the clinic (`mycarlos-send/1`), slice 1c: the store and its routes.

Everything is FAKE: the sealed parts are stand-in bytes (the portal cannot open a part, so it
neither can nor does check what is inside), and the acknowledgement's signature is a fixed
pattern (the app verifies it, not the portal).
"""

import base64
import hashlib
import itertools
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from time import time as wall_time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal import send_contract as contract
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosRecipient,
    PatientPortalMyCarlosSend,
    PatientPortalMyCarlosSendPart,
    PatientPortalMyCarlosUploadRequest,
)
from carlos_patient_portal.modules import PortalModule
from carlos_patient_portal.mycarlos_sends import (
    Sender,
    cancel_send,
    claim_sends,
    complete_send,
    create_send,
    record_result,
    store_part,
)
from carlos_patient_portal.system_jobs import JOB_UPLOAD_SYNC, PERMISSION_UPLOAD_REQUEST_COLLECT
from tests import delivery_contract_reference as ref
from tests import send_contract_reference as send_ref
from tests.support import (
    TEST_JOB_ASSERTION_KEY_IDS,
    TEST_JOB_ASSERTION_PUBLIC_KEYS,
    carlos_job_headers,
    carlos_staff_headers,
)
from tests.test_internal_api import internal_app

FIXTURE = json.loads(send_ref.OUTPUT.read_bytes())
CLINIC = "clinic-a"
REQUEST_REF = "Rq0123456789AbCdEfGhIj"
SENDS_PATH = "/api/mycarlos/sends"
CLAIM_PATH = "/internal/carlos/mycarlos/sends/claim"
UPLOAD_SYNC_KID = "upload-sync-test-2026"
# The upload-sync job's own test key, derived from a FAKE label rather than written out. The
# keyring refuses one public key listed under two jobs, so it can share no other job's key.
UPLOAD_SYNC_KEY = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"FAKE upload-sync job assertion test key").digest()
)
_KEYRING = {
    job: {TEST_JOB_ASSERTION_KEY_IDS[job]: public_key}
    for job, public_key in TEST_JOB_ASSERTION_PUBLIC_KEYS.items()
}
_KEYRING[JOB_UPLOAD_SYNC] = {
    UPLOAD_SYNC_KID: base64.urlsafe_b64encode(
        UPLOAD_SYNC_KEY.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    .rstrip(b"=")
    .decode("ascii")
}
KEYRING = json.dumps(_KEYRING, separators=(",", ":"), sort_keys=True)


class Device:
    def __init__(self, label: str) -> None:
        self.keys = ref.DeviceKeys(f"FAKE sends {label}")
        self.recipient_id = f"FAKE-recipient-{label}"
        self.username = f"fake.sends.{label}"


A = Device("a")
B = Device("b")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def send_app(**overrides: object):  # noqa: ANN201
    return internal_app(
        mycarlos_delivery_enabled=True,
        mycarlos_send_enabled=True,
        public_base_url="https://portal.example.test",
        internal_job_assertion_public_keyring=KEYRING,
        **overrides,
    )


def seed(app, demographic_no: int, device: Device) -> int:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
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
        return account.id


def add_request(
    app,  # noqa: ANN001
    account_id: int,
    *,
    request_ref: str = REQUEST_REF,
    clinic_id: str = CLINIC,
    max_files: int = 3,
    max_bytes: int = 64 * 1024 * 1024,
    **fields: object,
) -> int:
    now = int(wall_time())
    with app.state.session_factory() as session, session.begin():
        row = PatientPortalMyCarlosUploadRequest(
            clinic_id=clinic_id,
            demographic_no=7001,
            account_id=account_id,
            request_ref=request_ref,
            body_sha256="0" * 64,
            state="open",
            created_at=now - 3600,
            expires_at=now + 6 * 86_400,
            max_files=max_files,
            max_bytes=max_bytes,
            created_by="FAKE Staff",
            stored_at=datetime.now(UTC),
        )
        for name, value in fields.items():
            setattr(row, name, value)
        session.add(row)
        session.flush()
        return row.id


@pytest.fixture
def portal() -> Iterator[tuple[object, TestClient, int]]:
    app = send_app()
    account = seed(app, 7001, A)
    seed(app, 7002, B)
    with TestClient(app, base_url="https://portal.example.test") as client:
        yield app, client, account


# --- a small FAKE message: an envelope and one attachment of two chunks --------------------------


class Message:
    """Stand-in sealed bytes and the outer record that describes them exactly."""

    def __init__(
        self,
        device: Device,
        *,
        request_ref: str | None = REQUEST_REF,
        message_id: str | None = None,
        chunks: tuple[int, ...] = (contract.CHUNK_SEALED_MAX, 40),
        clinic_id: str = CLINIC,
        now: int | None = None,
        seed_byte: int = 0xE0,
    ) -> None:
        self.message_id = message_id or str(uuid4())
        self.attachment_id = str(uuid4())
        self.envelope = bytes([seed_byte]) * 700
        self.chunks = [bytes([seed_byte ^ (index + 1)]) * size for index, size in enumerate(chunks)]
        hashes = [hashlib.sha256(chunk).digest() for chunk in self.chunks]
        head = contract.head_from_hashes(self.message_id, self.attachment_id, hashes)
        visible = [
            {
                "attachment_id": self.attachment_id,
                "chain_head": head.hex(),
                "chunk_count": len(self.chunks),
                "index": 0,
                "size": sum(len(chunk) for chunk in self.chunks),
            }
        ]
        moment = int(wall_time()) if now is None else now
        self.outer = {
            "attachment_count": 1,
            "attachments": visible,
            "chain_head": contract.message_head(
                self.message_id, hashlib.sha256(self.envelope).digest(), [head]
            ).hex(),
            "chunk_total": len(self.chunks),
            "clinic_id": clinic_id,
            "created_at": moment - 60,
            "device_key_id": device.keys.device_key_id,
            "envelope_sha256": hashlib.sha256(self.envelope).hexdigest(),
            "envelope_size": len(self.envelope),
            "expires_at": moment + 3 * 86_400,
            "kind": "documents",
            "message_id": self.message_id,
            "recipient_id": device.recipient_id,
            "request_ref": request_ref,
            "sealed_key": b64u(bytes(80)),
            "sealed_key_kid": "FAKE-inbox-kid",
            "total_size": len(self.envelope) + visible[0]["size"],
            "typ": "mycarlos-send-outer",
            "v": 1,
        }
        self.raw = contract.canonical(self.outer)


def signed(device: Device, method: str, path: str, body: bytes = b"") -> dict[str, str]:
    now = int(wall_time())
    claims = {
        "aud": ref.DEVICE_AUDIENCE,
        "iss": "mycarlos",
        "kid": device.keys.device_key_id,
        "recipient_id": device.recipient_id,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + 60,
        "request_hash": ref.request_hash(method, path.encode(), b"", body),
    }
    return {"X-MyCarlos-Device-Assertion": ref.compact_ed25519(device.keys.ed25519, claims)}


def create(client: TestClient, device: Device, message: Message, raw: bytes | None = None):  # noqa: ANN201
    body = message.raw if raw is None else raw
    return client.post(
        SENDS_PATH,
        content=body,
        headers={**signed(device, "POST", SENDS_PATH, body), "Content-Type": "application/json"},
    )


def put_envelope(client: TestClient, device: Device, message: Message, data: bytes | None = None):  # noqa: ANN201
    path = f"{SENDS_PATH}/{message.message_id}/envelope"
    body = message.envelope if data is None else data
    return client.put(path, content=body, headers=signed(device, "PUT", path, body))


def put_chunk(  # noqa: ANN201
    client: TestClient, device: Device, message: Message, n: int, data: bytes | None = None
):
    path = f"{SENDS_PATH}/{message.message_id}/attachments/0/chunks/{n}"
    body = message.chunks[n] if data is None else data
    headers = {
        **signed(device, "PUT", path, body),
        "X-Chunk-SHA256": hashlib.sha256(body).hexdigest(),
    }
    return client.put(path, content=body, headers=headers)


def complete(client: TestClient, device: Device, message: Message):  # noqa: ANN201
    path = f"{SENDS_PATH}/{message.message_id}/complete"
    return client.post(path, headers=signed(device, "POST", path))


def cancel(client: TestClient, device: Device, message: Message):  # noqa: ANN201
    path = f"{SENDS_PATH}/{message.message_id}/cancel"
    return client.post(path, headers=signed(device, "POST", path))


def status_of(client: TestClient, device: Device, message: Message):  # noqa: ANN201
    path = f"{SENDS_PATH}/{message.message_id}"
    return client.get(path, headers=signed(device, "GET", path))


def upload_all(client: TestClient, device: Device, message: Message) -> None:
    assert put_envelope(client, device, message).status_code == 200
    for index in range(len(message.chunks)):
        assert put_chunk(client, device, message, index).status_code == 200


def request_row(app, request_id: int) -> PatientPortalMyCarlosUploadRequest:  # noqa: ANN001
    with app.state.session_factory() as session:
        row = session.get(PatientPortalMyCarlosUploadRequest, request_id)
        assert row is not None
        session.expunge(row)
        return row


def job(method: str, path: str, body: bytes = b"") -> dict[str, str]:
    headers = carlos_job_headers(
        JOB_UPLOAD_SYNC,
        PERMISSION_UPLOAD_REQUEST_COLLECT,
        method=method,
        path=path,
        body=body,
        clinic_id=CLINIC,
        key_id=UPLOAD_SYNC_KID,
        signing_key=UPLOAD_SYNC_KEY,
    )
    return headers | ({"Content-Type": "application/json"} if body else {})


def claim(client: TestClient, limit: int = 20, lease_seconds: int = 300):  # noqa: ANN201
    body = json.dumps({"limit": limit, "lease_seconds": lease_seconds}).encode()
    return client.post(CLAIM_PATH, content=body, headers=job("POST", CLAIM_PATH, body))


def ack_for(message: Message, device: Device, state: str, *, head: str | None = None) -> str:
    payload = {
        "at": int(wall_time()),
        "chain_head": head or message.outer["chain_head"],
        "clinic_id": CLINIC,
        "device_key_id": device.keys.device_key_id,
        "kid": "FAKE-clinic-kid",
        "message_id": message.message_id,
        "reason": None if state != "refused" else "too_large",
        "recipient_id": device.recipient_id,
        "ref": "AbCdEfGhIjKlMnOpQrStUv",
        "scan": "clean" if state == "filed" else None,
        "state": state,
        "typ": "mycarlos-send-ack",
        "v": 1,
    }
    return b64u(contract.canonical(payload)) + "." + b64u(bytes([0x5A]) * 64)


def result(client: TestClient, send_id: int, token: str, outcome: str, ack: str):  # noqa: ANN201
    path = f"/internal/carlos/mycarlos/sends/{send_id}/result"
    body = json.dumps({"lease_token": token, "outcome": outcome, "ack": ack}).encode()
    return client.post(path, content=body, headers=job("POST", path, body))


def read_part(client: TestClient, send_id: int, token: str, suffix: str):  # noqa: ANN201
    path = f"/internal/carlos/mycarlos/sends/{send_id}/{suffix}"
    return client.get(path, headers={**job("GET", path), "X-MyCarlos-Lease-Token": token})


# --- the device's side, through the routes -------------------------------------------------------


def test_a_whole_send_is_created_uploaded_completed_and_the_request_submitted(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    answer = create(client, A, message)
    assert answer.status_code == 201
    assert answer.json() == {"message_id": message.message_id, "state": "queued"}
    assert answer.headers["Cache-Control"] == "no-store"
    assert request_row(app, request_id).state == "reserved"
    upload_all(client, A, message)
    held = status_of(client, A, message).json()
    assert held["state"] == "queued"
    assert held["envelope"] == message.outer["envelope_sha256"]
    assert [item["sha256"] for item in held["chunks"]] == [
        hashlib.sha256(chunk).hexdigest() for chunk in message.chunks
    ]
    done = complete(client, A, message)
    assert done.status_code == 200
    assert done.json() == {"message_id": message.message_id, "state": "received"}
    assert request_row(app, request_id).state == "submitted"
    again = complete(client, A, message)
    assert (again.status_code, again.json()["state"]) == (200, "received")
    with app.state.session_factory() as session:
        events = session.scalars(
            select(PatientPortalAuditEvent).where(
                PatientPortalAuditEvent.event_type == "mycarlos.send_complete"
            )
        ).all()
    assert len(events) == 1


def test_the_same_create_again_is_200_and_another_record_for_the_id_is_send_conflict(
    portal,
) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    retried = create(client, A, message)
    assert (retried.status_code, retried.json()["state"]) == (200, "queued")
    other = dict(message.outer, sealed_key_kid="FAKE-other-kid")
    conflict = create(client, A, message, contract.canonical(other))
    assert (conflict.status_code, conflict.json()) == (409, {"code": "send_conflict"})
    with app.state.session_factory() as session:
        assert len(session.scalars(select(PatientPortalMyCarlosSend)).all()) == 1


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b'{"a":1}', "unknown_or_missing_field"),
        (b'{ "v": 1 }', "not_canonical"),
        (b"not json", "not_json"),
    ],
)
def test_a_body_that_is_not_an_acceptable_outer_record_is_422(
    portal, raw: bytes, code: str
) -> None:  # noqa: ANN001
    _app, client, _account = portal
    answer = create(client, A, Message(A), raw)
    assert (answer.status_code, answer.json()) == (422, {"code": code})


def test_an_outer_record_naming_another_recipient_is_403(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    message.raw = contract.canonical(dict(message.outer, recipient_id=B.recipient_id))
    answer = create(client, A, message)
    assert (answer.status_code, answer.json()) == (403, {"code": "recipient_mismatch"})


def test_every_closed_window_and_every_unknown_send_answer_the_same_404(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    other_account = seed(app, 7003, Device("c"))
    add_request(app, other_account, request_ref="Rq9876543210ZyXwVuTsRq")
    add_request(app, account, request_ref="RqWithdrawn0000000000a", state="withdrawn")
    bodies = []
    for ref_value in ("RqUnknown0000000000000", "Rq9876543210ZyXwVuTsRq", "RqWithdrawn0000000000a"):
        answer = create(client, A, Message(A, request_ref=ref_value))
        bodies.append((answer.status_code, answer.content))
    ghost = Message(A)
    bodies.append((status_of(client, A, ghost).status_code, status_of(client, A, ghost).content))
    bodies.append(
        (put_envelope(client, A, ghost).status_code, put_envelope(client, A, ghost).content)
    )
    bodies.append((complete(client, A, ghost).status_code, complete(client, A, ghost).content))
    assert {item for item in bodies} == {(404, b'{"code":"not_found"}')}


def test_another_devices_send_is_404_to_this_device(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    assert status_of(client, B, message).status_code == 404
    assert put_envelope(client, B, message).status_code == 404


def test_the_same_part_again_is_200_and_other_bytes_for_it_are_chunk_conflict(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    create(client, A, message)
    first = put_chunk(client, A, message, 1)
    assert (first.status_code, first.json()) == (200, {"stored": True})
    again = put_chunk(client, A, message, 1)
    assert (again.status_code, again.json()) == (200, {"stored": False})
    changed = put_chunk(client, A, message, 1, bytes([0x01]) * 40)
    assert (changed.status_code, changed.json()) == (409, {"code": "chunk_conflict"})


@pytest.mark.parametrize(
    ("place", "data", "code"),
    [
        ("envelope", bytes([0xE0]) * 699, "bad_size"),
        ("envelope", bytes([0xE1]) * 700, "hash_mismatch"),
        ("chunk1", bytes([0x01]) * 41, "bad_size"),
    ],
)
def test_a_part_that_does_not_fit_the_outer_record_is_422(
    portal, place: str, data: bytes, code: str
) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    create(client, A, message)
    if place == "envelope":
        answer = put_envelope(client, A, message, data)
    else:
        answer = put_chunk(client, A, message, 1, data)
    assert (answer.status_code, answer.json()) == (422, {"code": code})


def test_a_chunk_whose_declared_hash_differs_is_refused_and_one_without_it_too(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    create(client, A, message)
    path = f"{SENDS_PATH}/{message.message_id}/attachments/0/chunks/1"
    body = message.chunks[1]
    wrong = client.put(
        path,
        content=body,
        headers={**signed(A, "PUT", path, body), "X-Chunk-SHA256": "0" * 64},
    )
    assert (wrong.status_code, wrong.json()) == (422, {"code": "hash_mismatch"})
    missing = client.put(path, content=body, headers=signed(A, "PUT", path, body))
    assert (missing.status_code, missing.json()) == (422, {"code": "bad_chunk_hash"})


def test_complete_with_a_part_missing_is_chain_mismatch_and_changes_nothing(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    create(client, A, message)
    put_envelope(client, A, message)
    put_chunk(client, A, message, 0)
    answer = complete(client, A, message)
    assert (answer.status_code, answer.json()) == (422, {"code": "chain_mismatch"})
    assert request_row(app, request_id).state == "reserved"
    put_chunk(client, A, message, 1)
    assert complete(client, A, message).status_code == 200


def test_a_send_that_lost_its_window_is_cancelled_and_its_id_is_gone(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    create(client, A, message)
    put_envelope(client, A, message)
    # The reservation went quiet for longer than the idle period.
    with app.state.session_factory() as session, session.begin():
        row = session.get(PatientPortalMyCarlosUploadRequest, request_id)
        assert row is not None
        row.reserved_at = int(wall_time()) - contract.RESERVATION_IDLE_SECONDS - 5
        row.expires_at = int(wall_time()) - 1  # and the request ran out meanwhile
    lost = complete(client, A, message)
    assert (lost.status_code, lost.json()) == (404, {"code": "not_found"})
    with app.state.session_factory() as session:
        send = session.scalars(select(PatientPortalMyCarlosSend)).one()
        assert send.state == "cancelled"
        assert session.scalars(select(PatientPortalMyCarlosSendPart)).all() == []
    assert (complete(client, A, message).status_code, complete(client, A, message).json()) == (
        409,
        {"code": "cancelled"},
    )
    gone = create(client, A, message)
    assert (gone.status_code, gone.json()) == (410, {"code": "gone"})


def test_a_cancel_before_complete_deletes_everything_and_opens_the_request_again(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    assert put_envelope(client, A, message).status_code == 200
    assert request_row(app, request_id).state == "reserved"

    done = cancel(client, A, message)
    assert (done.status_code, done.json()) == (
        200,
        {"message_id": message.message_id, "state": "cancelled"},
    )
    row = request_row(app, request_id)
    assert (row.state, row.reserved_send_id, row.reserved_at) == ("open", None, None)
    with app.state.session_factory() as session:
        assert session.scalars(select(PatientPortalMyCarlosSendPart)).all() == []
    # A cancel again is the same 200; the id is a tombstone and complete is refused.
    assert (cancel(client, A, message).status_code, cancel(client, A, message).json()) == (
        200,
        {"message_id": message.message_id, "state": "cancelled"},
    )
    assert complete(client, A, message).json() == {"code": "cancelled"}
    assert create(client, A, message).status_code == 410
    # The window is open again for a new message.
    again = Message(A)
    assert create(client, A, again).status_code == 201
    assert request_row(app, request_id).reserved_send_id is not None


def test_a_cancel_releases_a_lapsed_reservation_it_still_names(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    create(client, A, message)
    with app.state.session_factory() as session, session.begin():
        row = session.get(PatientPortalMyCarlosUploadRequest, request_id)
        assert row is not None
        row.reserved_at = int(wall_time()) - contract.RESERVATION_IDLE_SECONDS - 5
    assert cancel(client, A, message).status_code == 200
    row = request_row(app, request_id)
    assert (row.state, row.reserved_send_id) == ("open", None)


def sender_of(app, device: Device) -> Sender:  # noqa: ANN001
    """The verified sender a route would build for this FAKE device."""
    with app.state.session_factory() as session:
        row = session.scalars(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == device.keys.device_key_id
            )
        ).one()
        return Sender(row.account_id, row.id, device.keys.device_key_id, device.recipient_id)


def send_row(app, message: Message) -> PatientPortalMyCarlosSend:  # noqa: ANN001
    with app.state.session_factory() as session:
        row = session.scalars(
            select(PatientPortalMyCarlosSend).where(
                PatientPortalMyCarlosSend.message_id == message.message_id
            )
        ).one()
        session.expunge(row)
        return row


def parts_held(app, message: Message) -> int:  # noqa: ANN001
    with app.state.session_factory() as session:
        return len(
            session.scalars(
                select(PatientPortalMyCarlosSendPart.id)
                .join(
                    PatientPortalMyCarlosSend,
                    PatientPortalMyCarlosSend.id == PatientPortalMyCarlosSendPart.send_id,
                )
                .where(PatientPortalMyCarlosSend.message_id == message.message_id)
            ).all()
        )


def test_a_complete_after_the_sends_own_time_ran_out_expires_it_and_frees_the_window(
    portal,
) -> None:  # noqa: ANN001
    """An upload that straddles its own `expires_at` (the device chose it) is never received:
    completed, it would be `received` and then never claimed, the window spent on a message no one
    reads. It runs out instead, its parts go, and the request is open for another send."""
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    upload_all(client, A, message)
    sender = sender_of(app, A)
    with app.state.session_factory() as session, session.begin():
        answer = complete_send(
            session,
            sender=sender,
            message_id=message.message_id,
            now=message.outer["expires_at"],
        )
    assert (answer.status, answer.body) == (422, {"code": "expired"})
    assert send_row(app, message).state == "expired"
    assert parts_held(app, message) == 0
    row = request_row(app, request_id)
    assert (row.state, row.reserved_send_id, row.reserved_at) == ("open", None, None)
    # Over: complete again is the same answer, a cancel has nothing to do, and the window is free.
    again = complete(client, A, message)
    assert (again.status_code, again.json()) == (422, {"code": "expired"})
    cancelled = cancel(client, A, message)
    assert (cancelled.status_code, cancelled.json()["state"]) == (200, "expired")
    assert create(client, A, Message(A, seed_byte=0x5A)).status_code == 201


def test_a_part_after_the_sends_own_time_ran_out_is_expired_then_the_one_404(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    sender = sender_of(app, A)
    with app.state.session_factory() as session, session.begin():
        late = store_part(
            session,
            sender=sender,
            message_id=message.message_id,
            attachment=-1,
            chunk=0,
            data=message.envelope,
            declared_sha256=None,
            now=message.outer["expires_at"] + 1,
        )
    assert (late.status, late.body) == (422, {"code": "expired"})
    assert request_row(app, request_id).state == "open"
    after = put_envelope(client, A, message)
    assert (after.status_code, after.json()) == (404, {"code": "not_found"})


def test_a_bad_part_after_the_reservation_lapsed_is_the_one_404_and_ends_the_send(portal) -> None:  # noqa: ANN001
    """Rule 3: the window is checked before the part, so a wrong-sized part after the lapse is
    the closed-window 404 like any other, not a 422 that leaves the send waiting."""
    app, client, account = portal
    add_request(app, account)
    message = Message(A)
    assert create(client, A, message).status_code == 201
    with app.state.session_factory() as session, session.begin():
        row = session.scalars(select(PatientPortalMyCarlosUploadRequest)).one()
        row.reserved_at = int(wall_time()) - contract.RESERVATION_IDLE_SECONDS - 5
    bad = put_envelope(client, A, message, data=b"\x00")
    assert (bad.status_code, bad.json()) == (404, {"code": "not_found"})
    assert send_row(app, message).state == "cancelled"


def test_a_cancel_after_complete_is_use_recall_and_an_unknown_send_the_one_404(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    request_id = add_request(app, account)
    message = Message(A)
    create(client, A, message)
    upload_all(client, A, message)
    assert complete(client, A, message).status_code == 200

    late = cancel(client, A, message)
    assert (late.status_code, late.json()) == (409, {"code": "use_recall"})
    assert request_row(app, request_id).state == "submitted"
    assert status_of(client, A, message).json()["state"] == "received"
    unknown = cancel(client, A, Message(A))
    assert (unknown.status_code, unknown.json()) == (404, {"code": "not_found"})
    # Another device's send is that same 404, and stays as it was.
    other = cancel(client, B, message)
    assert (other.status_code, other.json()) == (404, {"code": "not_found"})


def test_an_any_time_message_needs_the_clinics_switch(portal) -> None:  # noqa: ANN001
    app, client, _account = portal
    message = Message(A, request_ref=None)
    refused = create(client, A, message)
    assert (refused.status_code, refused.json()) == (422, {"code": "request_required"})
    answer = dict.fromkeys(PortalModule, True)
    app.state.module_switch_reader = lambda: answer
    accepted = create(client, A, message)
    assert accepted.status_code == 201
    upload_all(client, A, message)
    assert complete(client, A, message).json()["state"] == "received"


# --- CARLOS's upload-sync job --------------------------------------------------------------------


def completed_send(client: TestClient, device: Device = A) -> Message:
    message = Message(device)
    assert create(client, device, message).status_code == 201
    upload_all(client, device, message)
    assert complete(client, device, message).status_code == 200
    return message


def test_a_claim_leases_each_received_send_once_and_its_parts_read_under_the_lease(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = completed_send(client)
    first = claim(client)
    assert first.status_code == 200
    (item,) = first.json()["sends"]
    assert base64.urlsafe_b64decode(item["outer"] + "==") == message.raw
    assert claim(client).json() == {"sends": []}  # under a live lease
    envelope = read_part(client, item["id"], item["lease_token"], "envelope")
    assert (envelope.status_code, envelope.content) == (200, message.envelope)
    assert envelope.headers["Content-Type"] == "application/octet-stream"
    chunk = read_part(client, item["id"], item["lease_token"], "attachments/0/chunks/1")
    assert chunk.content == message.chunks[1]
    wrong = read_part(client, item["id"], "A" * 43, "envelope")
    unknown = read_part(client, item["id"] + 999, item["lease_token"], "envelope")
    assert (wrong.status_code, unknown.status_code) == (404, 404)
    assert wrong.content == unknown.content
    with app.state.session_factory() as session:
        stored = session.get(PatientPortalMyCarlosSend, item["id"])
        assert stored is not None
        token_hash = hashlib.sha256(item["lease_token"].encode()).hexdigest()
        assert stored.lease_token_sha256 == token_hash  # only the hash is kept


def test_a_filed_result_stores_the_ack_relays_it_and_deletes_the_parts(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = completed_send(client)
    (item,) = claim(client).json()["sends"]
    collected = ack_for(message, A, "collected")
    assert result(client, item["id"], item["lease_token"], "collected", collected).json() == {
        "state": "collected",
        "recorded": True,
    }
    filed = ack_for(message, A, "filed")
    answer = result(client, item["id"], item["lease_token"], "filed", filed)
    assert answer.json() == {"state": "filed", "recorded": True}
    again = result(client, item["id"], item["lease_token"], "filed", filed)
    assert again.json() == {"state": "filed", "recorded": False}
    other = result(
        client, item["id"], item["lease_token"], "refused", ack_for(message, A, "refused")
    )
    assert (other.status_code, other.json()["detail"]) == (409, "conflict")
    seen = status_of(client, A, message).json()
    assert (seen["state"], seen["ack"]) == ("filed", filed)
    with app.state.session_factory() as session:
        assert session.scalars(select(PatientPortalMyCarlosSendPart)).all() == []


def test_an_ack_about_another_message_or_outcome_is_refused(portal) -> None:  # noqa: ANN001
    app, client, account = portal
    add_request(app, account)
    message = completed_send(client)
    (item,) = claim(client).json()["sends"]
    wrong_head = ack_for(message, A, "filed", head="0" * 64)
    wrong_state = ack_for(message, A, "collected")
    for ack in (wrong_head, wrong_state):
        answer = result(client, item["id"], item["lease_token"], "filed", ack)
        assert (answer.status_code, answer.json()["detail"]) == (422, "bad_ack")


def test_a_result_after_the_lease_ran_out_is_lease_expired_and_the_send_is_claimable_again(
    portal,  # noqa: ANN001
) -> None:
    app, client, account = portal
    add_request(app, account)
    message = completed_send(client)
    (item,) = claim(client, lease_seconds=30).json()["sends"]
    with app.state.session_factory() as session, session.begin():
        stored = session.get(PatientPortalMyCarlosSend, item["id"])
        assert stored is not None
        stored.lease_expires_at = int(wall_time()) - 1
    late = result(client, item["id"], item["lease_token"], "filed", ack_for(message, A, "filed"))
    assert (late.status_code, late.json()) == (409, {"detail": "lease_expired"})
    assert read_part(client, item["id"], item["lease_token"], "envelope").status_code == 404
    (again,) = claim(client).json()["sends"]
    assert again["id"] == item["id"] and again["lease_token"] != item["lease_token"]


def test_only_the_upload_sync_job_may_claim(portal) -> None:  # noqa: ANN001
    _app, client, _account = portal
    body = json.dumps({"limit": 1}).encode()
    staff_like = carlos_job_headers(
        method="POST", path=CLAIM_PATH, body=body, clinic_id=CLINIC
    )  # booking-sync claiming its own permission
    answer = client.post(
        CLAIM_PATH, content=body, headers={**staff_like, "Content-Type": "application/json"}
    )
    # Another job gets the same 404 as no route at all, so it cannot tell a closed route from
    # none (the portal's rule for every job route).
    assert (answer.status_code, answer.json()) == (404, {"detail": "not found"})


# --- the fixture's admission cases against the real store ----------------------------------------

_STATUS = {
    "created": 201,
    "same_record": 200,
    "not_found": 404,
    "gone": 410,
    "request_required": 422,
    "request_limit": 422,
}


@pytest.fixture(scope="module")
def store_app() -> object:
    return send_app()


@pytest.mark.parametrize(
    ("index", "case"),
    list(enumerate(FIXTURE["admission_cases"])),
    ids=[case["name"] for case in FIXTURE["admission_cases"]],
)
def test_every_admission_case_gets_its_answer_from_the_real_store(
    store_app,  # noqa: ANN001
    index: int,
    case: dict,
) -> None:
    """Each fixture case on its own clinic and device: the request row as the case gives it, the
    sends that hold its reservation, and the outer record the fixture built, with its times moved
    to the case's clock (the times are not in the chain)."""
    app = store_app
    clinic = f"clinic-adm-{index}"
    now = case["now"]
    # 43 characters, as the device table requires of a key id.
    device_key_id = f"FAKE-admission-device-{index:020d}A"
    recipient = send_ref.RECIPIENT_ID
    outer = dict(
        FIXTURE["end_to_end"]["outer"],
        clinic_id=clinic,
        device_key_id=device_key_id,
        request_ref=case["request_ref"],
        created_at=now - 60,
        expires_at=now + 3600,
    )
    raw = contract.canonical(outer)
    with app.state.session_factory() as session, session.begin():
        accounts = []
        for label in ("own", "other"):
            account = PatientPortalAccount(
                clinic_id=clinic,
                demographic_no=9000 + index * 2 + len(accounts),
                username=f"fake.adm.{index}.{label}",
                email=f"fake.adm.{index}.{label}@example.test",
                password_hash="FAKE-unused",
                status="active",
            )
            session.add(account)
            session.flush()
            accounts.append(account.id)
        device = PatientPortalMyCarlosDevice(
            account_id=accounts[0],
            device_key_id=device_key_id,
            ed25519_public_key=bytes(32),
            x25519_public_key=bytes([index % 256]) * 32,
            device_name="FAKE admission device",
            status="active",
            linked_at=datetime.now(UTC),
        )
        session.add(device)
        session.flush()
        sends: dict[str, int] = {}
        for message_id in (send_ref.MESSAGE_ID, send_ref.OTHER_MESSAGE_ID):
            mine = message_id == send_ref.MESSAGE_ID
            if not mine and (case["row"] or {}).get("reserved_by") != message_id:
                continue
            if (
                mine
                and not case["message_cancelled"]
                and (case["row"] or {}).get("reserved_by") != message_id
            ):
                continue
            record = raw if mine else contract.canonical(dict(outer, message_id=message_id))
            row = PatientPortalMyCarlosSend(
                clinic_id=clinic,
                account_id=accounts[0],
                device_id=device.id,
                message_id=message_id,
                request_id=None,
                outer_record=record,
                chain_head=outer["chain_head"],
                attachment_count=outer["attachment_count"],
                sealed_bytes=outer["total_size"],
                created_at=outer["created_at"],
                expires_at=outer["expires_at"],
                state="cancelled" if mine and case["message_cancelled"] else "queued",
                stored_at=datetime.now(UTC),
            )
            session.add(row)
            session.flush()
            sends[message_id] = row.id
        request_id = None
        if case["row"] is not None:
            given = case["row"]
            request = PatientPortalMyCarlosUploadRequest(
                clinic_id=clinic,
                demographic_no=9000 + index * 2,
                account_id=accounts[0] if given["recipient_id"] == recipient else accounts[1],
                request_ref=given["request_ref"],
                body_sha256="0" * 64,
                state=given["state"],
                created_at=given["created_at"],
                expires_at=given["expires_at"],
                max_files=given["max_files"],
                max_bytes=given["max_bytes"],
                created_by="FAKE Staff",
                stored_at=datetime.now(UTC),
                reserved_send_id=sends.get(given["reserved_by"]),
                reserved_at=given["reserved_at"],
            )
            session.add(request)
            session.flush()
            request_id = request.id
            for send_id in sends.values():
                stored = session.get(PatientPortalMyCarlosSend, send_id)
                assert stored is not None
                stored.request_id = request_id
        sender = Sender(
            account_id=accounts[0],
            device_id=device.id,
            device_key_id=device_key_id,
            recipient_id=recipient,
        )
    with app.state.session_factory() as session, session.begin():
        answer = create_send(
            session,
            clinic_id=clinic,
            sender=sender,
            raw_outer=raw,
            requested=case["requested"],
            anytime=case["anytime"],
            now=now,
        )
    assert answer.status == _STATUS[case["expect"]], answer.body
    if answer.status == 404:
        assert answer.body == {"code": "not_found"}
    # A message naming no request reserves nothing, even when the case stores a request.
    if (
        case["expect"] in ("created", "same_record")
        and request_id is not None
        and case["request_ref"] is not None
    ):
        with app.state.session_factory() as session:
            request = session.get(PatientPortalMyCarlosUploadRequest, request_id)
            mine = session.scalar(
                select(PatientPortalMyCarlosSend.id).where(
                    PatientPortalMyCarlosSend.device_id == sender.device_id,
                    PatientPortalMyCarlosSend.message_id == send_ref.MESSAGE_ID,
                )
            )
            assert request is not None and request.reserved_send_id == mine
            assert request.state in ("reserved", "submitted")
    elif case["expect"] == "created" and request_id is not None:
        with app.state.session_factory() as session:
            request = session.get(PatientPortalMyCarlosUploadRequest, request_id)
            mine = session.scalar(
                select(PatientPortalMyCarlosSend.id).where(
                    PatientPortalMyCarlosSend.device_id == sender.device_id,
                    PatientPortalMyCarlosSend.message_id == send_ref.MESSAGE_ID,
                )
            )
            assert request is not None and mine is not None
            assert request.reserved_send_id != mine


# --- never two completed sends for one window, over the real store -------------------------------


def test_no_order_of_up_to_four_events_completes_two_sends_against_one_window(store_app) -> None:  # noqa: ANN001
    """Two sends of one device racing for one request window, with a tick past the idle period,
    in every order of up to four events, run through the real store and its row locks: the
    request is submitted exactly when one send was received, and never two. (The pure window
    rules are held to the reference's every order of up to five events in
    test_send_contract_portal.py.)"""
    app = store_app
    steps = [
        ("create", 0),
        ("create", 1),
        ("part", 0),
        ("part", 1),
        ("complete", 0),
        ("complete", 1),
        ("cancel", 0),
        ("tick", contract.RESERVATION_IDLE_SECONDS + 1),
    ]
    sequences = [
        sequence for length in range(1, 5) for sequence in itertools.product(steps, repeat=length)
    ]
    with app.state.session_factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id="clinic-order",
            demographic_no=8001,
            username="fake.order",
            email="fake.order@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        account_id = account.id
    checked = 0
    for number, sequence in enumerate(sequences):
        ref_value = f"Ord{number:019d}"
        device_key_id = f"FAKE-order-device-{number:024d}A"  # 43 characters
        base = 1_800_000_000
        with app.state.session_factory() as session, session.begin():
            device = PatientPortalMyCarlosDevice(
                account_id=account_id,
                device_key_id=device_key_id,
                ed25519_public_key=bytes(32),
                x25519_public_key=number.to_bytes(32, "big"),
                device_name="FAKE order device",
                status="active",
                linked_at=datetime.now(UTC),
            )
            session.add(device)
            session.flush()
            session.add(
                PatientPortalMyCarlosUploadRequest(
                    clinic_id="clinic-order",
                    demographic_no=8001,
                    account_id=account_id,
                    request_ref=ref_value,
                    body_sha256="0" * 64,
                    state="open",
                    created_at=base - 3600,
                    expires_at=base + 6 * 86_400,
                    max_files=3,
                    max_bytes=64 * 1024 * 1024,
                    created_by="FAKE Staff",
                    stored_at=datetime.now(UTC),
                )
            )
            sender = Sender(account_id, device.id, device_key_id, "FAKE-recipient-order")
        messages = [
            Message(
                Device("order"),
                request_ref=ref_value,
                clinic_id="clinic-order",
                now=base,
                chunks=(40,),
                seed_byte=0xA0 + which,
            )
            for which in (0, 1)
        ]
        for message in messages:
            message.outer.update(device_key_id=device_key_id, recipient_id=sender.recipient_id)
            message.raw = contract.canonical(message.outer)
        clock = base
        received = 0
        for step in sequence:
            if step[0] == "tick":
                clock += step[1]
                continue
            message = messages[step[1]]
            with app.state.session_factory() as session, session.begin():
                if step[0] == "create":
                    create_send(
                        session,
                        clinic_id="clinic-order",
                        sender=sender,
                        raw_outer=message.raw,
                        requested=True,
                        anytime=False,
                        now=clock,
                    )
                elif step[0] == "part":
                    for attachment, chunk, data in (
                        (-1, 0, message.envelope),
                        (0, 0, message.chunks[0]),
                    ):
                        store_part(
                            session,
                            sender=sender,
                            message_id=message.message_id,
                            attachment=attachment,
                            chunk=chunk,
                            data=data,
                            declared_sha256=None,
                            now=clock,
                        )
                elif step[0] == "cancel":
                    cancel_send(session, sender=sender, message_id=message.message_id)
                else:
                    answer = complete_send(
                        session, sender=sender, message_id=message.message_id, now=clock
                    )
                    if answer.status == 200 and answer.body.get("state") == "received":
                        received += 1
        with app.state.session_factory() as session:
            request = session.scalar(
                select(PatientPortalMyCarlosUploadRequest).where(
                    PatientPortalMyCarlosUploadRequest.request_ref == ref_value
                )
            )
            rows = session.execute(
                select(PatientPortalMyCarlosSend.id, PatientPortalMyCarlosSend.state).where(
                    PatientPortalMyCarlosSend.device_id == sender.device_id
                )
            ).all()
        states = [state for _, state in rows]
        received_ids = {send_id for send_id, state in rows if state == "received"}
        assert request is not None
        # A submitted request names the send that was received, never a cancelled one.
        assert request.state != "submitted" or request.reserved_send_id in received_ids, sequence
        assert states.count("received") <= 1, sequence
        assert (request.state == "submitted") == ("received" in states), sequence
        checked += 1
    assert checked == sum(len(steps) ** n for n in range(1, 5))


def test_the_claim_store_function_answers_nothing_for_another_clinic(store_app) -> None:  # noqa: ANN001
    with store_app.state.session_factory() as session, session.begin():
        assert (
            claim_sends(
                session,
                clinic_id="clinic-none",
                limit=5,
                lease_seconds=300,
                actor="FAKE job",
                actor_id="job:upload-sync",
                now=int(wall_time()),
            )
            == []
        )
        answer = record_result(
            session,
            clinic_id="clinic-none",
            send_id=1,
            lease_token="A" * 43,
            outcome="filed",
            ack="a.b",
            actor="FAKE job",
            actor_id="job:upload-sync",
            now=int(wall_time()),
        )
    assert answer.status == 404


# --- the pinned job route fixture: CARLOS's client is written against these bytes -----------------

JOB_ROUTES_PATH = Path(__file__).parent / "fixtures/send-job-routes-v2.json"
# The value CARLOS pins for its copy. A change here is a contract change: copy the file to CARLOS
# and move both pins together.
JOB_ROUTES_SHA256 = "e21720c46ab5dcb22369a4ac578a329fe4cac906e4532342330e750260a5fcc7"
JOB_ROUTES = json.loads(JOB_ROUTES_PATH.read_bytes())


# v1 stays, unchanged: a CARLOS client pinned to it (one that never calls the closed route) keeps
# working against this portal only while every v1 route is still answered exactly as v1 says.
JOB_ROUTES_V1_PATH = Path(__file__).parent / "fixtures/send-job-routes-v1.json"
JOB_ROUTES_V1_SHA256 = "2cda3b4a8384aa3c71383f4d767fa2ee321f115b90c57cf8f88ecfb6aade65c7"


def test_the_job_route_fixture_is_the_pinned_one() -> None:
    assert hashlib.sha256(JOB_ROUTES_PATH.read_bytes()).hexdigest() == JOB_ROUTES_SHA256


def test_every_v1_job_route_is_in_v2_unchanged() -> None:
    raw = JOB_ROUTES_V1_PATH.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == JOB_ROUTES_V1_SHA256
    v1 = json.loads(raw)
    assert (v1["caller"], v1["lease_token"]) == (JOB_ROUTES["caller"], JOB_ROUTES["lease_token"])
    v2_routes = {route["name"]: route for route in JOB_ROUTES["routes"]}
    for route in v1["routes"]:
        assert v2_routes.get(route["name"]) == route, route["name"]


def test_every_pinned_job_route_answer_is_what_the_live_routes_answer(portal) -> None:  # noqa: ANN001
    """Walks each answer the fixture pins through the real routes, so the bytes CARLOS codes
    against cannot drift from what the portal does."""
    app, client, account = portal
    routes = {route["name"]: route for route in JOB_ROUTES["routes"]}
    answers = {
        name: {answer["case"]: answer for answer in route["answers"]}
        for name, route in routes.items()
    }
    checked: set[tuple[str, str]] = set()

    def answers_as(response, route: str, case: str) -> None:  # noqa: ANN001
        pinned = answers[route][case]
        assert response.status_code == pinned["status"], (route, case, response.text)
        if "body" in pinned and isinstance(pinned["body"], dict):
            assert response.json() == pinned["body"], (route, case)
        if "content_type" in pinned:
            assert response.headers["content-type"] == pinned["content_type"], (route, case)
            assert response.headers["cache-control"] == pinned["cache_control"], (route, case)
        checked.add((route, case))

    # The caller: a staff assertion, and another job.
    body = json.dumps({"limit": 1}).encode()
    # A valid staff login, as test_internal_api's staff-on-a-job-route test sends it.
    staff_headers = carlos_staff_headers("portal.upload_request.manage", clinic_id=CLINIC)
    by_staff = client.post(
        CLAIM_PATH, content=body, headers={**staff_headers, "Content-Type": "application/json"}
    )
    other_job = client.post(
        CLAIM_PATH,
        content=body,
        headers={
            **carlos_job_headers(method="POST", path=CLAIM_PATH, body=body, clinic_id=CLINIC),
            "Content-Type": "application/json",
        },
    )
    caller = {refusal["status"]: refusal["body"] for refusal in JOB_ROUTES["caller"]["refusals"]}
    assert (by_staff.status_code, by_staff.json()) == (403, caller[403])
    assert (other_job.status_code, other_job.json()) == (404, caller[404])

    # claim
    answers_as(claim(client), "claim", "nothing to claim")
    add_request(app, account)
    message = completed_send(client)
    first = claim(client)
    answers_as(first, "claim", "sends claimed")
    (item,) = first.json()["sends"]
    assert set(item) == set(routes["claim"]["claimed_send"])
    assert set(item) == set(answers["claim"]["sends claimed"]["body_fields"]["sends"])
    assert re.fullmatch(JOB_ROUTES["lease_token"]["pattern"], item["lease_token"])
    send_id, token = item["id"], item["lease_token"]

    # envelope and chunk
    not_held = (
        "an unknown id, another clinic's send, a wrong or missing token, a lapsed lease, or a part "
        "not held (one answer for all)"
    )
    envelope = read_part(client, send_id, token, "envelope")
    answers_as(envelope, "envelope", "under a live lease")
    assert envelope.content == message.envelope
    chunk = read_part(client, send_id, token, "attachments/0/chunks/0")
    answers_as(chunk, "chunk", "under a live lease")
    assert chunk.content == message.chunks[0]
    for refused in (
        read_part(client, send_id, "A" * 43, "envelope"),
        read_part(client, send_id + 999, token, "envelope"),
        client.get(
            f"/internal/carlos/mycarlos/sends/{send_id}/envelope",
            headers=job("GET", f"/internal/carlos/mycarlos/sends/{send_id}/envelope"),
        ),
    ):
        answers_as(refused, "envelope", not_held)
    answers_as(read_part(client, send_id, token, "attachments/0/chunks/5"), "chunk", not_held)

    # result
    filed = ack_for(message, A, "filed")
    answers_as(
        result(client, send_id + 999, token, "filed", filed),
        "result",
        "an unknown id, another clinic's send, or a wrong token",
    )
    answers_as(
        result(client, send_id, token, "filed", ack_for(message, A, "collected")),
        "result",
        "an ack the portal cannot match to this send and outcome",
    )
    answers_as(result(client, send_id, token, "filed", filed), "result", "a result recorded")
    answers_as(
        result(client, send_id, token, "filed", filed),
        "result",
        "the same outcome and the same ack bytes again (a repeat after a lost answer)",
    )
    answers_as(
        result(client, send_id, token, "refused", ack_for(message, A, "refused")),
        "result",
        "an outcome the send's state does not allow, or any other result after filed or refused",
    )

    # A second send, whose lease runs out before its result.
    second_ref = "Rq9876543210ZyXwVuTsRq"
    add_request(app, account, request_ref=second_ref)
    late_message = Message(A, request_ref=second_ref, seed_byte=0xC0)
    assert create(client, A, late_message).status_code == 201
    upload_all(client, A, late_message)
    assert complete(client, A, late_message).status_code == 200
    (late,) = claim(client, lease_seconds=30).json()["sends"]
    with app.state.session_factory() as session, session.begin():
        stored = session.get(PatientPortalMyCarlosSend, late["id"])
        assert stored is not None
        stored.lease_expires_at = int(wall_time()) - 1
    answers_as(
        result(client, late["id"], late["lease_token"], "filed", ack_for(late_message, A, "filed")),
        "result",
        "the lease ran out first (the lease is freed, so the send can be claimed again)",
    )
    (again,) = claim(client).json()["sends"]
    assert again["id"] == late["id"]

    # closed (slice 2): nothing yet, then a request that ran out, numbered by the same call.
    closed_path = routes["closed"]["path"]

    def read_closed(payload: dict[str, int]):  # noqa: ANN202
        raw = json.dumps(payload).encode()
        return client.post(closed_path, content=raw, headers=job("POST", closed_path, raw))

    answers_as(read_closed({}), "closed", "nothing closed after the cursor")
    # An empty page hands back the caller's own cursor, never 0 (the pinned rule, `next_after`).
    beyond = answers["closed"]["nothing closed after a cursor already read"]
    answers_as(read_closed(beyond["request"]), "closed", beyond["case"])
    now = int(wall_time())
    add_request(
        app,
        account,
        request_ref="RqClosed0000000000000a",
        created_at=now - 7200,
        expires_at=now - 60,
    )
    listed = read_closed({"after": 0, "limit": 50})
    answers_as(listed, "closed", "requests closed after the cursor")
    (entry,) = listed.json()["requests"]
    assert set(entry) == set(routes["closed"]["closed_request"])
    assert set(entry) == set(
        answers["closed"]["requests closed after the cursor"]["body_fields"]["requests"]
    )
    assert (entry["state"], entry["closed_at"]) == ("expired", now - 60)
    assert listed.json()["after"] == entry["seq"]
    # Read again from there: nothing new, and the cursor stays where the caller left it.
    assert read_closed({"after": entry["seq"]}).json() == {"requests": [], "after": entry["seq"]}

    # Every answer the fixture pins was driven.
    assert checked == {(name, case) for name, cases in answers.items() for case in cases}
