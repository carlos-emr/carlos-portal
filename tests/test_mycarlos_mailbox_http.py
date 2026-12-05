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

"""Signed actual HTTP through a stripping proxy; FAKE custody is not native proof."""

import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select
from sqlalchemy.exc import OperationalError

from carlos_patient_portal.mailbox_codec import parse_upload
from carlos_patient_portal.mailbox_models import (
    MailboxAnchor,
    MailboxBase,
    MailboxBlob,
    MailboxCopy,
    MailboxEvent,
    MailboxProof,
    MailboxRate,
)
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosRecipient,
    PatientPortalStaffAssertionUse,
)
from carlos_patient_portal.routes import mycarlos_mailbox
from tests import delivery_contract_reference as ref
from tests.support import carlos_job_headers
from tests.test_internal_api import internal_app

M4 = json.loads((Path(__file__).parent / "fixtures/mailbox-contract-v1.json").read_bytes())
M0 = json.loads((Path(__file__).parent / "fixtures/delivery-contract.json").read_bytes())
BODY = bytes.fromhex(M4["uploads"][0]["body"]["hex"])
OUTER = parse_upload(BODY).outer
NOW = M0["portal"]["state"]["now"]
DEVICE = ref.DeviceKeys("device 1")
JOB = ref.DeviceKeys("FAKE independent M4 delivery job")
JOB_KID = "FAKE-delivery-sync-key"
PREFIX = "/patients"
UPLOAD_PATH = "/internal/carlos/patients/6001/mycarlos/deliveries"
LIST_PATH = PREFIX + "/api/mycarlos/deliveries"
COPY_PATH = LIST_PATH + "/" + OUTER["delivery_id"]


class SplitIngressProxy:
    """Current CARLOS internal origin is root; patient device ingress strips public prefix."""

    def __init__(self, app, configured_prefix=PREFIX, wire_prefix=PREFIX):
        self.app = app
        self.configured_prefix = configured_prefix
        self.decoded_prefix = unquote(configured_prefix)
        self.wire_prefix = wire_prefix
        self.observed_paths = []
        self.forwarded_scopes = []

    async def __call__(self, scope, receive, send):
        forwarded = dict(scope)
        if scope["type"] == "http":
            self.observed_paths.append(scope["raw_path"])
            if scope["raw_path"].startswith(b"/internal/carlos/"):
                assert scope["path"].startswith("/internal/carlos/")
            else:
                assert scope["raw_path"].startswith(self.wire_prefix.encode("ascii") + b"/api/")
                assert scope["path"].startswith(self.decoded_prefix + "/api/")
                forwarded["path"] = scope["path"][len(self.decoded_prefix) :]
                forwarded["raw_path"] = scope["raw_path"][len(self.wire_prefix) :]
        await self.app(forwarded, receive, send)
        if scope["type"] == "http":
            self.forwarded_scopes.append((scope["raw_path"], dict(forwarded)))


@pytest.fixture
def http_mailbox(monkeypatch, request):
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: NOW)
    configured_prefix, wire_prefix = getattr(request, "param", (PREFIX, PREFIX))
    return build_http_mailbox(configured_prefix, wire_prefix)


def build_http_mailbox(configured_prefix=PREFIX, wire_prefix=PREFIX, **settings):
    """One patient with one active device, behind the split ingress (the caller patches `time`)."""
    app = internal_app(
        mycarlos_delivery_enabled=True,
        mycarlos_mailbox_enabled=True,
        public_base_url="https://portal.example.test" + configured_prefix,
        internal_job_assertion_public_keyring=json.dumps(
            {"delivery-sync": {JOB_KID: ref.b64url(JOB.ed25519_public)}}
        ),
        **settings,
    )
    MailboxBase.metadata.create_all(app.state.database_engine)
    with app.state.session_factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id="clinic-a",
            demographic_no=6001,
            username="fake.mailbox",
            email="fake.mailbox@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        session.add(
            PatientPortalMyCarlosRecipient(
                account_id=account.id, recipient_id=OUTER["recipient_id"]
            )
        )
        session.add(
            PatientPortalMyCarlosDevice(
                account_id=account.id,
                device_key_id=DEVICE.device_key_id,
                ed25519_public_key=DEVICE.ed25519_public,
                x25519_public_key=DEVICE.x25519_public,
                device_name="FAKE M4 actual HTTP device",
                status="active",
                linked_at=datetime.fromtimestamp(NOW, tz=UTC),
            )
        )
    proxy = SplitIngressProxy(app, configured_prefix, wire_prefix)
    return app, TestClient(proxy, base_url="https://portal.example.test"), proxy


def job_headers(
    path=UPLOAD_PATH, *, body=BODY, permission="portal.mycarlos.delivery.upload", method="POST"
):
    return carlos_job_headers(
        "delivery-sync",
        permission,
        method=method,
        path=path,
        body=body,
        clinic_id="clinic-a",
        key_id=JOB_KID,
        signing_key=JOB.ed25519,
    ) | {"Content-Type": "application/octet-stream"}


def device_headers(path, *, method="GET", body=b"", anchor=None):
    raw, _, query = path.partition("?")
    claims = {
        "aud": ref.DEVICE_AUDIENCE,
        "iss": "mycarlos",
        "kid": DEVICE.device_key_id,
        "recipient_id": OUTER["recipient_id"],
        "jti": str(uuid4()),
        "iat": NOW,
        "exp": NOW + 60,
        "request_hash": ref.request_hash(method, raw.encode(), query.encode(), body),
    }
    if anchor is not None:
        claims["vault_head_link"] = anchor
    return {"X-MyCarlos-Device-Assertion": ref.compact_ed25519(DEVICE.ed25519, claims)}


def test_binary_job_upload_binds_internal_origin_root_independently_of_public_prefix(http_mailbox):
    app, client, proxy = http_mailbox
    bad = client.post(UPLOAD_PATH, content=BODY, headers=job_headers(PREFIX + UPLOAD_PATH))
    assert bad.status_code == 404
    changed = BODY[:-1] + bytes([BODY[-1] ^ 1])
    assert client.post(UPLOAD_PATH, content=changed, headers=job_headers()).status_code == 404
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    assert proxy.observed_paths[-1] == UPLOAD_PATH.encode()
    with app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(MailboxCopy)) == 1
        assert session.scalar(select(MailboxBlob.sealed)) == parse_upload(BODY).sealed


def test_signed_list_download_receipt_and_anchor_survive_actual_http(http_mailbox, monkeypatch):
    app, client, _proxy = http_mailbox
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    listed = client.get(LIST_PATH, headers=device_headers(LIST_PATH, anchor="11" * 32))
    assert listed.status_code == 200
    assert listed.json()["deliveries"] == [OUTER]
    assert listed.json()["anchor_recorded"] is True
    downloaded = client.get(COPY_PATH, headers=device_headers(COPY_PATH))
    assert downloaded.status_code == 200 and downloaded.content == parse_upload(BODY).sealed
    assert downloaded.headers["cache-control"] == "no-store"
    receipt = next(
        value["receipt"] for value in M0["portal"]["receipts"] if value["expect"] == "accept"
    )
    body = json.dumps({"receipt": receipt}, separators=(",", ":")).encode()
    path = COPY_PATH + "/receipt"
    # This server test has no actual native custody. Its fixture receipt is public FAKE evidence.
    from carlos_patient_portal import mailbox

    original = mailbox.accept_receipt
    monkeypatch.setattr(
        mycarlos_mailbox,
        "accept_receipt",
        lambda *args, **kwargs: original(*args, **kwargs, clock=lambda: NOW),
    )
    accepted = client.post(
        path, content=body, headers=device_headers(path, method="POST", body=body)
    )
    assert accepted.status_code == 200 and accepted.json() == {"status": "picked_up"}
    assert client.get(COPY_PATH, headers=device_headers(COPY_PATH)).status_code == 404
    with app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(MailboxBlob)) == 0
        assert session.scalar(select(MailboxCopy.status)) == "picked_up"
        assert session.scalar(select(func.count()).select_from(MailboxAnchor)) == 2
    anchors_path = PREFIX + "/api/mycarlos/anchors"
    anchors = client.get(anchors_path, headers=device_headers(anchors_path))
    assert anchors.status_code == 200
    assert [value["proof_kind"] for value in anchors.json()["anchors"]] == ["request", "receipt"]


def test_the_listing_takes_the_apps_accept_and_refuses_any_other_query(http_mailbox):
    _app, client, _proxy = http_mailbox
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    # What a myCarlos with reading aids sends (myCarlos#277), and what a newer one may: kinds
    # this portal does not have are ignored. The listing is the same.
    for value in ("reading-aid/1", "reading-aid/1,new/1", "new/1", "reading-aid/2"):
        accepted = LIST_PATH + "?limit=50&accept=" + value
        listed = client.get(accepted, headers=device_headers(accepted))
        assert listed.status_code == 200, value
        assert listed.json()["deliveries"] == [OUTER], value
    for query in (
        # Malformed, empty or repeated items.
        "accept=reading-aid%2F1",
        "accept=",
        "accept=reading-aid/1,",
        "accept=,reading-aid/1",
        "accept=reading-aid/1,reading-aid/1",
        "accept=Reading-Aid/1",
        "accept=reading-aid",
        "accept=reading-aid/0",
        "accept=reading-aid/1,new",
        "accept=" + ",".join(f"kind-{index}/1" for index in range(17)),
        # A repeated accept, and any other key, as before.
        "accept=reading-aid/1&accept=reading-aid/1",
        "kinds=reading-aid/1",
        "limit=50&format=reading-aid/1",
    ):
        path = LIST_PATH + "?" + query
        refused = client.get(path, headers=device_headers(path))
        assert refused.status_code == 400, query
        assert refused.json() == {"code": "invalid_cursor"}, query


def test_the_listing_takes_any_well_formed_hold_and_refuses_only_a_malformed_one(http_mailbox):
    _app, client, _proxy = http_mailbox
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    # What a myCarlos that takes a 90-day copy sends (hold-length design, stage 1), alone, after
    # the other options as the app orders them, and with a cursor. The listing is the same.
    # A well-formed hold this portal does not know yet (a later build's 120d, a shorter 30d) is
    # not refused either: a refusal would make the app ask again without `accept`.
    for query in (
        "hold=90d",
        "limit=50&accept=reading-aid/1&hold=90d",
        "after=0&through=1&limit=50&hold=90d",
        "limit=50&accept=reading-aid/1&hold=120d",
        "hold=30d",
        "hold=1d",
        "hold=999d",
    ):
        path = LIST_PATH + "?" + query
        listed = client.get(path, headers=device_headers(path))
        assert listed.status_code == 200, query
        assert listed.json()["deliveries"] == [OUTER], query
    for query in (
        "hold=",
        "hold=0d",
        "hold=090d",
        "hold=1000d",
        "hold=-1d",
        "hold=90D",
        "hold=90",
        "hold=d",
        "hold=90d,90d",
        "hold=90d&hold=90d",
        "hold=%39%30d",  # percent-encoded: the raw query is compared, as for accept
    ):
        path = LIST_PATH + "?" + query
        refused = client.get(path, headers=device_headers(path))
        assert refused.status_code == 400, query
        assert refused.json() == {"code": "invalid_cursor"}, query


@pytest.mark.parametrize(
    "nonce_already_committed", [False, True], ids=["nonce_commit", "operation_commit"]
)
def test_download_commit_failure_preserves_the_durable_nonce_boundary(
    http_mailbox, monkeypatch, caplog, nonce_already_committed
):
    app, client, _proxy = http_mailbox
    markers = (
        "FAKE_MAILBOX_PRIVATE_SQL",
        "FAKE_MAILBOX_PRIVATE_PARAMETER",
        "FAKE_MAILBOX_PRIVATE_DRIVER",
    )
    failure = OperationalError(markers[0], {"value": markers[1]}, RuntimeError(markers[2]))
    assert all(marker in str(failure) for marker in markers)
    faults = []
    prepared = []
    real_anchor = mycarlos_mailbox.record_request_anchor
    real_response = mycarlos_mailbox.Response
    real_consume = mycarlos_mailbox.consume_device_assertion

    def consume_with_marked_session(session_factory, principal, **kwargs):
        def marked_session():
            session = session_factory()
            session.info["fake_nonce_commit"] = True
            return session

        return real_consume(marked_session, principal, **kwargs)

    def record_prepared_response(*args, **kwargs):
        response = real_response(*args, **kwargs)
        prepared.append(response)
        return response

    def anchor_then_mark_operation(session, *args, **kwargs):
        recorded = real_anchor(session, *args, **kwargs)
        session.info["fake_download_commit"] = recorded
        return recorded

    def fail_selected_commit(session):
        marker = "fake_download_commit" if nonce_already_committed else "fake_nonce_commit"
        if session.info.pop(marker, False) and not faults:
            # The real nonce insert was flushed, but only the selected commit fails.
            assert (
                session.scalar(select(func.count()).select_from(PatientPortalStaffAssertionUse))
                == nonce_count + 1
            )
            if nonce_already_committed:
                assert len(prepared) == 1
                assert prepared[0].status_code == 200
                assert prepared[0].body == parse_upload(BODY).sealed
            else:
                assert prepared == []
            faults.append(True)
            raise failure

    monkeypatch.setattr(mycarlos_mailbox, "record_request_anchor", anchor_then_mark_operation)
    monkeypatch.setattr(mycarlos_mailbox, "Response", record_prepared_response)
    monkeypatch.setattr(mycarlos_mailbox, "consume_device_assertion", consume_with_marked_session)
    event.listen(app.state.session_factory.class_, "before_commit", fail_selected_commit)
    try:
        assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
        with app.state.session_factory() as session:
            device_id = session.scalar(select(PatientPortalMyCarlosDevice.id))
        bucket = ("clinic-a", f"download:{device_id}")

        def stored_operation():
            with app.state.session_factory() as session:
                download_rate = session.get(MailboxRate, bucket)
                return {
                    "status": session.scalar(select(MailboxCopy.status)),
                    "sealed": session.scalar(select(MailboxBlob.sealed)),
                    "anchors": tuple(session.scalars(select(MailboxAnchor.sequence))),
                    "proofs": session.scalar(select(func.count()).select_from(MailboxProof)),
                    "events": session.scalar(select(func.count()).select_from(MailboxEvent)),
                    "downloads": None if download_rate is None else download_rate.count,
                }

        def used_assertions():
            with app.state.session_factory() as session:
                return session.scalar(
                    select(func.count()).select_from(PatientPortalStaffAssertionUse)
                )

        before = stored_operation()
        nonce_count = used_assertions()
        headers = device_headers(COPY_PATH, anchor="22" * 32)
        refused = client.get(COPY_PATH, headers=headers)
        assert faults == [True]
        assert refused.status_code == 503
        assert refused.json() == {"detail": "service temporarily unavailable"}
        assert refused.headers["retry-after"] == "1"
        assert parse_upload(BODY).sealed not in refused.content
        assert "Portal database operation unavailable" in caplog.text
        assert all(marker not in refused.text + caplog.text for marker in markers)
        assert stored_operation() == before
        assert used_assertions() == nonce_count + int(nonce_already_committed)

        if nonce_already_committed:
            replayed = client.get(COPY_PATH, headers=headers)
            assert replayed.status_code == 404
            assert replayed.json() == {"detail": "not found"}
            assert stored_operation() == before
            assert used_assertions() == nonce_count + 1
            retry_headers = device_headers(COPY_PATH, anchor="22" * 32)
        else:
            # A failed nonce commit did not consume the otherwise valid assertion.
            retry_headers = headers

        recovered = client.get(COPY_PATH, headers=retry_headers)
        assert recovered.status_code == 200
        assert recovered.content == before["sealed"]
        assert recovered.headers["cache-control"] == "no-store"
        after = stored_operation()
        assert after["status"] == before["status"] == "waiting"
        assert after["sealed"] == before["sealed"]
        assert after["anchors"] == (1,)
        assert after["proofs"] == before["proofs"] + 1
        assert after["events"] == before["events"] + 1
        assert after["downloads"] == 1
        assert len(prepared) == 1 + int(nonce_already_committed)
        assert used_assertions() == nonce_count + 1 + int(nonce_already_committed)
        replay_after_success = client.get(COPY_PATH, headers=retry_headers)
        assert replay_after_success.status_code == 404
        assert replay_after_success.json() == {"detail": "not found"}
        assert stored_operation() == after
        assert used_assertions() == nonce_count + 1 + int(nonce_already_committed)
    finally:
        event.remove(app.state.session_factory.class_, "before_commit", fail_selected_commit)
        client.close()
        app.state.database_engine.dispose()


def test_mailbox_routes_are_absent_with_only_m2_linking_enabled():
    app = internal_app(mycarlos_delivery_enabled=True, mycarlos_mailbox_enabled=False)
    paths = {route.path for route in app.routes}
    assert "/api/mycarlos/deliveries" not in paths
    assert "/internal/carlos/patients/{demographic_no}/mycarlos/deliveries" not in paths


@pytest.mark.parametrize(
    "http_mailbox",
    [
        pytest.param(("/café", "/caf%C3%A9"), id="latin-accent"),
        pytest.param(("/患者", "/%E6%82%A3%E8%80%85"), id="cjk"),
        pytest.param(("/cafe\u0301", "/cafe%CC%81"), id="decomposed-unicode"),
        pytest.param(("/caf%C3%A9", "/caf%C3%A9"), id="already-escaped"),
    ],
    indirect=True,
)
def test_unicode_public_mailbox_auth_stays_separate_from_internal_root(
    http_mailbox, monkeypatch, record_property
):
    app, client, proxy = http_mailbox
    captured = []
    original_path = mycarlos_mailbox.signed_path

    def capture_path(runtime, request):
        signed = original_path(runtime, request)
        captured.append((signed, dict(request.scope)))
        return signed

    monkeypatch.setattr(mycarlos_mailbox, "signed_path", capture_path)
    # A public prefix never belongs to the independently configured internal job target.
    wrong_internal = {
        proxy.configured_prefix + UPLOAD_PATH,
        proxy.wire_prefix + UPLOAD_PATH,
    }
    for signed_target in wrong_internal:
        assert (
            client.post(UPLOAD_PATH, content=BODY, headers=job_headers(signed_target)).status_code
            == 404
        )
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    internal_external, internal_scope = proxy.forwarded_scopes[-1]
    assert internal_external == internal_scope["raw_path"] == UPLOAD_PATH.encode("ascii")
    assert internal_scope["path"] == UPLOAD_PATH
    assert internal_scope["root_path"] == app.root_path == proxy.configured_prefix

    def wire_trace(method, external_target, body=b""):
        signed, scope = captured[-1]
        assert scope["method"] == method
        assert signed == external_target.encode("ascii")
        assert scope["raw_path"] == external_target[len(proxy.wire_prefix) :].encode("ascii")
        assert scope["path"] == scope["raw_path"].decode("ascii")
        assert scope["root_path"] == app.root_path == proxy.configured_prefix
        assert scope["query_string"] == b""
        return {
            "method": method,
            "external_target_ascii": external_target,
            "asgi_path": scope["path"],
            "asgi_raw_path_hex": scope["raw_path"].hex(),
            "root_path_preserved": scope["root_path"],
            "server_signed_path_hex": signed.hex(),
            "expected_request_hash": ref.request_hash(method, signed, b"", body),
            "body_hex": body.hex(),
        }

    route = "/api/mycarlos/deliveries"
    public_list = proxy.wire_prefix + route
    wrong_public = {route}
    if proxy.configured_prefix != proxy.wire_prefix:
        wrong_public.add(proxy.configured_prefix + route)
    for signed_target in wrong_public:
        assert client.get(public_list, headers=device_headers(signed_target)).status_code == 404
    listed = client.get(public_list, headers=device_headers(public_list))
    assert listed.status_code == 200 and listed.json()["deliveries"] == [OUTER]
    list_trace = wire_trace("GET", public_list)
    public_copy = public_list + "/" + OUTER["delivery_id"]
    downloaded = client.get(public_copy, headers=device_headers(public_copy))
    assert downloaded.status_code == 200 and downloaded.content == parse_upload(BODY).sealed

    receipt = next(
        value["receipt"] for value in M0["portal"]["receipts"] if value["expect"] == "accept"
    )
    body = json.dumps({"receipt": receipt}, separators=(",", ":")).encode()
    receipt_path = public_copy + "/receipt"
    # Reuse the real server receipt verifier/state transition with the fixture clock only.
    # This remains public FAKE receipt evidence, not native custody or clinical verification.
    from carlos_patient_portal import mailbox

    original_receipt = mailbox.accept_receipt
    monkeypatch.setattr(
        mycarlos_mailbox,
        "accept_receipt",
        lambda *args, **kwargs: original_receipt(*args, **kwargs, clock=lambda: NOW),
    )
    missing_prefix = receipt_path[len(proxy.wire_prefix) :]
    assert (
        client.post(
            receipt_path,
            content=body,
            headers=device_headers(missing_prefix, method="POST", body=body),
        ).status_code
        == 404
    )
    assert (
        client.post(
            receipt_path,
            content=body + b" ",
            headers=device_headers(receipt_path, method="POST", body=body),
        ).status_code
        == 404
    )
    good = device_headers(receipt_path, method="POST", body=body)
    accepted = client.post(receipt_path, content=body, headers=good)
    assert accepted.status_code == 200 and accepted.json() == {"status": "picked_up"}
    receipt_trace = wire_trace("POST", receipt_path, body)
    assert client.post(receipt_path, content=body, headers=good).status_code == 404
    with app.state.session_factory() as session:
        assert session.scalar(select(MailboxCopy.status)) == "picked_up"
        assert session.scalar(select(func.count()).select_from(MailboxBlob)) == 0
    record_property(
        "m4_boundary_trace",
        json.dumps(
            {
                "configured_public_prefix": proxy.configured_prefix,
                "internal_external_target": internal_external.decode("ascii"),
                "internal_asgi_raw_path_hex": internal_scope["raw_path"].hex(),
                "internal_framework_root_path": internal_scope["root_path"],
                "internal_request_hash": ref.request_hash("POST", internal_external, b"", BODY),
                "public_get": list_trace,
                "public_post": receipt_trace,
            }
        ),
    )
