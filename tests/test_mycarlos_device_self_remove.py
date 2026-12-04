# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""The app's Unlink: a device removes itself, and the clinic is told (stop-sending design, A).

Test-only. Real signed HTTP against the shared lifecycle portal (FAKE account, device and keys; an
in-memory database; no network). `POST /api/mycarlos/device/remove`, signed by the device with no
body and no query, removes the device as the patient's own act. The clinic gets one
`device_removed` event in its delivery feed, whether or not the mailbox routes are on (G4). A
device already removed is told `device_removed`, and anything not exactly signed for this request
is the generic 404 and changes nothing.
"""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from carlos_patient_portal.mailbox_models import MailboxEvent
from carlos_patient_portal.models import PatientPortalAuditEvent, PatientPortalMyCarlosDevice
from carlos_patient_portal.mycarlos_devices import remove_device
from tests.test_link_lifecycle_routes import FIXTURE, NOW, PREFIX, native_portal, signed_assertion

REMOVE = PREFIX + "/api/mycarlos/device/remove"
KID = FIXTURE["device"]["device_key_id"]


def signed(path=REMOVE, *, method="POST"):
    """The device's assertion for a request it signed as `method path` with no body."""
    return {
        "X-MyCarlos-Device-Assertion": signed_assertion(
            path, recovery=False, signed_method=method, signed_path=path
        )
    }


def device(app):
    with app.state.session_factory() as session:
        return session.scalar(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == KID
            )
        )


def feed(app):
    with app.state.session_factory() as session:
        return [
            (event.kind, event.device_key_id, event.delivery_id)
            for event in session.scalars(select(MailboxEvent).order_by(MailboxEvent.sequence))
        ]


def removals(app):
    with app.state.session_factory() as session:
        return [
            (row.outcome, row.actor_type, row.actor_id, row.reason)
            for row in session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.event_type == "mycarlos.device_remove"
                )
            )
        ]


@pytest.mark.parametrize("mailbox", [True, False], ids=["mailbox-on", "mailbox-off"])
def test_a_device_removes_itself_and_the_clinic_feed_says_so_with_the_mailbox_on_or_off(mailbox):
    app, client, _proxy, _account = native_portal(mycarlos_mailbox_enabled=mailbox)

    result = client.post(REMOVE, headers=signed())

    assert result.status_code == 200, result.text
    assert result.json() == {"status": "removed"}
    assert result.headers["cache-control"] == "no-store"
    removed = device(app)
    assert (removed.status, removed.removed_by) == ("removed", "patient")
    assert removed.removed_at is not None
    assert feed(app) == [("device_removed", KID, None)]
    assert removals(app) == [("success", "patient", KID, "removed_from_app")]


def test_a_second_unlink_is_told_the_device_is_removed_and_tells_the_clinic_nothing_more():
    app, client, _proxy, _account = native_portal()
    assert client.post(REMOVE, headers=signed()).status_code == 200

    again = client.post(REMOVE, headers=signed())

    assert again.status_code == 403
    assert again.json() == {"code": "device_removed"}
    assert feed(app) == [("device_removed", KID, None)]
    assert len(removals(app)) == 1


def test_a_device_removed_on_the_portal_page_is_told_so_and_nothing_changes():
    app, client, _proxy, _account = native_portal(removed=True)
    before = device(app).removed_at

    result = client.post(REMOVE, headers=signed())

    assert result.status_code == 403
    assert result.json() == {"code": "device_removed"}
    assert device(app).removed_at == before
    assert feed(app) == []
    assert removals(app) == []


@pytest.mark.parametrize(
    ("name", "request_kwargs", "headers"),
    [
        ("no assertion", {}, lambda: {}),
        ("signed as a GET", {}, lambda: signed(method="GET")),
        ("signed for the key refresh", {}, lambda: signed(PREFIX + "/api/mycarlos/clinic-keys")),
        ("a body", {"content": b"{}"}, lambda: signed()),
        ("a query", {"params": {"now": "1"}}, lambda: signed()),
    ],
)
def test_a_request_not_signed_exactly_for_this_removal_is_not_found_and_removes_nothing(
    name, request_kwargs, headers
):
    app, client, _proxy, _account = native_portal(mycarlos_mailbox_enabled=True)

    result = client.post(REMOVE, headers=headers(), **request_kwargs)

    assert result.status_code == 404, name
    assert result.json() == {"detail": "not found"}, name
    assert device(app).status == "active", name
    assert feed(app) == [], name
    assert removals(app) == [], name


def test_the_signed_assertion_is_used_once():
    app, client, _proxy, _account = native_portal(mycarlos_mailbox_enabled=True)
    headers = signed()
    # Another clinic's portal, or a dropped reply, cannot make this assertion count twice.
    assert client.post(REMOVE, headers=headers).status_code == 200

    replayed = client.post(REMOVE, headers=headers)

    assert replayed.status_code in {403, 404}
    assert feed(app) == [("device_removed", KID, None)]
    assert len(removals(app)) == 1


def test_a_device_whose_account_has_no_recipient_id_is_removed_without_a_feed_event():
    # Nothing was ever sent to CARLOS for such an account, so there is no feed to tell.
    app, _client, _proxy, account_id = native_portal(recipient=False, mycarlos_mailbox_enabled=True)

    with app.state.session_factory() as session, session.begin():
        result = remove_device(
            session,
            account_id=account_id,
            device_key_id=KID,
            removed_by="staff",
            now=datetime.fromtimestamp(NOW, tz=UTC),
        )

    assert result is not None and result[1] is True
    assert device(app).status == "removed"
    assert feed(app) == []


def test_the_portal_page_removal_tells_the_clinic_with_the_mailbox_off_too():
    # G4: the event was written only while the mailbox routes were on.
    app, _client, _proxy, account_id = native_portal(mycarlos_mailbox_enabled=False)

    with app.state.session_factory() as session, session.begin():
        remove_device(
            session,
            account_id=account_id,
            device_key_id=KID,
            removed_by="patient",
            now=datetime.fromtimestamp(NOW, tz=UTC),
        )

    assert feed(app) == [("device_removed", KID, None)]
