# ruff: noqa: F811  (the signed-HTTP fixture is imported from test_mycarlos_mailbox_http)
"""Edges of the mailbox's admission and receipt checks that the contract vectors reach only on
the happy path: an upload the portal's clock says is expired or from the future, an upload over the
device's quota, a receipt that does not match the stored copy, and a receipt for a copy that has
expired.

Synthetic keys and bytes only; it reuses the signed-HTTP harness of test_mycarlos_mailbox_http.
"""

import json

import pytest
from sqlalchemy import delete, select, update

from carlos_patient_portal import mailbox
from carlos_patient_portal.mailbox import MailboxLimits
from carlos_patient_portal.mailbox_models import MailboxBlob, MailboxCopy, MailboxDevice
from carlos_patient_portal.routes import mycarlos_mailbox
from tests.test_mycarlos_mailbox_http import (  # noqa: F401  (http_mailbox is a fixture)
    BODY,
    COPY_PATH,
    M0,
    NOW,
    OUTER,
    UPLOAD_PATH,
    device_headers,
    http_mailbox,
    job_headers,
)


def copies(app):
    with app.state.session_factory() as session:
        return [(row.delivery_id, row.status) for row in session.scalars(select(MailboxCopy))]


def post_upload(client):
    return client.post(UPLOAD_PATH, content=BODY, headers=job_headers())


def post_receipt(client, monkeypatch, receipt):
    """Send `receipt` for the fixture delivery, with the receipt check reading the fixed clock."""
    original = mailbox.accept_receipt
    monkeypatch.setattr(
        mycarlos_mailbox,
        "accept_receipt",
        lambda *args, **kwargs: original(*args, **kwargs, clock=lambda: NOW),
    )
    body = json.dumps({"receipt": receipt}, separators=(",", ":")).encode()
    path = COPY_PATH + "/receipt"
    return client.post(path, content=body, headers=device_headers(path, method="POST", body=body))


def vector_receipts(expect):
    return [value["receipt"] for value in M0["portal"]["receipts"] if value["expect"] == expect]


@pytest.mark.parametrize(
    ("now", "why"),
    [
        (OUTER["expires_at"], "the copy expired at this very second"),
        (OUTER["expires_at"] + 3600, "the copy expired an hour ago"),
        (OUTER["created_at"] - 31, "the copy claims to be made more than 30 s in the future"),
    ],
)
def test_an_upload_the_portal_clock_calls_expired_or_from_the_future_is_refused(
    http_mailbox, monkeypatch, now, why
):
    app, client, _ = http_mailbox
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: now)

    refused = post_upload(client)

    assert refused.status_code == 400, why
    assert refused.json() == {"code": "invalid_delivery"}
    assert copies(app) == []


@pytest.fixture
def one_copy_mailbox(monkeypatch, request):
    """The harness app, built after the device's copy quota is set to one copy."""
    original = mycarlos_mailbox.limits_from_settings
    monkeypatch.setattr(
        mycarlos_mailbox,
        "limits_from_settings",
        lambda settings: MailboxLimits(**{**original(settings).__dict__, "device_copies": 1}),
    )
    return request.getfixturevalue("http_mailbox")


def test_an_upload_over_the_devices_copy_quota_is_refused_and_nothing_is_stored(one_copy_mailbox):
    app, client, _ = one_copy_mailbox
    assert post_upload(client).status_code == 201
    # The device's counter now says one copy waits. Forget the copy itself (as an expiry sweep that
    # has not yet reached the counter would), so the same upload is not a replay but a new one.
    with app.state.session_factory() as session, session.begin():
        session.execute(delete(MailboxBlob))
        session.execute(delete(MailboxCopy))
        assert session.scalar(select(MailboxDevice.waiting_count)) == 1

    refused = post_upload(client)

    assert refused.status_code == 429
    assert refused.json() == {"code": "mailbox_quota_exceeded"}
    assert copies(app) == []


@pytest.mark.parametrize("receipt", vector_receipts("receipt_mismatch"))
def test_a_receipt_that_does_not_match_the_stored_copy_is_refused_and_it_stays_waiting(
    http_mailbox, monkeypatch, receipt
):
    app, client, _ = http_mailbox
    assert post_upload(client).status_code == 201

    refused = post_receipt(client, monkeypatch, receipt)

    assert refused.status_code == 409
    assert refused.json() == {"code": "receipt_mismatch"}
    assert [status for _, status in copies(app)] == ["waiting"]


def test_a_receipt_for_a_copy_that_has_expired_is_not_found_and_changes_nothing(
    http_mailbox, monkeypatch
):
    app, client, _ = http_mailbox
    assert post_upload(client).status_code == 201
    with app.state.session_factory() as session, session.begin():
        session.execute(update(MailboxCopy).values(expires_at=NOW))

    refused = post_receipt(client, monkeypatch, vector_receipts("accept")[0])

    assert refused.status_code == 404
    assert refused.json() == {"code": "delivery_not_found"}
    # Refusing does not move the copy: the bounded expiry worker owns that change.
    assert [status for _, status in copies(app)] == ["waiting"]
