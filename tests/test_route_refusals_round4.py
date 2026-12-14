# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""Three route refusals no other test reaches (coverage round 4).

A browser activation whose passwords differ is still charged to the rate limit; once the invite
has used its failures, that form is answered as throttled (429 with a wait), not as a mismatch.
CARLOS marking a payment request paid that the portal never stored gets the uniform 404 and
changes nothing. A device download whose stored blob is gone or not the recorded size fails
loudly and leaves the copy waiting, rather than sending the device wrong bytes. FAKE patient,
passwords and sealed bytes only (the test seed's).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from carlos_patient_portal.mailbox_models import MailboxBlob, MailboxCopy
from carlos_patient_portal.models import AUDIT_EVENT_PAYMENT_REQUEST_PAID
from tests.support import NON_DEVELOPMENT_SESSION_SECRET, STRONG_PASSWORD, migrated_development_app
from tests.test_activation import (
    assert_entries_kept_but_not_passwords,
    browser_activation_entries,
    create_browser_invite,
    post_browser_activation,
)
from tests.test_device_account_access import gateways, request  # noqa: F401
from tests.test_payment_requests import (
    PATH,
    activate_seeded_patient_account,
    audit_events,
    headers,
    payment_app,
    request_body,
    stored_requests,
)


def test_a_mismatched_browser_form_from_a_throttled_invite_is_answered_as_throttled() -> None:
    client = TestClient(
        migrated_development_app(
            session_secret=NON_DEVELOPMENT_SESSION_SECRET,
            activation_max_failures_per_invite=1,
            activation_max_failures_per_client=50,
        )
    )
    invite_code = create_browser_invite(client)
    wrong_detail = browser_activation_entries(invite_code, health_card_number="WRONG1234")
    assert post_browser_activation(client, wrong_detail).status_code == 400
    mismatched = browser_activation_entries(
        invite_code, password_confirmation=STRONG_PASSWORD + "x"
    )

    response = post_browser_activation(client, mismatched)

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
    assert "password confirmation does not match" not in response.text.lower()
    assert_entries_kept_but_not_passwords(response, mismatched)


def test_marking_paid_a_request_the_portal_never_stored_is_a_404_and_changes_nothing() -> None:
    app = payment_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    request_id = client.post(PATH, headers=headers(), json=request_body()).json()["id"]

    unknown = client.post(
        f"/internal/carlos/payment-requests/{request_id + 1000}/paid", headers=headers()
    )

    assert unknown.status_code == 404
    assert unknown.json() == {"detail": "payment request not found"}
    assert stored_requests(app)[0].status == "sent"
    assert audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_PAID) == []


@pytest.mark.parametrize("damage", ["gone", "wrong size"])
def test_a_download_whose_blob_is_gone_or_the_wrong_size_fails_and_keeps_the_copy_waiting(
    gateways,  # noqa: F811
    damage: str,
) -> None:
    gateway = gateways[0]
    app, delivery_id = gateway[0], gateway[4]
    with app.state.session_factory() as session, session.begin():
        copy = session.scalars(select(MailboxCopy)).one()
        if damage == "gone":
            session.execute(delete(MailboxBlob).where(MailboxBlob.copy_id == copy.id))
        else:
            # One byte too long: the seeded copy is already the schema's 49-byte minimum.
            session.get(MailboxBlob, copy.id).sealed = b"x" * (copy.size + 1)

    with pytest.raises(RuntimeError, match="Missing primary mailbox blob"):
        request(gateway, "GET", f"/api/mycarlos/deliveries/{delivery_id}")

    with app.state.session_factory() as session:
        assert session.scalars(select(MailboxCopy.status)).one() == "waiting"
