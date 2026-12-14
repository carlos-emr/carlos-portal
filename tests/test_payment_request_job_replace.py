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

"""The settlement job replaces a request whose invoice balance changed in CARLOS.

A payment saved in CARLOS that changes the balance while a request still asks for the old amount:
CARLOS's payment-settlement job withdraws that request by its operation and asks for the new
balance with a new operation. These are the job's own routes; the staff routes are unchanged.
FAKE references and amounts only.
"""

import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.models import (
    AUDIT_EVENT_PAYMENT_REQUEST_CREATE,
    AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW,
    PatientPortalAccount,
)
from carlos_patient_portal.payment_requests import list_visible_requests_for_account
from tests.support import (
    TEST_JOB_ASSERTION_PUBLIC_KEYRING,
    activate_seeded_patient_account,
    carlos_job_headers,
)
from tests.test_mycarlos_availability_store import migrated  # noqa: F401
from tests.test_payment_requests import (
    PATH,
    audit_events,
    headers,
    payment_app,
    request_body,
    stored_requests,
)

WITHDRAW = "/internal/carlos/patients/1234/payment-withdrawals"
CREATE = "/internal/carlos/patients/1234/system-payment-requests"
SETTLE = "/internal/carlos/patients/1234/payment-settlements"
JOB = "payment-settlement"
OLD = {"operation_id": "FAKE-op-old", "invoice_ref": "FAKE-ref-old"}
NEW = {"operation_id": "FAKE-op-new", "invoice_ref": "FAKE-ref-new"}


def job_post(
    client: TestClient,
    target: str,
    payload: dict[str, object],
    permission: str,
    *,
    job: str = JOB,
    clinic_id: str = "clinic-a",
):
    body = json.dumps(payload, separators=(",", ":")).encode()
    signed = carlos_job_headers(
        job, permission, method="POST", path=target, body=body, clinic_id=clinic_id
    )
    return client.post(target, content=body, headers={**signed, "Content-Type": "application/json"})


def withdraw(client: TestClient, references: dict[str, object], **options: object):
    return job_post(client, WITHDRAW, references, "portal.payment.withdraw", **options)


def create(client: TestClient, payload: dict[str, object], **options: object):
    return job_post(client, CREATE, payload, "portal.payment.request", **options)


def job_app():
    app = payment_app(internal_job_assertion_public_keyring=TEST_JOB_ASSERTION_PUBLIC_KEYRING)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    return app, client


def visible_ids(app) -> list[int]:
    with app.state.session_factory() as session:
        account = session.scalar(
            select(PatientPortalAccount).where(PatientPortalAccount.demographic_no == 1234)
        )
        return [request.id for request in list_visible_requests_for_account(session, account.id)]


def test_the_job_withdraws_the_old_request_and_asks_for_the_new_balance() -> None:
    app, client = job_app()
    old = client.post(
        PATH, headers=headers(), json=request_body(amount_cents=11000, tax_cents=0, **OLD)
    )
    assert old.status_code == 201
    old_id = old.json()["id"]
    assert visible_ids(app) == [old_id]

    withdrawn = withdraw(client, {**OLD, "request_id": old_id})
    assert withdrawn.status_code == 200
    assert withdrawn.json() == {
        "request_id": old_id,
        "demographic_no": 1234,
        **OLD,
        "state": "withdrawn",
    }
    # A repeat whose answer CARLOS lost is a no-op with the same answer.
    assert withdraw(TestClient(app), OLD).json() == withdrawn.json()

    new = create(client, request_body(amount_cents=1000, tax_cents=0, **NEW))
    assert new.status_code == 201
    assert new.json()["created"] is True
    assert new.json()["amount_cents"] == 1000
    assert new.json()["created_by"] == "Clinic payment settlement"
    # The create is idempotent on its operation, like the staff create.
    again = create(TestClient(app), request_body(amount_cents=1000, tax_cents=0, **NEW))
    assert again.status_code == 201
    assert again.json()["created"] is False
    assert again.json()["id"] == new.json()["id"]

    # The patient now sees only the request for the new balance.
    assert visible_ids(app) == [new.json()["id"]]
    (old_row, new_row) = sorted(stored_requests(app), key=lambda row: row.id)
    assert old_row.status == "withdrawn"
    assert old_row.withdrawn_by == "Clinic payment settlement"
    assert old_row.withdrawn_by_id == "job:payment-settlement"
    assert new_row.status == "sent"

    (withdraw_audit,) = audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW)
    assert withdraw_audit.actor_type == "system"
    assert withdraw_audit.actor_id == "job:payment-settlement"
    assert withdraw_audit.assertion_key_id == "payment-settlement-test-2026"
    assert withdraw_audit.assertion_id
    staff_create, job_create = audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CREATE)
    assert staff_create.actor_type == "staff"
    assert staff_create.assertion_key_id is None
    assert job_create.actor_type == "system"
    assert job_create.actor_id == "job:payment-settlement"
    assert job_create.assertion_key_id == "payment-settlement-test-2026"


def test_the_shared_withdrawal_contract_carlos_also_pins() -> None:
    contract = json.loads(
        (Path(__file__).parent / "fixtures/payment-withdrawal-contract.json").read_text()
    )
    app, client = job_app()
    created = client.post(PATH, headers=headers(), json=request_body(**contract["request"]))
    assert created.status_code == 201
    assert created.json()["id"] == contract["receipt"]["request_id"]

    answer = job_post(client, contract["path"], contract["request"], contract["permission"])
    assert contract["method"] == "POST"
    assert answer.status_code == 200
    assert answer.json() == contract["receipt"]


def test_a_request_paid_before_the_withdraw_stays_paid_and_the_answer_says_so() -> None:
    app, client = job_app()
    old_id = client.post(PATH, headers=headers(), json=request_body(**OLD)).json()["id"]
    assert job_post(client, SETTLE, OLD, "portal.payment.report_paid").json()["state"] == "paid"

    answer = withdraw(client, {**OLD, "request_id": old_id})
    assert answer.status_code == 200
    assert answer.json()["state"] == "paid"
    (row,) = stored_requests(app)
    assert row.status == "paid"
    assert row.withdrawn_at is None
    assert audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW) == []


def test_the_job_create_keeps_the_staff_create_rules() -> None:
    app, client = job_app()
    client.post(PATH, headers=headers(), json=request_body(**OLD))
    # The old request still stands for this invoice reference: a second request is refused.
    clash = create(
        client, request_body(operation_id="FAKE-op-other", invoice_ref=OLD["invoice_ref"])
    )
    assert clash.status_code == 409
    # The same operation with other values is refused, not replayed.
    assert create(client, request_body(**OLD, amount_cents=999)).status_code == 409
    # Under the portal's minimum is invalid here as for staff.
    assert create(client, request_body(amount_cents=0, tax_cents=0, **NEW)).status_code == 422
    assert len(stored_requests(app)) == 1


def test_a_withdraw_that_matches_nothing_is_a_uniform_404_with_an_audit_row() -> None:
    app, client = job_app()
    old_id = client.post(PATH, headers=headers(), json=request_body(**OLD)).json()["id"]
    for altered in (
        {"invoice_ref": "FAKE-other"},
        {"operation_id": "FAKE-other"},
        {"request_id": old_id + 1},
    ):
        refused = withdraw(client, {**OLD, **altered})
        assert refused.status_code == 404
        assert refused.json()["detail"] == "payment request not found"
    other_patient = job_post(
        client, WITHDRAW.replace("1234", "1235"), OLD, "portal.payment.withdraw"
    )
    assert other_patient.status_code == 404
    other_clinic = withdraw(client, OLD, clinic_id="clinic-b")
    assert other_clinic.status_code in (401, 403, 404)
    (row,) = stored_requests(app)
    assert row.status == "sent"
    failures = [
        event
        for event in audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW)
        if event.outcome == "failure"
    ]
    assert len(failures) == 4
    assert all(event.resource_id != OLD["invoice_ref"] for event in failures)


def test_only_the_settlement_job_with_the_right_permission_reaches_these_routes() -> None:
    app, client = job_app()
    client.post(PATH, headers=headers(), json=request_body(**OLD))
    # A staff login holding the staff right cannot use the job's routes.
    assert client.post(WITHDRAW, headers=headers(), json=OLD).status_code == 403
    assert client.post(CREATE, headers=headers(), json=request_body(**NEW)).status_code == 403
    # The settlement job claiming another of its permissions is refused on each route.
    assert job_post(client, WITHDRAW, OLD, "portal.payment.report_paid").status_code == 403
    assert (
        job_post(client, CREATE, request_body(**NEW), "portal.payment.withdraw").status_code == 403
    )
    # Another job, even with a valid key, is refused.
    assert job_post(
        client, WITHDRAW, OLD, "portal.booking_prompt.sync", job="booking-sync"
    ).status_code in (403, 404)
    (row,) = stored_requests(app)
    assert row.status == "sent"
