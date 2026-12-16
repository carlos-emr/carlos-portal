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
The job's create is only ever that replacement (Ben, 15 Dec 2026): each refusal below (no request
the job withdrew, another patient, another invoice, a higher amount) has a mutation control.
FAKE references and amounts only.
"""

import json
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.message_list import KIND_PAYMENT, list_message_page
from carlos_patient_portal.models import (
    AUDIT_EVENT_PAYMENT_REQUEST_CREATE,
    AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW,
    PatientPortalAccount,
    utc_now,
)
from tests.support import (
    TEST_JOB_ASSERTION_PUBLIC_KEYRING,
    activate_seeded_patient_account,
    carlos_job_headers,
)
from tests.test_mailbox_hold_length import migrate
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
# The 409 detail of a replacement that does not match the request it replaces (written out, not
# imported, so a changed text fails here: CARLOS keeps the same text in its list of details).
MISMATCH_DETAIL = "the replacement does not match the request it replaces"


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


def withdrawn_old(client: TestClient, amount_cents: int = 11000) -> int:
    """A staff request for OLD, withdrawn by the job: the request a replacement names."""
    old = client.post(
        PATH, headers=headers(), json=request_body(amount_cents=amount_cents, tax_cents=0, **OLD)
    )
    assert old.status_code == 201
    old_id = old.json()["id"]
    assert withdraw(client, {**OLD, "request_id": old_id}).json()["state"] == "withdrawn"
    return old_id


def replacement(old_id: int, **overrides: object) -> dict[str, object]:
    """The job's create of the new balance, naming the withdrawn request it replaces."""
    return request_body(
        **{
            **NEW,
            "amount_cents": 1000,
            "tax_cents": 0,
            "replaces": {**OLD, "request_id": old_id},
            **overrides,
        }
    )


def visible_ids(app) -> list[int]:
    with app.state.session_factory() as session:
        account = session.scalar(
            select(PatientPortalAccount).where(PatientPortalAccount.demographic_no == 1234)
        )
        # What the patient's Messages list shows of their payment requests, newest first.
        page = list_message_page(session, account.id, now=utc_now(), message_filter="payments")
        return [item_id for kind, item_id in page.order if kind == KIND_PAYMENT]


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

    new = create(client, replacement(old_id))
    assert new.status_code == 201
    assert new.json()["created"] is True
    assert new.json()["amount_cents"] == 1000
    assert new.json()["created_by"] == "Clinic payment settlement"
    # The create is idempotent on its operation, like the staff create.
    again = create(TestClient(app), replacement(old_id))
    assert again.status_code == 201
    assert again.json()["created"] is False
    assert again.json()["id"] == new.json()["id"]

    # The patient now sees only the request for the new balance.
    assert visible_ids(app) == [new.json()["id"]]
    (old_row, new_row) = sorted(stored_requests(app), key=lambda row: row.id)
    assert old_row.status == "withdrawn"
    assert old_row.withdrawn_by == "Clinic payment settlement"
    assert old_row.withdrawn_by_id == "job:payment-settlement"
    assert old_row.replaces_request_id is None
    assert new_row.status == "sent"
    assert new_row.replaces_request_id == old_id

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
    old_id = withdrawn_old(client)
    # The withdrawn request keeps its invoice reference: the replacement needs a new one.
    clash = create(client, replacement(old_id, invoice_ref=OLD["invoice_ref"]))
    assert clash.status_code == 409
    # The withdrawn request's own operation is not replayed as its replacement.
    assert create(client, replacement(old_id, **OLD)).status_code == 409
    # Under the portal's minimum is invalid here as for staff.
    assert create(client, replacement(old_id, amount_cents=0)).status_code == 422
    # The job neither looks an operation up nor asks to confirm.
    assert create(client, replacement(old_id, lookup_only=True)).status_code == 422
    assert create(client, replacement(old_id, confirm_required=True)).status_code == 422
    # Staff cannot name a request to replace.
    assert client.post(PATH, headers=headers(), json=replacement(old_id)).status_code == 422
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
    new = replacement(1)
    # A staff login holding the staff right cannot use the job's routes.
    assert client.post(WITHDRAW, headers=headers(), json=OLD).status_code == 403
    assert client.post(CREATE, headers=headers(), json=new).status_code == 403
    # The settlement job claiming another of its permissions is refused on each route.
    assert job_post(client, WITHDRAW, OLD, "portal.payment.report_paid").status_code == 403
    assert job_post(client, CREATE, new, "portal.payment.withdraw").status_code == 403
    # Another job, even with a valid key, is refused.
    assert job_post(
        client, WITHDRAW, OLD, "portal.booking_prompt.sync", job="booking-sync"
    ).status_code in (403, 404)
    (row,) = stored_requests(app)
    assert row.status == "sent"


# --- the job may create only the replacement of a request it withdrew (Ben, 15 Dec 2026) -------


def refused_creates(app) -> list:
    return [
        event
        for event in audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CREATE)
        if event.outcome == "failure"
    ]


def assert_refused(app, answer, status_code: int, reason: str, *, stored: int) -> None:
    """Refused with the uniform answer, nothing stored, and one failure row naming the job."""
    assert answer.status_code == status_code, answer.text
    if status_code == 404:
        detail = "payment request not found"
    elif reason == "replaces_operation_in_use":
        # A real operation conflict keeps the detail of any other.
        detail = "operation id or invoice reference was used for a different payment request"
    else:
        # Its own plain detail: no amount, id or reference of either request.
        detail = MISMATCH_DETAIL
    assert answer.json()["detail"] == detail
    assert len(stored_requests(app)) == stored
    (event,) = refused_creates(app)
    assert event.reason == reason
    assert event.actor_type == "system"
    assert event.actor_id == "job:payment-settlement"
    assert event.assertion_key_id == "payment-settlement-test-2026"
    assert event.assertion_id
    assert event.resource_id == NEW["operation_id"]
    assert OLD["invoice_ref"] not in (event.resource_id or "")
    assert NEW["invoice_ref"] not in (event.resource_id or "")


def test_a_create_naming_no_request_the_job_withdrew_is_refused() -> None:
    # Nothing named at all is refused by the route's schema; the domain refuses it too.
    app, client = job_app()
    old_id = withdrawn_old(client)
    no_replaces = {key: value for key, value in replacement(old_id).items() if key != "replaces"}
    assert create(client, no_replaces).status_code == 422
    for named in (
        {"operation_id": "FAKE-op-none"},
        {"request_id": old_id + 1},
    ):
        app, client = job_app()
        old_id = withdrawn_old(client)
        answer = create(
            client, replacement(old_id, replaces={**OLD, "request_id": old_id, **named})
        )
        assert_refused(app, answer, 404, "replaces_no_withdrawn_request", stored=1)


def test_a_create_naming_a_request_still_open_or_withdrawn_by_staff_is_refused() -> None:
    # Still open: the job never withdrew it.
    app, client = job_app()
    old_id = client.post(
        PATH, headers=headers(), json=request_body(amount_cents=11000, tax_cents=0, **OLD)
    ).json()["id"]
    answer = create(client, replacement(old_id))
    assert_refused(app, answer, 404, "replaces_no_withdrawn_request", stored=1)
    # Withdrawn, but by staff: not the job's to replace.
    app, client = job_app()
    old_id = client.post(
        PATH, headers=headers(), json=request_body(amount_cents=11000, tax_cents=0, **OLD)
    ).json()["id"]
    staff_withdraw = client.post(
        f"/internal/carlos/payment-requests/{old_id}/withdraw", headers=headers()
    )
    assert staff_withdraw.status_code == 200
    answer = create(client, replacement(old_id))
    assert_refused(app, answer, 404, "replaces_no_withdrawn_request", stored=1)


def test_a_create_for_another_patient_is_refused() -> None:
    app, client = job_app()
    old_id = withdrawn_old(client)
    other = CREATE.replace("1234", "1235")
    answer = job_post(client, other, replacement(old_id), "portal.payment.request")
    assert_refused(app, answer, 404, "replaces_other_patient", stored=1)
    (event,) = refused_creates(app)
    assert event.demographic_no == 1235


def test_a_create_naming_another_invoice_is_refused() -> None:
    app, client = job_app()
    old_id = withdrawn_old(client)
    named = {**OLD, "invoice_ref": "FAKE-ref-other", "request_id": old_id}
    answer = create(client, replacement(old_id, replaces=named))
    assert_refused(app, answer, 404, "replaces_other_invoice", stored=1)


def test_a_create_asking_more_than_the_withdrawn_request_is_refused() -> None:
    app, client = job_app()
    old_id = withdrawn_old(client, amount_cents=11000)
    answer = create(client, replacement(old_id, amount_cents=11001))
    assert_refused(app, answer, 409, "replaces_amount_above", stored=1)
    # The same amount is no higher: a balance that did not fall may be asked for again.
    assert create(client, replacement(old_id, amount_cents=11000)).status_code == 201


def test_a_create_in_another_category_or_due_later_is_refused() -> None:
    old_due = request_body()["due_on"]
    for changed in (
        {"category": "missed_appointment"},
        {"due_on": (date.fromisoformat(old_due) + timedelta(days=1)).isoformat()},
    ):
        app, client = job_app()
        old_id = withdrawn_old(client)
        answer = create(client, replacement(old_id, **changed))
        assert_refused(app, answer, 409, "replaces_other_terms", stored=1)
    # An earlier due date is the clinic's terms no worse for the patient.
    app, client = job_app()
    old_id = withdrawn_old(client)
    earlier = (date.fromisoformat(old_due) - timedelta(days=1)).isoformat()
    assert create(client, replacement(old_id, due_on=earlier)).status_code == 201


def test_a_second_replacement_of_one_withdrawn_request_is_refused() -> None:
    app, client = job_app()
    old_id = withdrawn_old(client)
    assert create(client, replacement(old_id)).status_code == 201
    second = replacement(old_id, operation_id="FAKE-op-second", invoice_ref="FAKE-ref-second")
    answer = create(client, second)
    assert answer.status_code == 409
    assert answer.json()["detail"] == MISMATCH_DETAIL
    assert len(stored_requests(app)) == 2
    (event,) = refused_creates(app)
    assert event.reason == "replaces_already_replaced"
    assert event.resource_id == "FAKE-op-second"


@pytest.mark.parametrize("same_values", [True, False], ids=["same-values", "other-values"])
def test_a_replacement_whose_operation_id_names_another_request_is_refused_and_audited(
    same_values: bool,
) -> None:
    app, client = job_app()
    old_id = withdrawn_old(client)
    # A staff request already holds the operation id the job's create names. With the same values
    # an ordinary retry would answer that request as if it were the replacement; it must not.
    staff = {key: value for key, value in replacement(old_id).items() if key != "replaces"}
    if not same_values:
        staff["invoice_ref"] = "FAKE-ref-staff"
    assert client.post(PATH, headers=headers(), json=staff).status_code == 201
    answer = create(client, replacement(old_id))
    assert_refused(app, answer, 409, "replaces_operation_in_use", stored=2)
    assert answer.json()["detail"] == (
        "operation id or invoice reference was used for a different payment request"
    )


def test_the_migration_downgrade_refuses_while_a_replacement_is_stored() -> None:
    app, client = job_app()
    old_id = withdrawn_old(client)
    assert create(client, replacement(old_id)).status_code == 201
    with pytest.raises(RuntimeError, match="names the one it replaces"):
        migrate(app, "downgrade", "0033_blank_signup_card_hashes")
    assert len(stored_requests(app)) == 2


def test_the_migration_downgrades_and_upgrades_with_only_staff_requests() -> None:
    app, client = job_app()
    assert client.post(PATH, headers=headers(), json=request_body(**OLD)).status_code == 201
    migrate(app, "downgrade", "0033_blank_signup_card_hashes")
    migrate(app, "upgrade", "head")
    (row,) = stored_requests(app)
    assert row.replaces_request_id is None
