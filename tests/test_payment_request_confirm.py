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

"""The portal waits to notify: a payment request CARLOS asked to confirm stays unseen until it does.

Ben's decision (4 Dec 2026, Michael's question b on CARLOS #6430). CARLOS creates with
`confirm_required`, commits its own row, then confirms; the hourly job re-sends a missed confirm;
a request never confirmed expires without the patient ever seeing it. A CARLOS that does not ask to
confirm keeps today's behaviour. All data here is FAKE.
"""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, text

from carlos_patient_portal.models import (
    AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM,
    PatientPortalPaymentRequest,
    utc_now,
)
from carlos_patient_portal.payment_requests import confirm_payment_request, create_payment_request
from tests.support import (
    TEST_JOB_ASSERTION_PUBLIC_KEYRING,
    activate_seeded_patient_account,
    alembic_config_for_tests,
    browser_sign_in_seeded_patient,
    carlos_job_headers,
    development_settings,
)
from tests.test_payment_request_refusals_and_race import arguments
from tests.test_payment_requests import (
    PATH,
    audit_events,
    headers,
    payment_app,
    request_body,
    stored_requests,
)

CONTRACT = json.loads(
    (Path(__file__).parent / "fixtures/payment-confirm-contract.json").read_text()
)


def confirm_path(request_id: int) -> str:
    return f"/internal/carlos/payment-requests/{request_id}/confirm"


def job_confirm(client: TestClient, payload: dict[str, object], *, permission: str | None = None):
    body = json.dumps(payload, separators=(",", ":")).encode()
    signed = carlos_job_headers(
        CONTRACT["job"],
        permission or CONTRACT["permission"],
        method="POST",
        path=CONTRACT["path"],
        body=body,
        clinic_id="clinic-a",
    )
    return client.post(
        CONTRACT["path"], content=body, headers={**signed, "Content-Type": "application/json"}
    )


def test_a_request_from_a_carlos_that_does_not_confirm_is_shown_at_once() -> None:
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    created = staff.post(PATH, headers=headers(), json=request_body())

    assert created.status_code == 201
    (row,) = stored_requests(app)
    assert row.confirmed_at is not None
    assert "A payment is requested" in client.get("/portal/messages").text
    assert audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM) == []


def test_an_unconfirmed_request_is_never_shown_and_lives_only_for_the_confirm_window() -> None:
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    before = utc_now()
    created = staff.post(PATH, headers=headers(), json=request_body(confirm_required=True))

    assert created.status_code == 201
    assert created.json()["state"] == "sent"
    (row,) = stored_requests(app)
    assert row.confirmed_at is None
    window = row.expires_at.replace(tzinfo=before.tzinfo) - before
    assert timedelta(minutes=179) < window <= timedelta(minutes=181)
    assert "A payment is requested" not in client.get("/portal/messages").text
    assert "1 new" not in client.get("/portal").text
    assert client.get(f"/portal/messages/payment/{row.id}").status_code == 404
    # A replay of the same operation (Withdraw after a lost answer) returns it, still unseen.
    replay = staff.post(PATH, headers=headers(), json=request_body(confirm_required=True))
    assert replay.json()["id"] == row.id
    assert replay.json()["created"] is False
    assert "A payment is requested" not in client.get("/portal/messages").text


def test_the_confirm_shows_the_request_extends_it_and_is_audited_once() -> None:
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    request_id = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]

    confirmed = staff.post(confirm_path(request_id), headers=headers())
    again = staff.post(confirm_path(request_id), headers=headers())

    assert confirmed.status_code == 200
    assert confirmed.json()["state"] == "sent"
    assert again.status_code == 200
    # The repeat does not extend it again. (SQLite reads the stored time back without its zone,
    # so compare the instant, not the "Z".)
    assert again.json()["expires_at"].rstrip("Z") == confirmed.json()["expires_at"].rstrip("Z")
    (row,) = stored_requests(app)
    assert row.confirmed_at is not None
    assert row.expires_at.replace(tzinfo=None) - utc_now().replace(tzinfo=None) > timedelta(days=89)
    assert "A payment is requested" in client.get("/portal/messages").text
    (audit,) = audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM)
    assert audit.actor_type == "staff"
    assert audit.resource_id == str(request_id)


def test_a_withdrawn_or_expired_unconfirmed_request_stays_unseen_when_confirmed() -> None:
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    withdrawn = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]
    staff.post(f"/internal/carlos/payment-requests/{withdrawn}/withdraw", headers=headers())
    expired = staff.post(
        PATH,
        headers=headers(),
        json=request_body(confirm_required=True, operation_id="FAKE-op-2", invoice_ref="FAKE-2"),
    ).json()["id"]
    with app.state.session_factory() as session:
        row = session.get(PatientPortalPaymentRequest, expired)
        row.created_at = utc_now() - timedelta(hours=4)
        row.expires_at = utc_now() - timedelta(minutes=1)
        session.commit()

    assert staff.post(confirm_path(withdrawn), headers=headers()).json()["state"] == "withdrawn"
    assert staff.post(confirm_path(expired), headers=headers()).json()["state"] == "expired"
    assert all(row.confirmed_at is None for row in stored_requests(app))
    assert "A payment is requested" not in client.get("/portal/messages").text
    assert audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM) == []


def test_an_invoice_whose_request_expired_unseen_can_be_requested_again() -> None:
    # Agent 3's probe on #188: CARLOS missed the confirm window (down, or its own save failed),
    # so the request expired unseen; "send a new request" must then work, not 409 for good.
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    first = staff.post(PATH, headers=headers(), json=request_body(confirm_required=True)).json()
    # While it can still be confirmed, it stands: a second operation for the invoice is refused.
    live = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True, operation_id="FAKE-op-2")
    )
    assert live.status_code == 409
    with app.state.session_factory() as session:
        row = session.get(PatientPortalPaymentRequest, first["id"])
        row.created_at = utc_now() - timedelta(hours=4)
        row.expires_at = utc_now() - timedelta(minutes=1)
        session.commit()

    again = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True, operation_id="FAKE-op-2")
    )

    assert again.status_code == 201
    assert again.json()["created"] is True
    assert again.json()["id"] != first["id"]
    assert staff.post(confirm_path(again.json()["id"]), headers=headers()).status_code == 200
    assert "A payment is requested" in client.get("/portal/messages").text
    # The first stays as it was, expired and unseen; its own retry still answers with it.
    replay = staff.post(PATH, headers=headers(), json=request_body(confirm_required=True))
    assert (replay.json()["id"], replay.json()["state"]) == (first["id"], "expired")
    rows = sorted(stored_requests(app), key=lambda row: row.id)
    assert [row.confirmed_at is None for row in rows] == [True, False]
    # The confirmed request stands now: a third operation for the invoice is refused.
    third = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True, operation_id="FAKE-op-3")
    )
    assert third.status_code == 409
    assert len(stored_requests(app)) == 2


def test_a_paid_unconfirmed_request_stays_unseen() -> None:
    app = payment_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    staff = TestClient(app)
    request_id = staff.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]
    staff.post(f"/internal/carlos/payment-requests/{request_id}/paid", headers=headers())

    assert staff.post(confirm_path(request_id), headers=headers()).json()["state"] == "paid"
    assert "Thank you" not in client.get("/portal/messages").text
    assert stored_requests(app)[0].confirmed_at is None


def test_confirm_needs_the_manage_permission_and_the_clinic() -> None:
    app = payment_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    request_id = client.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]

    assert (
        client.post(confirm_path(request_id), headers=headers(permission="portal.invite.manage"))
    ).status_code == 403
    assert client.post(
        confirm_path(request_id), headers=headers(clinic_id="clinic-b")
    ).status_code in (
        403,
        404,
    )
    assert client.post(confirm_path(999), headers=headers()).status_code == 404
    assert stored_requests(app)[0].confirmed_at is None


def test_the_hourly_job_confirms_a_saved_request_and_a_retry_is_the_same_receipt() -> None:
    app = payment_app(internal_job_assertion_public_keyring=TEST_JOB_ASSERTION_PUBLIC_KEYRING)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    references = CONTRACT["request"]

    assert job_confirm(client, references).status_code == 404
    created = client.post(
        PATH, headers=headers(), json=request_body(confirm_required=True, **references)
    )
    assert created.json()["id"] == CONTRACT["receipt"]["request_id"]

    first = job_confirm(client, references)
    retry = job_confirm(TestClient(app), {**references, "request_id": created.json()["id"]})

    assert first.status_code == 200
    assert first.json() == CONTRACT["receipt"]
    assert retry.json() == first.json()
    (success,) = [
        event
        for event in audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM)
        if event.outcome == "success"
    ]
    assert success.actor_type == "system"
    assert success.actor_id == "job:payment-settlement"
    # The miss before the create left its trace, without the invoice reference.
    (failure,) = [
        event
        for event in audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM)
        if event.outcome == "failure"
    ]
    assert failure.reason == "no_matching_request"
    assert references["invoice_ref"] not in repr(vars(failure))


def test_the_job_confirm_needs_its_own_permission_and_matching_references() -> None:
    app = payment_app(internal_job_assertion_public_keyring=TEST_JOB_ASSERTION_PUBLIC_KEYRING)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    references = CONTRACT["request"]
    client.post(PATH, headers=headers(), json=request_body(confirm_required=True, **references))

    assert (
        job_confirm(client, references, permission="portal.payment.report_paid").status_code == 403
    )
    assert job_confirm(client, {**references, "invoice_ref": "FAKE-other"}).status_code == 404
    assert job_confirm(client, {**references, "request_id": 2}).status_code == 404
    # A person's login can never carry the job's right.
    assert (
        client.post(
            CONTRACT["path"], headers=headers(permission="portal.payment.confirm"), json=references
        ).status_code
        == 403
    )
    assert stored_requests(app)[0].confirmed_at is None


def test_a_confirm_for_an_invoice_another_confirmed_request_holds_is_a_conflict() -> None:
    # Only two creates racing for one invoice reference can leave two unconfirmed requests for it;
    # the second is planted here. Once one is confirmed, confirming the other would show the patient
    # a second request for the invoice, which the partial unique index refuses: both routes answer
    # 409, not 500, and the second request stays unseen, unconfirmed and unaudited.
    app = payment_app(internal_job_assertion_public_keyring=TEST_JOB_ASSERTION_PUBLIC_KEYRING)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    references = CONTRACT["request"]
    first_id = client.post(
        PATH, headers=headers(), json=request_body(confirm_required=True, **references)
    ).json()["id"]
    with app.state.session_factory() as session:
        first = session.get(PatientPortalPaymentRequest, first_id)
        second = PatientPortalPaymentRequest(
            clinic_id=first.clinic_id,
            demographic_no=first.demographic_no,
            account_id=first.account_id,
            operation_id="FAKE-confirm-operation-2",
            invoice_ref=first.invoice_ref,
            category=first.category,
            payment_method=first.payment_method,
            currency=first.currency,
            amount_cents=first.amount_cents,
            tax_cents=first.tax_cents,
            status=first.status,
            created_by=first.created_by,
            created_by_id=first.created_by_id,
            created_at=first.created_at,
            due_on=first.due_on,
            expires_at=first.expires_at,
            confirmed_at=None,
        )
        session.add(second)
        session.commit()
        second_id = second.id
    assert client.post(confirm_path(first_id), headers=headers()).status_code == 200

    staff = client.post(confirm_path(second_id), headers=headers())
    job = job_confirm(client, {**references, "operation_id": "FAKE-confirm-operation-2"})

    for answer in (staff, job):
        assert answer.status_code == 409
        assert answer.json()["detail"] == "payment request is in a state this cannot apply to"
    with app.state.session_factory() as session:
        assert session.get(PatientPortalPaymentRequest, second_id).confirmed_at is None
    confirms = audit_events(app, AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM)
    assert [event.resource_id for event in confirms] == [str(first_id)]
    assert len(stored_requests(app)) == 2


def test_the_service_refuses_a_confirm_window_not_shorter_than_the_ttl() -> None:
    app = payment_app()
    activate_seeded_patient_account(app, TestClient(app))
    day = timedelta(days=1)
    for window in (day, timedelta(0)):
        with app.state.session_factory() as session:
            with pytest.raises(
                ValueError, match="confirm_window must be positive and shorter than ttl"
            ):
                create_payment_request(session, **arguments(ttl=day, confirm_window=window))
    # Just inside the bound is accepted, and stored waiting for the confirm.
    with app.state.session_factory() as session:
        created = create_payment_request(
            session, **arguments(ttl=day, confirm_window=day - timedelta(minutes=1))
        )
        session.commit()
        assert created.created is True
        assert created.request.confirmed_at is None


def test_the_confirm_refuses_a_life_that_is_not_positive() -> None:
    app = payment_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    request_id = client.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]
    with (
        app.state.session_factory() as session,
        pytest.raises(ValueError, match="ttl must be positive"),
    ):
        confirm_payment_request(
            session,
            request_id,
            clinic_id="clinic-a",
            confirmed_by="Front Desk",
            confirmed_by_id=None,
            ttl=timedelta(0),
        )


def test_settings_refuse_a_confirm_window_not_shorter_than_the_ttl() -> None:
    # A one-day life with a one-day window would refuse every confirm-required create with 422.
    with pytest.raises(ValidationError, match="CONFIRM_WINDOW_MINUTES must be shorter"):
        development_settings(
            payment_request_ttl_days=1, payment_request_confirm_window_minutes=1440
        )
    settings = development_settings(
        payment_request_ttl_days=1, payment_request_confirm_window_minutes=1439
    )
    assert settings.payment_request_confirm_window_minutes == 1439


def test_the_database_refuses_a_read_request_that_was_never_confirmed() -> None:
    app = payment_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    request_id = client.post(
        PATH, headers=headers(), json=request_body(confirm_required=True)
    ).json()["id"]
    from sqlalchemy.exc import IntegrityError

    with app.state.session_factory() as session:
        row = session.get(PatientPortalPaymentRequest, request_id)
        row.status = "read"
        row.read_at = utc_now()
        with pytest.raises(IntegrityError):
            session.commit()


def invoice_index_sql(engine) -> str:
    with engine.connect() as connection:
        return connection.scalar(
            text(
                "select lower(sql) from sqlite_master "
                "where name = 'ux_pp_payment_requests_clinic_invoice_ref'"
            )
        )


def test_the_migration_backfills_existing_requests_and_refuses_a_downgrade_over_an_unconfirmed_one(
    tmp_path,
) -> None:
    url = f"sqlite+pysqlite:///{tmp_path / 'confirm.db'}"
    config = alembic_config_for_tests()
    config.set_main_option("sqlalchemy.url", url)
    # 0036 (spent invite proofs) is the revision before this one.
    command.upgrade(config, "0036_wipe_spent_invite_proofs")
    engine = create_engine(url)
    created = utc_now() - timedelta(days=1)
    try:
        with engine.begin() as connection:
            # The migration checks every reference before it commits, so the request's account
            # must exist even though this plain SQLite engine has foreign keys off.
            connection.execute(
                text(
                    "insert into patient_portal_accounts (id, clinic_id, demographic_no, "
                    "username, email, preferred_mfa_method, password_hash, status, "
                    "failed_login_count, force_password_reset, created_at, updated_at, "
                    "password_updated_at) values (1, 'clinic-a', 1234, 'patient.user', "
                    "'patient@example.test', 'email', 'stored-hash', 'active', 0, false, "
                    ":created, :created, :created)"
                ),
                {"created": created},
            )
            connection.execute(
                text(
                    "insert into patient_portal_payment_requests (clinic_id, demographic_no, "
                    "account_id, operation_id, invoice_ref, category, payment_method, currency, "
                    "amount_cents, tax_cents, status, created_by, created_at, due_on, expires_at) "
                    "values ('clinic-a', 1234, 1, 'FAKE-op', 'FAKE-inv', 'other', "
                    "'clinic_instructions', 'CAD', 100, 0, 'sent', 'Front Desk', :created, "
                    ":due, :expires)"
                ),
                {
                    "created": created,
                    "due": (created + timedelta(days=14)).date(),
                    "expires": created + timedelta(days=90),
                },
            )
        command.upgrade(config, "head")
        with engine.connect() as connection:
            stored = connection.execute(
                text("select created_at, confirmed_at from patient_portal_payment_requests")
            ).one()
        assert stored.confirmed_at == stored.created_at
        assert "where confirmed_at is not null" in invoice_index_sql(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into patient_portal_audit_events (event_type, outcome, actor_type, "
                    "created_at) values ('payment_request.confirm', 'success', 'staff', :at)"
                ),
                {"at": created},
            )
        with pytest.raises(RuntimeError, match="confirm audit events"):
            command.downgrade(config, "0036_wipe_spent_invite_proofs")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "delete from patient_portal_audit_events "
                    "where event_type = 'payment_request.confirm'"
                )
            )
        with engine.begin() as connection:
            connection.execute(
                text("update patient_portal_payment_requests set confirmed_at = null")
            )
        with pytest.raises(RuntimeError, match="unconfirmed payment request"):
            command.downgrade(config, "0036_wipe_spent_invite_proofs")
        with engine.begin() as connection:
            connection.execute(
                text("update patient_portal_payment_requests set confirmed_at = created_at")
            )
        command.downgrade(config, "0036_wipe_spent_invite_proofs")
        columns = {
            c["name"] for c in inspect(engine).get_columns("patient_portal_payment_requests")
        }
        assert "confirmed_at" not in columns
        assert "where" not in invoice_index_sql(engine)
        command.upgrade(config, "head")
    finally:
        engine.dispose()


def test_an_insert_that_leaves_out_the_confirm_is_shown_as_the_old_code_meant(tmp_path) -> None:
    # During a deploy the old web container, which has no confirmed_at, may still take a create
    # after this migration ran. Its row must be shown, not hidden for its whole life. (That new code
    # still stores NULL for a confirm-required create is asserted, on the migrated test database,
    # by test_an_unconfirmed_request_is_never_shown_and_lives_only_for_the_confirm_window.)
    url = f"sqlite+pysqlite:///{tmp_path / 'old-insert.db'}"
    config = alembic_config_for_tests()
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    engine = create_engine(url)
    created = utc_now()
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into patient_portal_payment_requests (clinic_id, demographic_no, "
                    "account_id, operation_id, invoice_ref, category, payment_method, currency, "
                    "amount_cents, tax_cents, status, created_by, created_at, due_on, expires_at) "
                    "values ('clinic-a', 1234, 1, 'FAKE-old-op', 'FAKE-old-inv', 'other', "
                    "'clinic_instructions', 'CAD', 100, 0, 'sent', 'Front Desk', :created, "
                    ":due, :expires)"
                ),
                {
                    "created": created,
                    "due": (created + timedelta(days=14)).date(),
                    "expires": created + timedelta(days=90),
                },
            )
            confirmed = connection.scalar(
                text("select confirmed_at from patient_portal_payment_requests")
            )
            # The row can also be marked read, which the read-was-confirmed CHECK allows only
            # for a confirmed request.
            connection.execute(
                text("update patient_portal_payment_requests set status = 'read', read_at = :at"),
                {"at": created},
            )
    finally:
        engine.dispose()
    assert confirmed is not None
