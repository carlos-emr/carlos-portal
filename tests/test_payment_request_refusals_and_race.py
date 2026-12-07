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
"""create_payment_request's own refusals and its insert race, which the HTTP tests never reach.

The route's schema refuses most bad values before the function runs, so the function's own checks
are called directly here: they are what any other caller relies on. The race is the case where a
retry's lookups ran before the first request committed: the insert then meets the unique index,
and the function must answer from the row that won, never store a second one. FAKE values only.
"""

from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from carlos_patient_portal import payment_requests
from carlos_patient_portal.models import (
    MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH,
    MAX_PAYMENT_AMOUNT_CENTS,
    MAX_PAYMENT_INVOICE_REF_LENGTH,
    PatientPortalAuditEvent,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.payment_requests import (
    PaymentRequestOperationConflictError,
    create_payment_request,
)
from tests.support import activate_seeded_patient_account
from tests.test_mycarlos_availability_store import migrated  # noqa: F401
from tests.test_payment_requests import payment_app

NOW = datetime(2026, 12, 4, 15, 0, tzinfo=UTC)


def arguments(**overrides: object) -> dict[str, object]:
    return {
        "clinic_id": "clinic-a",
        "demographic_no": 1234,
        "operation_id": "pay-op-1",
        "invoice_ref": "inv-fake-1",
        "category": "other",
        "payment_method": "clinic_instructions",
        "currency": "CAD",
        "amount_cents": 4500,
        "tax_cents": 0,
        "due_on": date(2026, 12, 18),
        "created_by": "Front Desk",
        "created_by_id": None,
        "ttl": timedelta(days=90),
        "now": NOW,
        **overrides,
    }


def counts(app) -> tuple[int, int]:
    """Stored requests and audit rows: a refusal must leave both as they were."""
    with app.state.session_factory() as session:
        return (
            session.scalar(select(func.count()).select_from(PatientPortalPaymentRequest)),
            session.scalar(select(func.count()).select_from(PatientPortalAuditEvent)),
        )


@pytest.fixture
def app():
    portal = payment_app()
    activate_seeded_patient_account(portal, TestClient(portal))
    return portal


REFUSED = [
    ({"category": "groceries"}, "category"),
    ({"payment_method": "cash_in_envelope"}, "payment_method"),
    ({"currency": "USD"}, "currency"),
    ({"amount_cents": True}, "amount_cents must be an integer"),
    ({"amount_cents": 45.0}, "amount_cents must be an integer"),
    ({"tax_cents": False}, "tax_cents must be an integer"),
    ({"tax_cents": "0"}, "tax_cents must be an integer"),
    ({"amount_cents": 0}, "amount_cents is out of range"),
    ({"amount_cents": MAX_PAYMENT_AMOUNT_CENTS + 1}, "amount_cents is out of range"),
    ({"ttl": timedelta(0)}, "ttl must be positive"),
    ({"ttl": timedelta(seconds=-1)}, "ttl must be positive"),
    ({"operation_id": "   "}, "operation_id"),
    ({"operation_id": "x" * (MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH + 1)}, "operation_id"),
    ({"invoice_ref": " "}, "invoice_ref"),
    ({"invoice_ref": "inv 7"}, "invoice_ref"),
    ({"invoice_ref": "inv/7"}, "invoice_ref"),
    ({"invoice_ref": "inv-é"}, "invoice_ref"),
    ({"invoice_ref": "x" * (MAX_PAYMENT_INVOICE_REF_LENGTH + 1)}, "invoice_ref"),
]


def test_the_function_refuses_each_bad_value_itself_and_stores_nothing(app) -> None:
    before = counts(app)
    for overrides, message in REFUSED:
        with app.state.session_factory() as session:
            with pytest.raises(ValueError, match=message):
                create_payment_request(session, **arguments(**overrides))
            session.commit()
        assert counts(app) == before, overrides
    # The edges just inside the limits are accepted, so each refusal above is its own bound.
    with app.state.session_factory() as session:
        created = create_payment_request(
            session,
            **arguments(
                operation_id="x" * MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH,
                invoice_ref="A_" + "9" * (MAX_PAYMENT_INVOICE_REF_LENGTH - 2),
                amount_cents=MAX_PAYMENT_AMOUNT_CENTS,
                ttl=timedelta(seconds=1),
            ),
        )
        session.commit()
    assert created.created is True
    assert counts(app)[0] == before[0] + 1


def miss_once(monkeypatch, name: str) -> list[int]:
    """Make the named lookup miss its first call, as a retry's lookup does when it runs before
    the first request committed; later calls read the table as it is."""
    real = getattr(payment_requests, name)
    calls = []

    def lookup(session, **kwargs):
        calls.append(1)
        return None if len(calls) == 1 else real(session, **kwargs)

    monkeypatch.setattr(payment_requests, name, lookup)
    return calls


def first_request(app) -> int:
    with app.state.session_factory() as session:
        created = create_payment_request(session, **arguments())
        session.commit()
        return created.request.id


def test_a_retry_that_loses_the_insert_returns_the_request_that_won(app, monkeypatch) -> None:
    winner = first_request(app)
    before = counts(app)
    calls = miss_once(monkeypatch, "_request_for_operation")
    monkeypatch.setattr(payment_requests, "_request_for_invoice", lambda session, **kwargs: None)
    with app.state.session_factory() as session:
        retried = create_payment_request(session, **arguments())
        # The savepoint took the failed insert back: the caller's transaction still commits.
        session.commit()
    assert len(calls) == 2  # the missed lookup, then the one after the unique index refused
    assert (retried.created, retried.request.id) == (False, winner)
    assert counts(app) == before  # no second row, no second audit event


def test_a_lost_insert_with_other_values_or_only_the_same_invoice_is_a_conflict(
    app, monkeypatch
) -> None:
    first_request(app)
    before = counts(app)
    monkeypatch.setattr(payment_requests, "_request_for_invoice", lambda session, **kwargs: None)
    # The same operation with another amount: the row that won does not match, so it is refused.
    miss_once(monkeypatch, "_request_for_operation")
    with app.state.session_factory() as session:
        with pytest.raises(PaymentRequestOperationConflictError):
            create_payment_request(session, **arguments(amount_cents=4600))
    # Another operation for the same invoice: the clash is on the invoice reference alone, and
    # there is no row for this operation to answer with.
    miss_once(monkeypatch, "_request_for_operation")
    with app.state.session_factory() as session:
        with pytest.raises(PaymentRequestOperationConflictError):
            create_payment_request(session, **arguments(operation_id="pay-op-2"))
    assert counts(app) == before
