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

"""Who may replace a payment request, enforced by create_payment_request itself.

The settlement job may create nothing but the replacement of a request it withdrew, and only the
job replaces. The routes' schemas refuse both mistakes before the function runs (a job create
with no `replaces` is a 422; a staff create has no `replaces` field), so the HTTP tests never
reach the function's own refusals. They are what any other caller relies on, so they are called
directly here, each beside the create it allows. FAKE values only.
"""

import pytest
from fastapi.testclient import TestClient

from carlos_patient_portal.job_identity import JobPrincipal
from carlos_patient_portal.payment_requests import (
    REPLACEMENT_REASON_NO_WITHDRAWN,
    PaymentReplacementRefusedError,
    ReplacedRequest,
    create_payment_request,
)
from tests.support import activate_seeded_patient_account
from tests.test_payment_request_refusals_and_race import arguments, counts
from tests.test_payment_requests import payment_app

SETTLEMENT_JOB = JobPrincipal(
    job="payment-settlement",
    display_name="FAKE settlement job",
    clinic_id="clinic-a",
    permission="portal.payment.request",
    key_id="payment-settlement-test-2026",
    assertion_id="FAKE-assertion",
    assertion_expires_at=0,
)
NAMED = ReplacedRequest(operation_id="FAKE-op-old", invoice_ref="FAKE-ref-old", request_id=1)


@pytest.fixture
def app():
    portal = payment_app()
    activate_seeded_patient_account(portal, TestClient(portal))
    return portal


def test_a_settlement_job_create_that_replaces_nothing_is_refused_and_stores_nothing(app):
    before = counts(app)
    with app.state.session_factory() as session:
        with pytest.raises(PaymentReplacementRefusedError) as refused:
            create_payment_request(session, **arguments(job=SETTLEMENT_JOB))
        session.commit()
    assert refused.value.reason == REPLACEMENT_REASON_NO_WITHDRAWN
    assert counts(app) == before


def test_only_the_settlement_job_replaces_a_request(app):
    before = counts(app)
    with app.state.session_factory() as session:
        with pytest.raises(ValueError, match="only the settlement job's create replaces"):
            create_payment_request(session, **arguments(replaces=NAMED))
        session.commit()
    assert counts(app) == before
    # The same staff create without `replaces` is stored: the refusal is the replacement's alone.
    with app.state.session_factory() as session:
        assert create_payment_request(session, **arguments()).created is True
        session.commit()
    assert counts(app)[0] == before[0] + 1
