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
"""A refused sign-up step leaves nothing behind but its audit row, even if it wrote first.

The sign-up routes answer a refusal by returning it, so that its audit row commits; whatever the
step had flushed would commit with it. Each step raises its refusals before writing today, and
`signup_step` makes that structural: the step runs in a savepoint that its refusal rolls back.
These tests make every step write before it refuses (the request's lease is cut short, which the
lease check then refuses) and compare every table before and after: only the audit log and the
call's own assertion nonce may change. FAKE details only.
"""

import hashlib
from datetime import timedelta

import pytest
from sqlalchemy import select

from carlos_patient_portal import signup_claims
from carlos_patient_portal.models import (
    AUDIT_EVENT_SIGNUP_RESULT,
    Base,
    PatientPortalAuditEvent,
    utc_now,
)
from tests.test_idle_signout import as_utc
from tests.test_signup_claims import (
    audit_rows,
    claim,
    claimed,
    client_at,
    make_invite,
    report,
    signup_app,
    store_requests,
    stored_rows,
    update_row,
)
from tests.test_signup_invite import commit, leased, prepare
from tests.test_signup_invite_resend import resend, resend_commit

# What a refused call may change: its audit row, and the nonce of the job assertion it was sent
# with (replay protection, spent before the step runs).
MAY_CHANGE = {PatientPortalAuditEvent.__tablename__, "patient_portal_staff_assertion_uses"}

STEPS = {
    "result": lambda client, request_id, token: report(client, request_id, token, "no_match"),
    "invite prepare": prepare,
    "invite commit": commit,
    "resend": resend,
    "resend commit": resend_commit,
}


def table_hashes(app) -> dict[str, str]:
    with app.state.session_factory() as session:
        return {
            table.name: hashlib.sha256(
                repr(sorted(map(repr, session.execute(select(table)).all()))).encode()
            ).hexdigest()
            for table in Base.metadata.sorted_tables
        }


def changed_tables(before: dict[str, str], after: dict[str, str]) -> set[str]:
    return {name for name in after if after[name] != before.get(name)}


def write_before_the_lease_check(monkeypatch) -> None:
    """Make every step write after locking the request and before its checks: a later edit that
    stamps or resets something first. The write here cuts the lease short, so the lease check
    right after refuses; whether the write survives that refusal is what is measured."""
    real_lock = signup_claims._lock_request

    def lock_then_write(session, *args, **kwargs):
        signup_request = real_lock(session, *args, **kwargs)
        signup_request.lease_expires_at = utc_now() - timedelta(seconds=1)
        session.flush()
        return signup_request

    monkeypatch.setattr(signup_claims, "_lock_request", lock_then_write)


@pytest.mark.parametrize("step", STEPS.values(), ids=STEPS.keys())
def test_a_step_that_wrote_before_refusing_leaves_only_its_audit_row(monkeypatch, step) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    before = table_hashes(app)
    refusals_before = len(audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT))
    write_before_the_lease_check(monkeypatch)

    response = step(client, request_id, token)

    assert response.status_code == 409
    assert response.json() == {"detail": "sign-up request lease expired"}
    # The cut-short lease was rolled back with the step: only the audit row and the nonce remain.
    assert changed_tables(before, table_hashes(app)) <= MAY_CHANGE
    [refusal] = audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT)[refusals_before:]
    assert (refusal.outcome, refusal.reason) == ("failure", "lease_expired")
    [row] = stored_rows(app)
    assert as_utc(row.lease_expires_at) > utc_now()


def test_an_unreadable_match_is_audited_as_unreadable_details_not_as_a_wrong_invite() -> None:
    app = signup_app()
    store_requests(app, 1)
    client = client_at(app, "198.51.100.1")
    token = claimed(claim(client))[0]["lease_token"]
    invite_id = make_invite(app)
    update_row(app, 1, encryption_key_id="retired")

    response = report(client, 1, token, "matched", invite_id)

    # The job is told what it is told for any invalid result; only the audit row says why.
    assert (response.status_code, response.json()) == (422, {"detail": "sign-up result is invalid"})
    [refusal] = [
        row for row in audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT) if row.outcome == "failure"
    ]
    assert refusal.reason == "details_unreadable"
