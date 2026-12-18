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

"""The sign-up job's invite refusals that only a race reaches, each audited under its own reason.

The sign-up route checks the request's invite before calling the invite layer, so the invite
layer's own refusals come only from a change in between: another delivery of the same invite
being prepared, or the invite revoked, accepted, replaced or gone by the time it is locked.
Each must still be answered as a refusal (409, a fixed text), audited under its own reason in
the same transaction, and leave no invite behind. These stand the invite layer in for that race.
FAKE patient data only.
"""

from datetime import timedelta

import pytest

from carlos_patient_portal import signup_claims
from carlos_patient_portal.invites import (
    AcceptedInviteError,
    InviteNotFoundError,
    InvitePreparationInProgressError,
    RevokedInviteError,
    SupersededInviteError,
)
from carlos_patient_portal.models import AUDIT_EVENT_SIGNUP_RESULT
from tests.test_signup_claims import audit_rows, signup_app
from tests.test_signup_invite import invites, leased, prepare
from tests.test_signup_invite_resend import COOLDOWN, backdate, resend, sent_invite

# The first invite was sent long enough ago that a resend is allowed.
PAST_COOLDOWN = COOLDOWN + timedelta(minutes=1)


def raising(error):
    def call(*args, **kwargs):
        raise error

    return call


def refusal_reasons(app) -> list[str | None]:
    return [
        row.reason for row in audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT) if row.outcome == "failure"
    ]


def test_an_invite_already_being_prepared_elsewhere_is_its_own_refusal(monkeypatch):
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    before = refusal_reasons(app)
    monkeypatch.setattr(
        signup_claims, "prepare_create_invite", raising(InvitePreparationInProgressError())
    )

    refused = prepare(client, request_id, token)

    assert (refused.status_code, refused.json()) == (
        409,
        {"detail": "another invite delivery is being prepared"},
    )
    assert refusal_reasons(app) == [*before, "preparation_in_progress"]
    assert invites(app) == []


@pytest.mark.parametrize(
    "error",
    [InviteNotFoundError(), RevokedInviteError(), AcceptedInviteError(), SupersededInviteError()],
    ids=["gone", "revoked", "accepted", "replaced"],
)
def test_an_invite_that_changed_before_its_resend_cannot_be_resent(monkeypatch, error):
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, PAST_COOLDOWN)
    before = refusal_reasons(app)
    monkeypatch.setattr(signup_claims, "prepare_resend_invite", raising(error))

    refused = resend(client, request_id, token)

    assert (refused.status_code, refused.json()) == (409, {"detail": "invite cannot be resent"})
    assert refusal_reasons(app) == [*before, "cannot_resend"]
    assert [invite.id for invite in invites(app)] == [original.id]


def test_the_unchanged_invite_is_resent_as_a_control():
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, PAST_COOLDOWN)
    before = refusal_reasons(app)

    assert resend(client, request_id, token).status_code == 201
    assert refusal_reasons(app) == before
