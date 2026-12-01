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

"""How the sign-up job's four invite routes answer each failure the invite layer can raise.

The routes (`routes/signup_internal.py`) turn what `invites` and `signup_claims` raise into fixed
answers: a key that is gone or details that cannot be read are a 503 with one fixed text; an invite
the request does not own is a 404; a delivery that conflicts is a 409; a refused request is audited
and answered with its class's text. Most of those paths need a state that is hard to reach from the
outside (an encryption key rotated away, a race), so the layer's function is made to raise and the
route's answer is what is checked. FAKE data only; nothing here names a patient.
"""

import pytest

from carlos_patient_portal.invites import (
    InviteNotFoundError,
    InvitePreparationConflictError,
    InvitePreparationKeyUnavailableError,
)
from carlos_patient_portal.models import AUDIT_EVENT_SIGNUP_RESULT, AUDIT_OUTCOME_FAILURE
from carlos_patient_portal.routes import signup_internal
from carlos_patient_portal.signup_claims import (
    SignupInviteTooSoonError,
    SignupInviteUnavailableError,
    SignupRequestNotFoundError,
)
from tests.test_signup_claims import audit_rows, signup_app
from tests.test_signup_invite import commit, leased, prepare
from tests.test_signup_invite_resend import resend, resend_commit

UNAVAILABLE = signup_internal.SIGNUP_INVITE_UNAVAILABLE_DETAIL

# (route, the function the route calls, what that function raises, status, answer's detail)
CASES = [
    ("prepare", "prepare_signup_invite", SignupInviteUnavailableError(), 503, UNAVAILABLE),
    ("prepare", "prepare_signup_invite", InvitePreparationKeyUnavailableError(), 503, UNAVAILABLE),
    ("commit", "commit_signup_invite", InviteNotFoundError(), 404, "invite not found"),
    (
        "commit",
        "commit_signup_invite",
        InvitePreparationConflictError(),
        409,
        "invite delivery conflicts",
    ),
    (
        "commit",
        "commit_signup_invite",
        SignupRequestNotFoundError(),
        404,
        signup_internal.SIGNUP_REQUEST_NOT_FOUND_DETAIL,
    ),
    ("resend", "prepare_signup_invite_resend", SignupInviteUnavailableError(), 503, UNAVAILABLE),
    (
        "resend",
        "prepare_signup_invite_resend",
        InvitePreparationKeyUnavailableError(),
        503,
        UNAVAILABLE,
    ),
    (
        "resend",
        "prepare_signup_invite_resend",
        SignupRequestNotFoundError(),
        404,
        signup_internal.SIGNUP_REQUEST_NOT_FOUND_DETAIL,
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        SignupInviteUnavailableError(),
        503,
        UNAVAILABLE,
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        InviteNotFoundError(),
        404,
        "invite not found",
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        InvitePreparationConflictError(),
        409,
        "invite delivery conflicts",
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        SignupRequestNotFoundError(),
        404,
        signup_internal.SIGNUP_REQUEST_NOT_FOUND_DETAIL,
    ),
]

CALLS = {
    "prepare": prepare,
    "commit": commit,
    "resend": resend,
    "resend_commit": resend_commit,
}


def _raising(error: Exception):
    def raise_it(*args: object, **kwargs: object):
        raise error

    return raise_it


@pytest.mark.parametrize(
    ("route", "function", "error", "status", "detail"),
    CASES,
    ids=[f"{route}-{type(error).__name__}" for route, _, error, _, _ in CASES],
)
def test_each_failure_the_invite_layer_raises_has_its_one_fixed_answer(
    monkeypatch, route, function, error, status, detail
) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    monkeypatch.setattr(signup_internal, function, _raising(error))

    response = CALLS[route](client, request_id, token)

    assert response.status_code == status
    assert response.json() == {"detail": detail}


def test_a_refused_request_in_the_commit_routes_is_audited_not_only_answered(monkeypatch) -> None:
    """The refusal path writes its audit row into the same transaction as the answer."""
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    before = len(audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT))
    monkeypatch.setattr(
        signup_internal, "commit_signup_invite", _raising(SignupRequestNotFoundError())
    )

    response = commit(client, request_id, token)

    assert response.status_code == 404
    rows = audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT)
    assert len(rows) == before + 1
    assert rows[-1].outcome == AUDIT_OUTCOME_FAILURE


def test_the_resend_wait_is_told_with_the_seconds_to_wait(monkeypatch) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    monkeypatch.setattr(
        signup_internal, "prepare_signup_invite_resend", _raising(SignupInviteTooSoonError(120))
    )

    response = resend(client, request_id, token)

    assert response.status_code == 429
    assert response.json() == {"detail": "invite resend too soon"}
    assert response.headers["Retry-After"] == "120"
