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
route's answer is what is checked.

**These tests check the route's mapping, not state:** what the layer would have done to the database
before raising is not exercised here (the real behaviour of each function is covered by the
sign-up and invite tests). The answers are compared to literal texts, not to the module's constants,
so renaming a constant cannot hide a changed answer. FAKE data only; nothing here names a patient.
"""

import json

import pytest

from carlos_patient_portal.invites import (
    InviteNotFoundError,
    InvitePreparationConflictError,
    InvitePreparationKeyUnavailableError,
)
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_SIGNUP_RESULT,
    AUDIT_OUTCOME_FAILURE,
)
from carlos_patient_portal.routes import signup_internal
from carlos_patient_portal.self_signup import SIGNUP_HEALTH_CARD_RESOURCE_TYPE
from carlos_patient_portal.signup_claims import (
    SignupInviteTooSoonError,
    SignupInviteUnavailableError,
    SignupRequestNotFoundError,
)
from tests.test_signup_claims import audit_rows, signup_app
from tests.test_signup_invite import commit, leased, prepare
from tests.test_signup_invite_resend import resend, resend_commit

# The fixed answers, as literals.
UNAVAILABLE = "invite preparation unavailable"
NOT_FOUND = "sign-up request not found"
INVITE_NOT_FOUND = "invite not found"
CONFLICT = "invite delivery conflicts"

# (route, the function the route calls, what that function raises, status, answer's detail, audited)
# `audited`: a refused request writes one `signup.result` failure row with the answer; the 503, 404
# (invite) and 409 answers are HTTP errors with no audit row of their own.
CASES = [
    ("prepare", "prepare_signup_invite", SignupInviteUnavailableError(), 503, UNAVAILABLE, False),
    (
        "prepare",
        "prepare_signup_invite",
        InvitePreparationKeyUnavailableError(),
        503,
        UNAVAILABLE,
        False,
    ),
    ("commit", "commit_signup_invite", InviteNotFoundError(), 404, INVITE_NOT_FOUND, False),
    ("commit", "commit_signup_invite", InvitePreparationConflictError(), 409, CONFLICT, False),
    ("commit", "commit_signup_invite", SignupRequestNotFoundError(), 404, NOT_FOUND, True),
    (
        "resend",
        "prepare_signup_invite_resend",
        SignupInviteUnavailableError(),
        503,
        UNAVAILABLE,
        False,
    ),
    (
        "resend",
        "prepare_signup_invite_resend",
        InvitePreparationKeyUnavailableError(),
        503,
        UNAVAILABLE,
        False,
    ),
    ("resend", "prepare_signup_invite_resend", SignupRequestNotFoundError(), 404, NOT_FOUND, True),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        SignupInviteUnavailableError(),
        503,
        UNAVAILABLE,
        False,
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        InviteNotFoundError(),
        404,
        INVITE_NOT_FOUND,
        False,
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        InvitePreparationConflictError(),
        409,
        CONFLICT,
        False,
    ),
    (
        "resend_commit",
        "commit_signup_invite_resend",
        SignupRequestNotFoundError(),
        404,
        NOT_FOUND,
        True,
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


def _results(app):
    return audit_rows(app, AUDIT_EVENT_SIGNUP_RESULT)


def test_the_literals_are_the_texts_the_module_answers_with() -> None:
    """Guards the literals above against drifting from the code they stand for (the one place a
    constant is read), so a changed answer fails here rather than silently re-pinning the tests."""
    assert signup_internal.SIGNUP_INVITE_UNAVAILABLE_DETAIL == UNAVAILABLE
    assert signup_internal.SIGNUP_REQUEST_NOT_FOUND_DETAIL == NOT_FOUND


@pytest.mark.parametrize(
    ("route", "function", "error", "status", "detail", "audited"),
    CASES,
    ids=[f"{route}-{type(error).__name__}" for route, _, error, _, _, _ in CASES],
)
def test_each_failure_the_invite_layer_raises_has_its_one_fixed_answer(
    monkeypatch, route, function, error, status, detail, audited
) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    before = len(_results(app))
    monkeypatch.setattr(signup_internal, function, _raising(error))

    response = CALLS[route](client, request_id, token)

    assert response.status_code == status
    assert response.json() == {"detail": detail}
    rows = _results(app)[before:]
    if not audited:
        # An HTTP error answer writes no audit row of its own.
        assert rows == []
        return
    # A refused request writes exactly one failure row: the job as the actor, the call's key and
    # assertion, the refusal's reason, and no request (an unknown id names none).
    [row] = rows
    assert row.reason == "request_not_found"
    assert row.outcome == AUDIT_OUTCOME_FAILURE
    assert (row.actor_type, row.actor_id) == (AUDIT_ACTOR_TYPE_SYSTEM, "job:signup-poll")
    assert row.assertion_key_id and row.assertion_id
    assert (row.resource_type, row.resource_id) == (None, None)
    # Nothing the caller sent (the lease token) is in the row.
    everything = json.dumps(
        {column.name: str(getattr(row, column.name)) for column in row.__table__.columns}
    )
    assert token not in everything


@pytest.mark.parametrize("route", ["commit", "resend", "resend_commit"])
def test_a_refusal_that_names_a_request_carries_only_its_keyed_health_card_hash(
    monkeypatch, route
) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    function = {
        "commit": "commit_signup_invite",
        "resend": "prepare_signup_invite_resend",
        "resend_commit": "commit_signup_invite_resend",
    }[route]
    hashed = "ab" * 32
    before = len(_results(app))
    monkeypatch.setattr(signup_internal, function, _raising(SignupRequestNotFoundError(hashed)))

    response = CALLS[route](client, request_id, token)

    assert response.status_code == 404
    [row] = _results(app)[before:]
    assert (row.resource_type, row.resource_id) == (SIGNUP_HEALTH_CARD_RESOURCE_TYPE, hashed)
    assert row.reason == "request_not_found"
    assert token not in json.dumps(
        {column.name: str(getattr(row, column.name)) for column in row.__table__.columns}
    )


def test_the_resend_wait_is_told_with_the_seconds_to_wait(monkeypatch) -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    before = len(_results(app))
    monkeypatch.setattr(
        signup_internal, "prepare_signup_invite_resend", _raising(SignupInviteTooSoonError(120))
    )

    response = resend(client, request_id, token)

    assert response.status_code == 429
    assert response.json() == {"detail": "invite resend too soon"}
    assert response.headers["Retry-After"] == "120"
    # A wait is not a refusal of the request: nothing is audited as one.
    assert _results(app)[before:] == []
