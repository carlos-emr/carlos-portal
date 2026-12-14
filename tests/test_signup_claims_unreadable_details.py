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
"""Sign-up details that become unreadable while a request is leased, and an invite without proof.

A request's details are read again at each step after the claim: the matched result, the resend
and the resend's commit. Between the claim and that step the key can be retired from the keyring
or the stored payload damaged. Each step must then refuse with its fixed answer and change nothing
(no result, no new invite, the old code still working), and a key that comes back must let the
same step through. A resend must also refuse an invite that carries no typed identity at all (an
invite made by hand), since the job can only resend what the patient typed. FAKE details only.
"""

from datetime import timedelta

import pytest

from carlos_patient_portal.models import (
    INVITE_STATUS_PENDING,
    INVITE_STATUS_PREPARED,
    PatientPortalInvite,
)
from carlos_patient_portal.signup_claims import MAX_SIGNUP_CLAIM_BATCH, claim_signup_requests
from tests.test_signup_claims import (
    claim,
    claimed,
    client_at,
    make_invite,
    recorded_results,
    report,
    signup_app,
    store_requests,
    stored_rows,
    update_row,
)
from tests.test_signup_invite import invites
from tests.test_signup_invite_resend import (
    COOLDOWN,
    backdate,
    resend,
    resend_commit,
    sent_invite,
)

UNREADABLE = {
    "key retired": {"encryption_key_id": "retired"},
    "payload damaged": {"encrypted_payload": b"x" * 64},
}
UNAVAILABLE = {"detail": "invite preparation unavailable"}


def strip_identity_proof(app, invite_id: int) -> None:
    """An invite with no typed identity, as staff make one by hand (five columns, all or none)."""
    with app.state.session_factory() as session, session.begin():
        invite = session.get(PatientPortalInvite, invite_id)
        for column in (
            "proof_salt",
            "proof_email_hash",
            "proof_date_of_birth_hash",
            "proof_health_card_hash",
            "proof_hash_version",
        ):
            setattr(invite, column, None)


def readable_again(app, request_id: int, stored: dict[str, object]) -> None:
    update_row(app, request_id, **stored)


def stored_secret(app, request_id: int) -> dict[str, object]:
    row = stored_rows(app)[request_id - 1]
    return {"encryption_key_id": row.encryption_key_id, "encrypted_payload": row.encrypted_payload}


@pytest.mark.parametrize("damage", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_a_match_whose_details_became_unreadable_is_invalid_and_changes_nothing(damage) -> None:
    app = signup_app()
    store_requests(app, 1)
    client = client_at(app, "198.51.100.1")
    token = claimed(claim(client))[0]["lease_token"]
    invite_id = make_invite(app)  # made for these details and linked to the request
    original = stored_secret(app, 1)
    update_row(app, 1, **damage)

    response = report(client, 1, token, "matched", invite_id)

    assert response.status_code == 422
    assert response.json() == {"detail": "sign-up result is invalid"}
    row = stored_rows(app)[0]
    assert row.result is None and row.encrypted_payload is not None
    assert recorded_results(app) == []
    # Once the details read again, the same match goes through.
    readable_again(app, 1, original)
    assert report(client, 1, token, "matched", invite_id).status_code == 200


@pytest.mark.parametrize("damage", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_a_resend_whose_details_became_unreadable_prepares_nothing(damage) -> None:
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, COOLDOWN + timedelta(minutes=1))
    readable = stored_secret(app, request_id)
    update_row(app, request_id, **damage)

    response = resend(client, request_id, token)

    assert response.status_code == 503
    assert response.json() == UNAVAILABLE
    assert [(i.id, i.status) for i in invites(app)] == [(original.id, INVITE_STATUS_PENDING)]
    readable_again(app, request_id, readable)
    assert resend(client, request_id, token).status_code == 201


@pytest.mark.parametrize("damage", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_a_resend_commit_whose_details_became_unreadable_releases_nothing(damage) -> None:
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, COOLDOWN + timedelta(minutes=1))
    replacement_id = resend(client, request_id, token).json()["id"]
    readable = stored_secret(app, request_id)
    update_row(app, request_id, **damage)

    response = resend_commit(client, request_id, token)

    assert response.status_code == 503
    assert response.json() == UNAVAILABLE
    statuses = {invite.id: invite.status for invite in invites(app)}
    # The old code still works and the replacement is still only prepared, not released.
    assert statuses == {original.id: INVITE_STATUS_PENDING, replacement_id: INVITE_STATUS_PREPARED}
    assert stored_rows(app)[0].prepared_invite_id == original.id
    readable_again(app, request_id, readable)
    released = resend_commit(client, request_id, token)
    assert (released.status_code, released.json()["id"]) == (200, replacement_id)


def test_an_invite_without_the_typed_identity_is_never_resent_by_the_job() -> None:
    """An invite carrying no identity proof (staff made it by hand) is not the person's invite as
    far as the job can tell: the resend is the same conflict as another person's invite."""
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, COOLDOWN + timedelta(minutes=1))
    strip_identity_proof(app, original.id)

    response = resend(client, request_id, token)

    assert response.status_code == 409
    assert response.json() == {"detail": "sign-up request invite conflicts"}
    assert [invite.id for invite in invites(app)] == [original.id]


def test_a_prepared_replacement_without_the_typed_identity_is_never_released() -> None:
    """The commit checks the replacement again: one whose identity proof is gone (damaged, or
    cleared by hand after the prepare) is a conflict, and the old code keeps working."""
    app = signup_app()
    client, [(request_id, token)] = sent_invite(app)
    [original] = invites(app)
    backdate(app, original.id, COOLDOWN + timedelta(minutes=1))
    replacement_id = resend(client, request_id, token).json()["id"]
    strip_identity_proof(app, replacement_id)

    response = resend_commit(client, request_id, token)

    assert response.status_code == 409
    assert response.json() == {"detail": "sign-up request invite conflicts"}
    statuses = {invite.id: invite.status for invite in invites(app)}
    assert statuses == {original.id: INVITE_STATUS_PENDING, replacement_id: INVITE_STATUS_PREPARED}
    assert stored_rows(app)[0].prepared_invite_id == original.id


@pytest.mark.parametrize("limit", [0, -1, MAX_SIGNUP_CLAIM_BATCH + 1])
def test_the_claim_function_refuses_a_batch_size_outside_its_range(limit) -> None:
    """The route's schema refuses these first; the function's own bound is what any other caller
    (a future job, a script) relies on, and it refuses before reading or leasing anything."""
    app = signup_app()
    store_requests(app, 1)
    with app.state.session_factory() as session:
        with pytest.raises(ValueError, match="claim limit out of range"):
            claim_signup_requests(
                session,
                clinic_id="clinic-a",
                limit=limit,
                lease_seconds=300,
                encryption_keys={},
                actor="FAKE job",
                actor_id="job:signup-poll",
                assertion_key_id=None,
                assertion_id=None,
            )
    assert stored_rows(app)[0].lease_token_hash is None
