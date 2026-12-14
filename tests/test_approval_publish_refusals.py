# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""What the clinic's challenge and decision publishing refuses (FAKE contract fixtures only)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from carlos_patient_portal.approval_models import ApprovalRequest
from carlos_patient_portal.models import PatientPortalClinicKey
from tests import delivery_contract_reference as ref
from tests.test_approval_http import (
    FLOW,
    INTERNAL,
    REQUEST,
    F,
    body,
    job_headers,
    make_approval_http,
    post_intent,
    put_challenge,
)

DECISION = INTERNAL + "/" + REQUEST + "/decision"
CHALLENGE = INTERNAL + "/" + REQUEST + "/challenge"


@pytest.fixture
def approval_http(monkeypatch):
    return make_approval_http(monkeypatch)


def put_decision(client, **changes):
    """A decision for the fixture's challenge with `changes`, signed as the clinic's job."""
    decision = {
        "challenge_id": FLOW["challenge"]["claims"]["challenge_id"],
        "status": "accepted",
        "acceptance": FLOW["acceptance"]["compact"],
        "reason": None,
    } | changes
    raw = body(decision)
    return client.put(
        DECISION, content=raw, headers=job_headers(DECISION, "decisions.publish", "PUT", raw)
    )


def code(response):
    return response.json().get("code")


def stored_status(app):
    with app.state.session_factory() as s:
        return s.scalar(select(ApprovalRequest.status))


def test_a_challenge_for_a_different_intent_than_the_stored_request_is_a_conflict(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    raw = body(
        {"intent": FLOW["intent"]["compact"] + "x", "challenge": FLOW["challenge"]["compact"]}
    )
    refused = client.put(
        CHALLENGE, content=raw, headers=job_headers(CHALLENGE, "challenges.publish", "PUT", raw)
    )
    assert (refused.status_code, code(refused)) == (409, "approval_conflict")
    assert stored_status(app) == "pending"


def test_a_second_challenge_that_is_not_the_first_is_a_conflict_and_the_first_stands(
    approval_http,
):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    refused = put_challenge(client, FLOW["challenge"]["compact"] + "x")
    assert (refused.status_code, code(refused)) == (409, "approval_conflict")
    assert put_challenge(client).status_code == 200
    with app.state.session_factory() as s:
        assert s.scalar(select(ApprovalRequest.challenge)) == FLOW["challenge"]["compact"]


def test_a_challenge_signed_by_a_key_the_clinic_no_longer_publishes_is_refused(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    with app.state.session_factory() as s, s.begin():
        key = s.get(PatientPortalClinicKey, F["keys"]["clinic"]["kid"])
        key.status, key.revoked_at = "revoked", datetime.fromtimestamp(F["now"], UTC)
    refused = put_challenge(client)
    assert (refused.status_code, code(refused)) == (400, "invalid_approval")
    assert stored_status(app) == "pending"


def test_a_decision_for_another_challenge_than_the_published_one_is_a_conflict(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    other = put_decision(client, challenge_id="FAKE-another-challenge-id")
    assert (other.status_code, code(other)) == (409, "approval_conflict")
    assert stored_status(app) == "challenge_ready"


def test_a_decision_before_any_challenge_is_a_conflict(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    early = put_decision(client)
    assert (early.status_code, code(early)) == (409, "approval_conflict")
    assert stored_status(app) == "pending"


@pytest.mark.parametrize(
    "changes",
    [
        {"reason": "invalid_proof"},
        {"acceptance": None},
        {"acceptance": 7},
    ],
    ids=[
        "accepted-with-a-reason",
        "accepted-without-a-receipt",
        "accepted-with-a-non-text-receipt",
    ],
)
def test_an_acceptance_must_carry_its_receipt_and_no_reason(approval_http, changes):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    refused = put_decision(client, **changes)
    assert (refused.status_code, code(refused)) == (400, "invalid_approval")
    assert stored_status(app) == "challenge_ready"


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "refused", "acceptance": None, "reason": "FAKE-unknown-reason"},
        {"status": "refused", "acceptance": None, "reason": None},
        {"status": "refused", "reason": "invalid_proof"},
        {"status": "FAKE-unknown-status", "acceptance": None, "reason": "invalid_proof"},
        {"status": 3, "acceptance": None, "reason": "invalid_proof"},
    ],
    ids=[
        "unknown-reason",
        "no-reason",
        "refusal-with-a-receipt",
        "unknown-status",
        "non-text-status",
    ],
)
def test_a_refusal_must_name_a_known_reason_and_carry_no_receipt(approval_http, changes):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    refused = put_decision(client, **changes)
    assert (refused.status_code, code(refused)) == (400, "invalid_approval")
    assert stored_status(app) == "challenge_ready"


def test_a_known_refusal_is_recorded_and_a_different_later_decision_is_a_conflict(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    refusal = {"status": "refused", "acceptance": None, "reason": "invalid_proof"}
    assert put_decision(client, **refusal).status_code == 200
    assert stored_status(app) == "refused"
    assert put_decision(client, **refusal).status_code == 200
    changed = put_decision(client)
    assert (changed.status_code, code(changed)) == (409, "approval_conflict")
    assert stored_status(app) == "refused"


def clinic_signed(claims):
    """`claims` signed by the fixture clinic's FAKE key, as the clinic would sign them."""
    key = ref.ClinicKey(
        F["keys"]["clinic"]["seed_text"].removeprefix(ref.SEED_PREFIX), F["clinic_id"]
    )
    return ref.compact_es256(key, claims)


@pytest.mark.parametrize(
    "changes",
    [
        {"candidate_intent_sha256": "0" * 64},
        {"expires_at": FLOW["challenge"]["claims"]["expires_at"] - 1},
    ],
    ids=["another-intent-hash", "another-expiry"],
)
def test_a_signed_challenge_that_does_not_match_the_intent_is_a_conflict(approval_http, changes):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    challenge = clinic_signed(dict(FLOW["challenge"]["claims"]) | changes)
    refused = put_challenge(client, challenge)
    assert (refused.status_code, code(refused)) == (409, "approval_conflict")
    assert stored_status(app) == "pending"


def test_a_signed_acceptance_for_another_challenge_hash_is_a_conflict(approval_http):
    app, client = approval_http
    assert post_intent(client).status_code == 201
    assert put_challenge(client).status_code == 200
    acceptance = clinic_signed(dict(FLOW["acceptance"]["claims"]) | {"challenge_sha256": "0" * 64})
    refused = put_decision(client, acceptance=acceptance)
    assert (refused.status_code, code(refused)) == (409, "approval_conflict")
    assert stored_status(app) == "challenge_ready"
