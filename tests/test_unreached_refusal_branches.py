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

"""Refusal branches no other test reached (the CI coverage report's remaining lines).

Each test names the refusal it pins and shows the accepted neighbour beside it, so a test cannot
pass because the input was refused for some other reason. All identity values are FAKE.
"""

from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError

from carlos_patient_portal import identity
from carlos_patient_portal.i18n import normalize_locale
from carlos_patient_portal.identity import (
    IdentityProof,
    build_identity_hashes,
    verify_identity_proof,
)
from carlos_patient_portal.models import PatientPortalSignupRequest
from carlos_patient_portal.schemas import ActivationRequest
from carlos_patient_portal.self_signup import (
    SignupRequestPayloadError,
    decrypt_signup_request,
    derive_signup_key,
)
from carlos_patient_portal.staff_identity import (
    CarlosServiceAuthenticationError,
    verify_staff_assertion,
)
from tests.support import (
    STRONG_PASSWORD,
    TEST_STAFF_ASSERTION_KEY_ID,
    TEST_STAFF_ASSERTION_PUBLIC_KEY,
    sign_staff_assertion,
)

FAKE_SECRET = "FAKE-identity-secret"
FAKE_SALT = "FAKE-salt"

# ---- locale ----------------------------------------------------------------------------------


@pytest.mark.parametrize("requested", ["   ", "\t", " \n "])
def test_a_locale_of_only_whitespace_matches_nothing(requested: str) -> None:
    # Stripped to nothing it is "not supported" (None). The guard returns before any matching;
    # without it nothing would match either (every comparison below it is equality), so this pins
    # the answer, not the guard.
    assert normalize_locale(requested) is None
    assert normalize_locale(" fr ") == "fr"


# ---- identity proof --------------------------------------------------------------------------


def fake_proof() -> IdentityProof:
    return IdentityProof("fake.patient@example.test", date(1980, 5, 20), "ABCD 1234-5678")


def stored_hashes() -> dict[str, str | None]:
    hashes = build_identity_hashes(fake_proof(), FAKE_SECRET, FAKE_SALT)
    return {
        "email_hash": hashes["proof_email_hash"],
        "date_of_birth_hash": hashes["proof_date_of_birth_hash"],
        "health_card_hash": hashes["proof_health_card_hash"],
    }


def test_a_matching_proof_verifies_against_its_own_hashes() -> None:
    # The accepted neighbour of every refusal below: the same proof, salt and secret.
    assert verify_identity_proof(fake_proof(), FAKE_SECRET, salt=FAKE_SALT, **stored_hashes())


def refuse_any_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusals below happen BEFORE anything is hashed. Without the guard the proof would still
    not verify (hashing a blank salt raises, a damaged hash never matches), so to pin the guard
    itself any hashing fails the test (agent 1's review of #179)."""

    def hashed(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the proof was hashed: the guard did not refuse first")

    monkeypatch.setattr(identity, "build_identity_hashes", hashed)
    monkeypatch.setattr(identity, "hash_identity_value", hashed)


@pytest.mark.parametrize("name", ["email_hash", "date_of_birth_hash", "health_card_hash"])
@pytest.mark.parametrize("damage", ["missing", "short"])
def test_a_proof_does_not_verify_against_an_incomplete_stored_hash(
    name: str, damage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    hashes = stored_hashes()
    hashes[name] = None if damage == "missing" else hashes[name][:-1]
    refuse_any_hashing(monkeypatch)
    assert verify_identity_proof(fake_proof(), FAKE_SECRET, salt=FAKE_SALT, **hashes) is False


@pytest.mark.parametrize("salt", [None, "", "   "])
def test_a_proof_does_not_verify_without_a_salt(
    salt: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    hashes = stored_hashes()
    refuse_any_hashing(monkeypatch)
    assert verify_identity_proof(fake_proof(), FAKE_SECRET, salt=salt, **hashes) is False


# ---- activation request ----------------------------------------------------------------------


def activation_fields(**overrides: object) -> dict[str, object]:
    fields: dict[str, object] = {
        "invite_code": "FAKE-invite-code",
        "email": "fake.patient@example.test",
        "date_of_birth": date(1980, 5, 20),
        "health_card_number": "ABCD 1234-5678",
        "username": "fake.patient",
        "password": STRONG_PASSWORD,
    }
    fields.update(overrides)
    return fields


def test_an_activation_invite_code_is_stripped_and_must_not_be_blank() -> None:
    assert ActivationRequest(**activation_fields(invite_code="  FAKE-code  ")).invite_code == (
        "FAKE-code"
    )
    # Three spaces pass the field's min_length of 1; the validator is what refuses them.
    with pytest.raises(ValidationError, match="invite_code must not be blank"):
        ActivationRequest(**activation_fields(invite_code="   "))


@pytest.mark.parametrize("phone_number", [None, "", "   "])
def test_sms_mfa_needs_a_phone_number(phone_number: str | None) -> None:
    with pytest.raises(ValidationError, match="phone_number is required for SMS MFA"):
        ActivationRequest(**activation_fields(mfa_delivery_method="sms", phone_number=phone_number))
    # Email MFA does not, and a blank number is stored as none.
    email = ActivationRequest(**activation_fields(phone_number=phone_number))
    assert email.mfa_delivery_method == "email"
    assert email.phone_number is None
    sms = ActivationRequest(
        **activation_fields(mfa_delivery_method="sms", phone_number="613 555 0199")
    )
    assert sms.phone_number == "+16135550199"


# ---- self sign-up ----------------------------------------------------------------------------


@pytest.mark.parametrize("secret", ["", "   "])
def test_a_blank_signup_encryption_secret_is_refused(secret: str) -> None:
    with pytest.raises(ValueError, match="sign-up encryption secret must not be blank"):
        derive_signup_key(secret)
    # Surrounding space is not part of the key.
    assert derive_signup_key(" FAKE-signup-secret ") == derive_signup_key("FAKE-signup-secret")


@pytest.mark.parametrize(
    ("payload", "nonce"), [(None, b"FAKE-nonce-12"), (b"FAKE-ciphertext", None), (None, None)]
)
def test_a_reported_signup_request_has_no_details_to_read(
    payload: bytes | None, nonce: bytes | None
) -> None:
    # A request that has been reported keeps its result and drops its details. Reading it back is
    # the payload refusal, before any key is looked up (the key named here does not exist).
    reported = PatientPortalSignupRequest(
        encrypted_payload=payload, encryption_nonce=nonce, encryption_key_id="FAKE-absent-key"
    )
    with pytest.raises(SignupRequestPayloadError, match="payload is invalid"):
        decrypt_signup_request(reported, encryption_keys={})


# ---- staff assertion jti ---------------------------------------------------------------------


def verify_with_jti(jti: object) -> object:
    request_hash = "b" * 64
    assertion = sign_staff_assertion(
        "portal.contact.review",
        key_id=TEST_STAFF_ASSERTION_KEY_ID,
        request_hash=request_hash,
        claim_overrides={"jti": jti},
    )
    return verify_staff_assertion(
        {TEST_STAFF_ASSERTION_KEY_ID: TEST_STAFF_ASSERTION_PUBLIC_KEY},
        assertion,
        expected_request_hash=request_hash,
    )


def non_canonical_spellings(canonical: str) -> list[object]:
    return [
        canonical.upper(),
        "{" + canonical + "}",
        canonical.replace("-", ""),
        "urn:uuid:" + canonical,
        12,
        None,
    ]


def test_a_staff_assertion_id_must_be_a_canonical_uuid_string() -> None:
    # The id is the replay key, so it has one spelling only. Each of these parses as the same UUID
    # (or is not a string at all), and an accepted second spelling would be a second "first use".
    canonical = str(uuid4())
    assert verify_with_jti(canonical).assertion_id == canonical
    for jti in non_canonical_spellings(canonical):
        with pytest.raises(CarlosServiceAuthenticationError):
            verify_with_jti(jti)
