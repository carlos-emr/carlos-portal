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
# ruff: noqa: F811  (the portal fixture is imported from test_device_identity)
"""Device-assertion refusals that no shared vector or other test reached.

Each is a request that a broken or hostile client could send: a non-ASCII token, a payload that is
valid JSON but not an object, a nonce (`jti`) that is not a canonical UUID string, and an assertion
that passed checks 1-7 but whose grace ended before its nonce was spent (a request held up between
verification and check 8). Each must be refused with the spec's code, spend no nonce and leave the
device unstamped. FAKE keys and identifiers only (the fixture's own device 1).
"""

from sqlalchemy import func, select

from carlos_patient_portal.device_identity import (
    DeviceRefusal,
    b64url,
    consume_device_assertion,
    find_device_record,
    verify_device_assertion,
)
from carlos_patient_portal.models import PatientPortalStaffAssertionUse
from tests.test_device_identity import (  # noqa: F401  (portal is a fixture)
    NOW,
    device_outcome,
    expected_hash,
    portal,
    seen_device,
    signed_request,
)

SIGNATURE = b64url(bytes(64))  # well-formed length; these refusals come before any signature check


def spent_nonces(portal) -> int:
    with portal() as session:
        return session.scalar(select(func.count()).select_from(PatientPortalStaffAssertionUse))


def refused_untouched(portal, vector, code: str) -> None:
    """The request is refused with `code`, and nothing was written for it."""
    assert device_outcome(portal, vector) == (code, None)
    assert spent_nonces(portal) == 0
    assert seen_device(portal).last_seen_at is None


def test_a_token_with_non_ascii_characters_is_invalid(portal) -> None:
    good = signed_request()["assertion"]
    payload, _, signature = good.partition(".")
    for assertion in (
        "é" + good,  # a letter outside base64url's alphabet, before the payload
        payload + "." + signature[:-1] + "é",  # and in the signature part
        "Ａ" + good,  # a fullwidth letter that a Unicode-aware decoder might fold to "A"
    ):
        refused_untouched(portal, {**signed_request(), "assertion": assertion}, "invalid_assertion")


def test_a_payload_that_is_json_but_not_an_object_is_invalid(portal) -> None:
    for payload in (
        b"[]",
        b'["aud", "iss"]',
        b'"carlos-patient-portal-device-api"',
        b"42",
        b"null",
    ):
        assertion = b64url(payload) + "." + SIGNATURE
        refused_untouched(portal, {**signed_request(), "assertion": assertion}, "invalid_assertion")


def test_a_nonce_that_is_not_a_canonical_uuid_string_is_invalid(portal) -> None:
    # The canonical spelling of the UUID the refused spellings below write differently. It is a
    # version-5 UUID, so this also pins that the check is the spelling, not the version.
    canonical = signed_request(jti="c8a2b7e5-5e2a-5d8f-9d8b-2f1c3e4a5b6f")
    for jti in (
        42,  # not a string
        None,
        "not-a-uuid",  # not a UUID at all
        "",
        "c8a2b7e5-5e2a-5d8f-9d8b-2f1c3e4a5b6g",  # one non-hex digit
        # A UUID in a form Python parses but the spec does not allow: one nonce, many spellings.
        "C8A2B7E5-5E2A-5D8F-9D8B-2F1C3E4A5B6F",
        "{c8a2b7e5-5e2a-5d8f-9d8b-2f1c3e4a5b6f}",
        "c8a2b7e55e2a5d8f9d8b2f1c3e4a5b6f",
        "urn:uuid:c8a2b7e5-5e2a-5d8f-9d8b-2f1c3e4a5b6f",
    ):
        refused_untouched(portal, signed_request(jti=jti), "invalid_assertion")
    # The same UUID in its canonical spelling is accepted: the spelling alone made the difference.
    assert device_outcome(portal, canonical)[0] == "accept"


def test_an_assertion_whose_grace_ends_before_its_nonce_is_spent_is_expired(portal) -> None:
    """Checks 1-7 pass at verification; check 8 runs after the 30-second grace has ended."""
    vector = signed_request()  # exp = NOW + 60, so the grace ends at NOW + 90
    with portal() as session:
        principal = verify_device_assertion(
            vector["assertion"],
            find_device=lambda kid: find_device_record(session, kid),
            expected_request_hash=expected_hash(vector),
            now=NOW + 89,
        )
    try:
        consume_device_assertion(portal, principal, now=NOW + 90)
    except DeviceRefusal as refusal:
        assert refusal.code == "expired"
    else:
        raise AssertionError("a nonce spent after the grace must be refused")
    assert spent_nonces(portal) == 0
    assert seen_device(portal).last_seen_at is None
    # One second earlier the same assertion is accepted and spends its nonce once.
    assert device_outcome(portal, vector, now=NOW + 89)[0] == "accept"
    assert spent_nonces(portal) == 1
