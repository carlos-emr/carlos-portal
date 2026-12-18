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

"""Outer-record refusals of the portal's `send_contract` that no fixture case reaches.

Each case starts from the contract fixture's accepted end-to-end record (a documents send with two
attachments), changes one thing, and expects the module's own reason for it. The untouched record
is the control of every case: it is accepted, so each refusal comes from the one change.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from carlos_patient_portal import send_contract as contract

FIXTURE = json.loads((Path(__file__).parent / "fixtures/send-contract-v1.json").read_bytes())
OUTER: dict[str, Any] = FIXTURE["end_to_end"]["outer"]
B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def changed(change) -> dict[str, Any]:
    outer = copy.deepcopy(OUTER)
    change(outer)
    return outer


def set_field(field: str, value: object):
    return lambda outer: outer.__setitem__(field, value)


def set_item_field(field: str, value: object):
    return lambda outer: outer["attachments"][0].__setitem__(field, value)


def non_canonical_sealed_key() -> str:
    """The fixture's sealed key with its unused low bit set: the same 80 bytes decode from it, but
    it is not the one base64url spelling of them."""
    text = OUTER["sealed_key"]
    assert len(text) % 4 == 3  # 80 bytes: the last character carries two unused bits
    last = B64URL_ALPHABET.index(text[-1])
    assert last & 0b11 == 0
    return text[:-1] + B64URL_ALPHABET[last | 1]


def test_the_untouched_record_is_accepted_with_and_without_a_clock() -> None:
    assert contract.check_outer(copy.deepcopy(OUTER)) is None
    assert contract.check_outer(copy.deepcopy(OUTER), now=OUTER["created_at"]) is None


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (set_field("typ", "mycarlos-send-inner"), "bad_type"),
        (set_field("kind", "letter"), "bad_type"),
        (set_field("sealed_key", non_canonical_sealed_key()), "bad_sealed_key"),
        (set_field("total_size", -1), "bad_number"),
        (set_field("chunk_total", -1), "bad_number"),
        (set_field("envelope_size", contract.MIN_SEALED_ENVELOPE_SIZE - 1), "envelope_size"),
        (set_field("envelope_size", contract.ENVELOPE_SEALED_MAX + 1), "envelope_size"),
        (
            lambda outer: outer["attachments"].__setitem__(0, ["not", "an", "object"]),
            "unknown_or_missing_field",
        ),
        (lambda outer: outer["attachments"][0].pop("chain_head"), "unknown_or_missing_field"),
        (set_item_field("chain_head", "0" * 63), "bad_hash"),
        (set_item_field("chain_head", "G" * 64), "bad_hash"),
        (set_item_field("size", "1"), "bad_size"),
        (set_item_field("size", True), "bad_size"),
    ],
    ids=[
        "another type",
        "another kind",
        "a sealed key spelled with unused bits set",
        "a negative total size",
        "a negative chunk total",
        "an envelope below the smallest sealed size",
        "an envelope above the ceiling",
        "an attachment that is not an object",
        "an attachment missing a field",
        "an attachment chain head one digit short",
        "an attachment chain head that is not hex",
        "an attachment size given as text",
        "an attachment size given as true",
    ],
)
def test_one_bad_field_is_refused_with_its_own_reason(change, reason: str) -> None:
    assert contract.check_outer(changed(change)) == reason


def test_something_that_is_not_an_object_is_refused_before_any_field_is_read() -> None:
    for value in ([], "outer", 1, None, [OUTER]):
        assert contract.check_outer(value) == "not_object"


@pytest.mark.parametrize(
    ("created_at", "expires_at", "now", "reason"),
    [
        (100, 200, "150", "bad_number"),
        (100, 200, True, "bad_number"),
        (100.0, 200, 150, "bad_number"),
        (200, 200, 150, "bad_lifetime"),
        (200, 100, 150, "bad_lifetime"),
        (0, contract.LIFETIME_MAX_SECONDS + 1, 1, "lifetime_too_long"),
        (0, contract.LIFETIME_MAX_SECONDS, 1, None),
        (1_000 + contract.CREATED_SKEW_SECONDS + 1, 5_000, 1_000, "bad_time"),
        (1_000 + contract.CREATED_SKEW_SECONDS, 5_000, 1_000, None),
        (100, 200, 200, "expired"),
        (100, 200, 199, None),
    ],
)
def test_the_clock_rules_in_their_order(
    created_at: object, expires_at: object, now: object, reason: str | None
) -> None:
    assert contract.check_times(created_at, expires_at, now) == reason


def test_a_record_checked_against_a_clock_takes_the_clock_rules() -> None:
    created = OUTER["created_at"]
    too_long = changed(set_field("expires_at", created + contract.LIFETIME_MAX_SECONDS + 1))
    assert contract.check_outer(too_long, now=created) == "lifetime_too_long"
    backwards = changed(set_field("expires_at", created))
    assert contract.check_outer(backwards, now=created) == "bad_lifetime"
    assert contract.check_outer(copy.deepcopy(OUTER), now=OUTER["expires_at"]) == "expired"
