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

"""The portal's own `send_contract` module against the contract fixture, case by case.

The reference (tests/send_contract_reference.py) is test code; these tests hold the module the
routes use to exactly the same answers, so the portal and the reference cannot drift apart.
"""

import hashlib
import itertools
import json
from pathlib import Path

import pytest

from carlos_patient_portal import send_contract as contract
from tests import send_contract_reference as ref

FIXTURE = json.loads((Path(__file__).parent / "fixtures/send-contract-v1.json").read_bytes())
OUTER = FIXTURE["end_to_end"]["outer"]
SENDER = "this-send"


def window(row: dict | None, message_id: str) -> contract.Window | None:
    """The fixture's request row as the module's Window; a reservation by `message_id` becomes
    this send's key, any other reservation another send's."""
    if row is None:
        return None
    holder = row["reserved_by"]
    return contract.Window(
        request_ref=row["request_ref"],
        recipient_id=row["recipient_id"],
        expires_at=row["expires_at"],
        max_files=row["max_files"],
        max_bytes=row["max_bytes"],
        state=row["state"],
        reserved_by=None if holder is None else (SENDER if holder == message_id else holder),
        reserved_at=row["reserved_at"],
    )


def test_the_ceilings_are_the_references() -> None:
    limits = ref.LIMITS
    assert contract.ENVELOPE_SEALED_MAX == limits["envelope_sealed_max"]
    assert contract.ATTACHMENTS_MAX == limits["attachments_max"]
    assert contract.CHUNK_PLAIN_MAX == limits["chunk_plain_max"]
    assert contract.AEAD_TAG == limits["aead_tag"]
    assert contract.CHUNKS_PER_ATTACHMENT_MAX == limits["chunks_per_attachment_max"]
    assert contract.LIFETIME_MAX_SECONDS == limits["lifetime_max_seconds"]
    assert contract.CREATED_SKEW_SECONDS == limits["created_skew_seconds"]
    assert contract.OUTER_MAX_BYTES == limits["outer_max_bytes"]
    assert contract.SEALED_KEY_BYTES == limits["sealed_key_bytes"]
    assert contract.JSON_DEPTH_MAX == limits["json_depth_max"]
    assert contract.RESERVATION_IDLE_SECONDS == limits["reservation_idle_seconds"]
    assert contract.MIN_SEALED_ENVELOPE_SIZE == FIXTURE["envelope"]["min_sealed_size"]
    assert contract.MIN_SEALED_ENVELOPE_SIZE == ref.min_sealed_envelope_size()
    phase1 = FIXTURE["phases"]["phase1"]
    assert contract.PHASE1_ATTACHMENT_MAX_BYTES == phase1["attachment_max_bytes"]
    assert contract.PHASE1_MESSAGE_MAX_BYTES == phase1["message_max_bytes"]
    assert contract.OUTER_FIELDS == ref.OUTER_FIELDS
    assert contract.VISIBLE_ATTACHMENT_FIELDS == ref.VISIBLE_ATTACHMENT_FIELDS


@pytest.mark.parametrize("case", FIXTURE["outer_cases"], ids=lambda case: case["name"])
def test_every_outer_case_gets_the_references_answer(case: dict) -> None:
    result = contract.check_outer(case["object"], now=case["now"], anytime=case["anytime"])
    assert (result or "accept") == case["expect"]


def test_the_end_to_end_outer_record_is_accepted_and_already_canonical() -> None:
    raw = contract.canonical(OUTER)
    assert raw == bytes.fromhex(FIXTURE["outer"]["canonical"]["hex"])
    value, problem = contract.parse_canonical(raw)
    assert problem is None and value == OUTER
    assert contract.check_outer(value) is None


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        (b'{"a":1,"a":1}', "not_json"),
        (b'{"a":1.0}', "not_json"),
        (b'{"a":NaN}', "not_json"),
        (b'{"a":-1}', "bad_number"),
        (b'{"a":9007199254740992}', "bad_number"),
        (b'{"b":1,"a":1}', "not_canonical"),
        (b'{"a": 1}', "not_canonical"),
        (b'{"a":"\\ud800"}', "not_json"),
        (b"\xff", "not_json"),
        (b"[" * 9 + b"]" * 9, "not_json"),
    ],
)
def test_a_body_that_is_not_canonical_i_json_is_refused(raw: bytes, problem: str) -> None:
    assert contract.parse_canonical(raw) == (None, problem)


def test_the_chain_heads_are_the_fixtures() -> None:
    chain = FIXTURE["chain"]
    ids = FIXTURE["identifiers"]
    head_a = contract.head_from_hashes(
        ids["message_id"],
        ids["attachment_a"],
        [bytes.fromhex(item) for item in chain["attachment_a_chunk_sha256"]],
    )
    head_b = contract.head_from_hashes(
        ids["message_id"],
        ids["attachment_b"],
        [bytes.fromhex(item) for item in chain["attachment_b_chunk_sha256"]],
    )
    assert head_a.hex() == chain["base"]["attachment_a_head"]
    assert head_b.hex() == chain["base"]["attachment_b_head"]
    envelope = bytes([0xE0]) * chain["envelope_ciphertext"]["size"]
    head = contract.message_head(
        ids["message_id"], hashlib.sha256(envelope).digest(), [head_a, head_b]
    )
    assert head.hex() == chain["base"]["message_head"]
    assert head.hex() == OUTER["chain_head"]


def test_each_chunks_sealed_size_follows_from_the_attachment() -> None:
    chain = FIXTURE["chain"]
    for item, sizes in zip(
        OUTER["attachments"],
        (chain["attachment_a_chunk_sealed_sizes"], chain["attachment_b_chunk_sealed_sizes"]),
        strict=True,
    ):
        assert [
            contract.chunk_sealed_size(item["size"], item["chunk_count"], index)
            for index in range(item["chunk_count"])
        ] == sizes


@pytest.mark.parametrize("case", FIXTURE["admission_cases"], ids=lambda case: case["name"])
def test_every_admission_case_gets_the_references_answer(case: dict) -> None:
    outer = {**OUTER, "request_ref": case["request_ref"]}
    answer = contract.admit(
        outer,
        window(case["row"], outer["message_id"]),
        case["now"],
        sender=SENDER,
        recipient_id=ref.RECIPIENT_ID,
        requested=case["requested"],
        anytime=case["anytime"],
        tombstoned=case["message_cancelled"],
    )
    assert answer == case["expect"]


@pytest.mark.parametrize("case", FIXTURE["complete_cases"], ids=lambda case: case["name"])
def test_every_complete_case_gets_the_references_answer(case: dict) -> None:
    before = window(case["row"], case["message_id"])
    answer, after = contract.complete(before, SENDER, case["now"])
    assert answer == case["expect"]
    if after is not None:
        assert after.state == case["request_state_after"]


@pytest.mark.parametrize("case", FIXTURE["withdraw_cases"], ids=lambda case: case["name"])
def test_every_withdraw_case_gets_the_references_answer(case: dict) -> None:
    answer, after = contract.withdraw(window(case["row"], ref.MESSAGE_ID), case["now"])
    assert answer == case["expect"]
    if after is not None:
        assert after.state == case["request_state_after"]


@pytest.mark.parametrize("case", FIXTURE["decline_cases"], ids=lambda case: case["name"])
def test_every_decline_case_gets_the_references_answer(case: dict) -> None:
    answer, after = contract.decline(
        window(case["row"], ref.MESSAGE_ID),
        case["now"],
        recipient_id=ref.RECIPIENT_ID,
        requested=case["requested"],
    )
    assert answer == case["expect"]
    if after is not None:
        assert after.state == case["request_state_after"]


def _module_step(win: contract.Window, step: tuple, now: int) -> tuple[str, contract.Window]:
    """The module's answer to one of the reference's sequence steps, driven the way the store
    drives it: admit then reserve, a part refreshes, complete, withdraw, decline, cancel."""
    kind = step[0]
    if kind == "create":
        outer = {
            "request_ref": win.request_ref,
            "message_id": step[1],
            "attachment_count": 1,
            "chunk_total": 1,
            "total_size": 1_000,
            "envelope_size": 100,
        }
        answer = contract.admit(
            outer,
            win,
            now,
            sender=step[1],
            recipient_id=win.recipient_id,
            requested=True,
            anytime=False,
            tombstoned=False,
        )
        if answer == "created" or (
            answer == "same_record" and contract.state_now(win, now) == "open"
        ):
            return answer, contract.reserve(win, step[1], now)
        return answer, win
    if kind == "part":
        if contract.state_now(win, now) == "reserved" and win.reserved_by == step[1]:
            return "stored", contract.reserve(win, step[1], now)
        return "not_found", win
    if kind == "complete":
        answer, after = contract.complete(win, step[1], now)
        return answer, after or win
    if kind == "withdraw":
        answer, after = contract.withdraw(win, now)
        return answer, after or win
    if kind == "decline":
        answer, after = contract.decline(win, now, recipient_id=win.recipient_id, requested=True)
        return answer, after or win
    if kind == "cancel":
        if win.state == "submitted" and win.reserved_by == step[1]:
            return "use_recall", win
        if contract.state_now(win, now) == "reserved" and win.reserved_by == step[1]:
            return "cancelled", contract.release(win)
        return "cancelled", win
    raise ValueError(kind)


def _row() -> dict:
    return {
        "request_ref": ref.REQUEST_REF,
        "recipient_id": ref.RECIPIENT_ID,
        "created_at": ref.REQUEST_CREATED_AT,
        "expires_at": ref.REQUEST_EXPIRES_AT,
        "max_files": 3,
        "max_bytes": 40 * ref.MIB,
        "state": "open",
        "reserved_by": None,
        "reserved_at": None,
    }


def test_every_order_of_up_to_five_events_matches_the_reference_and_never_completes_twice() -> None:
    """The reference's property (test_send_contract_reference.py, the same ten steps, a tick
    past the idle period among them), run through this module: in every order of up to five
    events each answer and each request state equal the reference's, and at most one send is
    ever received for the window."""
    first, second = ref.MESSAGE_ID, ref.OTHER_MESSAGE_ID
    steps = [
        ("create", first),
        ("create", second),
        ("part", first),
        ("part", second),
        ("complete", first),
        ("complete", second),
        ("cancel", first),
        ("withdraw",),
        ("decline",),
        ("tick", contract.RESERVATION_IDLE_SECONDS + 1),
    ]
    checked = 0
    for length in range(1, 6):
        for sequence in itertools.product(steps, repeat=length):
            row, clock = _row(), ref.CREATED_AT + 60
            win = window(row, "nobody")
            assert win is not None
            received = set()
            for step in sequence:
                if step[0] == "tick":
                    clock += step[1]
                    continue
                expected, row = ref.portal_step(row, step, clock)
                answer, win = _module_step(win, step, clock)
                assert answer == expected, sequence
                assert (win.state, win.reserved_by, win.reserved_at) == (
                    row["state"],
                    row["reserved_by"],
                    row["reserved_at"],
                ), sequence
                if answer == "received":
                    received.add(step[1])
            assert len(received) <= 1, sequence
            checked += 1
    assert checked == sum(len(steps) ** n for n in range(1, 6))
