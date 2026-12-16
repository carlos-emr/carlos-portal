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

"""The shape checks a clinic's send acknowledgement passes before the portal records a result, and
the places a part upload may name.

`record_result` refuses an acknowledgement that `_ack_matches` does not accept (422 "bad_ack"); the
route tests reach it with one wrong binding. These cases are the shapes before the binding: the
compact form, its base64url spelling, its size and its JSON. Each starts from an acknowledgement
that is accepted (the control of every case), with one thing changed.
"""

import base64
import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from carlos_patient_portal import mycarlos_sends
from carlos_patient_portal import send_contract as contract

FIXTURE = json.loads((Path(__file__).parent / "fixtures/send-contract-v1.json").read_bytes())
OUTER: dict[str, Any] = FIXTURE["end_to_end"]["outer"]
SIGNATURE = base64.urlsafe_b64encode(bytes([0x5A]) * 64).rstrip(b"=").decode("ascii")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def stored_send() -> SimpleNamespace:
    """What `_ack_matches` reads of a stored send: its outer record and the columns beside it."""
    return SimpleNamespace(
        outer_record=contract.canonical(OUTER),
        message_id=OUTER["message_id"],
        clinic_id=OUTER["clinic_id"],
        chain_head=OUTER["chain_head"],
    )


def ack_payload(state: str = "filed") -> dict[str, Any]:
    return {
        "chain_head": OUTER["chain_head"],
        "clinic_id": OUTER["clinic_id"],
        "device_key_id": OUTER["device_key_id"],
        "message_id": OUTER["message_id"],
        "recipient_id": OUTER["recipient_id"],
        "state": state,
        "typ": "mycarlos-send-ack",
        "v": 1,
    }


def ack(payload_text: str, signature: str = SIGNATURE) -> str:
    return f"{payload_text}.{signature}"


GOOD_TEXT = b64u(contract.canonical(ack_payload()))


def test_a_well_formed_acknowledgement_for_this_send_and_outcome_is_accepted() -> None:
    assert mycarlos_sends._ack_matches(ack(GOOD_TEXT), stored_send(), "filed")
    # The outcome is part of the binding.
    assert not mycarlos_sends._ack_matches(ack(GOOD_TEXT), stored_send(), "refused")


@pytest.mark.parametrize(
    "text",
    [
        GOOD_TEXT,  # no dot at all
        f".{SIGNATURE}",  # no payload
        f"{GOOD_TEXT}.",  # no signature
        "",
    ],
    ids=["no dot", "no payload", "no signature", "nothing"],
)
def test_an_acknowledgement_not_in_compact_form_is_refused(text: str) -> None:
    assert not mycarlos_sends._ack_matches(text, stored_send(), "filed")


def test_a_payload_that_is_not_base64url_is_refused() -> None:
    # One character more than a multiple of four can never be base64.
    assert len(GOOD_TEXT + "A") % 4 == 1 or len(GOOD_TEXT + "AA") % 4 == 1
    broken = GOOD_TEXT + ("A" if len(GOOD_TEXT + "A") % 4 == 1 else "AA")
    assert not mycarlos_sends._ack_matches(ack(broken), stored_send(), "filed")


@pytest.mark.parametrize(
    "spelling",
    [
        lambda text: text + "=",  # with padding it does not need or could have
        lambda text: text[:10] + "*" + text[10:],  # a character base64 skips
        lambda text: (
            text.replace("-", "+").replace("_", "/") if ("-" in text or "_" in text) else text + "="
        ),
    ],
    ids=["padded", "a skipped character", "the standard alphabet"],
)
def test_a_payload_spelled_any_other_way_than_its_one_base64url_spelling_is_refused(
    spelling,
) -> None:
    text = spelling(GOOD_TEXT)
    assert text != GOOD_TEXT
    assert not mycarlos_sends._ack_matches(ack(text), stored_send(), "filed")


def test_a_payload_over_four_kilobytes_is_refused_even_when_it_matches() -> None:
    payload = ack_payload()
    payload["note"] = "FAKE " * 1000
    raw = contract.canonical(payload)
    assert len(raw) > 4096
    assert not mycarlos_sends._ack_matches(ack(b64u(raw)), stored_send(), "filed")
    # The same extra member, small, is not what refuses it.
    payload["note"] = "FAKE"
    assert mycarlos_sends._ack_matches(
        ack(b64u(contract.canonical(payload))), stored_send(), "filed"
    )


@pytest.mark.parametrize(
    "raw",
    [
        # Compact, but the keys in reverse order.
        json.dumps(dict(reversed(ack_payload().items())), separators=(",", ":")).encode(),
        json.dumps(ack_payload(), sort_keys=True).encode(),  # spaces
        b"[1]",
        b'"mycarlos-send-ack"',
        b"not json",
    ],
    ids=["unsorted keys", "with spaces", "a list", "a string", "not json"],
)
def test_a_payload_that_is_not_one_canonical_object_is_refused(raw: bytes) -> None:
    assert not mycarlos_sends._ack_matches(ack(b64u(raw)), stored_send(), "filed")


@pytest.mark.parametrize(
    ("attachment", "chunk", "expected"),
    [
        (mycarlos_sends.SEND_ENVELOPE_PART, 0, (OUTER["envelope_size"], OUTER["envelope_sha256"])),
        (mycarlos_sends.SEND_ENVELOPE_PART, 1, None),
        (
            0,
            0,
            (
                contract.chunk_sealed_size(
                    OUTER["attachments"][0]["size"], OUTER["attachments"][0]["chunk_count"], 0
                ),
                None,
            ),
        ),
        (0, OUTER["attachments"][0]["chunk_count"], None),
        (0, -1, None),
        (OUTER["attachment_count"], 0, None),
        (-2, 0, None),
    ],
    ids=[
        "the envelope",
        "a second envelope chunk",
        "the first attachment's first chunk",
        "a chunk past the attachment's last",
        "a negative chunk",
        "an attachment past the last",
        "a negative attachment other than the envelope",
    ],
)
def test_a_part_upload_names_only_a_place_the_send_has(
    attachment: int, chunk: int, expected: tuple[int, str | None] | None
) -> None:
    assert mycarlos_sends._expected_part(copy.deepcopy(OUTER), attachment, chunk) == expected
