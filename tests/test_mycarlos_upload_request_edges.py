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

"""Upload requests: the checks that need no database, each beside the case that passes.

A request's claimed state, the shape of a create, the page bounds and the clinic's inbox key
statement are each refused or answered before anything is read or written. Everything is FAKE.
"""

import base64
import json
from types import SimpleNamespace

import pytest

from carlos_patient_portal import upload_request_closing as closing
from carlos_patient_portal import upload_requests as requests
from carlos_patient_portal.mycarlos_sends import NOT_FOUND
from carlos_patient_portal.send_contract import RESERVATION_IDLE_SECONDS

NOW = 1_800_000_000
REF = "FAKEref_FAKEref_FAKE-1"
CLINIC = "fake-clinic"


def _request(state: str, *, reserved_at: int | None = None, expires_at: int = NOW + 60):
    return SimpleNamespace(state=state, reserved_at=reserved_at, expires_at=expires_at)


def test_a_reservation_gone_quiet_is_open_again_and_then_runs_out_like_an_open_one() -> None:
    held = NOW - RESERVATION_IDLE_SECONDS
    # Still holding at exactly the idle period: reserved, and never expired under its upload.
    assert requests.upload_request_state(_request("reserved", reserved_at=held), NOW) == "reserved"
    assert (
        requests.upload_request_state(
            _request("reserved", reserved_at=held, expires_at=NOW - 1), NOW
        )
        == "reserved"
    )
    # One second quieter: open again, and expired if its time has also run out.
    assert requests.upload_request_state(_request("reserved", reserved_at=held - 1), NOW) == "open"
    assert (
        requests.upload_request_state(
            _request("reserved", reserved_at=held - 1, expires_at=NOW), NOW
        )
        == "expired"
    )
    # A reservation with no time written is left as it is.
    assert requests.upload_request_state(_request("reserved"), NOW) == "reserved"
    # An open request expires at its time, not before; a closed one is what it says.
    assert requests.upload_request_state(_request("open", expires_at=NOW + 1), NOW) == "open"
    assert requests.upload_request_state(_request("open", expires_at=NOW), NOW) == "expired"
    assert (
        requests.upload_request_state(_request("withdrawn", expires_at=NOW - 1), NOW) == "withdrawn"
    )


SHORTEST = requests.UPLOAD_REQUEST_MIN_SEALED_LENGTH
LONGEST = requests.UPLOAD_REQUEST_MAX_SEALED_LENGTH


def _copy(device: str = "fake-device-1", length: int = SHORTEST) -> requests.RequestCopySpec:
    return requests.RequestCopySpec(device_key_id=device, sealed=b"F" * length)


def _values(**changed: object) -> dict[str, object]:
    values: dict[str, object] = {
        "request_ref": REF,
        "created_at": NOW,
        "expires_at": NOW + 86_400,
        "max_files": 1,
        "max_bytes": 1,
        "copies": [_copy()],
    }
    values.update(changed)
    return values


def test_a_create_with_every_value_at_its_bound_passes_the_shape_check() -> None:
    # The control for the refusals below: the smallest and the largest of each value pass.
    requests._check_request_values(**_values())  # type: ignore[arg-type]
    requests._check_request_values(
        **_values(  # type: ignore[arg-type]
            expires_at=NOW + requests.UPLOAD_REQUEST_MAX_DAYS * 86_400,
            max_files=requests.UPLOAD_REQUEST_MAX_FILES,
            max_bytes=requests.UPLOAD_REQUEST_MAX_BYTES,
            copies=[_copy(f"fake-device-{n}", LONGEST) for n in range(requests.MAX_REQUEST_COPIES)],
        )
    )


@pytest.mark.parametrize(
    ("changed", "code"),
    [
        ({"request_ref": REF[:-1]}, "bad_request_ref"),
        ({"request_ref": REF + "x"}, "bad_request_ref"),
        # A whole reference with a line feed after it: `$` would take it, the whole match does not.
        ({"request_ref": REF + "\n"}, "bad_request_ref"),
        ({"request_ref": REF[:-1] + "!"}, "bad_request_ref"),
        ({"request_ref": None}, "bad_request_ref"),
        ({"created_at": True}, "bad_number"),
        ({"expires_at": float(NOW + 60)}, "bad_number"),
        ({"max_files": "1"}, "bad_number"),
        ({"max_bytes": None}, "bad_number"),
        ({"max_files": 0}, "bad_max_files"),
        ({"max_files": requests.UPLOAD_REQUEST_MAX_FILES + 1}, "bad_max_files"),
        ({"max_bytes": 0}, "bad_max_bytes"),
        ({"max_bytes": requests.UPLOAD_REQUEST_MAX_BYTES + 1}, "bad_max_bytes"),
        ({"expires_at": NOW}, "bad_window"),
        ({"expires_at": NOW + requests.UPLOAD_REQUEST_MAX_DAYS * 86_400 + 1}, "bad_window"),
        ({"copies": []}, "bad_copies"),
        (
            {"copies": [_copy(f"fake-device-{n}") for n in range(requests.MAX_REQUEST_COPIES + 1)]},
            "bad_copies",
        ),
        ({"copies": [_copy(), _copy()]}, "duplicate_device"),
        ({"copies": [_copy(length=SHORTEST - 1)]}, "bad_sealed_copy"),
        ({"copies": [_copy(length=LONGEST + 1)]}, "bad_sealed_copy"),
        # One bad copy among good ones is enough.
        ({"copies": [_copy(), _copy("fake-device-2", 0)]}, "bad_sealed_copy"),
    ],
)
def test_a_create_with_one_value_out_of_shape_is_refused_with_its_code(
    changed: dict[str, object], code: str
) -> None:
    with pytest.raises(requests.UploadRequestInvalidError) as refused:
        requests._check_request_values(**_values(**changed))  # type: ignore[arg-type]
    assert refused.value.code == code
    # The refusal carries the code only, none of the request's values.
    assert str(refused.value) == code


def test_the_clock_rules_allow_the_skew_and_refuse_a_request_already_run_out() -> None:
    skew = requests.CREATED_AT_SKEW_SECONDS
    requests._check_request_times(created_at=NOW + skew, expires_at=NOW + 1, now=NOW)
    with pytest.raises(requests.UploadRequestInvalidError) as refused:
        requests._check_request_times(created_at=NOW + skew + 1, expires_at=NOW + 1, now=NOW)
    assert refused.value.code == "bad_time"
    with pytest.raises(requests.UploadRequestInvalidError) as refused:
        requests._check_request_times(created_at=NOW, expires_at=NOW, now=NOW)
    assert refused.value.code == "expired"


class _NeverRead:
    """Stands where the database session goes: any use of it fails the test."""

    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"the session was used: {name}")


@pytest.mark.parametrize(
    ("after", "limit"),
    [(0, 0), (0, requests.MAX_DEVICE_REQUEST_PAGE + 1), (-1, 1)],
)
def test_a_device_page_out_of_bounds_is_refused_before_anything_is_read(
    after: int, limit: int
) -> None:
    with pytest.raises(ValueError, match="bad page"):
        requests.device_upload_requests(
            _NeverRead(),  # type: ignore[arg-type]
            device_id=1,
            after=after,
            limit=limit,
        )


@pytest.mark.parametrize(
    ("after", "limit"),
    [(0, 0), (0, closing.CLOSED_PAGE_MAX + 1), (-1, 1)],
)
def test_a_closed_page_out_of_bounds_is_refused_before_anything_is_read(
    after: int, limit: int
) -> None:
    with pytest.raises(ValueError, match="bad page"):
        closing.closed_upload_requests(
            _NeverRead(),  # type: ignore[arg-type]
            clinic_id=CLINIC,
            after=after,
            limit=limit,
            actor="carlos",
            actor_id="FAKE-actor",
            now=NOW,
        )


BAD_REFS = [REF[:-1], REF + "x", REF + "\n", "../" + REF[3:], ""]


@pytest.mark.parametrize("ref", BAD_REFS)
def test_a_withdrawal_of_something_that_is_not_a_reference_is_not_found_and_reads_nothing(
    ref: str,
) -> None:
    with pytest.raises(closing.UploadRequestNotFoundError):
        closing.withdraw_upload_request(
            _NeverRead(),  # type: ignore[arg-type]
            clinic_id=CLINIC,
            request_ref=ref,
            actor="carlos",
            actor_id="FAKE-actor",
            now=NOW,
        )


@pytest.mark.parametrize("ref", BAD_REFS)
def test_a_decline_of_something_that_is_not_a_reference_is_the_one_404_and_reads_nothing(
    ref: str,
) -> None:
    answer = closing.decline_upload_request(
        _NeverRead(),  # type: ignore[arg-type]
        account_id=1,
        recipient_id="FAKE-recipient",
        request_ref=ref,
        requested=True,
        now=NOW,
    )
    assert answer is NOT_FOUND


def _statement(payload: bytes) -> str:
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii") + ".FAKE-signature"


def _payload(**changed: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "typ": "mycarlos-send-inbox-key",
        "kid": "fake-key-1",
        "clinic_id": CLINIC,
        "serial": 1,
        "not_before": NOW,
        "not_after": NOW + 86_400,
    }
    payload.update(changed)
    return payload


def _json(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def test_a_whole_inbox_key_statement_for_this_clinic_is_read() -> None:
    # The control for the refusals below.
    read = requests.read_inbox_key_statement(_statement(_json(_payload())), clinic_id=CLINIC)
    assert read == _payload()


def _without(key: str) -> dict[str, object]:
    payload = _payload()
    del payload[key]
    return payload


@pytest.mark.parametrize(
    ("statement", "code"),
    [
        # Not the compact signed form, or not text at all.
        ("FAKE-no-dot", "bad_statement"),
        ("a.b.c", "bad_statement"),
        ("a.b\n", "bad_statement"),
        (None, "bad_statement"),
        # A payload whose length no Base64 text has.
        ("AAAAA.FAKE-signature", "bad_statement"),
        # Not JSON, not UTF-8, a member twice, not an object.
        (_statement(b"FAKE not json"), "bad_statement"),
        (_statement(b"\xff\xfe"), "bad_statement"),
        (
            _statement(b'{"typ":"mycarlos-send-inbox-key","typ":"mycarlos-send-inbox-key"}'),
            "bad_statement",
        ),
        (_statement(b"[1]"), "bad_type"),
        (_statement(_json(_payload(typ="FAKE-other-type"))), "bad_type"),
        # An id that is missing, not text, empty, too long or holds another character.
        (_statement(_json(_without("kid"))), "bad_id"),
        (_statement(_json(_payload(kid=7))), "bad_id"),
        (_statement(_json(_payload(kid=""))), "bad_id"),
        (_statement(_json(_payload(kid="k" * 129))), "bad_id"),
        (_statement(_json(_payload(kid="fake key"))), "bad_id"),
        (_statement(_json(_payload(clinic_id="fake-other-clinic"))), "clinic_mismatch"),
        (_statement(_json(_payload(serial=0))), "bad_serial"),
        (_statement(_json(_payload(serial=True))), "bad_serial"),
        (_statement(_json(_payload(serial="1"))), "bad_serial"),
        (_statement(_json(_payload(not_before="FAKE"))), "bad_number"),
        (_statement(_json(_without("not_after"))), "bad_number"),
    ],
)
def test_a_statement_the_portal_cannot_read_is_refused_with_its_code(
    statement: object, code: str
) -> None:
    with pytest.raises(requests.InboxKeyStatementError) as refused:
        requests.read_inbox_key_statement(statement, clinic_id=CLINIC)  # type: ignore[arg-type]
    assert refused.value.code == code
    assert refused.value.status == 422


def test_a_statement_is_bounded_by_its_payload_and_by_its_whole_length() -> None:
    limit = requests.INBOX_KEY_STATEMENT_MAX_PAYLOAD_BYTES
    padded = _json(_payload())
    padded = padded + b" " * (limit - len(padded))
    # Exactly the limit is read; one byte more is too large.
    assert requests.read_inbox_key_statement(_statement(padded), clinic_id=CLINIC) == _payload()
    with pytest.raises(requests.InboxKeyStatementError) as refused:
        requests.read_inbox_key_statement(_statement(padded + b" "), clinic_id=CLINIC)
    assert refused.value.code == "object_too_large"
    # Longer than the whole statement may be: refused before its payload is decoded.
    long = "A" * requests.MAX_INBOX_KEY_STATEMENT_LENGTH + ".s"
    with pytest.raises(requests.InboxKeyStatementError) as refused:
        requests.read_inbox_key_statement(long, clinic_id=CLINIC)
    assert refused.value.code == "bad_statement"
