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

"""The portal's side of `mycarlos-send/1` that needs no database: the outer record, the hash
chain and the request window (docs/architecture/mycarlos-send.md).

Everything here follows the contract's reference (tests/send_contract_reference.py) and is tested
against its fixture (tests/fixtures/send-contract-v1.json) case by case, so the portal answers
exactly as the reference does. The reference is test code; this module is what the routes use.

The portal can check only what it can see: the outer record (sizes, hashes and random ids, nothing
personal) and the sealed bytes. It cannot open anything. Its chain check finds corruption and
loss; it does not protect against the portal itself, which is CARLOS's check after opening.

The window functions (`admit`, `complete`, `withdraw`, `decline`) are the reference's model of
one request row, used under that row's lock (`mycarlos_sends.py`): they decide, the store writes.
"""

import base64
import hashlib
import json
import re
from dataclasses import dataclass, replace

VERSION = 1
KIB = 1024
MIB = 1024 * 1024

# The contract's hard ceilings (the subset the portal enforces). A deployment may advertise
# smaller, never larger.
ENVELOPE_SEALED_MAX = 256 * KIB
ATTACHMENTS_MAX = 10
CHUNK_PLAIN_MAX = 4 * MIB
AEAD_TAG = 16
CHUNK_SEALED_MAX = CHUNK_PLAIN_MAX + AEAD_TAG
CHUNKS_PER_ATTACHMENT_MAX = 128
LIFETIME_MAX_SECONDS = 7 * 24 * 3600
CREATED_SKEW_SECONDS = 300
OUTER_MAX_BYTES = 16 * KIB
SEALED_KEY_BYTES = 80
JSON_DEPTH_MAX = 8
RESERVATION_IDLE_SECONDS = 3600
# The smallest sealed envelope (the compact signed form of the smallest valid envelope, plus the
# tag). The reference derives it; the fixture records it (`envelope.min_sealed_size`), and the
# tests hold this to that value.
MIN_SEALED_ENVELOPE_SIZE = 661

# Phase 1 (database blobs): the only phase the portal offers until an object store exists.
PHASE1_ATTACHMENT_MAX_BYTES = 20 * MIB
PHASE1_MESSAGE_MAX_BYTES = 64 * MIB

MAX_SAFE_INT = 2**53 - 1

# Matched whole (`fullmatch`): `$` alone also takes a trailing line feed.
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
HEX64 = re.compile(r"[0-9a-f]{64}")
B64URL = re.compile(r"[A-Za-z0-9_-]+")
ID_TEXT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
OPAQUE_REF = re.compile(r"[A-Za-z0-9_-]{22}")

OUTER_FIELDS = frozenset(
    {
        "attachment_count",
        "attachments",
        "chain_head",
        "chunk_total",
        "clinic_id",
        "created_at",
        "device_key_id",
        "envelope_sha256",
        "envelope_size",
        "expires_at",
        "kind",
        "message_id",
        "recipient_id",
        "request_ref",
        "sealed_key",
        "sealed_key_kid",
        "total_size",
        "typ",
        "v",
    }
)
VISIBLE_ATTACHMENT_FIELDS = frozenset(
    {"attachment_id", "chain_head", "chunk_count", "index", "size"}
)

# The envelope's position in the nonce, and the attachment index the store uses for it.
ENVELOPE_INDEX = 0xFFFFFFFF


def is_int(value: object) -> bool:
    """An integer that is not a boolean (Python's True == 1 would pass every comparison)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _utf16_order(value: object) -> object:
    """Every object's keys in RFC 8785 order: by UTF-16 code unit (section 3.2.3)."""
    if isinstance(value, dict):
        return {
            key: _utf16_order(value[key])
            for key in sorted(value, key=lambda key: key.encode("utf-16-be"))
        }
    if isinstance(value, list):
        return [_utf16_order(item) for item in value]
    return value


def canonical(value: object) -> bytes:
    """The canonical bytes (RFC 8785 for these objects: no floats, sorted keys, no spaces)."""
    return json.dumps(_utf16_order(value), separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def frame(*parts: bytes) -> bytes:
    """Each part preceded by its length as eight bytes, big endian."""
    return b"".join(len(part).to_bytes(8, "big") + part for part in parts)


def uuid_bytes(text: str) -> bytes:
    return bytes.fromhex(text.replace("-", ""))


def _refuse_number(_text: str) -> object:
    raise ValueError("float, NaN or Infinity")


def _reject_duplicate_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def _i_json_problem(value: object, depth: int = 1) -> str | None:
    if isinstance(value, (dict, list)) and depth > JSON_DEPTH_MAX:
        return "not_json"
    if isinstance(value, dict):
        for key, item in value.items():
            problem = _i_json_problem(key, depth) or _i_json_problem(item, depth + 1)
            if problem:
                return problem
    elif isinstance(value, list):
        for item in value:
            problem = _i_json_problem(item, depth + 1)
            if problem:
                return problem
    elif isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            return "not_json"
    elif isinstance(value, bool) or value is None:
        return None
    elif isinstance(value, int):
        if not 0 <= value <= MAX_SAFE_INT:
            return "bad_number"
    else:
        return "not_json"
    return None


def parse_canonical(raw: bytes) -> tuple[object, str | None]:
    """A body that must already be canonical JSON (the outer record): I-JSON, no key twice, and
    `canonical(parse(raw)) == raw`, so one record has one byte string and the device assertion's
    hash covers exactly what is stored. Returns (object, None) or (None, reason)."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            parse_float=_refuse_number,
            parse_constant=_refuse_number,
            object_pairs_hook=_reject_duplicate_members,
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "not_json"
    problem = _i_json_problem(value)
    if problem:
        return None, problem
    if canonical(value) != raw:
        return None, "not_canonical"
    return value, None


def _b64url_decoded_size(text: object) -> int | None:
    """The size of unpadded, canonical base64url text, or None."""
    if not isinstance(text, str) or not B64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        return None
    return len(raw)


def check_times(created_at: object, expires_at: object, now: int) -> str | None:
    if not (is_int(created_at) and is_int(expires_at) and is_int(now)):
        return "bad_number"
    if not (isinstance(created_at, int) and isinstance(expires_at, int)):
        return "bad_number"  # unreachable after is_int; narrows the types for the checker
    if expires_at <= created_at:
        return "bad_lifetime"
    if expires_at - created_at > LIFETIME_MAX_SECONDS:
        return "lifetime_too_long"
    if created_at > now + CREATED_SKEW_SECONDS:
        return "bad_time"
    if expires_at <= now:
        return "expired"
    return None


def check_request_ref(value: object, anytime: bool) -> str | None:
    """`null` is a message without a request: refused (request_required) unless the clinic's
    any-time switch is on."""
    if value is None:
        return None if anytime else "request_required"
    if not isinstance(value, str) or not OPAQUE_REF.fullmatch(value):
        return "bad_ref"
    return None


def _id_text(value: object) -> bool:
    return isinstance(value, str) and bool(ID_TEXT.fullmatch(value))


def _uuid4(value: object) -> bool:
    return isinstance(value, str) and bool(UUID4.fullmatch(value))


def _hex64(value: object) -> bool:
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def check_outer(
    obj: object,
    *,
    now: int | None = None,
    anytime: bool = False,
    attachment_max_bytes: int = PHASE1_ATTACHMENT_MAX_BYTES,
    message_max_bytes: int = PHASE1_MESSAGE_MAX_BYTES,
) -> str | None:
    """None when the outer record is acceptable, else the first reason, in the reference's order
    (`check_outer` in tests/send_contract_reference.py)."""
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not (is_int(obj["v"]) and obj["v"] == VERSION):
        return "unsupported_version"
    if set(obj) != OUTER_FIELDS:
        return "unknown_or_missing_field"
    if len(canonical(obj)) > OUTER_MAX_BYTES:
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-outer" or obj["kind"] not in ("message", "documents"):
        return "bad_type"
    if not _uuid4(obj["message_id"]):
        return "bad_id"
    for field in ("clinic_id", "recipient_id", "device_key_id", "sealed_key_kid"):
        if not _id_text(obj[field]):
            return "bad_id"
    reason = check_request_ref(obj["request_ref"], anytime)
    if reason:
        return reason
    for field in ("chain_head", "envelope_sha256"):
        if not _hex64(obj[field]):
            return "bad_hash"
    if _b64url_decoded_size(obj["sealed_key"]) != SEALED_KEY_BYTES:
        return "bad_sealed_key"
    for field in ("created_at", "expires_at", "envelope_size", "total_size", "chunk_total"):
        if not is_int(obj[field]) or obj[field] < 0:
            return "bad_number"
    if now is not None:
        reason = check_times(obj["created_at"], obj["expires_at"], now)
        if reason:
            return reason
    else:
        if obj["expires_at"] <= obj["created_at"]:
            return "bad_lifetime"
        if obj["expires_at"] - obj["created_at"] > LIFETIME_MAX_SECONDS:
            return "lifetime_too_long"
    if not MIN_SEALED_ENVELOPE_SIZE <= obj["envelope_size"] <= ENVELOPE_SEALED_MAX:
        return "envelope_size"
    items = obj["attachments"]
    if not is_int(obj["attachment_count"]):
        return "bad_number"
    if not isinstance(items, list) or len(items) != obj["attachment_count"]:
        return "attachment_count"
    if len(items) > ATTACHMENTS_MAX:
        return "too_many_attachments"
    if (obj["kind"] == "message") != (len(items) == 0):
        return "kind_mismatch"
    chunks = 0
    size = obj["envelope_size"]
    seen: set[str] = set()
    for position, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != VISIBLE_ATTACHMENT_FIELDS:
            return "unknown_or_missing_field"
        if not is_int(item["index"]):
            return "bad_number"
        if item["index"] != position:
            return "attachment_order"
        if not _uuid4(item["attachment_id"]):
            return "bad_id"
        if item["attachment_id"] in seen:
            return "duplicate_attachment_id"
        seen.add(item["attachment_id"])
        if not _hex64(item["chain_head"]):
            return "bad_hash"
        count = item["chunk_count"]
        if not is_int(count) or not 1 <= count <= CHUNKS_PER_ATTACHMENT_MAX:
            return "bad_chunk_count"
        if not is_int(item["size"]):
            return "bad_size"
        # Every chunk but the last is full: the sealed size is bounded on both sides by the count.
        if (
            not (count - 1) * CHUNK_SEALED_MAX + AEAD_TAG + 1
            <= item["size"]
            <= count * CHUNK_SEALED_MAX
        ):
            return "bad_size"
        if item["size"] > attachment_max_bytes + count * AEAD_TAG:
            return "too_large"
        chunks += count
        size += item["size"]
    if chunks != obj["chunk_total"] or size != obj["total_size"]:
        return "totals_mismatch"
    if obj["total_size"] > message_max_bytes + ENVELOPE_SEALED_MAX:
        return "too_large"
    return None


def chunk_sealed_size(attachment_size: int, chunk_count: int, index: int) -> int:
    """The sealed size chunk `index` of an attachment must have: full, except the last."""
    if index < chunk_count - 1:
        return CHUNK_SEALED_MAX
    return attachment_size - (chunk_count - 1) * CHUNK_SEALED_MAX


# --- the hash chain ----------------------------------------------------------------------------


def chain_start(message_id: str, attachment_id: str, chunk_count: int) -> bytes:
    return hashlib.sha256(
        frame(
            b"mycarlos-send/1 chain-start",
            uuid_bytes(message_id),
            uuid_bytes(attachment_id),
            chunk_count.to_bytes(8, "big"),
        )
    ).digest()


def chain_link(previous: bytes, index: int, chunk_sha256: bytes) -> bytes:
    return hashlib.sha256(
        frame(b"mycarlos-send/1 chain-link", previous, index.to_bytes(8, "big"), chunk_sha256)
    ).digest()


def head_from_hashes(message_id: str, attachment_id: str, chunk_hashes: list[bytes]) -> bytes:
    """An attachment's chain head from the SHA-256 of each sealed chunk, in order."""
    head = chain_start(message_id, attachment_id, len(chunk_hashes))
    for index, chunk_hash in enumerate(chunk_hashes):
        head = chain_link(head, index, chunk_hash)
    return head


def message_head(message_id: str, envelope_sha256: bytes, attachment_heads: list[bytes]) -> bytes:
    """The message's chain head from the sealed envelope's SHA-256 and each attachment's head."""
    return hashlib.sha256(
        frame(
            b"mycarlos-send/1 message",
            uuid_bytes(message_id),
            envelope_sha256,
            *attachment_heads,
        )
    ).digest()


# --- the request window ------------------------------------------------------------------------


@dataclass(frozen=True)
class Window:
    """One request row as the window rules see it. `reserved_by` is the send holding the
    reservation: the store passes its own key for a (device, message_id), never a bare
    message_id ("Ids are scoped to the device")."""

    request_ref: str
    recipient_id: str
    expires_at: int
    max_files: int
    max_bytes: int
    state: str
    reserved_by: str | None
    reserved_at: int | None


def state_now(window: Window, now: int) -> str:
    """The state a request is really in at `now`: an idle reservation is open again, and an open
    request past its time is expired; a reservation still holding keeps it from expiring."""
    state = window.state
    if (
        state == "reserved"
        and window.reserved_at is not None
        and now - window.reserved_at > RESERVATION_IDLE_SECONDS
    ):
        state = "open"
    if state == "open" and now >= window.expires_at:
        return "expired"
    return state


def admit(
    outer: dict,
    window: Window | None,
    now: int,
    *,
    sender: str,
    recipient_id: str,
    requested: bool,
    anytime: bool,
    tombstoned: bool,
) -> str:
    """A create for the request the outer record names: created, same_record, gone,
    request_required, request_limit or not_found (one answer for every closed window).
    `sender` is the store's key for this (device, message_id); `tombstoned` whether the portal
    already cancelled that id."""
    if tombstoned:
        return "gone"
    ref = outer["request_ref"]
    if ref is None:
        return "created" if anytime else "request_required"
    if not requested:
        return "not_found"
    if window is None or window.recipient_id != recipient_id or window.request_ref != ref:
        return "not_found"
    state = state_now(window, now)
    mine = window.reserved_by == sender
    if mine and state in ("reserved", "submitted"):
        return "same_record"
    if mine and state == "open" and window.state == "reserved":
        return "same_record"
    if state != "open":
        return "not_found"
    sealed_files = outer["total_size"] - outer["envelope_size"]
    allowed = window.max_bytes + AEAD_TAG * outer["chunk_total"]
    if outer["attachment_count"] > window.max_files or sealed_files > allowed:
        return "request_limit"
    return "created"


def reserve(window: Window, sender: str, now: int) -> Window:
    """The window after a create took (or took again) its reservation."""
    return replace(window, state="reserved", reserved_by=sender, reserved_at=now)


def release(window: Window) -> Window:
    """The window after its send cancelled before `complete`: open again."""
    return replace(window, state="open", reserved_by=None, reserved_at=None)


def complete(window: Window | None, sender: str, now: int) -> tuple[str, Window | None]:
    """`complete` under the request row's lock: received (the window becomes submitted),
    complete_again, or window_lost (the closed-window 404; the message is cancelled)."""
    if window is None:
        return "window_lost", window
    if window.state == "submitted" and window.reserved_by == sender:
        return "complete_again", window
    if state_now(window, now) == "reserved" and window.reserved_by == sender:
        return "received", replace(window, state="submitted")
    return "window_lost", window


def withdraw(window: Window | None, now: int) -> tuple[str, Window | None]:
    """A staff withdrawal under the same lock."""
    if window is None:
        return "not_found", window
    if window.state == "withdrawn":
        return "withdrawn_again", window
    if window.state == "submitted":
        return "already_submitted", window
    if window.state == "declined":
        return "already_declined", window
    if state_now(window, now) == "expired":
        return "nothing_to_do", window
    return "withdrawn", replace(window, state="withdrawn")


def decline(
    window: Window | None, now: int, *, recipient_id: str, requested: bool
) -> tuple[str, Window | None]:
    """The patient's decline under the same lock."""
    if not requested or window is None or window.recipient_id != recipient_id:
        return "not_found", window
    state = state_now(window, now)
    if state == "declined":
        return "declined_again", window
    if state == "reserved":
        return "send_in_progress", window
    if state != "open":
        return "not_found", window
    return "declined", replace(window, state="declined", reserved_by=None, reserved_at=None)
