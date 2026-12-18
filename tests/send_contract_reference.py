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


"""Reference vectors for `mycarlos-send/1` (patient to clinic); never imported by production code.

Approved 14 Dec 2026 (docs/architecture/mycarlos-send.md). No server code exists for it yet. This
generator uses only the standard library, no keys and no randomness: every identifier, hash and
"ciphertext" below is FAKE and fixed. It produces:

- the byte-exact framing, hash-chain, nonce, AAD and signing-input derivations the three
  implementations (carlos-portal, CARLOS, myCarlos) must agree on, with cases that must NOT agree;
- canonical bytes (and their hashes) of every signed or sealed object, and ONE fully consistent
  end-to-end vector (an envelope, the outer record, the chunks and every hash agree);
- a small reference validator for each object and the accept/refuse cases it gives, so a second
  implementation can be tested against the same list;
- the state machine, the idempotency table and the routes, as data.

It does not do HPKE, AEAD, signatures, storage or any clinical check: a signature is never produced
here, only the exact bytes that would be signed. Regenerate with no arguments (refuses to overwrite
an approved file); verify with `--check`.
"""

import argparse
import base64
import hashlib
import json
import re
import unicodedata
import uuid
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
OUTPUT = FIXTURES / "send-contract-v1.json"

VERSION = 1
KIB = 1024
MIB = 1024 * 1024

# Ceilings the PARSER enforces, whatever a deployment enables. A deployment advertises smaller
# working limits in its capabilities; a larger one needs a new contract version.
LIMITS = {
    # Ten clinic-signed copies carry ten manifests of up to 16 KiB (about 21 KiB each as text) next
    # to the text and names: the sealed envelope is allowed 256 KiB, and the plain envelope the same
    # less the tag. (A smaller budget would make ten manifests impossible.)
    "envelope_sealed_max": 256 * KIB,
    "body_max_bytes": 8192,
    "attachments_max": 10,
    "name_max_chars": 120,
    "chunk_plain_max": 4 * MIB,
    "aead_tag": 16,
    "lifetime_max_seconds": 7 * 24 * 3600,
    "created_skew_seconds": 300,
    "manifest_max_bytes": 16 * KIB,
    "ack_max_bytes": 4096,
    "recall_max_bytes": 1024,
    "inbox_key_statement_max_bytes": 2048,
    "inbox_key_validity_max_days": 30,
    "outer_max_bytes": 16 * KIB,
    "chunks_per_attachment_max": 128,
    "sealed_key_bytes": 80,
    "ref_chars": 22,
    "id_chars_max": 128,
    # The upload request (the clinic asks first): the signed object, the plain-words fields and the
    # window. A request lives at most 30 days; a reservation held by a send that goes quiet lapses.
    "request_max_bytes": 2048,
    "request_lifetime_max_seconds": 30 * 24 * 3600,
    "request_words_max_bytes": 512,
    "request_provider_max_chars": 120,
    "reservation_idle_seconds": 3600,
    # Objects and arrays nest at most this deep (no v1 object goes deeper than 4), so a parser never
    # recurses without bound on hostile input.
    "json_depth_max": 8,
    # Ben's small defaults (4 Dec 2026, Q15): what CARLOS fills in for staff. A request is never
    # extended: its end and its limits are fixed and signed when it is made.
    "request_max_files_default": 3,
    "request_lifetime_default_seconds": 7 * 24 * 3600,
}

# What a deployment may turn on. Phase 1 fits database blobs; phase 2 (video) needs object storage.
PHASES = {
    "phase1": {
        "attachment_max_bytes": 20 * MIB,
        "message_max_bytes": 64 * MIB,
        "media_types": ["application/pdf", "image/jpeg", "image/png", "image/heic"],
        "storage": "database_blobs",
    },
    "phase2_video": {
        "attachment_max_bytes": 512 * MIB,
        "message_max_bytes": 1024 * MIB,
        "media_types": [
            "application/pdf",
            "image/jpeg",
            "image/png",
            "image/heic",
            "video/mp4",
            "video/quicktime",
            "video/webm",
        ],
        "storage": "object_store",
    },
}

# Domain separation: the device key also signs request assertions and the clinic key also signs
# delivery manifests, so each object here is signed over its own prefix, never over bare bytes.
SIGN_DOMAINS = {
    "envelope": b"mycarlos-send/1 envelope-signature",
    "ack": b"mycarlos-send/1 ack-signature",
    "recall": b"mycarlos-send/1 recall-signature",
    "inbox_key": b"mycarlos-send/1 inbox-key-signature",
    "request": b"mycarlos-send/1 request-signature",
}

# Fixed FAKE identifiers (UUID version 4 shape).
MESSAGE_ID = "5b0f6f0a-1c3d-4e8a-9a41-0d1e2f3a4b5c"
OTHER_MESSAGE_ID = "6c1a7a1b-2d4e-4f9b-8b52-1e2f3a4b5c6d"
CONVERSATION_ID = MESSAGE_ID
ATTACHMENT_A = "7d2b8b2c-3e5f-4a0c-9c63-2f3a4b5c6d7e"
ATTACHMENT_B = "8e3c9c3d-4f60-4b1d-ad74-3a4b5c6d7e8f"
DELIVERY_ID = "9f4dad4e-5071-4c2e-be85-4b5c6d7e8f90"
CLINIC_ID = "clinic-FAKE0001"
RECIPIENT_ID = "rcp-FAKE0001aaaaaaaaaaaa"
DEVICE_KEY_ID = "FAKEdevicekeyidFAKEdevicekeyidFAKEdevicekeyid0"
CLINIC_KID = "FAKEclinickidFAKEclinickidFAKEclinickidFAKEcl0"
CREATED_AT = 1_792_450_800
EXPIRES_AT = CREATED_AT + 3 * 24 * 3600
FAKE_INBOX_PUBLIC_KEY = bytes(range(32))
FAKE_REF = "AbCdEfGhIjKlMnOpQrStUv"  # 22 characters: a random 128-bit handle in the real thing
REQUEST_REF = (
    "Rq0123456789AbCdEfGhIj"  # the clinic's opaque handle for an upload request (22 chars)
)
OTHER_REQUEST_REF = "Rq9876543210ZyXwVuTsRq"
REQUEST_CREATED_AT = CREATED_AT - 86_400  # staff asked a day before the patient sends
REQUEST_EXPIRES_AT = REQUEST_CREATED_AT + 7 * 86_400  # the default window: seven days
REQUEST_PROVIDER = "Dr. FAKE Provider"
REQUEST_NEED = "FAKE: a recent blood test result, as a PDF or a photo."
REQUEST_WHY = "FAKE: so the doctor can review it before your next visit."

# Used with `fullmatch`, never `match`: these patterns end in `$`, which also matches before a
# trailing line feed, so `match` took "clinic-FAKE0001\n" as an id and a 22-character reference
# plus a line feed as a request_ref, though the contract allows exactly the characters named
# (found porting this reference to Rust, 15 Dec 2026). No case has a trailing line feed, so the
# fixture's bytes are the same either way.
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
ID_TEXT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
MANIFEST_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")  # compact signed: payload.signature
OPAQUE_REF = re.compile(r"^[A-Za-z0-9_-]{22}$")


MAX_SAFE_INT = 2**53 - 1  # I-JSON (RFC 7493) and RFC 8785: the largest integer every language holds


def utf16_order(value):
    """`value` with every object's keys in RFC 8785 order: by UTF-16 code unit, compared as unsigned
    integers (section 3.2.3). This differs from code point order once a key holds a character above
    U+FFFF: U+10000 is D800 DC00, so it sorts BEFORE U+E000, where code point order puts it after.
    `json.dumps(sort_keys=True)` sorts by code point, so the order is fixed here instead."""
    if isinstance(value, dict):
        return {
            key: utf16_order(value[key])
            for key in sorted(value, key=lambda key: key.encode("utf-16-be"))
        }
    if isinstance(value, list):
        return [utf16_order(item) for item in value]
    return value


def canonical(value):
    """The bytes every object is hashed and signed as: sorted keys, no spaces, UTF-8, integers in
    0..2^53-1, strings and null only. For such objects this IS RFC 8785 (the JSON Canonicalization
    Scheme): there are no floats, so no number formatting; key order is by UTF-16 code unit
    (`utf16_order`; for the ASCII keys every contract object uses it equals code point order, so no
    signed byte changes); and only `"`, `\\` and the controls below U+0020 are escaped (the short
    forms \\b \\t \\n \\f \\r, otherwise \\u00xx lower case).
    Implementers: use a real RFC 8785 serialiser (in Java not Gson, which also escapes <, >, & and
    ' as \\u003c ...: that is NOT canonical and would break every signature)."""
    return json.dumps(utf16_order(value), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def frame(*parts):
    """Each part, preceded by its length as eight bytes, big endian (the other contracts' frame)."""
    return b"".join(len(part).to_bytes(8, "big") + part for part in parts)


def uuid_bytes(text):
    return bytes.fromhex(text.replace("-", ""))


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def encoded(raw):
    return {"hex": raw.hex(), "size": len(raw), "sha256": digest(raw)}


def signing_input(kind, payload):
    """The EXACT bytes a signature covers: the domain prefix and the canonical payload, framed. The
    signature never covers the base64 text, and never the payload alone."""
    return frame(SIGN_DOMAINS[kind], payload)


FAKE_DEVICE_SIGNATURE = bytes([0x5A]) * 64  # an Ed25519 signature is 64 bytes: FAKE, no key runs


def sealed_plaintext(payload, signature=FAKE_DEVICE_SIGNATURE):
    """What the content key seals as the envelope: ASCII, the compact signed form
    `b64url(payload).b64url(signature)`, unpadded. It is NOT the bare canonical JSON; the sealed
    envelope is this many bytes plus the 16-byte tag."""
    return (b64u(payload) + "." + b64u(signature)).encode("ascii")


def min_sealed_envelope_size():
    """The smallest possible sealed envelope, derived (not a magic number): the compact signed form
    of the smallest valid envelope (no attachments, a one character body) plus the tag."""
    return len(sealed_plaintext(canonical(envelope_object([], body="x")))) + LIMITS["aead_tag"]


def _refuse_number(_text):
    raise ValueError("float, NaN or Infinity")


def _i_json_problem(value, depth=1):
    """The I-JSON rules a parsed object must meet: strings without lone surrogates (they have no
    UTF-8 form), integers only and within 0..2^53-1, no float anywhere, and objects and arrays
    nested at most `json_depth_max` deep (the outermost object is depth 1)."""
    if isinstance(value, (dict, list)) and depth > LIMITS["json_depth_max"]:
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


def b64url_decode(text):
    """Step 1 of the check order for one half of the compact form: unpadded AND canonical base64url.
    Canonical means re-encoding the decoded bytes gives the same text, so the unused low bits of the
    last character are zero; otherwise two texts would carry the same bytes, and anything compared
    or hashed as text (a request_hash over a body, a stored acknowledgement re-issued byte for byte,
    a manifest copied unchanged) would have more than one form. Returns the bytes, or None."""
    if not isinstance(text, str) or not B64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    return raw if b64u(raw) == text else None


def check_payload_bytes(raw):
    """Steps 3 and 4 of the check order, run on the decoded payload only AFTER the signature over
    `frame(domain, raw)` has verified (step 2; the implementations' own tests do that with FAKE
    keys): I-JSON, and the payload must already be its own canonical form
    (`canonical(parse(bytes)) == bytes`), so there is one byte string per object and no field is
    read from bytes the verifier did not itself reproduce. Returns (object, None) or
    (None, reason)."""
    try:
        value = json.loads(
            raw.decode("utf-8"), parse_float=_refuse_number, parse_constant=_refuse_number
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "not_json"
    # The depth limit is checked before anything else recurses over the value, so nesting that
    # json.loads accepted can never surface later as an uncaught RecursionError.
    problem = _i_json_problem(value)
    if problem:
        return None, problem
    if canonical(value) != raw:
        return None, "not_canonical"
    return value, None


def check_compact_payload(payload_b64):
    """The bytes-level steps for the first half of `b64url(payload).b64url(signature)`, for the
    fixture's cases: step 1 (`b64url_decode`), then steps 3 and 4 (`check_payload_bytes`). A real
    verifier checks the signature (step 2) between them, over the decoded bytes, and reads no field
    before step 4 has passed. Returns (object, None) or (None, reason)."""
    raw = b64url_decode(payload_b64)
    if raw is None:
        return None, "not_base64url"
    return check_payload_bytes(raw)


# --- the hash chain -----------------------------------------------------------------------------


def chain_start(message_id, attachment_id, chunk_count):
    return hashlib.sha256(
        frame(
            b"mycarlos-send/1 chain-start",
            uuid_bytes(message_id),
            uuid_bytes(attachment_id),
            chunk_count.to_bytes(8, "big"),
        )
    ).digest()


def chain_link(previous, index, chunk_sha256):
    return hashlib.sha256(
        frame(b"mycarlos-send/1 chain-link", previous, index.to_bytes(8, "big"), chunk_sha256)
    ).digest()


def attachment_head(message_id, attachment_id, chunk_ciphertexts):
    """The chain over the SHA-256 of each sealed chunk, in order, bound to the message, the
    attachment and the chunk count: a dropped, repeated, reordered or borrowed chunk changes it."""
    return head_from_hashes(
        message_id,
        attachment_id,
        [hashlib.sha256(chunk).digest() for chunk in chunk_ciphertexts],
    )


def head_from_hashes(message_id, attachment_id, chunk_hashes):
    head = chain_start(message_id, attachment_id, len(chunk_hashes))
    for index, chunk_hash in enumerate(chunk_hashes):
        head = chain_link(head, index, chunk_hash)
    return head


def message_head(message_id, envelope_ciphertext, attachment_heads):
    return hashlib.sha256(
        frame(
            b"mycarlos-send/1 message",
            uuid_bytes(message_id),
            hashlib.sha256(envelope_ciphertext).digest(),
            *attachment_heads,
        )
    ).digest()


# --- AEAD inputs (bytes only: no cipher runs here) ----------------------------------------------

ENVELOPE_ATTACHMENT_INDEX = 0xFFFFFFFF


def nonce(attachment_index, chunk_index):
    """4 bytes of the attachment's position (all ones for the envelope), then 8 of the chunk's."""
    return attachment_index.to_bytes(4, "big") + chunk_index.to_bytes(8, "big")


def chunk_aad(message_id, attachment_id, chunk_index, chunk_count):
    return frame(
        b"mycarlos-send/1 chunk",
        uuid_bytes(message_id),
        uuid_bytes(attachment_id),
        chunk_index.to_bytes(8, "big"),
        chunk_count.to_bytes(8, "big"),
    )


def envelope_aad(message_id, recipient_id, device_key_id, clinic_id):
    return frame(
        b"mycarlos-send/1 envelope",
        uuid_bytes(message_id),
        recipient_id.encode(),
        device_key_id.encode(),
        clinic_id.encode(),
    )


# The upload request travels the other way, clinic to device, sealed exactly as a delivery copy
# (mycarlos-delivery.md section 3: HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
# ChaCha20-Poly1305) to each accepted device's X25519 key, under its own `info`, so a request copy
# can never be opened as a delivery copy or the reverse.
REQUEST_SEAL_INFO = b"carlos-emr/mycarlos-send/v1 request"


def request_aad(request_ref, recipient_id, device_key_id):
    """The AAD of a request copy's HPKE seal: the routing ids, so the portal cannot move a copy to
    another device or recipient, or serve it under another request_ref."""
    return frame(
        b"mycarlos-send/1 request",
        request_ref.encode(),
        recipient_id.encode(),
        device_key_id.encode(),
    )


def key_aad(message_id, recipient_id, device_key_id, clinic_id, envelope_sha256):
    """The AAD of the HPKE seal of the message's content key to the clinic inbox key."""
    return frame(
        b"mycarlos-send/1 key",
        uuid_bytes(message_id),
        recipient_id.encode(),
        device_key_id.encode(),
        clinic_id.encode(),
        envelope_sha256,
    )


# --- the objects --------------------------------------------------------------------------------


def attachment(attachment_id, name, media_type, size, plaintext_sha256, head, prov):
    return {
        "attachment_id": attachment_id,
        "chain_head": head,
        "chunk_count": -(-size // LIMITS["chunk_plain_max"]),
        "chunk_size": LIMITS["chunk_plain_max"],
        "media_type": media_type,
        "name": name,
        "provenance": prov,
        "sha256": plaintext_sha256,
        "size": size,
    }


def envelope_object(
    attachments,
    body="FAKE message: please see the attached FAKE results.",
    request_ref=REQUEST_REF,
):
    return {
        "attachments": attachments,
        "body": body,
        "clinic_id": CLINIC_ID,
        "conversation_id": CONVERSATION_ID,
        "created_at": CREATED_AT,
        "device_key_id": DEVICE_KEY_ID,
        "expires_at": EXPIRES_AT,
        "in_reply_to": None,
        "message_id": MESSAGE_ID,
        "recipient_id": RECIPIENT_ID,
        "request_ref": request_ref,
        "typ": "mycarlos-send-envelope",
        "v": VERSION,
    }


def sealed_size(size):
    """The sealed bytes of `size` plaintext bytes in 4 MiB chunks: each chunk and its tag."""
    chunks = -(-size // LIMITS["chunk_plain_max"])
    return size + chunks * LIMITS["aead_tag"]


def outer_object(
    envelope_ciphertext, visible, chain_head, sealed_key, kid, request_ref=REQUEST_REF
):
    return {
        "attachment_count": len(visible),
        "attachments": visible,
        "chain_head": chain_head,
        "chunk_total": sum(item["chunk_count"] for item in visible),
        "clinic_id": CLINIC_ID,
        "created_at": CREATED_AT,
        "device_key_id": DEVICE_KEY_ID,
        "envelope_sha256": digest(envelope_ciphertext),
        "envelope_size": len(envelope_ciphertext),
        "expires_at": EXPIRES_AT,
        "kind": "documents" if visible else "message",
        "message_id": MESSAGE_ID,
        "recipient_id": RECIPIENT_ID,
        "request_ref": request_ref,
        "sealed_key": sealed_key,
        "sealed_key_kid": kid,
        "total_size": len(envelope_ciphertext) + sum(item["size"] for item in visible),
        "typ": "mycarlos-send-outer",
        "v": VERSION,
    }


def ack_scan(state, reason):
    """The `scan` an acknowledgement must carry (Q5, required scanning): clean on every filed,
    rejected on a refused with scan_rejected, null on everything else. pending_scan and
    scanner_unavailable are the clinic's own states and are never signed."""
    if state == "filed":
        return "clean"
    if state == "refused" and reason == "scan_rejected":
        return "rejected"
    return None


_DEFAULT = object()


def ack_object(state, reason=None, ref=FAKE_REF, at=CREATED_AT + 600, head=None, scan=_DEFAULT):
    return {
        "at": at,
        "chain_head": head,
        "clinic_id": CLINIC_ID,
        "device_key_id": DEVICE_KEY_ID,
        "kid": CLINIC_KID,
        "message_id": MESSAGE_ID,
        "reason": reason,
        "recipient_id": RECIPIENT_ID,
        "ref": ref,
        "scan": ack_scan(state, reason) if scan is _DEFAULT else scan,
        "state": state,
        "typ": "mycarlos-send-ack",
        "v": VERSION,
    }


def recall_object(head, at=CREATED_AT + 900):
    return {
        "at": at,
        "chain_head": head,
        "clinic_id": CLINIC_ID,
        "device_key_id": DEVICE_KEY_ID,
        "message_id": MESSAGE_ID,
        "recipient_id": RECIPIENT_ID,
        "typ": "mycarlos-send-recall",
        "v": VERSION,
    }


def inbox_key_kid(public_key):
    return b64u(hashlib.sha256(public_key).digest())


def inbox_key_statement(
    public_key=FAKE_INBOX_PUBLIC_KEY,
    not_before=CREATED_AT - 86_400,
    not_after=CREATED_AT + 20 * 86_400,
    status="active",
    serial=1,
):
    return {
        "clinic_id": CLINIC_ID,
        "kid": inbox_key_kid(public_key),
        "not_after": not_after,
        "not_before": not_before,
        "public_key": b64u(public_key),
        "serial": serial,
        "signer_kid": CLINIC_KID,
        "status": status,
        "typ": "mycarlos-send-inbox-key",
        "v": VERSION,
    }


def request_object(**changes):
    """An upload request: the clinic asks the patient for something, once, until a time. Signed by a
    clinic signing key (ES256) and sealed to the device's own key; the portal holds only the
    opaque fields (see PORTAL_REQUEST_FIELDS), never the words."""
    value = {
        "clinic_id": CLINIC_ID,
        "created_at": REQUEST_CREATED_AT,
        "expires_at": REQUEST_EXPIRES_AT,
        "kid": CLINIC_KID,
        "max_bytes": 40 * MIB,
        "max_files": 3,
        "need": REQUEST_NEED,
        "provider": REQUEST_PROVIDER,
        "recipient_id": RECIPIENT_ID,
        "request_ref": REQUEST_REF,
        "typ": "mycarlos-send-request",
        "v": VERSION,
        "why": REQUEST_WHY,
    }
    value.update(changes)
    return value


# --- the reference validators (the contract in code) --------------------------------------------

REQUEST_FIELDS = {
    "clinic_id",
    "created_at",
    "expires_at",
    "kid",
    "max_bytes",
    "max_files",
    "need",
    "provider",
    "recipient_id",
    "request_ref",
    "typ",
    "v",
    "why",
}
# What the PORTAL holds of a request: opaque fields only. The plain words (need, why, provider)
# travel sealed to the device and never reach it.
PORTAL_REQUEST_FIELDS = [
    "request_ref",
    "recipient_id",
    "created_at",
    "expires_at",
    "max_files",
    "max_bytes",
    "state",
    "reserved_by",
    "reserved_at",
]
OUTER_FIELDS = {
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
VISIBLE_ATTACHMENT_FIELDS = {"attachment_id", "chain_head", "chunk_count", "index", "size"}
ENVELOPE_FIELDS = {
    "attachments",
    "body",
    "clinic_id",
    "conversation_id",
    "created_at",
    "device_key_id",
    "expires_at",
    "in_reply_to",
    "message_id",
    "recipient_id",
    "request_ref",
    "typ",
    "v",
}
ATTACHMENT_FIELDS = {
    "attachment_id",
    "chain_head",
    "chunk_count",
    "chunk_size",
    "media_type",
    "name",
    "provenance",
    "sha256",
    "size",
}
ACK_FIELDS = {
    "at",
    "chain_head",
    "clinic_id",
    "device_key_id",
    "kid",
    "message_id",
    "reason",
    "recipient_id",
    "ref",
    "scan",
    "state",
    "typ",
    "v",
}
RECALL_FIELDS = {
    "at",
    "chain_head",
    "clinic_id",
    "device_key_id",
    "message_id",
    "recipient_id",
    "typ",
    "v",
}
INBOX_KEY_FIELDS = {
    "clinic_id",
    "kid",
    "not_after",
    "not_before",
    "public_key",
    "serial",
    "signer_kid",
    "status",
    "typ",
    "v",
}
# Why a message was not accepted (one per refusal, from a fixed list).
REFUSAL_REASONS = [
    "unsupported_version",
    "bad_signature",
    "device_not_accepted",
    "clinic_mismatch",
    "expired",
    "too_large",
    "type_not_allowed",
    "active_content",
    # Required scanning (Q5): the scanner found something; or it stayed down until the message's
    # time ran out, so nothing was released.
    "scan_rejected",
    "scan_unavailable",
    "chain_mismatch",
    "hash_mismatch",
    "duplicate_message",
    "owner_group_missing",
    "not_enabled",
    "key_revoked",
    # The upload request rules: CARLOS files only what it asked for, once, inside the window.
    "no_such_request",
    "request_closed",
    "request_required",
    "request_limit_exceeded",
]
# The refusals that close CARLOS's request row as answer_refused (the portal's request is already
# submitted for good). An allow-list, so a reason added later leaves the request by default. Each
# is decided at or after the request_ref step, so only once the answer is authenticated. A refusal
# decided before the signature verified proves nothing about the patient: the portal holds every
# open request_ref, and closing on it would let it put a false "refused" in the clinic's records.
REFUSALS_THAT_CLOSE_THE_REQUEST = [
    "expired",
    "too_large",
    "type_not_allowed",
    "active_content",
    "scan_rejected",
    "scan_unavailable",
    "chain_mismatch",
    "hash_mismatch",
    "request_limit_exceeded",
]
# Damage on the way (possibly the portal's): the provider is told so, never that the patient erred.
REFUSALS_SHOWN_AS_TRANSIT_DAMAGE = ["chain_mismatch", "hash_mismatch"]


def refusal_closes_the_request(reason, *, authenticated):
    """Whether a signed refused closes CARLOS's request row. `authenticated`: the envelope's
    signature verified against an accepted device of this recipient and the SIGNED envelope's
    request_ref names an open request CARLOS issued for this recipient."""
    if reason not in REFUSAL_REASONS:
        raise ValueError(f"not a refusal reason: {reason}")
    return authenticated and reason in REFUSALS_THAT_CLOSE_THE_REQUEST


# A scan_unavailable refusal arrives only when the message's own time runs out (up to 7 days after
# it was sent), which with the default 7-day request is at or after the request's end. So it gets a
# re-ask window of its own, counted from the refusal (Ben, 14 Dec 2026), and waits for the scanner.
SCAN_UNAVAILABLE_RETRY_SECONDS = 7 * 86_400
# Decisions that leave the retry pending: only these can lead to a later action.
REASK_WAITING = ("wait_for_delay", "wait_for_scanner", "wait_for_slot")
# A decision that ends the refusal's retry, carried forward as the settled state it leaves, so a
# later poll neither repeats an action (a second fresh request, a second notice) nor changes what
# the provider sees.
REASK_SETTLED = {
    "issue_fresh_request": "reasked",
    "expire_and_notify_provider": "expired",
    "cancel": "cancelled",
    "superseded": "superseded",
    "no_retry": "no_retry",
}


def reask_decision(
    reason,
    *,
    previous_decision,
    authenticated,
    retries_issued,
    refused_at,
    now,
    original_expires_at,
    requested_enabled,
    scanner_up,
    patient_open,
    provider_asked_again,
):
    """Advance one refusal on its arrival, a switch change, a new request by the provider or a
    scheduler poll (times in seconds). Start each new qualifying refusal with
    previous_decision=None. For the same refusal, carry the last decision forward. Only waiting
    decisions (REASK_WAITING) can produce another action; a decision that ended the retry is
    carried forward as its settled state (REASK_SETTLED), which never changes again.

    `original_expires_at`: the first request's end, the deadline for damage on the way.
    `provider_asked_again`: the requesting provider has made a request of their own for this
    patient since the refusal (CARLOS's own re-requests do not count). It replaces the pending
    automatic one, so the patient is not asked twice; it also holds the provider's one open
    request for this patient, so only the patient's three-request cap can make a retry wait.
    """
    if previous_decision in REASK_SETTLED:
        return REASK_SETTLED[previous_decision]
    if previous_decision in REASK_SETTLED.values():
        return previous_decision
    if previous_decision not in (None, *REASK_WAITING):
        raise ValueError(f"not a re-ask decision: {previous_decision}")
    if not refusal_closes_the_request(reason, authenticated=authenticated) or reason not in (
        *REFUSALS_SHOWN_AS_TRANSIT_DAMAGE,
        "scan_unavailable",
    ):
        return "no_retry"
    if provider_asked_again:
        return "superseded"
    if reason == "scan_unavailable":
        deadline = refused_at + SCAN_UNAVAILABLE_RETRY_SECONDS
    else:
        deadline = original_expires_at
    if now >= deadline:
        return "expire_and_notify_provider"
    if not requested_enabled:
        return "cancel"
    delay_hours = (0, 1, 2, 4, 8)[min(retries_issued, 4)]
    if now < refused_at + delay_hours * 3600:
        return "wait_for_delay"
    if reason == "scan_unavailable" and not scanner_up:
        return "wait_for_scanner"
    if patient_open >= 3:
        return "wait_for_slot"
    return "issue_fresh_request"


def reask_provider_sees(decision):
    """What the requesting provider's screen shows for the refused answer after a decision: the
    retry status while CARLOS is re-asking, the manual "Make a new request" instruction once no
    retry is coming (never a dead retry status), and their own new request once it replaced the
    retry. A settled state shows what the decision that settled it showed, on every later poll."""
    if decision in (*REASK_WAITING, "issue_fresh_request", "reasked"):
        return "retry_status"
    if decision == "superseded":
        return "own_new_request"
    if decision in ("cancel", "cancelled", "expire_and_notify_provider", "expired", "no_retry"):
        return "make_a_new_request"
    raise ValueError(f"not a re-ask decision: {decision}")


# Why a recall was not honoured.
RECALL_REFUSAL_REASONS = ["recall_too_late", "recall_unknown_message"]
ACK_STATES = ["collected", "filed", "refused", "recalled", "recall_refused"]


def is_int(value):
    """An integer in 0..2^53-1 (never a bool, never a float such as 1.0)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INT


def over_ceiling(obj, limit):
    """Each signed object's ceiling counts its canonical payload bytes, checked before the field
    rules: the field limits alone do not bound the whole (a line feed in a text field is two
    bytes once escaped), and a parser never works through an oversized object field by field."""
    return len(canonical(obj)) > LIMITS[limit]


def version_ok(obj):
    """`v` is exactly the integer 1: not true, not 1.0, not "1", not null."""
    return "v" in obj and is_int(obj["v"]) and obj["v"] == VERSION


def id_text(value):
    return isinstance(value, str) and bool(ID_TEXT.fullmatch(value))


def uuid4(value):
    return isinstance(value, str) and bool(UUID4.fullmatch(value))


def hex64(value):
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def check_text(text, *, name=False):
    """Text the app may show: NFC, one line feed allowed in a body, no other control, format,
    separator or private-use characters (C0, C1, bidirectional controls, zero-width, U+2028 and
    U+2029, and the like), and in a name no leading or trailing white space. Code points not yet
    assigned (category Cn) are ALLOWED: refusing them would make the answer depend on each
    implementation's Unicode version. The categories are those of Unicode 16.0. This reference
    uses its runtime's tables (Python 3.12 = Unicode 15.0); no case here depends on a code point
    whose category changed between them."""
    if not isinstance(text, str):
        return "bad_text"
    if unicodedata.normalize("NFC", text) != text:
        return "not_nfc"
    for char in text:
        category = unicodedata.category(char)
        if char == "\n" and not name:
            continue
        if category in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co"):
            return "forbidden_character"
    if name and text != text.strip():
        return "edge_white_space"
    return None


def b64url_decoded_size(text):
    raw = b64url_decode(text)
    return None if raw is None else len(raw)


def check_times(created_at, expires_at, now):
    """The lifetime rules with a clock: created no later than the skew allowance ahead, not older
    than the longest lifetime, and not yet expired."""
    if not is_int(created_at) or not is_int(expires_at) or not is_int(now):
        return "bad_number"
    if expires_at <= created_at:
        return "bad_lifetime"
    if expires_at - created_at > LIMITS["lifetime_max_seconds"]:
        return "lifetime_too_long"
    if created_at > now + LIMITS["created_skew_seconds"]:
        return "bad_time"
    if expires_at <= now:
        return "expired"
    return None


def check_request_ref(value, anytime):
    """A send names the upload request it answers: 22 characters of base64url, the clinic's own
    random handle. `null` (a message without a request) is refused (request_required) unless the
    clinic's any-time switch is on (module `patient_send_any_time`, capability `anytime_send`,
    off by default and off with no stored value)."""
    if value is None:
        return None if anytime else "request_required"
    if not isinstance(value, str) or not OPAQUE_REF.fullmatch(value):
        return "bad_ref"
    return None


def check_outer(obj, working=PHASES["phase1"], now=None, anytime=False):
    """None when the outer record is acceptable, else the first reason (a stable name)."""
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != OUTER_FIELDS:
        return "unknown_or_missing_field"
    if over_ceiling(obj, "outer_max_bytes"):
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-outer" or obj["kind"] not in ("message", "documents"):
        return "bad_type"
    if not uuid4(obj["message_id"]):
        return "bad_id"
    for field in ("clinic_id", "recipient_id", "device_key_id", "sealed_key_kid"):
        if not id_text(obj[field]):
            return "bad_id"
    reason = check_request_ref(obj["request_ref"], anytime)
    if reason:
        return reason
    for field in ("chain_head", "envelope_sha256"):
        if not hex64(obj[field]):
            return "bad_hash"
    if b64url_decoded_size(obj["sealed_key"]) != LIMITS["sealed_key_bytes"]:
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
        if obj["expires_at"] - obj["created_at"] > LIMITS["lifetime_max_seconds"]:
            return "lifetime_too_long"
    if not min_sealed_envelope_size() <= obj["envelope_size"] <= LIMITS["envelope_sealed_max"]:
        return "envelope_size"
    items = obj["attachments"]
    # is_int first: Python's True == 1 would otherwise let a boolean through the comparisons.
    if not is_int(obj["attachment_count"]):
        return "bad_number"
    if not isinstance(items, list) or len(items) != obj["attachment_count"]:
        return "attachment_count"
    if len(items) > LIMITS["attachments_max"]:
        return "too_many_attachments"
    if (obj["kind"] == "message") != (len(items) == 0):
        return "kind_mismatch"
    chunks = 0
    size = obj["envelope_size"]
    seen = set()
    chunk = LIMITS["chunk_plain_max"] + LIMITS["aead_tag"]
    for position, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != VISIBLE_ATTACHMENT_FIELDS:
            return "unknown_or_missing_field"
        if not is_int(item["index"]):
            return "bad_number"
        if item["index"] != position:
            return "attachment_order"
        if not uuid4(item["attachment_id"]):
            return "bad_id"
        if item["attachment_id"] in seen:
            return "duplicate_attachment_id"
        seen.add(item["attachment_id"])
        if not hex64(item["chain_head"]):
            return "bad_hash"
        count = item["chunk_count"]
        if not is_int(count) or not 1 <= count <= LIMITS["chunks_per_attachment_max"]:
            return "bad_chunk_count"
        if not is_int(item["size"]):
            return "bad_size"
        # Every chunk but the last is full: the sealed size is bounded on both sides by the count.
        if not (count - 1) * chunk + LIMITS["aead_tag"] + 1 <= item["size"] <= count * chunk:
            return "bad_size"
        if item["size"] > working["attachment_max_bytes"] + count * LIMITS["aead_tag"]:
            return "too_large"
        chunks += count
        size += item["size"]
    if chunks != obj["chunk_total"] or size != obj["total_size"]:
        return "totals_mismatch"
    if obj["total_size"] > working["message_max_bytes"] + LIMITS["envelope_sealed_max"]:
        return "too_large"
    return None


def check_envelope(obj, working=PHASES["phase1"], anytime=False):
    """None when the (decrypted, signature-checked elsewhere) envelope is acceptable."""
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != ENVELOPE_FIELDS:
        return "unknown_or_missing_field"
    if obj["typ"] != "mycarlos-send-envelope":
        return "bad_type"
    for field in ("message_id", "conversation_id"):
        if not uuid4(obj[field]):
            return "bad_id"
    # v1 has no replies (in_reply_to is null), so every message starts its own conversation.
    if obj["conversation_id"] != obj["message_id"]:
        return "bad_conversation"
    for field in ("clinic_id", "recipient_id", "device_key_id"):
        if not id_text(obj[field]):
            return "bad_id"
    reason = check_request_ref(obj["request_ref"], anytime)
    if reason:
        return reason
    if obj["in_reply_to"] is not None:
        return "reply_not_supported"  # reserved: null in v1
    if not is_int(obj["created_at"]) or not is_int(obj["expires_at"]):
        return "bad_number"
    if obj["expires_at"] <= obj["created_at"]:
        return "bad_lifetime"
    if obj["expires_at"] - obj["created_at"] > LIMITS["lifetime_max_seconds"]:
        return "lifetime_too_long"
    body = obj["body"]
    if not isinstance(body, str) or len(body.encode("utf-8")) > LIMITS["body_max_bytes"]:
        return "body_too_long"
    reason = check_text(body)
    if reason:
        return "body_" + reason
    items = obj["attachments"]
    if not isinstance(items, list) or len(items) > LIMITS["attachments_max"]:
        return "too_many_attachments"
    # Empty means only White_Space characters, in a body with no attachment. Python's str.strip
    # is not exactly Unicode White_Space: it also strips U+001C to U+001F. Those are controls,
    # which check_text has already refused above, so no answer here depends on the difference.
    if not body.strip() and not items:
        return "empty_message"
    seen = set()
    total = 0
    for item in items:
        if not isinstance(item, dict) or set(item) != ATTACHMENT_FIELDS:
            return "unknown_or_missing_field"
        if not uuid4(item["attachment_id"]):
            return "bad_id"
        if item["attachment_id"] in seen:
            return "duplicate_attachment_id"
        seen.add(item["attachment_id"])
        name = item["name"]
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= LIMITS["name_max_chars"]
            or any(c in name for c in "/\\:\x00")
            or name in (".", "..")
        ):
            return "bad_name"
        reason = check_text(name, name=True)
        if reason:
            return "name_" + reason
        if item["media_type"] not in working["media_types"]:
            return "type_not_allowed"
        if not is_int(item["size"]) or not 1 <= item["size"] <= working["attachment_max_bytes"]:
            return "too_large"
        total += item["size"]
        if not hex64(item["sha256"]) or not hex64(item["chain_head"]):
            return "bad_hash"
        if item["chunk_size"] != LIMITS["chunk_plain_max"]:
            return "bad_chunk_size"
        if not is_int(item["chunk_count"]):
            return "bad_chunk_count"
        if item["chunk_count"] != -(-item["size"] // item["chunk_size"]):
            return "bad_chunk_count"
        prov = item["provenance"]
        if not isinstance(prov, dict) or prov.get("kind") not in (
            "patient-original",
            "clinic-signed-copy",
        ):
            return "bad_provenance"
        if prov["kind"] == "patient-original":
            if set(prov) != {"kind"}:
                return "bad_provenance"
        else:
            if set(prov) != {"kind", "delivery_id", "manifest"}:
                return "bad_provenance"
            if not uuid4(prov["delivery_id"]):
                return "bad_id"
            manifest = prov["manifest"]
            if (
                not isinstance(manifest, str)
                or len(manifest.encode()) > LIMITS["manifest_max_bytes"]
                or not MANIFEST_RE.fullmatch(manifest)
            ):
                return "bad_manifest"
            if item["media_type"] != "application/pdf":
                return "type_not_allowed"
    if total > working["message_max_bytes"]:
        return "too_large"
    return None


def check_pair(outer, envelope):
    """CARLOS's check after opening: the envelope (signed) and the outer record (what the portal
    held) describe the same message. The signed envelope's chain heads are the ones that count."""
    if outer["message_id"] != envelope["message_id"]:
        return "pair_message"
    for field in (
        "clinic_id",
        "recipient_id",
        "device_key_id",
        "created_at",
        "expires_at",
        "request_ref",
    ):
        if outer[field] != envelope[field]:
            return "pair_" + field
    if outer["attachment_count"] != len(envelope["attachments"]):
        return "pair_attachment_count"
    for visible, described in zip(outer["attachments"], envelope["attachments"], strict=True):
        if (
            visible["attachment_id"] != described["attachment_id"]
            or visible["chain_head"] != described["chain_head"]
            or visible["chunk_count"] != described["chunk_count"]
            or visible["size"] != sealed_size(described["size"])
        ):
            return "pair_attachment"
    return None


def check_ack(obj):
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != ACK_FIELDS:
        return "unknown_or_missing_field"
    if over_ceiling(obj, "ack_max_bytes"):
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-ack" or obj["state"] not in ACK_STATES:
        return "bad_type"
    needs_reason = obj["state"] in ("refused", "recall_refused")
    if needs_reason != (obj["reason"] is not None):
        return "reason_mismatch"
    allowed = REFUSAL_REASONS if obj["state"] == "refused" else RECALL_REFUSAL_REASONS
    if needs_reason and obj["reason"] not in allowed:
        return "bad_reason"
    # A filed message says it passed the scan, a scan refusal says it failed, nothing else says
    # anything about the scan (Q5: nothing is released unscanned).
    if obj["scan"] != ack_scan(obj["state"], obj["reason"]):
        return "scan_mismatch"
    for field in ("message_id",):
        if not uuid4(obj[field]):
            return "bad_id"
    for field in ("clinic_id", "recipient_id", "device_key_id", "kid"):
        if not id_text(obj[field]):
            return "bad_id"
    # The handle is the clinic's own and random: never derived from a chart or message id.
    if not isinstance(obj["ref"], str) or not OPAQUE_REF.fullmatch(obj["ref"]):
        return "bad_ref"
    if not hex64(obj["chain_head"]):
        return "bad_hash"
    if not is_int(obj["at"]) or obj["at"] < 0:
        return "bad_number"
    return None


def check_recall(obj):
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != RECALL_FIELDS:
        return "unknown_or_missing_field"
    if over_ceiling(obj, "recall_max_bytes"):
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-recall":
        return "bad_type"
    if not uuid4(obj["message_id"]):
        return "bad_id"
    for field in ("clinic_id", "recipient_id", "device_key_id"):
        if not id_text(obj[field]):
            return "bad_id"
    if not hex64(obj["chain_head"]):
        return "bad_hash"
    if not is_int(obj["at"]) or obj["at"] < 0:
        return "bad_number"
    return None


def check_recall_binding(recall, outer):
    """CARLOS's check that a verified recall is about THIS message: every identifying field equal
    to the outer record's (the recall's device_key_id must be the message's)."""
    for field in ("message_id", "chain_head", "clinic_id", "recipient_id", "device_key_id"):
        if recall[field] != outer[field]:
            return "recall_" + field
    return None


def check_inbox_key(obj, now, *, link_clinic_id=CLINIC_ID, known=None):
    """What the app checks of a clinic inbox key statement (its signature, by a pinned clinic key,
    is checked first, elsewhere) before it seals anything to the key. `known` is what the app has
    persisted for this link, {"serial": n, "kid": k, "revoked_kids": [...]}: the highest serial it
    has ever accepted, the kid that serial named, and every kid it has ever seen revoked. A
    statement below the serial is a rollback (a dishonest portal replaying an older, still-unexpired
    statement); the same serial naming another kid is refused (a serial names one key; the same kid
    at the same serial is a renewal); and a revoked kid is never trusted again, whatever serial a
    later statement gives it. Statements are short-lived (at most 30 days, re-signed by
    key-publish), so expiry is the real revocation channel for a device that has not seen the
    revocation."""
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != INBOX_KEY_FIELDS:
        return "unknown_or_missing_field"
    if over_ceiling(obj, "inbox_key_statement_max_bytes"):
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-inbox-key" or obj["status"] not in ("active", "revoked"):
        return "bad_type"
    for field in ("clinic_id", "kid", "signer_kid"):
        if not id_text(obj[field]):
            return "bad_id"
    if b64url_decoded_size(obj["public_key"]) != 32:
        return "bad_public_key"
    raw = b64url_decode(obj["public_key"])
    if obj["kid"] != inbox_key_kid(raw):
        return "kid_mismatch"
    if obj["clinic_id"] != link_clinic_id:
        return "clinic_mismatch"
    if not is_int(obj["serial"]) or obj["serial"] < 1:
        return "bad_serial"
    if known is not None:
        if obj["serial"] < known["serial"]:
            return "serial_rollback"
        if obj["status"] == "active" and obj["kid"] in known["revoked_kids"]:
            return "revoked_wins"
        if obj["serial"] == known["serial"] and obj["kid"] != known["kid"]:
            return "serial_reused"
    if not is_int(obj["not_before"]) or not is_int(obj["not_after"]):
        return "bad_number"
    if obj["not_after"] <= obj["not_before"]:
        return "bad_validity"
    if obj["not_after"] - obj["not_before"] > LIMITS["inbox_key_validity_max_days"] * 86_400:
        return "validity_too_long"
    if obj["status"] == "revoked":
        return "revoked"
    if now < obj["not_before"]:
        return "not_yet_valid"
    if now >= obj["not_after"]:
        return "expired"
    return None


def check_request(
    obj,
    now=None,
    *,
    link_clinic_id=CLINIC_ID,
    link_recipient_id=RECIPIENT_ID,
    working=PHASES["phase1"],
):
    """What the app checks of an upload request, after its signature (by a pinned clinic key) and
    its canonical bytes have verified and it has been opened with the device's own key. A request
    that fails here is not shown as a request."""
    if not isinstance(obj, dict):
        return "not_object"
    if "v" in obj and not version_ok(obj):
        return "unsupported_version"
    if set(obj) != REQUEST_FIELDS:
        return "unknown_or_missing_field"
    if over_ceiling(obj, "request_max_bytes"):
        return "object_too_large"
    if obj["typ"] != "mycarlos-send-request":
        return "bad_type"
    if not isinstance(obj["request_ref"], str) or not OPAQUE_REF.fullmatch(obj["request_ref"]):
        return "bad_ref"
    for field in ("clinic_id", "recipient_id", "kid"):
        if not id_text(obj[field]):
            return "bad_id"
    if obj["clinic_id"] != link_clinic_id:
        return "clinic_mismatch"
    if obj["recipient_id"] != link_recipient_id:
        return "recipient_mismatch"
    provider = obj["provider"]
    if (
        not isinstance(provider, str)
        or not 1 <= len(provider) <= LIMITS["request_provider_max_chars"]
    ):
        return "bad_provider"
    reason = check_text(provider, name=True)
    if reason:
        return "provider_" + reason
    for field in ("need", "why"):
        words = obj[field]
        # str.strip also strips U+001C to U+001F, which are not Unicode White_Space. So words of
        # only those controls are `<field>_empty` here, where an implementation that follows the
        # contract's White_Space says `<field>_forbidden_character`. Both refuse; the reason name
        # differs, and no case in the fixture has such words.
        if not isinstance(words, str) or not words.strip():
            return field + "_empty"
        if len(words.encode("utf-8")) > LIMITS["request_words_max_bytes"]:
            return field + "_too_long"
        reason = check_text(words)
        if reason:
            return field + "_" + reason
    if not is_int(obj["created_at"]) or not is_int(obj["expires_at"]):
        return "bad_number"
    if obj["expires_at"] <= obj["created_at"]:
        return "bad_lifetime"
    if obj["expires_at"] - obj["created_at"] > LIMITS["request_lifetime_max_seconds"]:
        return "lifetime_too_long"
    if not is_int(obj["max_files"]) or not 1 <= obj["max_files"] <= LIMITS["attachments_max"]:
        return "bad_limit"
    if not is_int(obj["max_bytes"]) or not 1 <= obj["max_bytes"] <= working["message_max_bytes"]:
        return "bad_limit"
    if now is not None:
        if obj["created_at"] > now + LIMITS["created_skew_seconds"]:
            return "bad_time"
        if obj["expires_at"] <= now:
            return "expired"
    return None


def request_state_now(row, now):
    """The state a request is really in at `now`: an open request past its time is expired, and a
    reservation whose send went quiet for the idle period is open again (unless the request has
    run out). A reservation still holding keeps the request from expiring under the upload."""
    state = row["state"]
    if state == "reserved" and now - row["reserved_at"] > LIMITS["reservation_idle_seconds"]:
        state = "open"
    if state == "open" and now >= row["expires_at"]:
        return "expired"
    return state


def portal_admit(
    outer,
    row,
    now,
    *,
    recipient_id=RECIPIENT_ID,
    requested=True,
    anytime=False,
    cancelled_messages=(),
):
    """What the portal does with a create (POST /sends) for the request it names. `row` is the
    portal's own row for that request_ref, or None. `requested` and `anytime` are the clinic's two
    switches as the portal reads them (modules `patient_send_requested`, default on, and
    `patient_send_any_time`, default off). Returns one of: created, same_record, request_required,
    request_limit, not_found.

    With the requested switch off, every send that names a request gets the one closed-window 404,
    whatever the row says: the row is kept ("off never deletes") and is answerable again if the
    switch comes back on before it expires.

    `not_found` is ONE answer (404, the same body) for every way a window can be shut or absent:
    no such request, another account's request, a request already used, one withdrawn, one that
    ran out, one reserved by another send. It says nothing about which, so a closed window never
    shows whether the request ever existed. `request_limit` is only answered for a live request of
    this device's own recipient, which the device already knows.

    A MODEL of one request row, enough to prove there are never two completed sends for one window.
    It leaves out what the contract states elsewhere, and an implementation must still do it:
    - ids, reservations and tombstones are per (device, message_id), not per message_id ("Ids are
      scoped to the device"; `reserved_by` here stands for that pair);
    - the device assertion and the ids against the device, including 403 recipient_mismatch, are
      checked BEFORE this lookup ("The portal checks", Routes);
    - the same message_id with a different outer record is 409 send_conflict, before this lookup
      (the idempotency table); only a byte-for-byte retry reaches same_record;
    - a cancelled id is a tombstone for good: `cancelled_messages` carries every id the portal
      cancelled, for any reason (rules 3 and 5)."""
    if outer["message_id"] in cancelled_messages:
        # A message the portal cancelled (a lost window at complete or part, or the app's own
        # cancel) is a tombstone: its id is never recreated, so a create retried for it is
        # 410 gone, whatever state the request is in. The app starts a NEW message_id.
        return "gone"
    ref = outer["request_ref"]
    if ref is None:
        return "created" if anytime else "request_required"
    if not requested:
        return "not_found"
    if row is None or row["recipient_id"] != recipient_id or row["request_ref"] != ref:
        return "not_found"
    state = request_state_now(row, now)
    mine = row["reserved_by"] == outer["message_id"]
    if mine and state in ("reserved", "submitted"):
        return "same_record"  # the same send again: a retry is answered, never a second window
    if mine and state == "open" and row["state"] == "reserved":
        # The same send retried after its own reservation lapsed (idle) and nobody took the
        # window: the message row is reused (nothing new is stored) and the reservation is taken
        # again. If another send took it, or the request ran out, this is the one 404 below.
        return "same_record"
    if state != "open":
        return "not_found"
    # max_bytes counts the files' PLAINTEXT bytes (what staff and the patient mean by a size). The
    # portal sees only sealed sizes, each chunk 16 bytes larger, so it allows that much on top;
    # CARLOS checks the plaintext itself after opening (request_limit_exceeded).
    sealed_files = outer["total_size"] - outer["envelope_size"]
    allowed = row["max_bytes"] + LIMITS["aead_tag"] * outer["chunk_total"]
    if outer["attachment_count"] > row["max_files"] or sealed_files > allowed:
        return "request_limit"
    return "created"


def portal_complete(row, message_id, now):
    """What the portal does with `complete` for a send, under the request row's lock (the same lock
    a staff withdrawal and the expiry sweep take, so exactly one of them wins). Returns
    (answer, new_row): received (the window becomes submitted), complete_again (the same send
    completing a second time: 200, unchanged) or window_lost.

    `complete` succeeds ONLY while the request is reserved by THIS message and the reservation has
    not lapsed (`reserved_at` is the time of the last part this send stored). Anything else is
    `window_lost`: the same 404 as any closed window, the message goes to cancelled and its parts
    are deleted. A lapsed reservation is lost even if nobody else has taken the window yet, so the
    answer never depends on a race with another send, and there are never two completed sends for
    one window."""
    if row is None:
        return "window_lost", row
    if row["state"] == "submitted" and row["reserved_by"] == message_id:
        return "complete_again", row
    state = request_state_now(row, now)
    if state == "reserved" and row["reserved_by"] == message_id:
        return "received", {**row, "state": "submitted"}
    return "window_lost", row


def portal_withdraw(row, now):
    """What the portal does when CARLOS withdraws a request, under the same row lock. Returns
    (answer, new_row): withdrawn, withdrawn_again, already_submitted, already_declined (the patient
    declined it: 200, unchanged) or nothing_to_do (the request has already run out)."""
    if row is None:
        return "not_found", row
    if row["state"] == "withdrawn":
        return "withdrawn_again", row
    if row["state"] == "submitted":
        return "already_submitted", row
    if row["state"] == "declined":
        return "already_declined", row
    if request_state_now(row, now) == "expired":
        return "nothing_to_do", row
    return "withdrawn", {**row, "state": "withdrawn"}


def portal_decline(row, now, *, recipient_id=RECIPIENT_ID, requested=True):
    """What the portal does when the patient declines a request (POST
    /api/mycarlos/upload-requests/{request_ref}/decline, no body, no reason), under the request
    row's lock (the same lock complete, a staff withdrawal and the expiry sweep take). Returns
    (answer, new_row): declined (200), declined_again (200, nothing written), send_in_progress
    (409: a send holds the reservation; the app cancels its upload first) or not_found (the one
    closed-window 404: unknown, another account's, submitted, withdrawn, expired, or the requested
    switch off)."""
    if not requested or row is None or row["recipient_id"] != recipient_id:
        return "not_found", row
    state = request_state_now(row, now)
    if state == "declined":
        return "declined_again", row
    if state == "reserved":
        return "send_in_progress", row
    if state != "open":
        return "not_found", row
    return "declined", {**row, "state": "declined", "reserved_by": None, "reserved_at": None}


def portal_step(row, step, now):
    """One operation on a request row, for the sequence cases: ("create", message_id),
    ("part", message_id), ("complete", message_id), ("withdraw",), ("decline",) or
    ("cancel", message_id). Returns (answer, new_row). `part` refreshes the reservation like any
    stored part.

    The request row only: a `cancel` after complete is 409 use_recall and leaves the row as it is
    (the message row's own lock and state decide that answer, see the idempotency table), and a
    cancelled message becomes a tombstone (see portal_admit)."""
    kind = step[0]
    if kind == "create":
        outer = {
            "request_ref": row["request_ref"],
            "message_id": step[1],
            "attachment_count": 1,
            "chunk_total": 1,
            "total_size": 1_000,
            "envelope_size": 100,
        }
        answer = portal_admit(outer, row, now)
        # The first create takes the reservation, and a retry takes it again only after it lapsed
        # (the request then reads as open). A retry while the reservation still holds writes
        # nothing, so it does not refresh reserved_at: only a stored part keeps a send alive.
        if answer == "created" or (
            answer == "same_record" and request_state_now(row, now) == "open"
        ):
            return answer, {**row, "state": "reserved", "reserved_by": step[1], "reserved_at": now}
        return answer, row
    if kind == "part":
        if request_state_now(row, now) == "reserved" and row["reserved_by"] == step[1]:
            return "stored", {**row, "reserved_at": now}
        return "not_found", row
    if kind == "complete":
        return portal_complete(row, step[1], now)
    if kind == "withdraw":
        return portal_withdraw(row, now)
    if kind == "decline":
        return portal_decline(row, now)
    if kind == "cancel":
        if row["state"] == "submitted" and row["reserved_by"] == step[1]:
            # This send already completed: cancel is refused (409 use_recall, the idempotency
            # table) and nothing changes; only a recall can take it back now.
            return "use_recall", row
        if request_state_now(row, now) == "reserved" and row["reserved_by"] == step[1]:
            return "cancelled", {**row, "state": "open", "reserved_by": None, "reserved_at": None}
        return "cancelled", row
    raise ValueError(kind)


# What the patient sees and what each means. `by` says who can make the claim true: the app, the
# portal (an unsigned claim the device cannot verify) or the clinic system (signed, verified against
# the link's pinned clinic keys). The words never say read, seen or reviewed.
STATES = {
    "queued": {
        "by": "app",
        "means": "kept in the sent record; nothing has been sent yet",
        "never_means": "that anything left this device",
    },
    "sending": {
        "by": "app",
        "means": "parts are being uploaded in this run of the app",
        "never_means": "that the portal has all of it",
    },
    "received": {
        "by": "portal-claim",
        "means": "the portal says it holds every part and that the chain it can recompute matches",
        "never_means": "that the clinic has it, or that the portal's check protects against "
        "the portal",
    },
    "collected": {
        "by": "clinic-signed",
        "means": "the clinic's system fetched, opened and checked the message",
        "never_means": "filed, seen or read by anyone",
    },
    "filed": {
        "by": "clinic-signed",
        "means": "stored in the clinic's pending-review queue for staff, not yet in a chart",
        "never_means": "that any staff member has read, reviewed or acted on it",
    },
    "refused": {
        "by": "clinic-signed, or portal-claim before the clinic collected it",
        "means": "not accepted, for one reason from a fixed list; nothing is kept",
        "never_means": "a judgement about the content",
    },
    "expired": {
        "by": "portal-claim or app, only before the clinic collected it",
        "means": "the time ran out before the clinic's system collected it; the portal deleted it",
        "never_means": "that it was delivered; after a signed collected only the clinic's signed "
        "answer ends the message",
    },
    "recalled": {
        "by": "clinic-signed",
        "means": "removed from the pending queue before it was accepted into a chart",
        "never_means": "that nobody saw it",
    },
    "cancelled": {
        "by": "app and portal, before the upload was completed",
        "means": "the upload was stopped and everything deleted",
        "never_means": "anything about a message that was completed",
    },
}
# `recall requested` is a mark on received, collected or filed, not a state of its own.
TRANSITIONS = {
    "queued": ["sending", "cancelled"],
    "sending": ["received", "cancelled", "expired", "refused"],
    "received": ["collected", "refused", "expired", "recalled"],
    "collected": ["filed", "refused", "recalled"],
    "filed": ["recalled"],
    "refused": [],
    "expired": [],
    "recalled": [],
    "cancelled": [],
}
# The upload request (the clinic asks first). The portal keeps these states; the clinic's system
# keeps its own copy and is the authority on withdrawal.
REQUEST_STATES = {
    "open": {
        "by": "portal-claim",
        "means": "the clinic asked, the window has not been used and has not run out",
        "never_means": "that the patient has seen it",
    },
    "reserved": {
        "by": "portal-claim",
        "means": "one send is uploading against it; no other send can use the window",
        "never_means": "that anything has reached the clinic",
    },
    "submitted": {
        "by": "portal-claim",
        "means": "a send finished uploading against it; the window is used and closed for good",
        "never_means": "that the clinic has collected, filed or read it",
    },
    "withdrawn": {
        # The clinic's own record for CARLOS; no signed withdrawal reaches the device, which hears
        # every request state from the portal and shows this one only as "this request is closed".
        "by": "clinic-record; portal-claim on the device",
        "means": "the clinic took the request back before it was used",
        "never_means": "anything about a send that had already finished",
    },
    "expired": {
        "by": "portal-claim",
        "means": "the time ran out before any send used the window",
        "never_means": "that the patient did anything wrong",
    },
    "declined": {
        "by": "portal-claim",
        "means": (
            "the patient said they will not send anything for this request; the window is closed"
        ),
        "never_means": "a reason (none is asked or kept), or anything about the patient's health",
    },
}
REQUEST_TRANSITIONS = {
    "open": ["reserved", "withdrawn", "expired", "declined"],
    "reserved": ["open", "submitted", "withdrawn"],
    "submitted": [],
    "withdrawn": [],
    "expired": [],
    "declined": [],
}
RULES = {
    "request_single_use": (
        "a request is a window for ONE send: the first create against an open request reserves it "
        "in the same transaction that stores the outer record; complete turns the reservation into "
        "submitted and the window never opens again; a cancel before complete, or an idle "
        "reservation, opens it again until it expires; a second patient send needs a new request"
    ),
    "request_closed_answer": (
        "a send against a request that is unknown, another account's, used, withdrawn, expired, "
        "declined or reserved by another send, or made while the clinic's requested switch is off, "
        "gets one answer, 404, with the same body for all of them: the refusal says nothing about "
        "whether the request exists"
    ),
    "request_required": (
        "a send that answers a request names its live request_ref in its outer record and, sealed, "
        "in its signed envelope, and the two must be equal; a null request_ref is an any-time "
        "message, accepted only while the clinic's any-time switch (patient_send_any_time) is on, "
        "which it is not by default nor with no stored value, and otherwise refused "
        "(request_required); an any-time message lands in the shared clinic queue"
    ),
    "two_clinic_switches": (
        "the clinic's two switches are independent modules: patient_send_requested (default on) "
        "and patient_send_any_time (default off, also with no stored value), each under the "
        "deployment ceiling; capabilities report them as requested_send and anytime_send. Off "
        "never deletes: every route of the module answers as a closed window, uploads in progress "
        "are lost at their next part or complete, a staff create is 409 module_disabled, and a "
        "send already received still goes to the clinic, which files it only if its own record of "
        "the switches allows it (otherwise a signed refused, request_required)"
    ),
    "decline": (
        "the patient may decline an open request of their own account (no body, no reason asked "
        "or kept): it becomes declined, final; the same decline again is 200 with nothing written; "
        "a reserved request is 409 send_in_progress (the app cancels its upload first); anything "
        "else, or the requested switch off, is the one closed-window 404. "
        "Decline takes the request "
        "row's lock like complete, a withdrawal and the expiry sweep; a withdrawal of a declined "
        "request has nothing to do. CARLOS learns of declines and expiries through the closed-"
        "requests job route"
    ),
    "refused_answer_closes_request": (
        "the portal's request is submitted when the message completes and never reopens, so a "
        "signed refused of an AUTHENTICATED answer (the envelope signature verified against an "
        "accepted device of this recipient; the signed request_ref names an open request CARLOS "
        "issued for this recipient) for an allow-listed reason closes CARLOS's request row as "
        "answer_refused, with the reason, in the same transaction as the refusal, and the "
        "requesting provider is told to make a new request (chain_mismatch and hash_mismatch "
        "worded as damage on the way); every other refusal, including any decided before the "
        "signature verified and the clinic-state reasons, leaves the request open and shows the "
        "provider nothing; a request held submitted with no answer still expires on CARLOS's side "
        "at its own expires_at"
    ),
    "no_extensions": (
        "expires_at, max_files and max_bytes are fixed when the request is made (default 3 files "
        "and 7 days; at most 10 files and 30 days); more time or more files is a new request"
    ),
    "complete_needs_the_window": (
        "complete succeeds only while the request is reserved by THIS message and the reservation "
        "has not lapsed (reserved_at is the time of the last part this send stored); otherwise it "
        "is the same 404 as any closed window, the message goes to cancelled and its parts are "
        "deleted. A lapsed reservation is lost even if nobody else has taken the window, so the "
        "answer never depends on a race, and there are never two completed sends for one window"
    ),
    "complete_vs_withdraw": (
        "complete, a staff withdrawal and the expiry sweep all lock the REQUEST row first, so "
        "exactly one wins: complete first gives received and the withdrawal then gets 409 "
        "already_submitted; withdrawal first gives 200 withdrawn and complete then gets the 404 "
        "(window lost, message cancelled, parts deleted)"
    ),
    "create_retry_after_lapse": (
        "a create retried with the same message_id and the same outer record is always 200 and "
        "stores nothing new; if its reservation had lapsed and the request is still open the "
        "reservation is taken again (the only write); if another send took the window, or the "
        "request ran out, it is the one 404 and the message is cancelled"
    ),
    "clinic_files_only_what_it_asked": (
        "CARLOS files a message only if the request_ref names a request it issued for that "
        "recipient that is not withdrawn and not already answered by another message; otherwise a "
        "signed refused (no_such_request, request_closed, request_required or "
        "request_limit_exceeded); the portal's checks are not relied on, a dishonest portal can "
        "skip them"
    ),
    "after_a_signed_collected": (
        "only the clinic's signed filed, refused or recalled ends the message; the portal's "
        "unsigned refused or expired is shown as 'the portal says ...' and changes nothing; the "
        "clinic's system enforces expires_at itself (a signed refused with reason expired)"
    ),
    "cancel_vs_complete": (
        "one row lock on the message: the first wins; a cancel after complete is 409 use_recall, a "
        "complete after cancel is 409 cancelled"
    ),
    "recall_vs_accept": (
        "the clinic's recall handling and its accept-into-chart take the same row lock on the "
        "inbound row: the first wins and the loser reads the other's result (recalled, or "
        "recall_refused with reason recall_too_late)"
    ),
    "recall": (
        "a recall is a device-signed object (message_id, chain_head, clinic_id); the portal relays "
        "it, the clinic verifies the signature against its accepted-device table and the chain "
        "head against its own record, then answers with a signed recalled or recall_refused"
    ),
    "recall_before_collect": (
        "a recall can reach the clinic before it has claimed the message: the clinic's system "
        "stores the verified recall keyed by (device, message_id, chain_head), and a later claim "
        "of that message is answered with a signed recalled and nothing is filed; the portal also "
        "withholds a message from claim while a recall is pending. recall_unknown_message is "
        "never the answer for a message the portal still holds; it is for a (device, message_id, "
        "chain_head) the clinic has never held and the portal no longer holds either"
    ),
    "recall_binding": (
        "the recall's device_key_id, clinic_id, recipient_id, message_id and chain_head must all "
        "equal those of the message it names, or it is ignored (never acted on, never an ack)"
    ),
    "key_revoked": (
        "a message sealed to a kid the clinic has revoked, with created_at after the revocation, "
        "is refused with a signed refused / key_revoked; a message created before the revocation "
        "is still opened (the clinic holds the key). created_at is the sending device's own "
        "signed claim, so the exception is bounded by the lifetime: expires_at is at most 7 days "
        "after created_at and an expired message is refused, so from 7 days after the "
        "revocation everything sealed to the revoked key is refused"
    ),
    "interrupted_send": (
        "the content key lives only in memory: a restart, a lock or a crash ends the send. The "
        "app cancels what the portal holds and the patient sends again as a NEW message_id, so a "
        "nonce is never used twice under one key"
    ),
}

# What every verifier does, in this order, to every signed or sealed object. Refusing early on the
# bytes means a later field check never runs on something that was not the signed object.
CHECK_ORDER = [
    "1 the compact form splits at its one '.' and each half is unpadded, canonical base64url "
    "(re-encoding the decoded bytes gives the same text) (not_base64url); nothing is parsed yet",
    "2 the signature verifies over frame(domain, the decoded payload bytes)",
    "3 the payload is valid UTF-8 JSON with no float, NaN, Infinity, lone surrogate, integer "
    "outside 0..2^53-1 (not_json, bad_number)",
    "4 canonical(parse(payload)) == payload byte for byte (not_canonical)",
    "5 v is exactly the integer 1 (unsupported_version), before any other field is read",
    "6 exactly the listed fields, then the field rules (unknown_or_missing_field, ...)",
]

ROUTES = [
    ["GET", "/api/mycarlos/send-capabilities", "device assertion", "200; 404 when not enabled"],
    [
        "POST",
        "/api/mycarlos/sends",
        "device assertion; body is the canonical outer record, naming a live request_ref",
        "201, 200, 404 (no live request: one answer for every closed window), "
        "409 send_conflict, 410 gone, 422 (incl. request_required, request_limit)",
    ],
    [
        "PUT",
        "/api/mycarlos/sends/{message_id}/envelope",
        "device assertion; body the sealed envelope",
        "200, 404 (window lost), 409 chunk_conflict, 413",
    ],
    [
        "PUT",
        "/api/mycarlos/sends/{message_id}/attachments/{a}/chunks/{n}",
        "device assertion; body one sealed chunk (header X-Chunk-SHA256); a stored part refreshes "
        "the reservation",
        "200, 404 (window lost), 409 chunk_conflict, 413",
    ],
    [
        "GET",
        "/api/mycarlos/sends/{message_id}",
        "device assertion",
        "200 with state, and for each part whether it is held and its SHA-256; 404",
    ],
    [
        "POST",
        "/api/mycarlos/sends/{message_id}/complete",
        "device assertion; empty body",
        "200 received; 404 (window lost: same answer as any closed window; the message is "
        "cancelled); 409 cancelled; 422 chain_mismatch",
    ],
    [
        "POST",
        "/api/mycarlos/sends/{message_id}/cancel",
        "device assertion; empty body; only before complete",
        "200 cancelled; 409 use_recall",
    ],
    [
        "POST",
        "/api/mycarlos/sends/{message_id}/recall",
        "device assertion; body the device-signed recall (compact)",
        "200 recall_requested; 409 gone",
    ],
    ["GET", "/api/mycarlos/sends", "device assertion; ?after&limit (at most 50)", "200"],
    [
        "GET",
        "/api/mycarlos/upload-requests",
        "device assertion; ?after&limit (at most 50)",
        "200 the device's own requests: sealed signed object, state, expiry; 404 when not enabled "
        "or the requested switch is off",
    ],
    [
        "POST",
        "/api/mycarlos/upload-requests/{request_ref}/decline",
        "device assertion; no body, no reason",
        "200 declined or again; 404 (the closed-window answer); 409 send_in_progress",
    ],
    [
        "POST",
        "/internal/carlos/patients/{demographic_no}/upload-requests",
        "staff assertion, portal.upload_request.manage; body the opaque fields and the sealed "
        "request, idempotent on request_ref",
        "201, 200 same request again, 409 request_conflict (different body for the same "
        "request_ref), 409 module_disabled (the requested switch is off), 404, 422",
    ],
    [
        "GET",
        "/internal/carlos/patients/{demographic_no}/upload-requests",
        "staff assertion, portal.upload_request.manage",
        "200 the patient's latest requests with their portal state",
    ],
    [
        "POST",
        "/internal/carlos/upload-requests/{request_ref}/withdraw",
        "staff assertion, portal.upload_request.manage; empty body",
        "200 withdrawn or again, 409 already_submitted, 404",
    ],
    [
        "POST",
        "/internal/carlos/mycarlos/sends/claim",
        "job upload-sync, portal.upload_request.collect",
        "200 claims with lease tokens",
    ],
    [
        "GET",
        "/internal/carlos/mycarlos/sends/{id}/envelope",
        "job upload-sync, portal.upload_request.collect; lease token",
        "200 octet-stream; 404",
    ],
    [
        "GET",
        "/internal/carlos/mycarlos/sends/{id}/attachments/{a}/chunks/{n}",
        "job upload-sync, portal.upload_request.collect; lease token",
        "200 octet-stream; 404",
    ],
    [
        "POST",
        "/internal/carlos/mycarlos/sends/recalls",
        "job upload-sync, portal.upload_request.collect; body {limit}",
        "200 pending recalls with their device-signed recall objects",
    ],
    [
        "POST",
        "/internal/carlos/mycarlos/sends/{id}/result",
        "job upload-sync, portal.upload_request.collect; lease token or recall",
        "200, 409 lease_expired or conflict, 404",
    ],
    [
        "POST",
        "/internal/carlos/mycarlos/upload-requests/closed",
        "job upload-sync, portal.upload_request.collect; body {after, limit}",
        "200 requests that closed without a send (declined or expired), oldest first, each "
        "request_ref, state and time",
    ],
]

IDEMPOTENCY = [
    [
        "create",
        "first request, against a live request_ref",
        201,
        "created; the request is reserved",
    ],
    [
        "create",
        "same outer record, byte for byte",
        200,
        "nothing new stored; if its reservation had lapsed and the request is still open, the "
        "reservation is taken again",
    ],
    [
        "create",
        "same outer record again, after another send took the window or the request ran out",
        404,
        "the one closed-window answer; the message is cancelled and its parts deleted",
    ],
    [
        "create",
        "a request_ref that is unknown, another account's, used, withdrawn, expired, declined or "
        "reserved by another send, or any request_ref while the requested switch is off",
        404,
        "the same answer and body for all of them: "
        "it says nothing about whether the request exists",
    ],
    ["create", "request_ref null while the any-time switch is off", 422, "request_required"],
    [
        "create",
        "request_ref null while the any-time switch is on",
        201,
        "created; it lands in the shared clinic queue",
    ],
    [
        "create",
        "more files, or more bytes (max_bytes is plaintext: sealed file bytes over max_bytes + "
        "16 x chunk_total), than the live request allows",
        422,
        "request_limit",
    ],
    ["create", "same message_id from this device, different outer record", 409, "send_conflict"],
    [
        "create",
        "a message_id that this device used and the portal has deleted or cancelled (a tombstone), "
        "including one cancelled after a lost window at complete",
        410,
        "gone; never recreated: the app starts a NEW message_id",
    ],
    ["create", "expires_at in the past", 422, "expired"],
    ["create", "created_at more than 300 s ahead of the portal's clock", 422, "bad_time"],
    [
        "any",
        "a message_id that belongs to another device or does not exist",
        404,
        "the same answer: no existence oracle; ids are scoped to the device",
    ],
    ["envelope or chunk", "first time", 200, "stored"],
    ["envelope or chunk", "same bytes again", 200, "nothing written"],
    ["envelope or chunk", "different bytes for the same place", 409, "chunk_conflict"],
    ["complete", "all parts present, chain matches", 200, "state received; request submitted"],
    ["complete", "again, once received", 200, "unchanged"],
    [
        "complete",
        "the request was withdrawn, expired, idle-released or taken by another send meanwhile",
        404,
        "the one closed-window answer; the message is cancelled and its parts deleted; "
        "never a second completed send for the window",
    ],
    ["complete", "a part missing, or a hash that does not chain", 422, "chain_mismatch"],
    ["complete", "after a cancel", 409, "cancelled"],
    [
        "cancel",
        "before complete",
        200,
        "everything deleted, state cancelled; the request is open again",
    ],
    ["cancel", "after complete", 409, "use_recall"],
    ["recall", "device-signed, for a received message", 200, "recall_requested"],
    ["recall", "the same recall again", 200, "nothing written"],
    ["recall", "for a deleted message", 409, "gone"],
    [
        "result",
        "same outcome and the same acknowledgement again",
        200,
        "recorded: false",
    ],
    ["result", "a different outcome for a finished message", 409, "conflict"],
    ["result", "lease expired before the answer", 409, "lease_expired; claimable again"],
    [
        "CARLOS filing",
        "the same (device, message_id, chain_head) again",
        "n/a",
        "the original acknowledgement is issued again, byte for byte; nothing is filed twice",
    ],
    [
        "CARLOS filing",
        "the same (device, message_id) with a different chain_head",
        "n/a",
        "a signed refused, reason duplicate_message",
    ],
    [
        "CARLOS filing",
        "a request_ref CARLOS did not issue, or issued for another recipient",
        "n/a",
        "a signed refused, reason no_such_request; nothing is filed",
    ],
    [
        "CARLOS filing",
        "a request already answered by another message, withdrawn or declined",
        "n/a",
        "a signed refused, reason request_closed; nothing is filed",
    ],
    [
        "CARLOS filing",
        "an authenticated answer to an open request it issued for this recipient, refused for an "
        "allow-listed reason",
        "n/a",
        "the signed refused, and CARLOS's request row closed as answer_refused with the reason, in "
        "one transaction; the portal's request stays submitted; a new send needs a new request",
    ],
    [
        "CARLOS filing",
        "a message naming an open request, refused bad_signature (before its signature verified)",
        "n/a",
        "the signed refused; CARLOS's request row stays open and the provider is shown nothing",
    ],
    [
        "request create (CARLOS staff)",
        "first request for a request_ref",
        201,
        "stored; one sealed copy is delivered to each of the patient's accepted devices",
    ],
    ["request create (CARLOS staff)", "same body again", 200, "nothing written"],
    [
        "request create (CARLOS staff)",
        "a different body for the same request_ref",
        409,
        "request_conflict; nothing changed",
    ],
    ["request withdraw", "an open or reserved request", 200, "withdrawn"],
    ["request withdraw", "the same request again", 200, "nothing written"],
    [
        "request withdraw",
        "a request already submitted (including one whose complete won the lock first)",
        409,
        "already_submitted; the message goes on to the clinic's system",
    ],
    [
        "request withdraw",
        "a request that has already run out, or that the patient declined",
        200,
        "nothing to withdraw; unchanged",
    ],
    [
        "request create (staff)",
        "while the clinic's requested switch is off",
        409,
        "module_disabled; nothing stored, CARLOS says so in a plain sentence",
    ],
    ["decline (device)", "an open request of the device's own account", 200, "declined"],
    ["decline (device)", "the same request again, already declined", 200, "nothing written"],
    [
        "decline (device)",
        "a request reserved by a send",
        409,
        "send_in_progress; unchanged, the app cancels its upload first",
    ],
    [
        "decline (device)",
        "unknown, another account's, closed in any other way, or the requested switch off",
        404,
        "the one closed-window answer",
    ],
]

# The capabilities a clinic advertises (unsigned: a dishonest portal can only deny service). The
# defaults are what a deployment gets if it says nothing.
CAPABILITIES = {
    "fields": [
        "versions",
        "enabled",
        "phase",
        "max_attachment_bytes",
        "max_message_bytes",
        "max_attachments",
        "chunk_size",
        "media_types",
        "inbox_key_statement",
        "retention_days",
        "requested_send",
        "anytime_send",
    ],
    "defaults": {"requested_send": True, "anytime_send": False},
    "note": (
        "the clinic's two switches (Q13). requested_send (module patient_send_requested, true by "
        "default): the clinic issues upload requests and accepts their answers, so the app offers "
        "Send against a live, clinic-signed request. anytime_send (module patient_send_any_time, "
        "false by default and with no stored value): the app also offers a new message without a "
        "request; a portal that reports it falsely gets only a signed refused from the clinic. "
        "With both false the app offers nothing and says the clinic is not accepting messages. The "
        "capabilities are NOT signed, so the app takes nothing it tells the patient about safety "
        "from them (the standing notice is the app's own fixed text; there is no notice field)"
    ),
}

# The clinic's two switches, as portal modules (carlos-portal #96: the deployment ceiling AND the
# clinic's switch give the effective state). `default` is the clinic's switch with no stored value.
MODULES = {
    "patient_send_requested": {
        "capability": "requested_send",
        "default": True,
        "plain_words": "Patients may answer the clinic's upload requests",
        "when_off": (
            "staff create is 409 module_disabled; every send naming a request, and every decline, "
            "is the one closed-window 404; rows are kept and expire on their own schedule"
        ),
    },
    "patient_send_any_time": {
        "capability": "anytime_send",
        "default": False,
        "plain_words": "Patients may send at any time",
        "when_off": "a send without a request is 422 request_required",
    },
}

# Virus scanning (Q5: required), kept by CARLOS per message and per file, in quarantine. Only
# `clean` releases anything; `pending_scan` and `scanner_unavailable` are never signed (the patient
# sees `collected`). Placement (clinic side, ClamAV) is Proposed, Ben to confirm.
SCAN_STATES = {
    "pending_scan": {"patient_sees": "collected", "final": False},
    "scanner_unavailable": {"patient_sees": "collected", "final": False},
    "clean": {"patient_sees": "filed may follow", "final": True},
    "rejected": {"patient_sees": "refused, scan_rejected", "final": True},
}
SCAN_TRANSITIONS = {
    "pending_scan": ["clean", "rejected", "scanner_unavailable"],
    "scanner_unavailable": ["pending_scan"],
    "clean": [],
    "rejected": [],
}

PORTAL_LEARNS = [
    "that a message exists, when it was created and when it expires",
    "which device, recipient and clinic it is for (it knows them already)",
    "the number of attachments, and each one's chunk count and sealed size (not its name or type)",
    "the total size, and when each part arrived",
    "the state, and the clinic's signed acknowledgements it relays",
    "for an upload request: its opaque request_ref, the account, when it was made and expires, the "
    "most files and bytes it allows, and its state (open, reserved, submitted, withdrawn, expired, "
    "declined)",
]
PORTAL_DOES_NOT_LEARN = [
    "the text, the names, the types or the content of anything",
    "what an upload request asks for, why, or which provider asked: those words travel sealed to "
    "the device",
    "who the patient is beyond the account the device already belongs to",
    "whether a document is the clinic's own signed copy",
]


# --- fake data: a fully consistent message ------------------------------------------------------


def fake_bytes(seed, size):
    return bytes([seed]) * size


def build_message():
    """One end-to-end consistent message: an 8 MiB + 17 byte PDF (three chunks) the clinic signed
    earlier, and a 1000 byte photo (one chunk). 'Sealed' bytes are FAKE fixed bytes of the right
    sizes (no cipher runs); every size, count, hash, head and descriptor below agrees."""
    chunk = LIMITS["chunk_plain_max"]
    tag = LIMITS["aead_tag"]
    size_a = 2 * chunk + 17
    size_b = 1000
    plain_a = fake_bytes(0xA1, size_a)
    plain_b = fake_bytes(0xB2, size_b)
    sealed_a = [
        fake_bytes(0x10, chunk + tag),
        fake_bytes(0x11, chunk + tag),
        fake_bytes(0x12, 17 + tag),
    ]
    sealed_b = [fake_bytes(0x40, size_b + tag)]
    head_a = attachment_head(MESSAGE_ID, ATTACHMENT_A, sealed_a)
    head_b = attachment_head(MESSAGE_ID, ATTACHMENT_B, sealed_b)
    prov_clinic = {
        "delivery_id": DELIVERY_ID,
        "kind": "clinic-signed-copy",
        "manifest": "FAKEmanifestpayload.FAKEmanifestsignature",
    }
    att_a = attachment(
        ATTACHMENT_A,
        "FAKE-lab-result.pdf",
        "application/pdf",
        size_a,
        digest(plain_a),
        head_a.hex(),
        prov_clinic,
    )
    att_b = attachment(
        ATTACHMENT_B,
        "FAKE-photo.jpg",
        "image/jpeg",
        size_b,
        digest(plain_b),
        head_b.hex(),
        {"kind": "patient-original"},
    )
    envelope = envelope_object([att_a, att_b])
    envelope_bytes = canonical(envelope)
    # The sealed envelope is the ASCII compact signed form (payload and signature) and the tag.
    envelope_compact = sealed_plaintext(envelope_bytes)
    envelope_ciphertext = fake_bytes(0xE0, len(envelope_compact) + tag)
    head = message_head(MESSAGE_ID, envelope_ciphertext, [head_a, head_b])
    visible = [
        {
            "attachment_id": ATTACHMENT_A,
            "chain_head": head_a.hex(),
            "chunk_count": 3,
            "index": 0,
            "size": sum(len(c) for c in sealed_a),
        },
        {
            "attachment_id": ATTACHMENT_B,
            "chain_head": head_b.hex(),
            "chunk_count": 1,
            "index": 1,
            "size": sum(len(c) for c in sealed_b),
        },
    ]
    kid = inbox_key_kid(FAKE_INBOX_PUBLIC_KEY)
    sealed_key = b64u(fake_bytes(0x5E, LIMITS["sealed_key_bytes"]))
    outer = outer_object(envelope_ciphertext, visible, head.hex(), sealed_key, kid)
    return {
        "plain_a": plain_a,
        "plain_b": plain_b,
        "sealed_a": sealed_a,
        "sealed_b": sealed_b,
        "head_a": head_a,
        "head_b": head_b,
        "head": head,
        "envelope": envelope,
        "envelope_bytes": envelope_bytes,
        "envelope_compact": envelope_compact,
        "envelope_ciphertext": envelope_ciphertext,
        "outer": outer,
        "outer_bytes": canonical(outer),
    }


def worst_case_envelope():
    """The largest envelope the contract allows, measured against the 256 KiB budget: ten
    attachments each carrying a 16 KiB clinic manifest, a body of 8,192 bytes made of line feeds
    (each escaped to two bytes), and names of 120 emoji (four bytes each in UTF-8, the widest a
    name can be; the manifest is restricted to base64url so it cannot escape). Returns
    (envelope, compact_plaintext, sealed_size)."""
    manifest = "a" * 8191 + "." + "b" * 8192  # exactly 16 KiB (16384 bytes)
    items = []
    for i in range(10):
        items.append(
            attachment(
                str(uuid.UUID(int=0x1000 + i, version=4)),
                "\U0001f600" * 120,
                "application/pdf",
                6 * MIB,
                "f" * 64,
                "e" * 64,
                {
                    "delivery_id": DELIVERY_ID,
                    "kind": "clinic-signed-copy",
                    "manifest": manifest,
                },
            )
        )
    envelope = envelope_object(items, body="\n" * 8192)
    compact = sealed_plaintext(canonical(envelope))
    return envelope, compact, len(compact) + LIMITS["aead_tag"]


def build():
    m = build_message()
    envelope, outer = m["envelope"], m["outer"]
    envelope_bytes, outer_bytes = m["envelope_bytes"], m["outer_bytes"]
    sealed_a, sealed_b = m["sealed_a"], m["sealed_b"]
    head_a, head_b = m["head_a"], m["head_b"]
    head = m["head"]
    envelope_ciphertext = m["envelope_ciphertext"]

    # --- the chain cases: what must equal the base, and everything that must not.
    chain_cases = []

    def chain_case(name, value, expect):
        chain_cases.append({"name": name, "head": value.hex(), "expect": expect})

    chain_case("the base chain", head_a, "equals base")
    chain_case(
        "chunks 1 and 2 swapped",
        attachment_head(MESSAGE_ID, ATTACHMENT_A, [sealed_a[0], sealed_a[2], sealed_a[1]]),
        "differs",
    )
    chain_case(
        "last chunk dropped (count 2)",
        attachment_head(MESSAGE_ID, ATTACHMENT_A, sealed_a[:2]),
        "differs",
    )
    chain_case(
        "first chunk repeated",
        attachment_head(MESSAGE_ID, ATTACHMENT_A, [sealed_a[0], *sealed_a]),
        "differs",
    )
    changed = sealed_a[1][:-1] + b"\x00"
    chain_case(
        "one byte of a chunk changed",
        attachment_head(MESSAGE_ID, ATTACHMENT_A, [sealed_a[0], changed, sealed_a[2]]),
        "differs",
    )
    chain_case(
        "the same chunks under another message_id",
        attachment_head(OTHER_MESSAGE_ID, ATTACHMENT_A, sealed_a),
        "differs",
    )
    chain_case(
        "the same chunks as another attachment",
        attachment_head(MESSAGE_ID, ATTACHMENT_B, sealed_a),
        "differs",
    )
    chain_case(
        "message head with the attachments in the other order",
        message_head(MESSAGE_ID, envelope_ciphertext, [head_b, head_a]),
        "differs from message_head",
    )
    chain_case(
        "message head with another sealed envelope",
        message_head(MESSAGE_ID, envelope_ciphertext[:-1] + b"\x00", [head_a, head_b]),
        "differs from message_head",
    )

    # --- outer record cases.
    outer_cases = []

    def outer_case(name, mutate, now=None, anytime=False):
        value = json.loads(outer_bytes)
        mutate(value)
        outer_cases.append(
            {
                "name": name,
                "now": now,
                "anytime": anytime,
                "object": value,
                "expect": check_outer(value, now=now, anytime=anytime) or "accept",
            }
        )

    outer_case("exactly as built", lambda o: None)
    outer_case("with a clock inside its lifetime", lambda o: None, now=CREATED_AT + 60)
    outer_case("an unknown field", lambda o: o.update(extra=1))
    # Booleans are not integers, though Python compares True == 1.
    outer_case("an attachment index of true", lambda o: o["attachments"][1].update(index=True))
    outer_case("an attachment_count of true", lambda o: o.update(attachment_count=True))
    outer_case(
        "over the 16 KiB ceiling as a whole",
        lambda o: o.update(sealed_key_kid="k" * (16 * KIB)),
    )
    outer_case("a missing field", lambda o: o.pop("sealed_key"))
    outer_case(
        "no request_ref while the any-time switch is off", lambda o: o.update(request_ref=None)
    )
    outer_case(
        "no request_ref while the any-time switch is on",
        lambda o: o.update(request_ref=None),
        anytime=True,
    )
    outer_case("request_ref missing altogether", lambda o: o.pop("request_ref"))
    outer_case("request_ref of 21 characters", lambda o: o.update(request_ref=REQUEST_REF[:-1]))
    outer_case("request_ref with a space", lambda o: o.update(request_ref="a b" + "c" * 19))
    outer_case("request_ref a number", lambda o: o.update(request_ref=7))
    for label, value in [("2", 2), ("as text", "1"), ("true", True), ("1.0", 1.0), ("null", None)]:
        outer_case(f"version {label}", lambda o, value=value: o.update(v=value))
    outer_case("no version at all", lambda o: o.pop("v"))
    outer_case("message_id not a UUID", lambda o: o.update(message_id="not-a-uuid"))
    outer_case("clinic_id a number", lambda o: o.update(clinic_id=7))
    outer_case("recipient_id with a space", lambda o: o.update(recipient_id="a b"))
    outer_case("device_key_id empty", lambda o: o.update(device_key_id=""))
    outer_case("sealed_key_kid too long", lambda o: o.update(sealed_key_kid="k" * 129))
    outer_case("chain_head not hex", lambda o: o.update(chain_head="zz" * 32))
    outer_case("sealed_key of 79 bytes", lambda o: o.update(sealed_key=b64u(b"x" * 79)))
    outer_case("sealed_key with padding", lambda o: o.update(sealed_key=o["sealed_key"] + "="))
    outer_case(
        "lifetime over seven days",
        lambda o: o.update(expires_at=o["created_at"] + 7 * 24 * 3600 + 1),
    )
    outer_case("expires before it is created", lambda o: o.update(expires_at=o["created_at"]))
    outer_case("expires_at in the past", lambda o: None, now=EXPIRES_AT + 1)
    outer_case(
        "created_at ahead of the clock beyond the skew", lambda o: None, now=CREATED_AT - 301
    )
    outer_case(
        "created_at ahead of the clock within the skew", lambda o: None, now=CREATED_AT - 300
    )

    def eleven(o):
        item = {
            "attachment_id": ATTACHMENT_A,
            "chain_head": "0" * 64,
            "chunk_count": 1,
            "index": 0,
            "size": 1016,
        }
        o["attachments"] = [
            {**item, "attachment_id": f"7d2b8b2c-3e5f-4a0c-9c63-2f3a4b5c6d{n:02x}", "index": n}
            for n in range(11)
        ]
        o["attachment_count"] = 11
        o["chunk_total"] = 11
        o["total_size"] = o["envelope_size"] + 11 * 1016

    outer_case("eleven attachments (consistent totals)", eleven)
    outer_case("count disagrees with the list", lambda o: o.update(attachment_count=3))
    outer_case("kind message with attachments", lambda o: o.update(kind="message"))
    outer_case("attachments out of order", lambda o: o["attachments"].reverse())
    outer_case(
        "an attachment id repeated",
        lambda o: o["attachments"][1].update(attachment_id=ATTACHMENT_A),
    )
    outer_case(
        "an attachment id not a UUID", lambda o: o["attachments"][0].update(attachment_id="x")
    )
    outer_case("a chunk count of zero", lambda o: o["attachments"][0].update(chunk_count=0))
    outer_case(
        "a size too small for its chunk count",
        lambda o: o["attachments"][0].update(size=o["attachments"][0]["size"] - 4 * MIB),
    )
    outer_case("totals do not add up", lambda o: o.update(total_size=o["total_size"] + 1))

    def over_attachment(o):
        count = 6  # 6 sealed chunks hold up to 24 MiB: over the 20 MiB phase 1 limit
        size = 5 * (4 * MIB + 16) + 4 * MIB // 2
        o["attachments"][0].update(chunk_count=count, size=size)
        o["chunk_total"] = count + 1
        o["total_size"] = o["envelope_size"] + size + o["attachments"][1]["size"]

    outer_case("an attachment over the phase 1 limit (consistent totals)", over_attachment)

    def over_message(o):
        items = []
        for n in range(4):  # four attachments of 17 MiB: each allowed, 68 MiB together: over 64
            size = 4 * (4 * MIB + 16) + 1 * MIB
            items.append(
                {
                    "attachment_id": f"7d2b8b2c-3e5f-4a0c-9c63-2f3a4b5c6d{n:02x}",
                    "chain_head": "1" * 64,
                    "chunk_count": 5,
                    "index": n,
                    "size": size,
                }
            )
        o["attachments"] = items
        o["attachment_count"] = 4
        o["chunk_total"] = 20
        o["total_size"] = o["envelope_size"] + sum(i["size"] for i in items)

    outer_case("a message over the phase 1 limit (consistent totals)", over_message)

    # --- envelope cases.
    envelope_cases = []

    def envelope_case(name, mutate, working=PHASES["phase1"], anytime=False):
        value = json.loads(envelope_bytes)
        mutate(value)
        envelope_cases.append(
            {
                "name": name,
                "object": value,
                "phase": "phase2_video" if working is PHASES["phase2_video"] else "phase1",
                "anytime": anytime,
                "expect": check_envelope(value, working, anytime) or "accept",
            }
        )

    envelope_case("exactly as built", lambda e: None)
    envelope_case(
        "a conversation_id that is not the message_id (v1 has no replies)",
        lambda e: e.update(conversation_id=OTHER_MESSAGE_ID),
    )
    envelope_case(
        "a chunk_count of true",
        lambda e: e["attachments"][0].update(chunk_count=True),
    )
    envelope_case(
        "no request_ref while the any-time switch is off", lambda e: e.update(request_ref=None)
    )
    envelope_case(
        "no request_ref while the any-time switch is on",
        lambda e: e.update(request_ref=None),
        anytime=True,
    )
    envelope_case("request_ref of the wrong shape", lambda e: e.update(request_ref="short"))
    envelope_case("an unknown field", lambda e: e.update(sender_name="FAKE Person"))
    for label, value in [("2", 2), ("as text", "1"), ("true", True), ("1.0", 1.0), ("null", None)]:
        envelope_case(f"version {label}", lambda e, value=value: e.update(v=value))
    envelope_case("clinic_id a number", lambda e: e.update(clinic_id=1))
    envelope_case("a reply (reserved, null in v1)", lambda e: e.update(in_reply_to=MESSAGE_ID))
    envelope_case("body of 8193 bytes", lambda e: e.update(body="x" * 8193))
    for label, char in [
        ("a C0 control character", "\x07"),
        ("a C1 control character", "\x85"),
        ("U+2028", " "),
        ("U+2029", " "),
        ("a bidirectional override", "‮"),
        ("a bidirectional isolate", "⁦"),
        ("a zero-width space", "​"),
        ("a byte order mark", "﻿"),
        ("a private-use character", ""),
    ]:
        envelope_case(f"{label} in the body", lambda e, char=char: e.update(body=f"hello{char}x"))
    envelope_case("a decomposed letter in the body", lambda e: e.update(body="é"))
    envelope_case(
        "a line feed in the body is allowed", lambda e: e.update(body="line one\nline two")
    )
    envelope_case("no text and no attachment", lambda e: e.update(body="  ", attachments=[]))
    envelope_case("text and no attachment", lambda e: e.update(body="FAKE hello", attachments=[]))
    envelope_case(
        "an attachment id repeated",
        lambda e: e["attachments"][1].update(attachment_id=ATTACHMENT_A),
    )
    envelope_case(
        "a name with a path separator", lambda e: e["attachments"][0].update(name="../x.pdf")
    )
    envelope_case("a name of 121 characters", lambda e: e["attachments"][0].update(name="a" * 121))
    envelope_case(
        "a name with a bidirectional control",
        lambda e: e["attachments"][0].update(name="a‮b.pdf"),
    )
    envelope_case("a name with a line feed", lambda e: e["attachments"][0].update(name="a\nb.pdf"))
    envelope_case(
        "a name with edge white space", lambda e: e["attachments"][0].update(name=" a.pdf")
    )
    envelope_case(
        "an executable type",
        lambda e: e["attachments"][1].update(media_type="application/x-msdownload"),
    )
    envelope_case("video in phase 1", lambda e: e["attachments"][1].update(media_type="video/mp4"))
    envelope_case(
        "video in phase 2",
        lambda e: e["attachments"][1].update(media_type="video/mp4"),
        PHASES["phase2_video"],
    )
    envelope_case(
        "a wrong chunk count for the size", lambda e: e["attachments"][0].update(chunk_count=2)
    )
    envelope_case(
        "a clinic-signed copy that is not a PDF",
        lambda e: e["attachments"][0].update(media_type="image/png"),
    )
    envelope_case(
        "a clinic-signed copy without its manifest",
        lambda e: e["attachments"][0]["provenance"].pop("manifest"),
    )
    envelope_case(
        "a clinic-signed copy with a manifest over 16 KiB",
        lambda e: e["attachments"][0]["provenance"].update(manifest="a" * 8192 + "." + "b" * 9000),
    )
    envelope_case(
        "a manifest with characters outside base64url (a quotation mark)",
        lambda e: e["attachments"][0]["provenance"].update(manifest='a"b.c"d'),
    )
    envelope_case(
        "a manifest with no separator",
        lambda e: e["attachments"][0]["provenance"].update(manifest="abcdef"),
    )
    envelope_case(
        "an unknown provenance kind",
        lambda e: e["attachments"][1].update(provenance={"kind": "clinic-authored"}),
    )
    envelope_case(
        "an attachment over 20 MiB in phase 1",
        lambda e: e["attachments"][1].update(size=21 * MIB, chunk_count=6),
    )

    # --- pair cases (CARLOS's check once it has opened the message).
    pair_cases = []

    def pair_case(name, mutate):
        out = json.loads(outer_bytes)
        env = json.loads(envelope_bytes)
        mutate(out, env)
        pair_cases.append(
            {"name": name, "expect": check_pair(out, env) or "accept"},
        )

    pair_case("as built", lambda o, e: None)
    pair_case("another message id", lambda o, e: e.update(message_id=OTHER_MESSAGE_ID))
    pair_case(
        "a request_ref in the signed envelope that the portal's outer record does not carry",
        lambda o, e: e.update(request_ref=OTHER_REQUEST_REF),
    )
    pair_case(
        "an attachment head the portal held that the signed envelope does not name",
        lambda o, e: o["attachments"][0].update(chain_head="f" * 64),
    )
    pair_case("an attachment count that differs", lambda o, e: e["attachments"].pop())
    pair_case(
        "a size that is not the sealed size of the plaintext",
        lambda o, e: o["attachments"][1].update(size=999),
    )

    # --- compact payload cases.
    ack_collected = ack_object("collected", head=head.hex())
    canonical_ack = canonical(ack_collected)
    unsorted = dict(reversed(list(ack_collected.items())))
    reordered = json.dumps(unsorted, separators=(",", ":")).encode()  # keys not sorted
    spaced = json.dumps(ack_collected, sort_keys=True).encode()
    duplicate_key = canonical_ack[:-1] + b',"v":1}'
    compact_cases = []
    for name, raw in [
        ("the canonical payload", canonical_ack),
        ("keys not sorted", reordered),
        ("spaces after the separators", spaced),
        ("a key twice", duplicate_key),
        ("a trailing line feed", canonical_ack + b"\n"),
        ("not JSON", b"not json"),
        ("a float 1.0 for v", b'{"v":1.0}'),
        ("a float with an exponent", b'{"at":1e3,"v":1}'),
        ("NaN", b'{"at":NaN,"v":1}'),
        ("Infinity", b'{"at":Infinity,"v":1}'),
        ("an integer of 2^100", b'{"at":' + str(2**100).encode() + b',"v":1}'),
        ("the largest safe integer 2^53-1", b'{"at":9007199254740991,"v":1}'),
        ("2^53", b'{"at":9007199254740992,"v":1}'),
        ("a negative integer", b'{"at":-1,"v":1}'),
        ("a lone surrogate in a string", b'{"ref":"\\ud800","v":1}'),
        ("a lone surrogate in a key", b'{"\\udc00":"x","v":1}'),
        ("an escaped pair that is a valid character", b'{"ref":"\\ud83d\\ude00","v":1}'),
        # The outermost object is depth 1: eight arrays inside it make nine.
        ("nesting nine deep", b'{"v":1,"x":' + b"[" * 8 + b"]" * 8 + b"}"),
        ("nesting 900 deep (json.loads accepts it)", b"[" * 900 + b"]" * 900),
        ("nesting 5,000 deep (beyond the parser's own recursion)", b"[" * 5_000 + b"]" * 5_000),
    ]:
        payload = b64u(raw)
        value, reason = check_compact_payload(payload)
        compact_cases.append(
            {"name": name, "payload_b64url": payload, "expect": reason or "accept"}
        )
    compact_cases.append(
        {
            "name": "padded base64url",
            "payload_b64url": b64u(canonical_ack) + "=",
            "expect": check_compact_payload(b64u(canonical_ack) + "=")[1] or "accept",
        }
    )
    # `{"v":1}` is "eyJ2IjoxfQ": its last character carries 2 bits and 4 unused ones. "R" sets an
    # unused bit: a lenient decoder gives the same canonical bytes, but the text is not canonical.
    short = b64u(b'{"v":1}')
    assert short == "eyJ2IjoxfQ"
    for name, text in [
        ("non-zero unused bits in the last character", short[:-1] + "R"),
        ("a length that leaves one character over", short + "AAA"),  # 13 = 4n+1 characters
    ]:
        compact_cases.append(
            {
                "name": name,
                "payload_b64url": text,
                "expect": check_compact_payload(text)[1] or "accept",
            }
        )

    # --- acknowledgement cases.
    ack_cases = []
    for name, value in [
        ("collected", ack_object("collected", head=head.hex())),
        ("filed", ack_object("filed", head=head.hex())),
        ("refused with a reason", ack_object("refused", "type_not_allowed", head=head.hex())),
        ("recalled", ack_object("recalled", head=head.hex())),
        (
            "recall refused with a reason",
            ack_object("recall_refused", "recall_too_late", head=head.hex()),
        ),
        ("refused: key revoked", ack_object("refused", "key_revoked", head=head.hex())),
        ("refused without a reason", ack_object("refused", None, head=head.hex())),
        ("filed with a reason", ack_object("filed", "scan_rejected", head=head.hex())),
        ("an unknown reason", ack_object("refused", "because", head=head.hex())),
        ("the retired reason scan_failed", ack_object("refused", "scan_failed", head=head.hex())),
        ("a recall reason on a refusal", ack_object("refused", "recall_too_late", head=head.hex())),
        (
            "a refusal reason on a recall refusal",
            ack_object("recall_refused", "scan_rejected", head=head.hex()),
        ),
        # The scan field (Q5): filed says clean, a scan_rejected refusal says rejected, every other
        # acknowledgement says null. pending_scan and scanner_unavailable are never signed.
        (
            "refused: the scanner found something",
            ack_object("refused", "scan_rejected", head=head.hex()),
        ),
        (
            "refused: the scanner stayed down until the message expired",
            ack_object("refused", "scan_unavailable", head=head.hex()),
        ),
        ("filed without a scan", ack_object("filed", head=head.hex(), scan=None)),
        ("collected claiming clean", ack_object("collected", head=head.hex(), scan="clean")),
        (
            "a scan_rejected refusal claiming clean",
            ack_object("refused", "scan_rejected", head=head.hex(), scan="clean"),
        ),
        (
            "a scan_unavailable refusal claiming rejected",
            ack_object("refused", "scan_unavailable", head=head.hex(), scan="rejected"),
        ),
        ("a scan of an unknown word", ack_object("filed", head=head.hex(), scan="pending_scan")),
        (
            "an acknowledgement without the scan field",
            {k: v for k, v in ack_object("filed", head=head.hex()).items() if k != "scan"},
        ),
        ("a state that means read", ack_object("read", head=head.hex())),
        ("a ref with spaces", ack_object("filed", ref="a b" + "c" * 19, head=head.hex())),
        ("a ref that is not 22 characters", ack_object("filed", ref="short", head=head.hex())),
        ("a clinic_id that is a number", {**ack_object("filed", head=head.hex()), "clinic_id": 5}),
        (
            "over the 4 KiB ceiling as a whole",
            {**ack_object("filed", head=head.hex()), "clinic_id": "c" * (4 * KIB)},
        ),
        ("version true", {**ack_object("filed", head=head.hex()), "v": True}),
    ]:
        ack_cases.append({"name": name, "object": value, "expect": check_ack(value) or "accept"})

    # --- recall cases.
    recall = recall_object(head.hex())
    recall_cases = []
    for name, value in [
        ("as built", recall),
        ("a state field added", {**recall, "state": "recalled"}),
        ("a chain_head that is not hex", {**recall, "chain_head": "zz" * 32}),
        ("version 1.0", {**recall, "v": 1.0}),
        ("a clinic_id missing", {k: v for k, v in recall.items() if k != "clinic_id"}),
        ("over the 1 KiB ceiling as a whole", {**recall, "clinic_id": "c" * KIB}),
    ]:
        recall_cases.append(
            {"name": name, "object": value, "expect": check_recall(value) or "accept"}
        )

    # --- recall binding cases (CARLOS: is this recall about THIS message).
    binding_cases = []
    outer_for_binding = json.loads(outer_bytes)
    for name, value in [
        ("as built", recall),
        ("another device_key_id", {**recall, "device_key_id": "other-device"}),
        ("another chain_head", {**recall, "chain_head": "0" * 64}),
        ("another message_id", {**recall, "message_id": OTHER_MESSAGE_ID}),
        ("another clinic_id", {**recall, "clinic_id": "other-clinic"}),
        ("another recipient_id", {**recall, "recipient_id": "other-recipient"}),
    ]:
        binding_cases.append(
            {
                "name": name,
                "recall": value,
                "expect": check_recall_binding(value, outer_for_binding) or "accept",
            }
        )

    # --- inbox key statement cases (checked with a clock).
    now = CREATED_AT
    statement = inbox_key_statement()
    other_key = bytes(range(1, 33))
    inbox_cases = []

    def inbox_case(name, value, at=now, known=None):
        inbox_cases.append(
            {
                "name": name,
                "now": at,
                "known": known,
                "object": value,
                "expect": check_inbox_key(value, at, known=known) or "accept",
            }
        )

    inbox_case("an active statement inside its validity", statement)
    inbox_case("an unknown field", {**statement, "note": "x"})
    inbox_case("a revoked key", inbox_key_statement(status="revoked"))
    inbox_case("not yet valid", inbox_key_statement(not_before=now + 10))
    inbox_case("expired", inbox_key_statement(not_after=now - 1))
    inbox_case("valid for more than 30 days", inbox_key_statement(not_after=now + 31 * 86_400))
    inbox_case(
        "valid for exactly 30 days", inbox_key_statement(not_after=now - 86_400 + 30 * 86_400)
    )
    inbox_case("another clinic's statement", {**statement, "clinic_id": "other-clinic"})
    kid, other_kid = statement["kid"], inbox_key_kid(other_key)
    held = {"serial": 3, "kid": kid, "revoked_kids": []}
    revoked_held = {"serial": 3, "kid": kid, "revoked_kids": [kid]}
    inbox_case(
        "a serial below the app's high-water mark", inbox_key_statement(serial=2), known=held
    )
    inbox_case("the serial the app already holds", inbox_key_statement(serial=3), known=held)
    inbox_case("a higher serial", inbox_key_statement(serial=4), known=held)
    inbox_case(
        "the serial the app already holds, naming another key",
        inbox_key_statement(public_key=other_key, serial=3),
        known=held,
    )
    inbox_case(
        "active at the same serial as a revocation the app holds",
        inbox_key_statement(serial=3),
        known=revoked_held,
    )
    inbox_case(
        "a revoked key named active again at a higher serial",
        inbox_key_statement(serial=4),
        known=revoked_held,
    )
    inbox_case(
        "a key revoked long ago, named active at a much higher serial",
        inbox_key_statement(serial=9),
        known={"serial": 8, "kid": other_kid, "revoked_kids": [kid]},
    )
    inbox_case(
        "a new key at a higher serial after a revocation",
        inbox_key_statement(public_key=other_key, serial=4),
        known=revoked_held,
    )
    inbox_case("a kid that is not the key's hash", {**statement, "kid": inbox_key_kid(other_key)})
    inbox_case("a public key of 31 bytes", {**statement, "public_key": b64u(b"x" * 31)})
    inbox_case("a serial of zero", {**statement, "serial": 0})
    inbox_case("version 2", {**statement, "v": 2})
    inbox_case("over the 2 KiB ceiling as a whole", {**statement, "signer_kid": "s" * (2 * KIB)})

    # --- upload request cases (what the app checks of a request once its signature has verified).
    request = request_object()
    request_bytes = canonical(request)
    request_cases = []

    def request_case(name, value, at=CREATED_AT):
        request_cases.append(
            {
                "name": name,
                "now": at,
                "object": value,
                "expect": check_request(value, at) or "accept",
            }
        )

    request_case("as built", request)
    request_case("a line feed in the words is allowed", request_object(need="FAKE one\nFAKE two"))
    request_case("an unknown field", {**request, "urgent": True})
    request_case("version 2", {**request, "v": 2})
    request_case("version true", {**request, "v": True})
    # Each field inside its own limit, the whole over 2 KiB: a line feed is two bytes once escaped.
    request_case(
        "fields within their limits, over the 2 KiB ceiling as a whole",
        request_object(need="F" + "\n" * 511, why="F" + "\n" * 511, provider="\U0001f600" * 120),
    )
    request_case("a request_ref of 21 characters", request_object(request_ref=REQUEST_REF[:-1]))
    request_case("another clinic's request", request_object(clinic_id="other-clinic"))
    request_case("another recipient's request", request_object(recipient_id="other-recipient"))
    request_case("no provider named", request_object(provider=""))
    request_case("a provider with a line feed", request_object(provider="Dr. A\nDr. B"))
    request_case("a provider over 120 characters", request_object(provider="p" * 121))
    request_case("nothing said about what is needed", request_object(need="   "))
    request_case("no reason given", request_object(why=""))
    request_case("words of 513 bytes", request_object(need="n" * 513))
    request_case("words of exactly 512 bytes", request_object(need="n" * 512))
    request_case("a bidirectional override in the reason", request_object(why="a‮b"))
    request_case(
        "a window of exactly 30 days", request_object(expires_at=REQUEST_CREATED_AT + 30 * 86_400)
    )
    request_case(
        "a window of over 30 days", request_object(expires_at=REQUEST_CREATED_AT + 30 * 86_400 + 1)
    )
    request_case(
        "a window that ends before it begins", request_object(expires_at=REQUEST_CREATED_AT)
    )
    request_case("a request that has run out", request, at=REQUEST_EXPIRES_AT)
    request_case(
        "a request made ahead of the clock beyond the skew", request, at=REQUEST_CREATED_AT - 301
    )
    request_case("no files allowed", request_object(max_files=0))
    request_case("more files than a message may hold", request_object(max_files=11))
    request_case("no bytes allowed", request_object(max_bytes=0))
    request_case("more bytes than a message may hold", request_object(max_bytes=64 * MIB + 1))
    request_case("max_files as text", request_object(max_files="3"))

    # --- admission cases: what the PORTAL does with a create for the request it names.
    def request_row(**changes):
        value = {
            "request_ref": REQUEST_REF,
            "recipient_id": RECIPIENT_ID,
            "created_at": REQUEST_CREATED_AT,
            "expires_at": REQUEST_EXPIRES_AT,
            "max_files": 3,
            "max_bytes": 40 * MIB,
            "state": "open",
            "reserved_by": None,
            "reserved_at": None,
        }
        value.update(changes)
        return value

    admit_now = CREATED_AT + 60
    admission_cases = []

    def admission_case(
        name,
        row,
        *,
        requested=True,
        anytime=False,
        mutate=None,
        at=admit_now,
        cancelled=False,
    ):
        value = json.loads(outer_bytes)
        if mutate:
            mutate(value)
        gone = (value["message_id"],) if cancelled else ()
        admission_cases.append(
            {
                "name": name,
                "now": at,
                "requested": requested,
                "anytime": anytime,
                "message_cancelled": cancelled,
                "row": row,
                "request_ref": value["request_ref"],
                "expect": portal_admit(
                    value,
                    row,
                    at,
                    requested=requested,
                    anytime=anytime,
                    cancelled_messages=gone,
                ),
            }
        )

    reserved_recently = {"state": "reserved", "reserved_at": admit_now - 60}
    admission_case("an open request", request_row())
    admission_case("no such request", None)
    admission_case("another account's request", request_row(recipient_id="other-recipient"))
    admission_case(
        "a request already used by another send",
        request_row(state="submitted", reserved_by=OTHER_MESSAGE_ID, reserved_at=admit_now - 600),
    )
    admission_case(
        "a request already used by this send, retried",
        request_row(state="submitted", reserved_by=MESSAGE_ID, reserved_at=admit_now - 600),
    )
    admission_case(
        "a request reserved by this send, retried",
        request_row(reserved_by=MESSAGE_ID, **reserved_recently),
    )
    admission_case(
        "a request reserved by another send",
        request_row(reserved_by=OTHER_MESSAGE_ID, **reserved_recently),
    )
    admission_case(
        "a reservation idle for more than an hour opens the request again",
        request_row(state="reserved", reserved_by=OTHER_MESSAGE_ID, reserved_at=admit_now - 3601),
    )
    admission_case(
        "a reservation idle for exactly an hour still holds",
        request_row(state="reserved", reserved_by=OTHER_MESSAGE_ID, reserved_at=admit_now - 3600),
    )
    admission_case("a withdrawn request", request_row(state="withdrawn"))
    admission_case("an open request past its time", request_row(expires_at=admit_now - 1))
    admission_case(
        "a request reserved by this send does not run out under the upload",
        request_row(expires_at=admit_now - 1, reserved_by=MESSAGE_ID, **reserved_recently),
    )
    admission_case("a request that allows one file when the send has two", request_row(max_files=1))
    admission_case("a request that allows fewer bytes than the files", request_row(max_bytes=1000))
    admission_case("a request the patient declined", request_row(state="declined"))
    # max_bytes counts plaintext: files of exactly that size fit, one byte more does not.
    sent = json.loads(outer_bytes)
    plain = sent["total_size"] - sent["envelope_size"] - LIMITS["aead_tag"] * sent["chunk_total"]
    admission_case(
        "files of exactly max_bytes in plaintext (their sealed size is larger)",
        request_row(max_bytes=plain),
    )
    admission_case(
        "files one plaintext byte over max_bytes",
        request_row(max_bytes=plain - 1),
    )
    admission_case(
        "an open request while the clinic's requested switch is off",
        request_row(),
        requested=False,
    )
    admission_case(
        "the same send retried while the requested switch is off, its reservation still held",
        request_row(reserved_by=MESSAGE_ID, **reserved_recently),
        requested=False,
    )
    admission_case(
        "no request_ref while the any-time switch is off",
        request_row(),
        mutate=lambda o: o.update(request_ref=None),
    )
    admission_case(
        "no request_ref while the any-time switch is on",
        request_row(),
        anytime=True,
        mutate=lambda o: o.update(request_ref=None),
    )
    admission_case(
        "no request_ref while the any-time switch is on and the requested switch off",
        request_row(),
        requested=False,
        anytime=True,
        mutate=lambda o: o.update(request_ref=None),
    )
    admission_case(
        "a live request named while only the any-time switch is on",
        request_row(),
        requested=False,
        anytime=True,
    )
    admission_case(
        "a create retried for a message the portal cancelled after a lost window, request open",
        request_row(),
        cancelled=True,
    )
    lapsed = {"state": "reserved", "reserved_at": admit_now - 3601}
    admission_case(
        "the same send retried after its reservation lapsed, the request still open",
        request_row(reserved_by=MESSAGE_ID, **lapsed),
    )
    admission_case(
        "the same send retried after another send took the window",
        request_row(reserved_by=OTHER_MESSAGE_ID, **reserved_recently),
    )
    admission_case(
        "the same send retried after its reservation lapsed and the request ran out",
        request_row(reserved_by=MESSAGE_ID, expires_at=admit_now - 1, **lapsed),
    )

    # --- complete cases: what the portal does with `complete`, under the request row's lock.
    complete_cases = []

    def complete_case(name, row, message_id=MESSAGE_ID, at=admit_now):
        answer, after = portal_complete(row, message_id, at)
        complete_cases.append(
            {
                "name": name,
                "now": at,
                "message_id": message_id,
                "row": row,
                "expect": answer,
                "request_state_after": None if after is None else after["state"],
            }
        )

    complete_case("reserved by this send", request_row(reserved_by=MESSAGE_ID, **reserved_recently))
    complete_case(
        "the last part arrived exactly an hour ago",
        request_row(reserved_by=MESSAGE_ID, state="reserved", reserved_at=admit_now - 3600),
    )
    complete_case(
        "complete again, once the window is submitted by this send",
        request_row(state="submitted", reserved_by=MESSAGE_ID, reserved_at=admit_now - 600),
    )
    complete_case(
        "the clinic withdrew the request during the upload",
        request_row(state="withdrawn", reserved_by=MESSAGE_ID, reserved_at=admit_now - 600),
    )
    complete_case(
        "the reservation lapsed and nobody took the window",
        request_row(reserved_by=MESSAGE_ID, **lapsed),
    )
    complete_case(
        "the reservation lapsed and another send took the window",
        request_row(reserved_by=OTHER_MESSAGE_ID, **reserved_recently),
    )
    complete_case(
        "the window was submitted by another send",
        request_row(state="submitted", reserved_by=OTHER_MESSAGE_ID, reserved_at=admit_now - 60),
    )
    complete_case("no such request", None)

    # --- withdraw cases (CARLOS staff, under the same lock).
    withdraw_cases = []

    def withdraw_case(name, row, at=admit_now):
        answer, after = portal_withdraw(row, at)
        withdraw_cases.append(
            {
                "name": name,
                "now": at,
                "row": row,
                "expect": answer,
                "request_state_after": None if after is None else after["state"],
            }
        )

    withdraw_case("an open request", request_row())
    withdraw_case(
        "a request reserved by a send", request_row(reserved_by=MESSAGE_ID, **reserved_recently)
    )
    withdraw_case("a request already withdrawn", request_row(state="withdrawn"))
    withdraw_case(
        "a request already submitted",
        request_row(state="submitted", reserved_by=MESSAGE_ID, reserved_at=admit_now - 600),
    )
    withdraw_case("a request that has run out", request_row(expires_at=admit_now - 1))
    withdraw_case("a request the patient declined", request_row(state="declined"))
    withdraw_case("no such request", None)

    # --- decline cases (the patient, under the same lock).
    decline_cases = []

    def decline_case(name, row, at=admit_now, requested=True):
        answer, after = portal_decline(row, at, requested=requested)
        decline_cases.append(
            {
                "name": name,
                "now": at,
                "requested": requested,
                "row": row,
                "expect": answer,
                "request_state_after": None if after is None else after["state"],
            }
        )

    decline_case("an open request", request_row())
    decline_case("a request already declined", request_row(state="declined"))
    decline_case(
        "a request reserved by a send", request_row(reserved_by=MESSAGE_ID, **reserved_recently)
    )
    decline_case(
        "a reservation idle for more than an hour (the request is open again)",
        request_row(state="reserved", reserved_by=MESSAGE_ID, reserved_at=admit_now - 3601),
    )
    decline_case(
        "a request already submitted",
        request_row(state="submitted", reserved_by=MESSAGE_ID, reserved_at=admit_now - 600),
    )
    decline_case("a withdrawn request", request_row(state="withdrawn"))
    decline_case("a request that has run out", request_row(expires_at=admit_now - 1))
    decline_case("another account's request", request_row(recipient_id="other-recipient"))
    decline_case("no such request", None)
    decline_case(
        "an open request while the requested switch is off", request_row(), requested=False
    )

    # --- sequences: the portal's answers when operations race for one window. Each sequence is
    # applied one operation at a time (the request row's lock makes them a total order).
    sequence_cases = []

    def sequence_case(name, steps, start=None):
        row = start if start is not None else request_row()
        clock = admit_now
        trace = []
        for step in steps:
            if step[0] == "tick":
                clock += step[1]
                trace.append(["tick", step[1]])
                continue
            answer, row = portal_step(row, step, clock)
            trace.append([list(step), answer])
        sequence_cases.append(
            {
                "name": name,
                "steps": [list(s) for s in steps],
                "trace": trace,
                "final_state": row["state"],
            }
        )

    a, b = MESSAGE_ID, OTHER_MESSAGE_ID
    sequence_case(
        "complete wins the lock, then the withdrawal",
        [("create", a), ("complete", a), ("withdraw",)],
    )
    sequence_case(
        "the withdrawal wins the lock, then complete",
        [("create", a), ("withdraw",), ("complete", a)],
    )
    sequence_case(
        "an idle send loses the window to a second send, which completes; the first then completes",
        [("create", a), ("tick", 3601), ("create", b), ("complete", b), ("complete", a)],
    )
    sequence_case(
        "a send retries its create after the lapse and then completes",
        [("create", a), ("tick", 3601), ("create", a), ("complete", a)],
    )
    sequence_case(
        "a retried create after another send took the window, then its complete",
        [("create", a), ("tick", 3601), ("create", b), ("create", a), ("complete", a)],
    )
    sequence_case(
        "a retried create does not keep an idle reservation alive",
        [("create", a), ("tick", 3000), ("create", a), ("tick", 700), ("complete", a)],
    )
    sequence_case(
        "a cancel reopens the window for a second send",
        [("create", a), ("cancel", a), ("create", b), ("complete", b)],
    )
    sequence_case(
        "a part keeps the reservation alive past an hour",
        [("create", a), ("tick", 3000), ("part", a), ("tick", 3000), ("complete", a)],
    )
    sequence_case(
        "a second complete after the first is unchanged",
        [("create", a), ("complete", a), ("complete", a), ("create", b)],
    )
    sequence_case(
        "a decline while a send uploads is refused; the app cancels, then declines",
        [("create", a), ("decline",), ("cancel", a), ("decline",), ("create", b)],
    )
    sequence_case(
        "a decline closes the window: a later create and the staff withdrawal find it closed",
        [("decline",), ("create", a), ("withdraw",), ("decline",)],
    )
    sequence_case(
        "complete wins the lock, then the decline",
        [("create", a), ("complete", a), ("decline",)],
    )
    answers = {
        "created": [201, {"state": "queued"}],
        "same_record": [200, {"state": "queued"}],
        "not_found": [404, {"code": "not_found"}],
        "gone": [410, {"code": "gone"}],
        "request_required": [422, {"code": "request_required"}],
        "request_limit": [422, {"code": "request_limit"}],
        # complete and withdraw (the same closed-window answer, so nothing tells the cases apart)
        "received": [200, {"state": "received"}],
        "complete_again": [200, {"state": "received"}],
        "window_lost": [404, {"code": "not_found"}],
        "withdrawn": [200, {"state": "withdrawn"}],
        "withdrawn_again": [200, {"state": "withdrawn"}],
        "already_submitted": [409, {"code": "already_submitted"}],
        "nothing_to_do": [200, {"state": "expired"}],
        "already_declined": [200, {"state": "declined"}],
        # decline (the patient)
        "declined": [200, {"state": "declined"}],
        "declined_again": [200, {"state": "declined"}],
        "send_in_progress": [409, {"code": "send_in_progress"}],
    }

    # --- the signing inputs: exactly the bytes a signature covers.
    request_input = signing_input("request", request_bytes)
    envelope_input = signing_input("envelope", envelope_bytes)
    ack_input = signing_input("ack", canonical_ack)
    recall_bytes = canonical(recall)
    recall_input = signing_input("recall", recall_bytes)
    statement_bytes = canonical(statement)
    statement_input = signing_input("inbox_key", statement_bytes)

    request_hash = lambda method, path, body: digest(  # noqa: E731
        frame(method.encode(), path.encode(), b"", body)
    )

    time_cases = []
    for name, created, expires, clock in [
        ("inside its lifetime", CREATED_AT, EXPIRES_AT, CREATED_AT + 60),
        ("created within the skew ahead", CREATED_AT, EXPIRES_AT, CREATED_AT - 300),
        ("created beyond the skew ahead", CREATED_AT, EXPIRES_AT, CREATED_AT - 301),
        ("already expired", CREATED_AT, EXPIRES_AT, EXPIRES_AT),
        ("expires after more than seven days", CREATED_AT, CREATED_AT + 7 * 86_400 + 1, CREATED_AT),
    ]:
        time_cases.append(
            {
                "name": name,
                "created_at": created,
                "expires_at": expires,
                "now": clock,
                "expect": check_times(created, expires, clock) or "accept",
            }
        )

    text_cases = []
    for name, text, as_name in [
        ("plain text", "FAKE hello", False),
        ("a line feed in a body", "a\nb", False),
        ("a line feed in a name", "a\nb", True),
        ("a decomposed letter", "é", False),
        ("a no-break space inside", "a b", False),
        ("a zero-width joiner", "a‍b", False),
        ("a left-to-right mark", "a‎b", False),
        ("a name with a trailing space", "a.pdf ", True),
    ]:
        text_cases.append(
            {
                "name": name,
                "text": text,
                "as_name": as_name,
                "expect": check_text(text, name=as_name) or "accept",
            }
        )

    worst_envelope, worst_compact, worst_sealed = worst_case_envelope()
    envelope_compact = m["envelope_compact"]

    plain_pieces = {
        "plaintext_a_sha256": digest(m["plain_a"]),
        "plaintext_b_sha256": digest(m["plain_b"]),
    }

    return {
        "description": (
            "FAKE reference vectors for mycarlos-send/1 (patient to clinic), DRAFT for review. "
            "No signature, key, cipher or randomness is used: signing inputs are bytes, and every "
            "hash below is over fixed FAKE bytes. Not a conformance claim for any real component."
        ),
        "format_version": 2,
        "contract": "mycarlos-send/1",
        "canonical_json": (
            "sorted keys, no spaces, UTF-8, strings and integers and null only "
            "(RFC 8785 for these objects)"
        ),
        "frame": "each part preceded by its length as eight bytes, big endian",
        "compact_form": (
            "b64url(payload).b64url(signature), unpadded; the signature covers "
            "signing_input(kind, payload) = frame(domain, payload), never the base64 text; a "
            "verifier requires canonical(parse(payload)) == payload before anything else"
        ),
        "limits": LIMITS,
        "phases": PHASES,
        "refusal_reasons": REFUSAL_REASONS,
        "refusals_that_close_the_request": REFUSALS_THAT_CLOSE_THE_REQUEST,
        "refusals_shown_as_transit_damage": REFUSALS_SHOWN_AS_TRANSIT_DAMAGE,
        "recall_refusal_reasons": RECALL_REFUSAL_REASONS,
        "ack_states": ACK_STATES,
        "identifiers": {
            "message_id": MESSAGE_ID,
            "attachment_a": ATTACHMENT_A,
            "attachment_b": ATTACHMENT_B,
            "clinic_id": CLINIC_ID,
            "recipient_id": RECIPIENT_ID,
            "other_message_id": OTHER_MESSAGE_ID,
            "request_ref": REQUEST_REF,
            "other_request_ref": OTHER_REQUEST_REF,
        },
        "signing_domains": {kind: encoded(prefix) for kind, prefix in SIGN_DOMAINS.items()},
        "chain": {
            "definition": {
                "start": (
                    "sha256(frame('mycarlos-send/1 chain-start', message_id16, attachment_id16, "
                    "chunk_count8))"
                ),
                "link": (
                    "sha256(frame('mycarlos-send/1 chain-link', previous32, index8, "
                    "sha256(sealed_chunk)))"
                ),
                "attachment_head": "the link after the last chunk",
                "message_head": (
                    "sha256(frame('mycarlos-send/1 message', message_id16, "
                    "sha256(sealed_envelope), head_of_attachment_0, head_of_attachment_1, ...))"
                ),
                "who_checks": (
                    "the portal recomputes every head from the ciphertext it holds (it can: "
                    "attachment_id is in the outer record), which finds corruption and loss; it "
                    "does NOT protect against the portal, which can recompute anything. The "
                    "protective check is CARLOS's: after opening, the chain heads named inside "
                    "the SIGNED envelope must equal the heads it recomputes from what it fetched"
                ),
            },
            "attachment_a_chunk_sealed_sizes": [len(c) for c in sealed_a],
            "attachment_a_chunk_sha256": [digest(c) for c in sealed_a],
            "attachment_b_chunk_sealed_sizes": [len(c) for c in sealed_b],
            "attachment_b_chunk_sha256": [digest(c) for c in sealed_b],
            "envelope_ciphertext": {"fill": "0xe0", "size": len(envelope_ciphertext)},
            "base": {
                "attachment_a_head": head_a.hex(),
                "attachment_b_head": head_b.hex(),
                "message_head": head.hex(),
            },
            "cases": chain_cases,
        },
        "aead": {
            "note": "bytes only; the cipher is ChaCha20-Poly1305 with the message's content key",
            "envelope_nonce": encoded(nonce(ENVELOPE_ATTACHMENT_INDEX, 0)),
            "chunk_nonce_a0_n0": encoded(nonce(0, 0)),
            "chunk_nonce_a1_n2": encoded(nonce(1, 2)),
            "envelope_aad": encoded(
                envelope_aad(MESSAGE_ID, RECIPIENT_ID, DEVICE_KEY_ID, CLINIC_ID)
            ),
            "chunk_aad_a0_n1": encoded(chunk_aad(MESSAGE_ID, ATTACHMENT_A, 1, 3)),
            "key_aad": encoded(
                key_aad(
                    MESSAGE_ID,
                    RECIPIENT_ID,
                    DEVICE_KEY_ID,
                    CLINIC_ID,
                    hashlib.sha256(envelope_ciphertext).digest(),
                )
            ),
            "sealed_key": (
                "b64url(enc || ciphertext) of the HPKE seal of the 32-byte content key: 32 + 32 + "
                "16 = 80 bytes, unpadded"
            ),
        },
        "end_to_end": {
            "note": (
                "ONE message in which every size, count, hash, head and descriptor agrees: the "
                "outer record, the envelope and the chunk hashes above describe the same bytes"
            ),
            "plaintext": plain_pieces,
            "envelope": envelope,
            "outer": outer,
            "pair_check": check_pair(outer, envelope) or "accept",
        },
        "envelope": {
            "canonical": encoded(envelope_bytes),
            "signing_input": encoded(envelope_input),
            "signed_by": "the device Ed25519 key",
            "fake_signature_hex": FAKE_DEVICE_SIGNATURE.hex(),
            "sealed_plaintext": {
                "note": (
                    "what the content key seals: ASCII, b64url(canonical payload) + '.' + "
                    "b64url(64-byte signature), unpadded; the sealed envelope is this plus the "
                    "16-byte tag. The signature here is FAKE bytes of the right length"
                ),
                "ascii": envelope_compact.decode("ascii"),
                "size": len(envelope_compact),
                "sha256": digest(envelope_compact),
            },
            "min_sealed_size": min_sealed_envelope_size(),
        },
        "worst_case_envelope": {
            "note": (
                "the largest envelope allowed: 10 attachments each with a 16 KiB manifest, a "
                "body of 8,192 escaped bytes and 120 escaped bytes of name each; it must fit "
                "the budget with headroom, and the envelope checker accepts it"
            ),
            "canonical_size": len(canonical(worst_envelope)),
            "compact_size": len(worst_compact),
            "sealed_size": worst_sealed,
            "budget": LIMITS["envelope_sealed_max"],
            "headroom": LIMITS["envelope_sealed_max"] - worst_sealed,
            "check_envelope": check_envelope(worst_envelope) or "accept",
            "sha256": digest(worst_compact),
        },
        "outer": {
            "canonical": encoded(outer_bytes),
            "create_request_hash": request_hash("POST", "/api/mycarlos/sends", outer_bytes),
            "chunk_request_hash": request_hash(
                "PUT",
                f"/api/mycarlos/sends/{MESSAGE_ID}/attachments/0/chunks/1",
                sealed_a[1],
            ),
        },
        "acks": {
            "signed_by": "a clinic signing key (ECDSA P-256, ES256)",
            "collected": {
                "canonical": encoded(canonical_ack),
                "signing_input": encoded(ack_input),
            },
            "filed": encoded(canonical(ack_object("filed", head=head.hex()))),
            "refused": encoded(canonical(ack_object("refused", "scan_rejected", head=head.hex()))),
            "recalled": encoded(canonical(ack_object("recalled", head=head.hex()))),
            "recall_refused": encoded(
                canonical(ack_object("recall_refused", "recall_too_late", head=head.hex()))
            ),
        },
        "recall": {
            "signed_by": "the device Ed25519 key",
            "canonical": encoded(recall_bytes),
            "signing_input": encoded(recall_input),
        },
        "inbox_key": {
            "signed_by": (
                "a clinic signing key (ES256) that the link already pins; the app seals only to a "
                "key named by a statement that verifies, is active and is inside its validity"
            ),
            "canonical": encoded(statement_bytes),
            "signing_input": encoded(statement_input),
            "kid": statement["kid"],
        },
        "request": {
            "signed_by": "a clinic signing key (ES256) that the link already pins",
            "sealed_to": (
                "each accepted device's own encryption key, one copy per device, so the portal "
                "never reads the words; the portal holds only portal_fields, and one window per "
                "request_ref shared by every copy"
            ),
            "seal": {
                "suite": (
                    "HPKE (RFC 9180) base mode, as a delivery copy: DHKEM(X25519, HKDF-SHA256) "
                    "0x0020, HKDF-SHA256 0x0001, ChaCha20-Poly1305 0x0003, to the device's X25519 "
                    "public key; the sealed copy is enc (32 bytes) || ciphertext (tag included)"
                ),
                "info": REQUEST_SEAL_INFO.decode("ascii"),
                "aad": encoded(request_aad(REQUEST_REF, RECIPIENT_ID, DEVICE_KEY_ID)),
                "plaintext": (
                    "the request's compact signed form, ASCII: b64url(canonical payload) + '.' + "
                    "b64url(signature), unpadded"
                ),
            },
            "canonical": encoded(request_bytes),
            "signing_input": encoded(request_input),
            "object": request,
            "portal_fields": PORTAL_REQUEST_FIELDS,
        },
        "capabilities": CAPABILITIES,
        "modules": MODULES,
        "scan_states": SCAN_STATES,
        "scan_transitions": SCAN_TRANSITIONS,
        "admission_answers": answers,
        "compact_cases": compact_cases,
        "request_cases": request_cases,
        "admission_cases": admission_cases,
        "complete_cases": complete_cases,
        "withdraw_cases": withdraw_cases,
        "decline_cases": decline_cases,
        "sequence_cases": sequence_cases,
        "outer_cases": outer_cases,
        "envelope_cases": envelope_cases,
        "pair_cases": pair_cases,
        "ack_cases": ack_cases,
        "recall_cases": recall_cases,
        "inbox_key_cases": inbox_cases,
        "recall_binding_cases": binding_cases,
        "time_cases": time_cases,
        "text_cases": text_cases,
        "states": STATES,
        "transitions": TRANSITIONS,
        "request_states": REQUEST_STATES,
        "request_transitions": REQUEST_TRANSITIONS,
        "rules": RULES,
        "check_order": CHECK_ORDER,
        "routes": ROUTES,
        "idempotency": IDEMPOTENCY,
        "portal_learns": PORTAL_LEARNS,
        "portal_does_not_learn": PORTAL_DOES_NOT_LEARN,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = json.dumps(build(), indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    if args.check:
        assert OUTPUT.read_bytes() == output, (
            "shared fixture differs; never silently overwrite approved bytes"
        )
    else:
        with OUTPUT.open("xb") as destination:
            destination.write(output)
    print(digest(output))


if __name__ == "__main__":
    main()
