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

"""The clinic footer's own checks, each at its edge: what passes and the nearest thing refused.

`test_clinic_footer` drives a signed footer end to end. These go to the pieces the signed path
does not reach on its own: the base64url and JSON readers, the text bounds, the footer HTML
allowlist (self-closing tags, end tags, comments and declarations) and the stored snapshot's logo.
A footer that fails any of them is unavailable, and the email waits: nothing is sent with a footer
the portal cannot vouch for. FAKE content only.
"""

import base64

import pytest

from carlos_patient_portal.clinic_footer import (
    MAX_FOOTER_LOGO_BYTES,
    ClinicFooterLogo,
    ClinicFooterSnapshot,
    ClinicFooterUnavailableError,
    bounded_json,
    decode_base64url,
    footer_revision,
)

CLINIC = "fake-clinic"
PLAIN = "FAKE Clinic, 1 Example Street"
# 13 bytes, so its standard base64 ends in "==" (an unpadded or re-spelled copy can be told apart).
PNG = b"\x89PNG\r\n\x1a\nFAKE!"
STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def respelled(encoded: str) -> str:
    """The same bytes in base64 with a spare bit set: decodes alike, but is not the canonical
    spelling. With "==", the last data character carries 2 bits of data and 4 spare ones."""
    position = len(encoded) - 3
    spare = STANDARD[STANDARD.index(encoded[position]) ^ 1]
    return encoded[:position] + spare + encoded[position + 1 :]


def snapshot(html: str, plain: str = PLAIN, logo: ClinicFooterLogo | None = None):
    """A snapshot whose revision matches its content, so only the check under test can refuse."""
    return ClinicFooterSnapshot(CLINIC, html, plain, footer_revision(html, plain, logo), logo)


def refused(call, *args, **kwargs) -> str:
    with pytest.raises(ClinicFooterUnavailableError) as caught:
        call(*args, **kwargs)
    return caught.value.reason


# --- base64url ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "maximum", "expected"),
    [("AQ", 1, b"\x01"), ("AAA", 2, b"\x00\x00"), ("AAAA", 3, b"\x00\x00\x00")],
)
def test_base64url_reads_canonical_unpadded_text_up_to_its_limit(value, maximum, expected):
    assert decode_base64url(value, maximum=maximum) == expected


@pytest.mark.parametrize(
    ("value", "maximum"),
    [
        (None, 10),  # not text
        ("", 10),  # nothing
        ("AQ==", 10),  # padded
        ("A+B/", 10),  # the standard alphabet, not the URL one
        ("AAAAAAAA", 3),  # longer than any encoding of 3 bytes
        ("A", 10),  # one character cannot be base64
        ("AB", 10),  # spare bits set: it decodes to 0x00, whose one spelling is "AA"
        ("AAA", 1),  # two bytes where one is allowed
    ],
)
def test_base64url_refuses_anything_else(value, maximum):
    assert refused(decode_base64url, value, maximum=maximum) == "content"


# --- JSON -----------------------------------------------------------------------------------


def test_json_reads_one_object_within_its_limit():
    raw = b'{"a": 1, "b": "FAKE"}'
    assert bounded_json(raw, maximum=len(raw)) == {"a": 1, "b": "FAKE"}


@pytest.mark.parametrize(
    ("raw", "maximum"),
    [
        (b'{"a": 1, "a": 2}', 100),  # a repeated key: which one is signed?
        (b'{"a": 1}', 7),  # one byte over
        (b'["FAKE"]', 100),  # not an object
        (b'{"a": "\xff"}', 100),  # not UTF-8
    ],
)
def test_json_refuses_repeated_keys_size_shape_and_encoding(raw, maximum):
    assert refused(bounded_json, raw, maximum=maximum) == "content"


# --- text bounds ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fields",
    [
        {"html": None},  # not text
        {"plain": 7},
        {"plain": "FAKE \ud800 lone surrogate"},  # not encodable: no length can be measured
        {"plain": " ​\n"},  # nothing visible
    ],
)
def test_footer_text_must_be_real_visible_text(fields):
    values = {"html": "<p>FAKE</p>", "plain": PLAIN, **fields}
    # The revision is not computed here: the text check runs first and must refuse on its own.
    assert refused(ClinicFooterSnapshot, CLINIC, values["html"], values["plain"], "0" * 64) == (
        "content"
    )


# --- the footer HTML allowlist --------------------------------------------------------------


@pytest.mark.parametrize(
    "html",
    [
        "<p>FAKE<br/>Clinic</p>",  # a self-closing break
        "<p>FAKE<b/>Clinic</p>",  # a self-closing allowed tag opens and closes at once
        '<p><a href="https://clinic.example.invalid/">FAKE</a></p>',
        '<a href="mailto:front-desk@example.invalid">FAKE</a>',
        "<div><strong>FAKE</strong> <em>Clinic</em></div>",
    ],
)
def test_footer_html_within_the_allowlist_is_accepted(html):
    assert snapshot(html).html == html


@pytest.mark.parametrize(
    "html",
    [
        "</b>FAKE",  # an end tag with nothing open
        "<b>FAKE</i>",  # an end tag that is not the one open
        "<b>FAKE",  # left open
        "<!-- FAKE note -->FAKE",  # a comment
        "<!DOCTYPE html>FAKE",  # a declaration
        "<?xml version='1.0'?>FAKE",  # a processing instruction
        '<a href="https://clinic.example.invalid/\x07">FAKE</a>',  # a control character
        '<a href="https://clinic.example.invalid/‮">FAKE</a>',  # a format character
        '<a href="https://clinic.example.invalid/�">FAKE</a>',  # a replaced character
        '<a href="http://clinic.example.invalid/">FAKE</a>',  # not https or mailto
        "<a href>FAKE</a>",  # a link with no target
        '<p href="https://clinic.example.invalid/">FAKE</p>',  # href on another tag
        '<a href="https://a.example.invalid/" title="x">FAKE</a>',  # a second attribute
        "<p><br/></p>",  # nothing visible
    ],
)
def test_footer_html_outside_the_allowlist_is_refused(html):
    assert refused(snapshot, html) == "content"


# --- the stored snapshot's logo -------------------------------------------------------------


def logo_dict(**changes):
    item = ClinicFooterLogo("logo@fake.example", "image/png", PNG).to_dict()
    item.update(changes)
    return item


def stored(**changes):
    value = snapshot("<p>FAKE</p>", logo=ClinicFooterLogo("logo@fake.example", "image/png", PNG))
    value = value.to_dict()
    value.update(changes)
    return value


def test_a_stored_snapshot_with_its_logo_reads_back_as_it_was():
    value = stored()
    again = ClinicFooterSnapshot.from_dict(value)
    assert again.to_dict() == value
    assert again.logo.data == PNG


@pytest.mark.parametrize(
    ("content_id", "content_type", "data"),
    [
        ("", "image/png", PNG),  # no content id
        ("logo", "image/png", PNG),  # not an addr-spec
        ("x" * 120 + "@fake.example", "image/png", PNG),  # over 128 characters
        ("logo@fake.example", "image/gif", PNG),  # only PNG or JPEG
        ("logo@fake.example", "image/png", b""),  # empty
        ("logo@fake.example", "image/png", b"x" * (MAX_FOOTER_LOGO_BYTES + 1)),  # one byte over
        ("logo@fake.example", "image/png", "FAKE"),  # not bytes
    ],
)
def test_a_logo_outside_its_bounds_is_refused(content_id, content_type, data):
    assert refused(ClinicFooterLogo, content_id, content_type, data) == "content"


def test_a_logo_at_its_size_limit_is_accepted():
    data = b"x" * MAX_FOOTER_LOGO_BYTES
    assert len(ClinicFooterLogo("logo@fake.example", "image/jpeg", data).data) == len(data)


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": "FAKE"},  # a field the snapshot does not have
        {"logo": "FAKE"},  # a logo that is not an object
        {"logo": {**logo_dict(), "extra": "FAKE"}},  # a logo with another field
        {"logo": logo_dict(bytes_base64=None)},  # bytes that are not text
        {"logo": logo_dict(bytes_base64="A" * (4 * ((MAX_FOOTER_LOGO_BYTES + 2) // 3) + 4))},
        {"logo": logo_dict(bytes_base64="!!!!")},  # not base64
        {"logo": logo_dict(bytes_base64=base64.b64encode(PNG).decode().rstrip("="))},  # unpadded
        {"logo": logo_dict(bytes_base64=respelled(base64.b64encode(PNG).decode()))},  # re-spelled
        {"logo": logo_dict(sha256="0" * 64)},  # a hash that is not the bytes'
        {"logo": logo_dict(content_type="image/gif")},  # the logo's own check, from storage
    ],
)
def test_a_stored_snapshot_that_is_not_exactly_what_was_stored_is_refused(changes):
    assert refused(ClinicFooterSnapshot.from_dict, stored(**changes)) == "content"
