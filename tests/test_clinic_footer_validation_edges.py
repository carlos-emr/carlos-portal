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

"""Two clinic footer checks `test_clinic_footer_refusals` does not reach.

- A link target may hold no invisible character: a format character (such as the right-to-left
  override, which can make a link read as another address) or a replacement character. That
  file's two link cases are not ASCII, so it gives them a revision that does not match, and the
  revision check refuses them before the link check is reached. Here the revision matches, so
  only the link check can refuse.
- A stored logo's base64 must be its one canonical spelling. Base64 has spare bits: the same
  bytes can be written more than one way, and a copy that is not byte-for-byte what was stored is
  not what was stored.

FAKE content only.
"""

import base64

import pytest

from carlos_patient_portal.clinic_footer import (
    ClinicFooterLogo,
    ClinicFooterSnapshot,
    ClinicFooterUnavailableError,
    footer_revision,
)

CLINIC = "fake-clinic"
PLAIN = "FAKE Clinic, 1 Example Street"
# 13 bytes, so its standard base64 ends in "==": the last data character has 4 spare bits.
PNG = b"\x89PNG\r\n\x1a\nFAKE!"
STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def snapshot(html: str, logo: ClinicFooterLogo | None = None) -> ClinicFooterSnapshot:
    """A snapshot whose revision matches its content, so only the check under test can refuse."""
    return ClinicFooterSnapshot(CLINIC, html, PLAIN, footer_revision(html, PLAIN, logo), logo)


def respelled(encoded: str) -> str:
    """The same bytes with one spare bit set: it decodes alike but is not the canonical text."""
    position = len(encoded) - 3
    spare = STANDARD[STANDARD.index(encoded[position]) ^ 1]
    return encoded[:position] + spare + encoded[position + 1 :]


# By code point: written literally, these characters would be invisible in this file too.
@pytest.mark.parametrize(
    "character",
    [chr(0x202E), chr(0x200B), chr(0xFEFF), chr(0xFFFD)],
    ids=["right-to-left-override", "zero-width-space", "byte-order-mark", "replacement"],
)
def test_a_link_target_with_an_invisible_character_is_refused(character):
    plain = '<a href="https://clinic.example.invalid/">FAKE</a>'
    assert snapshot(plain).html == plain
    with pytest.raises(ClinicFooterUnavailableError):
        snapshot(f'<a href="https://clinic.example.invalid/{character}">FAKE</a>')


def test_a_stored_logo_in_another_spelling_of_the_same_bytes_is_refused():
    logo = ClinicFooterLogo("logo@fake.example", "image/png", PNG)
    stored = snapshot("<p>FAKE</p>", logo).to_dict()
    assert ClinicFooterSnapshot.from_dict(stored).logo.data == PNG

    canonical = stored["logo"]["bytes_base64"]
    other = respelled(canonical)
    assert other != canonical
    assert base64.b64decode(other, validate=True) == PNG
    changed = {**stored, "logo": {**stored["logo"], "bytes_base64": other}}
    with pytest.raises(ClinicFooterUnavailableError):
        ClinicFooterSnapshot.from_dict(changed)
