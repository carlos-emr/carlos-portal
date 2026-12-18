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

"""A mail sender outside development cannot start without the CARLOS keyring.

The clinic footer an email carries is fetched from CARLOS and its answer is verified against the
CARLOS public keyring. So production or staging settings with an SMTP host and every footer
setting but the keyring are refused at startup, naming the keyring, rather than starting a sender
that could not verify a footer. Each refusal has a control: the same settings with the keyring
are accepted. FAKE values only.
"""

import pytest
from pydantic import ValidationError

from carlos_patient_portal.config import OutboxSettings
from tests.support import TEST_STAFF_ASSERTION_PUBLIC_KEYRING


def outbox_settings(**overrides: object) -> OutboxSettings:
    values: dict[str, object] = {
        "environment": "production",
        "clinic_id": "clinic-a",
        "clinic_name": "Clinic A",
        "public_base_url": "https://portal.example.test",
        "database_url": "postgresql+psycopg://portal_runtime@localhost/carlos_portal",
        "session_secret": "s" * 32,
        "outbox_encryption_secret": "o" * 32,
        "smtp_host": "mail.internal",
        "smtp_from_address": "portal@example.test",
        "smtp_starttls": True,
        "email_footer_url": "https://carlos.example.test/ws/portal/email-footer",
        "email_footer_read_token": "d" * 64,
        "email_footer_audit_directory": "/FAKE/footer-audit",
        "internal_staff_assertion_public_keyring": TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    }
    return OutboxSettings(**{**values, **overrides})


def test_settings_with_the_keyring_and_every_footer_setting_are_accepted() -> None:
    # The control for the refusal below.
    assert outbox_settings().smtp_host == "mail.internal"


def test_a_smtp_host_without_the_carlos_keyring_is_refused_by_name() -> None:
    with pytest.raises(ValidationError, match="SMTP requires .*STAFF_ASSERTION_PUBLIC_KEYRING"):
        outbox_settings(internal_staff_assertion_public_keyring=None)


def test_a_smtp_host_without_a_footer_setting_is_refused_before_the_keyring_is_asked_for() -> None:
    with pytest.raises(ValidationError, match="SMTP requires .*EMAIL_FOOTER_URL"):
        outbox_settings(email_footer_url=None, internal_staff_assertion_public_keyring=None)
