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

"""Settings the portal refuses at start-up, each beside the nearest one it accepts.

A setting that is wrong must stop the portal with a message naming it, rather than start and
fail later on a patient's request. `test_footer_config` and `test_config_policy` cover the main
cases; these are the edges they leave: a footer URL Python cannot even split, a footer read token
in the wrong form, relative footer paths, SMTP credentials with no SMTP host, a loopback database
address in production, and an idle timeout longer than the session.
"""

import pytest
from pydantic import ValidationError

from carlos_patient_portal.config import Settings
from tests.support import production_settings

FOOTER_URL = "https://carlos.example.test/ws/portal/email-footer"


def development(**values):
    return Settings(environment="development", **values)


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1/ws/portal/email-footer",  # an unclosed IPv6 bracket: urlsplit raises
        "https://carlos.example.test:99999/ws/portal/email-footer",  # a port past 65535
    ],
)
def test_a_footer_url_that_cannot_be_read_is_refused_by_name(url):
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_EMAIL_FOOTER_URL"):
        development(email_footer_url=url)
    assert development(email_footer_url=FOOTER_URL).email_footer_url == FOOTER_URL


@pytest.mark.parametrize("token", ["D" * 64, "d" * 63, "d" * 65, "g" * 64])
def test_the_footer_read_token_must_be_64_lowercase_hex(token):
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN"):
        development(email_footer_read_token=token)
    development(email_footer_read_token="0123456789abcdef" * 4)


@pytest.mark.parametrize(
    ("field", "name"),
    [
        ("email_footer_audit_directory", "PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY"),
        ("email_footer_ca_file", "PATIENT_PORTAL_EMAIL_FOOTER_CA_FILE"),
    ],
)
def test_footer_paths_must_be_absolute(field, name):
    with pytest.raises(ValidationError, match=f"{name} must be absolute"):
        development(**{field: "FAKE/relative"})
    development(**{field: "/FAKE/absolute"})


def test_smtp_credentials_without_an_smtp_host_are_refused():
    with pytest.raises(ValidationError, match="SMTP_HOST is required when SMTP credentials"):
        development(smtp_username="FAKE-user", smtp_password="FAKE-password")


@pytest.mark.parametrize("host", ["127.0.0.1", "[::1]", "127.8.9.10"])
def test_a_loopback_database_address_in_production_needs_no_tls(host):
    url = f"postgresql+psycopg://portal@{host}/portal"
    assert production_settings(database_url=url).database_url == url


def test_a_remote_database_address_in_production_still_needs_verified_tls():
    with pytest.raises(ValidationError, match="sslmode=verify-full"):
        production_settings(database_url="postgresql+psycopg://portal@192.0.2.10/portal")


def test_the_idle_timeout_may_equal_the_session_life_but_not_exceed_it():
    settings = development(session_ttl_seconds=600, session_idle_timeout_seconds=600)
    assert settings.session_idle_timeout_seconds == 600
    with pytest.raises(ValidationError, match="SESSION_IDLE_TIMEOUT_SECONDS must not exceed"):
        development(session_ttl_seconds=600, session_idle_timeout_seconds=601)
