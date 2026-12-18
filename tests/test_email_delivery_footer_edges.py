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

"""How a portal email names a footer outage the provider did not name, and the other edges.

The footer provider normally refuses with its own fixed reason. A plain OSError (the network) or
ValueError (a reply it could not read) must still give a fixed, data-free reason: "transport" and
"content". A sign-in code then goes out without the footer under that reason, and any other email
is refused with it. Also: an email whose MIME cannot be finalized is refused before anything is
recorded, the outbox refuses to let a kind skip the footer that may not, and an outcome the audit
cannot record is logged without undoing the email that already went. FAKE data only.
"""

import json
import logging
import smtplib
from datetime import UTC, datetime
from email.message import EmailMessage

import pytest

from carlos_patient_portal.config import Settings
from carlos_patient_portal.email_delivery import (
    DevelopmentOutboxEmailSender,
    PortalEmailFooterUnavailableError,
    SmtpPortalEmailSender,
)
from carlos_patient_portal.footer_audit import FooterAuditStore
from tests.footer_support import FakeFooterProvider, fake_footer
from tests.support import development_settings

RECIPIENT = "fake.patient@example.test"
LOGGER = "carlos_patient_portal.email_delivery"


@pytest.fixture
def outbox(tmp_path):
    audit_directory = tmp_path / "footer-audit"
    audit_directory.mkdir(mode=0o700)
    settings = development_settings(
        development_mail_outbox=True,
        development_mail_outbox_path=tmp_path / "outbox.jsonl",
    )
    provider = FakeFooterProvider(fake_footer(settings.clinic_id))
    audit = FooterAuditStore(str(audit_directory), settings.clinic_id)
    sender = DevelopmentOutboxEmailSender(settings, footer_provider=provider, footer_audit=audit)
    return sender, provider, audit, settings.resolved_development_mail_outbox_path


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def attempts(audit):
    return audit.list_attempts(day=datetime.now(UTC).date().isoformat())["attempts"]


def failing(error):
    def snapshot():
        raise error

    return snapshot


@pytest.mark.parametrize(
    ("error", "reason"),
    [(OSError("FAKE network down"), "transport"), (ValueError("FAKE unreadable"), "content")],
)
def test_an_unnamed_provider_failure_gets_a_fixed_reason(
    outbox, monkeypatch, caplog, error, reason
):
    sender, provider, audit, path = outbox
    monkeypatch.setattr(provider, "snapshot", failing(error))

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        sender.send_code(recipient=RECIPIENT, code="FAKE-code", expires_in_seconds=600)
        with pytest.raises(PortalEmailFooterUnavailableError) as refused:
            sender.send_contact_change_notice(recipient=RECIPIENT)

    (record,) = lines(path)
    assert (record["kind"], record["footer_skipped"]) == ("mfa_code", reason)
    assert refused.value.failure_code == "clinic_footer_" + reason
    # The provider's own words never reach the log.
    assert "FAKE" not in caplog.text
    assert [item["footer_skipped"] for item in attempts(audit)] == [reason]


def test_the_outbox_refuses_to_let_an_email_that_needs_the_footer_skip_it(outbox):
    sender, provider, audit, path = outbox
    with pytest.raises(ValueError, match="only sign-in codes and password resets"):
        sender._record(
            "contact_change_notice",
            RECIPIENT,
            footer_kind="contact_change",
            footer_optional=True,
        )
    assert provider.calls == 0
    assert lines(path) == []


def test_an_outcome_the_audit_cannot_record_is_logged_and_the_email_stands(
    outbox, monkeypatch, caplog
):
    sender, provider, audit, path = outbox

    def disk_full(attempt, status):
        raise OSError("FAKE disk full")

    monkeypatch.setattr(audit, "record_outcome", disk_full)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        sender.send_contact_change_notice(recipient=RECIPIENT)

    assert [record["kind"] for record in lines(path)] == ["contact_change_notice"]
    assert [item["status"] for item in attempts(audit)] == ["prepared"]
    assert [record.getMessage() for record in caplog.records] == [
        "Portal email footer outcome was not recorded"
    ]


class NeverConnected:
    def __init__(self, **kwargs):
        raise AssertionError("SMTP was reached for an email that could not be built")


def test_an_email_whose_mime_cannot_be_finalized_is_refused_before_anything_is_recorded(
    monkeypatch, tmp_path
):
    tmp_path.chmod(0o700)
    settings = Settings(
        environment="development",
        smtp_host="mail.internal",
        smtp_port=2525,
        smtp_from_address="portal@example.test",
    )
    provider = FakeFooterProvider(fake_footer(settings.clinic_id))
    audit = FooterAuditStore(str(tmp_path), settings.clinic_id)
    monkeypatch.setattr(smtplib, "SMTP", NeverConnected)
    sender = SmtpPortalEmailSender(settings, footer_provider=provider, footer_audit=audit)

    def unfinished(self, *args, **kwargs):
        raise ValueError("FAKE boundary failure")

    monkeypatch.setattr(EmailMessage, "as_bytes", unfinished)
    with pytest.raises(PortalEmailFooterUnavailableError) as refused:
        sender.send_contact_change_notice(recipient=RECIPIENT)

    assert refused.value.failure_code == "clinic_footer_message"
    assert provider.calls == 1
    # Nothing recorded: not even the footer revision or the clinic marker.
    assert list(tmp_path.iterdir()) == []
