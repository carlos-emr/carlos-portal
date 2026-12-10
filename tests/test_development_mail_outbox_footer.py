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

"""The development mail outbox takes the clinic footer exactly as SMTP does.

Every portal email carries the current clinic footer, the outbox included: no development
exception. Sign-in codes and password resets go out without it during a footer outage (D138) and
say why; every other email is refused; and no email, not even a code, goes out without its durable
footer audit record. FAKE branding and synthetic recipients only.
"""

import json
import logging
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from carlos_patient_portal.clinic_footer import FOOTER_FAILURE_REASONS, ClinicFooterUnavailableError
from carlos_patient_portal.email_delivery import (
    DevelopmentOutboxEmailSender,
    PortalEmailDeliveryError,
    PortalEmailFooterUnavailableError,
    build_portal_email_sender,
)
from carlos_patient_portal.footer_audit import FooterAuditStore
from tests.footer_support import FakeFooterProvider, fake_footer
from tests.support import development_settings, production_settings

RECIPIENT = "fake.patient@example.test"
# (method, the outbox line's kind, the footer audit's kind, arguments)
OPERATIONS = [
    ("send_code", "mfa_code", "mfa", {"code": "FAKE-code", "expires_in_seconds": 600}),
    (
        "send_password_reset",
        "password_reset",
        "password_reset",
        {"reset_url": "https://portal.example.test/#FAKE-reset-token", "expires_in_seconds": 600},
    ),
    ("send_contact_change_notice", "contact_change_notice", "contact_change", {}),
    (
        "send_booking_prompt_notice",
        "booking_prompt_notice",
        "booking_prompt",
        {"sign_in_url": "https://portal.example.test/auth/sign-in"},
    ),
    (
        "send_booking_prompt_update_notice",
        "booking_prompt_update_notice",
        "booking_prompt_update",
        {"sign_in_url": "https://portal.example.test/auth/sign-in"},
    ),
    (
        "send_email_change_confirmation",
        "email_change_confirmation",
        "email_change_confirmation",
        {
            "confirmation_url": "https://portal.example.test/#FAKE-change-token",
            "expires_in_seconds": 600,
        },
    ),
    (
        "send_email_change_requested_notice",
        "email_change_requested_notice",
        "email_change_requested",
        {},
    ),
]
FOOTER_OPTIONAL = [
    operation
    for operation in OPERATIONS
    if operation[0]
    in {
        "send_code",
        "send_password_reset",
    }
]
FOOTER_REQUIRED = [operation for operation in OPERATIONS if operation not in FOOTER_OPTIONAL]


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


def lines(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def attempts(audit: FooterAuditStore) -> list[dict[str, object]]:
    return audit.list_attempts(day=datetime.now(UTC).date().isoformat())["attempts"]


def unavailable(reason: str):
    def snapshot():
        raise ClinicFooterUnavailableError(reason)

    return snapshot


@pytest.mark.parametrize("method,line_kind,audit_kind,arguments", OPERATIONS)
def test_every_outbox_email_carries_the_clinic_footer_and_its_audit_record(
    outbox, method, line_kind, audit_kind, arguments
):
    sender, provider, audit, path = outbox

    getattr(sender, method)(recipient=RECIPIENT, **arguments)

    (record,) = lines(path)
    assert record["kind"] == line_kind
    assert record["footer"] == fake_footer().plain
    assert "footer_skipped" not in record
    assert provider.calls == 1
    (attempt,) = attempts(audit)
    assert attempt["kind"] == audit_kind
    assert attempt["status"] == "accepted"
    assert attempt["footer_text"] == fake_footer().plain


@pytest.mark.parametrize("reason", sorted(FOOTER_FAILURE_REASONS))
def test_sign_in_codes_and_resets_go_out_without_footer_during_an_outage(
    outbox, monkeypatch, caplog, reason
):
    sender, provider, audit, path = outbox
    monkeypatch.setattr(provider, "snapshot", unavailable(reason))

    with caplog.at_level(logging.WARNING, logger="carlos_patient_portal.email_delivery"):
        for method, _, _, arguments in FOOTER_OPTIONAL:
            getattr(sender, method)(recipient=RECIPIENT, **arguments)

    records = lines(path)
    assert [record["kind"] for record in records] == ["mfa_code", "password_reset"]
    for record in records:
        assert "footer" not in record
        assert record["footer_skipped"] == reason
    assert records[0]["code"] == "FAKE-code"
    evidence = {item["kind"]: item for item in attempts(audit)}
    assert set(evidence) == {"mfa", "password_reset"}
    for item in evidence.values():
        assert item["status"] == "accepted"
        assert item["footer_skipped"] == reason
    assert [record.getMessage() for record in caplog.records] == [
        f"Portal email sent without footer: clinic footer unavailable (reason={reason})"
    ] * 2


@pytest.mark.parametrize("method,line_kind,audit_kind,arguments", FOOTER_REQUIRED)
def test_every_other_outbox_email_is_refused_during_an_outage(
    outbox, monkeypatch, method, line_kind, audit_kind, arguments
):
    sender, provider, audit, path = outbox
    monkeypatch.setattr(provider, "snapshot", unavailable("signature"))

    with pytest.raises(PortalEmailFooterUnavailableError) as failure:
        getattr(sender, method)(recipient=RECIPIENT, **arguments)

    assert failure.value.failure_code == "clinic_footer_signature"
    assert lines(path) == []
    assert attempts(audit) == []


@pytest.mark.parametrize("method,line_kind,audit_kind,arguments", OPERATIONS)
def test_no_outbox_email_goes_out_without_its_audit_record(
    outbox, monkeypatch, method, line_kind, audit_kind, arguments
):
    sender, provider, audit, path = outbox
    # Codes and resets included, with the footer or without it.
    monkeypatch.setattr(provider, "snapshot", unavailable("transport"))

    def disk_full(*args):
        raise OSError("FAKE disk unavailable")

    monkeypatch.setattr(audit, "prepare", disk_full)
    monkeypatch.setattr(audit, "prepare_skipped", disk_full)

    with pytest.raises(PortalEmailDeliveryError):
        getattr(sender, method)(recipient=RECIPIENT, **arguments)

    assert lines(path) == []


def test_a_write_that_fails_records_the_attempt_as_failed(outbox, tmp_path):
    sender, provider, audit, path = outbox
    path.mkdir()  # a directory in place of the file: the write is refused

    with pytest.raises(PortalEmailDeliveryError):
        sender.send_contact_change_notice(recipient=RECIPIENT)

    (attempt,) = attempts(audit)
    assert attempt["status"] == "failed"


@pytest.fixture
def temp_directory(tmp_path, monkeypatch):
    """The system temp directory, moved, as `tempfile` reads it."""
    moved = tmp_path / "system-temp"
    moved.mkdir()
    monkeypatch.setenv("TMPDIR", str(moved))
    monkeypatch.setattr(tempfile, "tempdir", None)
    return moved


DEFAULT_AUDIT = "patient-portal-development-footer-audit"


def unconfigured_outbox(tmp_path: Path):
    # No footer URL and no audit directory: a development portal as it starts with no settings.
    return development_settings(
        development_mail_outbox=True, development_mail_outbox_path=tmp_path / "outbox.jsonl"
    )


def test_an_unconfigured_outbox_keeps_its_audit_in_a_private_temp_folder(tmp_path, temp_directory):
    settings = unconfigured_outbox(tmp_path)
    sender = build_portal_email_sender(settings)
    assert isinstance(sender, DevelopmentOutboxEmailSender)
    folder = temp_directory / DEFAULT_AUDIT
    assert settings.resolved_email_footer_audit_directory == str(folder.resolve())
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700

    # No footer source: a sign-in code still reaches the outbox, saying why it has no footer,
    # with its audit record; every other email is refused, as over SMTP.
    sender.send_code(recipient=RECIPIENT, code="FAKE-code", expires_in_seconds=600)
    with pytest.raises(PortalEmailFooterUnavailableError):
        sender.send_contact_change_notice(recipient=RECIPIENT)

    (record,) = lines(settings.resolved_development_mail_outbox_path)
    assert (record["kind"], record["code"], record["footer_skipped"]) == (
        "mfa_code",
        "FAKE-code",
        "config",
    )
    (attempt,) = attempts(FooterAuditStore(str(folder.resolve()), settings.clinic_id))
    assert (attempt["kind"], attempt["status"], attempt["footer_skipped"]) == (
        "mfa",
        "accepted",
        "config",
    )


def test_a_default_folder_that_is_not_private_is_refused(tmp_path, temp_directory):
    # The name is fixed in a shared directory: one left open (or made by another user) is
    # never written to, and nothing reaches the outbox.
    folder = temp_directory / DEFAULT_AUDIT
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    settings = unconfigured_outbox(tmp_path)
    sender = build_portal_email_sender(settings)

    with pytest.raises(PortalEmailDeliveryError):
        sender.send_code(recipient=RECIPIENT, code="FAKE-code", expires_in_seconds=600)

    assert lines(settings.resolved_development_mail_outbox_path) == []
    assert list(folder.iterdir()) == []


def test_only_the_development_outbox_has_a_default_audit_folder(tmp_path, temp_directory):
    configured = tmp_path / "configured-audit"
    assert development_settings(
        development_mail_outbox=True, email_footer_audit_directory=str(configured)
    ).resolved_email_footer_audit_directory == str(configured)
    # Mail that leaves the machine needs the configured directory, development or not.
    assert (
        development_settings(
            development_mail_outbox=True, smtp_host="fake-smtp.internal"
        ).resolved_email_footer_audit_directory
        is None
    )
    assert (
        development_settings(development_mail_outbox=False).resolved_email_footer_audit_directory
        is None
    )
    # Production sends by SMTP, so it must configure the directory (the settings refuse to start
    # without it): it resolves to what it configured, never to the development default.
    assert production_settings().resolved_email_footer_audit_directory == "/FAKE/footer-audit"
    assert not (temp_directory / DEFAULT_AUDIT).exists()
