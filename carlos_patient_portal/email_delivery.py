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

"""Sending the portal's emails over SMTP.

`PortalEmailSender` names one method per message kind (sign-in code, password reset, contact-change
notice, booking-prompt notices, email-change confirmation and alarm). `SmtpPortalEmailSender` sends
them. With no SMTP host, a development portal gets `DevelopmentOutboxEmailSender`, which appends
each email to a private local file instead of sending it (#135); otherwise
`build_portal_email_sender` returns None. The text comes from `outbound_messages`; this module only
moves it. STARTTLS uses the default SSL context, with certificate and hostname checks, and `config`
requires STARTTLS outside development. Every failure raises the same generic
`PortalEmailDeliveryError`, so no SMTP detail, address or header can reach a patient-visible
message. Queuing and retries are the outbox worker's job.
"""

import json
import logging
import os
import smtplib
import ssl
import stat
from datetime import UTC, datetime
from email.message import EmailMessage
from html import escape
from typing import Literal, Protocol

from carlos_patient_portal.clinic_footer import (
    FOOTER_FAILURE_REASONS,
    ClinicFooterProvider,
    ClinicFooterSnapshot,
    ClinicFooterUnavailableError,
    HttpsClinicFooterProvider,
)
from carlos_patient_portal.config import Settings
from carlos_patient_portal.footer_audit import (
    FOOTER_SKIPPABLE_KINDS,
    FooterAuditAttempt,
    FooterAuditStore,
    FooterAuditUnavailableError,
)
from carlos_patient_portal.outbound_messages import (
    DEFAULT_OUTBOUND_LOCALE,
    OutboundMessage,
    booking_prompt_email_message,
    booking_prompt_update_email_message,
    contact_change_email_message,
    email_change_confirmation_email_message,
    email_change_requested_email_message,
    mfa_email_message,
    password_reset_email_message,
)

# One deliberately generic message for every adapter failure path. Detailed SMTP/header failure
# classification belongs in privacy-safe metrics/logs, never in text that can reach a patient.
PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE = "portal email delivery failed"
# The footer's own reasons, plus: the audit record couldn't be written, or the MIME message
# couldn't be built around the footer.
EMAIL_FOOTER_FAILURE_REASONS = FOOTER_FAILURE_REASONS | {"audit", "message"}

logger = logging.getLogger(__name__)


class PortalEmailDeliveryError(Exception):
    """Raised when a portal authentication email cannot be delivered."""


class PortalEmailFooterUnavailableError(PortalEmailDeliveryError):
    """No email was sent: the mandatory clinic footer or its audit record wasn't ready.

    `failure_code` is fixed and data-free ("clinic_footer_<reason>"), so the outbox and the log
    can tell it apart from an SMTP outage.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE)
        self.reason = reason if reason in EMAIL_FOOTER_FAILURE_REASONS else "content"
        self.failure_code = "clinic_footer_" + self.reason


def _footer_failure(reason: str) -> PortalEmailFooterUnavailableError:
    failure = PortalEmailFooterUnavailableError(reason)
    logger.warning("Portal email not sent: clinic footer unavailable (reason=%s)", failure.reason)
    return failure


def _footer_skipped(reason: str) -> None:
    # The same line as a refusal, flagged: this one goes out without the footer.
    logger.warning(
        "Portal email sent without footer: clinic footer unavailable (reason=%s)", reason
    )


def _current_footer(
    provider: ClinicFooterProvider, *, footer_optional: bool
) -> tuple[ClinicFooterSnapshot | None, str | None]:
    """The clinic footer for one new email, or why there is none.

    Returns `(footer, None)`, or `(None, reason)` when the email may go without it. Every sender
    takes the footer here, so the SMTP sender and the development outbox refuse and skip by the
    same rules: an unavailable footer refuses the email (PortalEmailFooterUnavailableError) unless
    `footer_optional` (a sign-in code or a password reset, D138), when it goes out without one and
    the fixed, data-free reason is returned.
    """
    try:
        return provider.snapshot(), None
    except (ClinicFooterUnavailableError, OSError, ValueError) as failure:
        if isinstance(failure, ClinicFooterUnavailableError):
            skipped = failure.reason
        else:
            skipped = "transport" if isinstance(failure, OSError) else "content"
        if not footer_optional:
            raise _footer_failure(skipped) from None
        return None, skipped


def _prepare_footer_audit(
    audit: FooterAuditStore,
    footer: ClinicFooterSnapshot | None,
    kind: str,
    skipped: str | None,
) -> FooterAuditAttempt:
    """The durable audit record of one email before it leaves; no record, no email (any sender)."""
    try:
        if footer is not None:
            return audit.prepare(footer, kind)
        # Only reached with footer_optional; `skipped` holds the fixed reason.
        return audit.prepare_skipped(kind, str(skipped))
    except (FooterAuditUnavailableError, OSError, ValueError):
        raise _footer_failure("audit") from None


class PortalEmailSender(Protocol):
    def send_code(
        self,
        *,
        recipient: str,
        code: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_password_reset(
        self,
        *,
        recipient: str,
        reset_url: str,
        expires_in_seconds: int,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_contact_change_notice(
        self,
        *,
        recipient: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_booking_prompt_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_booking_prompt_update_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_email_change_confirmation(
        self,
        *,
        recipient: str,
        confirmation_url: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        raise NotImplementedError

    def send_email_change_requested_notice(
        self, *, recipient: str, locale: str = DEFAULT_OUTBOUND_LOCALE
    ) -> None:
        raise NotImplementedError


class SmtpPortalEmailSender:
    def __init__(
        self,
        settings: Settings,
        *,
        footer_provider: ClinicFooterProvider | None = None,
        footer_audit: FooterAuditStore | None = None,
    ) -> None:
        if settings.smtp_host is None or settings.resolved_smtp_from_address is None:
            raise ValueError("SMTP host and from address are required")
        self.host = settings.smtp_host
        self.port = settings.smtp_port
        self.from_address = settings.resolved_smtp_from_address
        self.starttls = settings.smtp_starttls
        self.username = settings.smtp_username
        self.password = (
            settings.smtp_password.get_secret_value()
            if settings.smtp_password is not None
            else None
        )
        self.timeout_seconds = settings.smtp_timeout_seconds
        self.service_name = settings.service_name
        self.clinic_name = settings.clinic_name
        self._footer_provider = (
            footer_provider if footer_provider is not None else HttpsClinicFooterProvider(settings)
        )
        self._footer_audit = (
            footer_audit
            if footer_audit is not None
            else FooterAuditStore(
                settings.email_footer_audit_directory,
                settings.clinic_id,
            )
        )

    def send_code(
        self,
        *,
        recipient: str,
        code: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                mfa_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                    code=code,
                    expires_in_seconds=expires_in_seconds,
                ),
                kind="mfa",
            ),
            # Sign-in must keep working during a footer outage (D138).
            footer_optional=True,
        )

    def send_password_reset(
        self,
        *,
        recipient: str,
        reset_url: str,
        expires_in_seconds: int,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                password_reset_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                    reset_url=reset_url,
                    expires_in_seconds=expires_in_seconds,
                ),
                message_id=message_id,
                kind="password_reset",
            ),
            # A password reset must keep working during a footer outage (D138).
            footer_optional=True,
        )

    def send_contact_change_notice(
        self,
        *,
        recipient: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                contact_change_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                ),
                message_id=message_id,
                kind="contact_change",
            )
        )

    def send_booking_prompt_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                booking_prompt_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                    sign_in_url=sign_in_url,
                ),
                message_id=message_id,
                kind="booking_prompt",
            )
        )

    def send_booking_prompt_update_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                booking_prompt_update_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                    sign_in_url=sign_in_url,
                ),
                message_id=message_id,
                kind="booking_prompt_update",
            )
        )

    def send_email_change_confirmation(
        self,
        *,
        recipient: str,
        confirmation_url: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                email_change_confirmation_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                    confirmation_url=confirmation_url,
                    expires_in_seconds=expires_in_seconds,
                ),
                kind="email_change_confirmation",
            )
        )

    def send_email_change_requested_notice(
        self, *, recipient: str, locale: str = DEFAULT_OUTBOUND_LOCALE
    ) -> None:
        self._send_message(
            self._build_message(
                recipient,
                email_change_requested_email_message(
                    service_name=self.service_name,
                    clinic_name=self.clinic_name,
                    locale=locale,
                ),
                kind="email_change_requested",
            )
        )

    def _build_message(
        self,
        recipient: str,
        content: OutboundMessage,
        *,
        kind: str,
        message_id: str | None = None,
    ) -> tuple[EmailMessage, str]:
        try:
            message = EmailMessage()
            message["From"] = self.from_address
            message["To"] = recipient
            message["Subject"] = content.subject
            message["Auto-Submitted"] = "auto-generated"
            if message_id is not None:
                message["Message-ID"] = message_id
            message.set_content(content.body)
            return message, kind
        except (TypeError, ValueError):
            raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE) from None

    def _send_message(
        self, draft: tuple[EmailMessage, str], *, footer_optional: bool = False
    ) -> None:
        """Send one prepared message with the current clinic footer.

        `footer_optional` is passed only by send_code and send_password_reset (D138): while the
        footer is unavailable, those two go out without it and the audit records why. Every other
        email fails closed. An unavailable audit store fails closed for all of them.
        """
        message, kind = draft
        if footer_optional and kind not in FOOTER_SKIPPABLE_KINDS:
            raise ValueError("only sign-in codes and password resets may go without the footer")
        # This is the NEW-send preparation boundary. The same immutable value goes into both
        # MIME alternatives, the inline attachment and durable audit. Each stage that can stop
        # the email names itself in a fixed, data-free reason (see _footer_failure).
        footer, skipped = _current_footer(self._footer_provider, footer_optional=footer_optional)
        try:
            if footer is not None:
                body = message.get_content().rstrip()
                message.set_content(body + "\n\n" + footer.plain)
                logo_html = ""
                if footer.logo is not None:
                    logo_html = (
                        '<img src="cid:'
                        + footer.logo.content_id
                        + '" alt="" style="max-width:600px;">'
                    )
                message.add_alternative(
                    '<!doctype html><html><body><div style="white-space:pre-wrap;">'
                    + escape(body, quote=False).replace("\n", "<br>")
                    + "</div><br>"
                    + logo_html
                    + "<div>"
                    + footer.html
                    + "</div></body></html>",
                    subtype="html",
                )
                if footer.logo is not None:
                    message.get_payload()[-1].add_related(
                        footer.logo.data,
                        maintype="image",
                        subtype=footer.logo.content_type.split("/")[1],
                        cid="<" + footer.logo.content_id + ">",
                        filename=footer.logo.content_id.split("@")[0]
                        + (".png" if footer.logo.content_type == "image/png" else ".jpg"),
                        disposition="inline",
                    )
            # Finalize MIME boundaries locally before persistence; no SMTP socket exists yet.
            message.as_bytes()
        except (OSError, ValueError):
            raise _footer_failure("message") from None
        attempt = _prepare_footer_audit(self._footer_audit, footer, kind, skipped)
        submission_started = False
        accepted = False
        outcome = "failed"
        try:
            with smtplib.SMTP(
                host=self.host,
                port=self.port,
                timeout=self.timeout_seconds,
            ) as smtp:
                if self.starttls:
                    # create_default_context enables CA validation and hostname checking.
                    smtp.starttls(context=ssl.create_default_context())  # NOSONAR
                if self.username is not None and self.password is not None:
                    smtp.login(self.username, self.password)
                submission_started = True
                outcome = "unknown"
                refused_recipients = smtp.send_message(message)
                if refused_recipients:
                    outcome = "failed"
                    raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE)
                accepted = True
                outcome = "accepted"
        except PortalEmailDeliveryError:
            raise
        except Exception as failure:
            if accepted:
                # A failed QUIT after successful DATA must not invite duplicate delivery.
                logger.warning("Portal SMTP accepted email; closing the connection failed")
            else:
                definite_refusal = isinstance(
                    failure,
                    (
                        smtplib.SMTPRecipientsRefused,
                        smtplib.SMTPSenderRefused,
                        smtplib.SMTPDataError,
                    ),
                )
                outcome = "unknown" if submission_started and not definite_refusal else "failed"
                raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE) from None
        finally:
            try:
                self._footer_audit.record_outcome(attempt, outcome)
            except Exception:
                # Acceptance cannot be undone. The immutable prepared artifact remains an
                # honest "acceptance not recorded" if this bookkeeping write is unavailable.
                logger.warning("Portal email footer outcome was not recorded")
        # Reached only once SMTP accepted the email (every other path raised above), so this line
        # never reports an email without the footer that wasn't actually sent.
        if skipped is not None:
            _footer_skipped(skipped)


def _development_footer_audit_directory(settings: Settings) -> str | None:
    """The outbox's footer audit directory, creating the development default if it is used.

    The default is a fixed name in the shared temp directory, so it is created private here and
    a directory already there is used only if it is this user's and private: the audit store
    checks both on every use and refuses the email otherwise. A directory that cannot be made is
    refused the same way, at the first email.
    """
    directory = settings.resolved_email_footer_audit_directory
    if directory is not None and settings.email_footer_audit_directory is None:
        try:
            os.mkdir(directory, mode=0o700)
        except OSError:
            pass
    return directory


def _append_development_outbox_record(descriptor: int, record: bytes) -> None:
    # Lock this open file until the caller closes it. Separate portal workers must not insert a
    # line between a short write and its continuation or rollback.
    if os.name == "nt":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_EX)

    size = os.lseek(descriptor, 0, os.SEEK_END)
    end = size
    # Recover an unfinished tail if an earlier process exited before rolling back its write.
    while end:
        start = max(0, end - 8192)
        os.lseek(descriptor, start, os.SEEK_SET)
        newline = os.read(descriptor, end - start).rfind(b"\n")
        if newline >= 0:
            end = start + newline + 1
            break
        end = start
    if end != size:
        os.ftruncate(descriptor, end)

    try:
        pending = memoryview(record)
        while pending:
            written = os.write(descriptor, pending)
            if written == 0:
                raise OSError("development outbox write made no progress")
            pending = pending[written:]
        os.fsync(descriptor)
    except OSError:
        os.ftruncate(descriptor, end)
        raise


class DevelopmentOutboxEmailSender:
    """Development only: writes each outgoing email to a private file instead of sending it.

    A development portal with no SMTP host used to print the sign-in code and the reset link on
    its pages and in its answers (#135). It prints and returns neither now, so a developer, the
    browser checks and the demo read the message here, or at a test inbox when SMTP is set. One
    JSON object per line (`at`, `kind`, `recipient`, and the code or link the message carries),
    appended to a file only its owner can read, never followed through a link. It is built only
    by `build_portal_email_sender` in development, and refuses to be built anywhere else.

    It is portal email like any other: each one goes through the same clinic-footer step as SMTP
    (`_current_footer` and `_prepare_footer_audit`), so it carries the current footer (`footer`, its
    plain text) or, for a sign-in code or a password reset during a footer outage, the fixed reason
    it has none (`footer_skipped`); every other email is refused without the footer, and every one
    without its durable audit record, exactly as SMTP refuses them.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        footer_provider: ClinicFooterProvider | None = None,
        footer_audit: FooterAuditStore | None = None,
    ) -> None:
        if not settings.is_development:
            raise ValueError("the development mail outbox is only for development")
        self.path = settings.resolved_development_mail_outbox_path
        self._footer_provider = (
            footer_provider if footer_provider is not None else HttpsClinicFooterProvider(settings)
        )
        self._footer_audit = (
            footer_audit
            if footer_audit is not None
            else FooterAuditStore(_development_footer_audit_directory(settings), settings.clinic_id)
        )

    def _record(
        self,
        kind: str,
        recipient: str,
        *,
        footer_kind: str,
        footer_optional: bool = False,
        **fields: object,
    ) -> None:
        """Append one email, with its footer, after its footer audit record is prepared.

        `footer_kind` is the email's kind as the footer audit names it (the SMTP sender's), and
        `footer_optional` is set only for a sign-in code and a password reset, as for SMTP.
        """
        if footer_optional and footer_kind not in FOOTER_SKIPPABLE_KINDS:
            raise ValueError("only sign-in codes and password resets may go without the footer")
        footer, skipped = _current_footer(self._footer_provider, footer_optional=footer_optional)
        attempt = _prepare_footer_audit(self._footer_audit, footer, footer_kind, skipped)
        footer_fields: dict[str, object] = (
            {"footer": footer.plain} if footer is not None else {"footer_skipped": skipped}
        )
        line = json.dumps(
            {
                "at": datetime.now(UTC).isoformat(),
                "kind": kind,
                "recipient": recipient,
                **fields,
                **footer_fields,
            },
            separators=(",", ":"),
        )
        outcome: Literal["accepted", "failed"] = "failed"
        try:
            try:
                descriptor = os.open(
                    self.path,
                    os.O_RDWR
                    | os.O_APPEND
                    | os.O_CREAT
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_BINARY", 0),
                    0o600,
                )
            except OSError as exc:
                # A link in place of the file (O_NOFOLLOW), a directory, no permission.
                raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE) from exc
            try:
                self._require_private_file(descriptor)
                _append_development_outbox_record(descriptor, (line + "\n").encode("utf-8"))
            except OSError as exc:
                raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE) from exc
            finally:
                os.close(descriptor)
            outcome = "accepted"
        finally:
            try:
                self._footer_audit.record_outcome(attempt, outcome)
            except Exception:
                logger.warning("Portal email footer outcome was not recorded")
        if skipped is not None:
            _footer_skipped(skipped)

    def _require_private_file(self, descriptor: int) -> None:
        """Refuse a file that is not ours alone: the 0600 of `os.open` holds only when it made it.

        The default path is a fixed name in the shared temp directory, so another user can create
        the file first, readable by everyone, and `O_NOFOLLOW` stops a link but not that. A regular
        file owned by this process's user with no group or other permission is the only one written
        to, so the README's "only its owner can read it" is true. (The owner and mode checks need
        POSIX; on Windows, where this development-only sender has no such bits, only the file kind
        is checked.)
        """
        status = os.fstat(descriptor)
        geteuid = getattr(os, "geteuid", None)
        private = stat.S_ISREG(status.st_mode) and (
            geteuid is None or (status.st_uid == geteuid() and not status.st_mode & 0o077)
        )
        if not private:
            logger.warning(
                "The development mail outbox %s is not a private file of this user; refusing to "
                "write a sign-in code to it. Remove it, or set "
                "PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH.",
                self.path,
            )
            raise PortalEmailDeliveryError(PORTAL_EMAIL_DELIVERY_ERROR_MESSAGE)

    def send_code(
        self,
        *,
        recipient: str,
        code: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record(
            "mfa_code",
            recipient,
            footer_kind="mfa",
            # Sign-in must keep working during a footer outage (D138), as over SMTP.
            footer_optional=True,
            code=code,
            expires_in_seconds=expires_in_seconds,
        )

    def send_password_reset(
        self,
        *,
        recipient: str,
        reset_url: str,
        expires_in_seconds: int,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record(
            "password_reset",
            recipient,
            footer_kind="password_reset",
            # A password reset must keep working during a footer outage (D138), as over SMTP.
            footer_optional=True,
            reset_url=reset_url,
            expires_in_seconds=expires_in_seconds,
        )

    def send_contact_change_notice(
        self,
        *,
        recipient: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record("contact_change_notice", recipient, footer_kind="contact_change")

    def send_booking_prompt_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record(
            "booking_prompt_notice",
            recipient,
            footer_kind="booking_prompt",
            sign_in_url=sign_in_url,
        )

    def send_booking_prompt_update_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record(
            "booking_prompt_update_notice",
            recipient,
            footer_kind="booking_prompt_update",
            sign_in_url=sign_in_url,
        )

    def send_email_change_confirmation(
        self,
        *,
        recipient: str,
        confirmation_url: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        self._record(
            "email_change_confirmation",
            recipient,
            footer_kind="email_change_confirmation",
            confirmation_url=confirmation_url,
            expires_in_seconds=expires_in_seconds,
        )

    def send_email_change_requested_notice(
        self, *, recipient: str, locale: str = DEFAULT_OUTBOUND_LOCALE
    ) -> None:
        self._record(
            "email_change_requested_notice", recipient, footer_kind="email_change_requested"
        )


def build_portal_email_sender(settings: Settings) -> PortalEmailSender | None:
    if settings.smtp_host is not None:
        return SmtpPortalEmailSender(settings)
    # No SMTP host in development: the outbox file is the only way to read what was "sent".
    if settings.is_development and settings.development_mail_outbox:
        return DevelopmentOutboxEmailSender(settings)
    return None
