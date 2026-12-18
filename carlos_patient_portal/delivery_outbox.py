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

"""Encrypted transactional outbox for non-interactive portal email."""

import json
import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from random import SystemRandom
from secrets import token_bytes
from threading import Event, Thread
from typing import Protocol
from urllib.parse import quote
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.auth import (
    AuthPolicy,
    PasswordResetRequestResult,
    PasswordResetTokenInvalidError,
    lock_is_staff_initiated,
    record_password_reset_delivery_outcome,
    request_password_reset,
)
from carlos_patient_portal.booking_offers import (
    BOOKED_TIME_RETENTION_AFTER_START,
    closed_after_expiry_notice,
)
from carlos_patient_portal.email_delivery import PortalEmailDeliveryError, PortalEmailSender
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE,
    AUDIT_EVENT_BOOKING_PROMPT_DELIVERY,
    AUDIT_EVENT_PASSWORD_RESET_DELIVERY,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    BOOKING_CHOICE_STATE_BOOKED,
    BOOKING_PROMPT_STATUS_BOOKED,
    BOOKING_PROMPT_STATUS_SENT,
    BOOKING_PROMPT_STATUS_WITHDRAWN,
    MFA_DELIVERY_METHOD_EMAIL,
    OUTBOX_KIND_BOOKING_PROMPT,
    OUTBOX_KIND_BOOKING_PROMPT_UPDATE,
    OUTBOX_KIND_CONTACT_CHANGE,
    OUTBOX_KIND_PASSWORD_RESET,
    OUTBOX_KIND_PASSWORD_RESET_REQUEST,
    OUTBOX_NONCE_LENGTH,
    OUTBOX_STATUS_DELIVERED,
    OUTBOX_STATUS_FAILED,
    OUTBOX_STATUS_PENDING,
    OUTBOX_STATUS_PROCESSING,
    PASSWORD_RESET_STATUS_PENDING,
    PASSWORD_RESET_STATUS_REVOKED,
    PatientPortalAccount,
    PatientPortalBookingChoice,
    PatientPortalBookingPrompt,
    PatientPortalOutboundDelivery,
    PatientPortalPasswordResetToken,
    utc_now,
)
from carlos_patient_portal.outbound_messages import (
    DEFAULT_OUTBOUND_LOCALE,
    sender_locale_kwargs,
    stored_outbound_locale,
)

logger = logging.getLogger(__name__)
# Both booking notices say only that something is waiting in the portal, and both name their prompt.
BOOKING_NOTICE_KINDS = frozenset({OUTBOX_KIND_BOOKING_PROMPT, OUTBOX_KIND_BOOKING_PROMPT_UPDATE})

KEY_DERIVATION_INFO = b"carlos-patient-portal:outbound-delivery:v1"
ASSOCIATED_DATA_PREFIX = "carlos-patient-portal.outbound-delivery.v1"
OUTBOX_KEY_ID = "primary"
MAX_OUTBOX_PAYLOAD_BYTES = 4096
# Kept local rather than imported from account_settings so the worker process does not pull the
# interactive account-settings module in; the value must stay in step with
# ACCOUNT_SETTINGS_REASON_DELIVERY_UNAVAILABLE there.
OUTBOX_REASON_DELIVERY_UNAVAILABLE = "delivery_unavailable"
OUTBOX_AUDIT_ACTOR = "portal-outbox"
OUTBOX_MAX_RETRY_DELAY_SECONDS = 15 * 60
# Distinct from delivery_failed: the provider call succeeded and only the audit write did
# not, so the terminal handler must not revoke a token whose link is already in the mailbox.
OUTBOX_FAILURE_AUDIT_UNAVAILABLE = "delivery_audit_unavailable"
OUTBOX_FAILURE_KEY_UNAVAILABLE = "encryption_key_unavailable"
# Not a failure: the prompt was withdrawn, expired, or already read before its notice went out, so
# telling the patient a message is waiting would send them to nothing. Closed without retrying.
OUTBOX_FAILURE_BOOKING_PROMPT_NOT_NEEDED = "booking_prompt_not_needed"
# PostgreSQL transaction-scoped advisory lock namespace reserved for reset-request admission. It
# makes the count-and-insert capacity decision atomic across web workers without adding a singleton
# quota table. Production is PostgreSQL-only; SQLite is a single-process development convenience.
PASSWORD_RESET_QUEUE_ADMISSION_LOCK_ID = 0x4350525155455545


class OutboxKeyUnavailableError(Exception):
    """The key a queued row was encrypted under is absent from the configured keyring."""


class PasswordResetQueueFullError(Exception):
    """The durable identity-resolution queue has reached its configured active-work limit."""


class OutboxMetrics(Protocol):
    """The failure counter surface the outbox needs, structurally typed.

    Declared here rather than imported so the worker process does not pull the web runtime in
    for a single method.
    """

    def record_failure(self, category: str) -> None:
        """Increment the counter for one failure category."""


class _BookingPromptNoticeNotNeeded(Exception):
    """The prompt no longer needs a notice; see OUTBOX_FAILURE_BOOKING_PROMPT_NOT_NEEDED."""


class OutboxPayloadError(Exception):
    """Raised when a queued payload cannot be authenticated or validated."""


@dataclass(frozen=True)
class DeliveryRunResult:
    delivery_id: int
    status: str


@dataclass(frozen=True)
class PasswordResetRequestContext:
    """Secrets and policy required only when materializing a queued reset request."""

    policy: AuthPolicy
    reset_token_secret: str = field(repr=False)
    clinic_id: str
    public_base_url: str
    token_ttl_seconds: int
    outbox_active_key_id: str = OUTBOX_KEY_ID


def derive_outbox_key(secret: str) -> bytes:
    normalized = secret.strip()
    if not normalized:
        raise ValueError("outbox encryption secret must not be blank")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_DERIVATION_INFO,
    ).derive(normalized.encode("utf-8"))


def _associated_data(*, kind: str, account_id: int, message_id: str) -> bytes:
    return f"{ASSOCIATED_DATA_PREFIX}:{kind}:{account_id}:{message_id}".encode()


def _encrypt_payload(
    payload: dict[str, object],
    *,
    encryption_secret: str,
    kind: str,
    account_id: int,
    message_id: str,
) -> tuple[bytes, bytes]:
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    if len(encoded) > MAX_OUTBOX_PAYLOAD_BYTES:
        raise ValueError("outbound delivery payload is too large")
    nonce = token_bytes(OUTBOX_NONCE_LENGTH)
    ciphertext = AESGCM(derive_outbox_key(encryption_secret)).encrypt(
        nonce,
        encoded,
        _associated_data(kind=kind, account_id=account_id, message_id=message_id),
    )
    return ciphertext, nonce


def _decrypt_payload(
    delivery: PatientPortalOutboundDelivery,
    *,
    encryption_secret: str,
    encryption_keys: Mapping[str, str] | None = None,
) -> dict[str, object]:
    keyring = dict(encryption_keys or {OUTBOX_KEY_ID: encryption_secret})
    row_key = keyring.get(delivery.encryption_key_id)
    if row_key is None:
        # Distinct from a corrupt payload, and deliberately non-retrying. Burning the retry
        # budget on a key that is not present cannot succeed, and for a password-reset row the
        # exhausted budget ends at _mark_terminal_reset_failure, revoking a token the patient
        # is at that moment waiting on. Rotation is now survivable - old keys stay in the
        # keyring - and a genuinely missing key surfaces at once instead of 90 minutes later.
        raise OutboxKeyUnavailableError(
            f"outbound delivery key {delivery.encryption_key_id!r} is not in the keyring"
        )
    try:
        encoded = AESGCM(derive_outbox_key(row_key)).decrypt(
            delivery.encryption_nonce,
            delivery.encrypted_payload,
            _associated_data(
                kind=delivery.kind,
                # Reset identity resolution is deliberately account-neutral until the worker
                # processes it. Zero is reserved only for its authenticated associated data; real
                # account-backed deliveries always carry their positive database identifier.
                account_id=delivery.account_id or 0,
                message_id=delivery.message_id,
            ),
        )
        payload = json.loads(encoded)
    except (InvalidTag, ValueError, TypeError):
        raise OutboxPayloadError("outbound delivery payload is invalid") from None
    if not isinstance(payload, dict):
        raise OutboxPayloadError("outbound delivery payload is invalid")
    return payload


def _new_message_id() -> str:
    return f"<{uuid4()}@patient-portal.carlos.invalid>"


def enqueue_password_reset_delivery(
    session: Session,
    *,
    result: PasswordResetRequestResult,
    reset_url: str,
    expires_in_seconds: int,
    encryption_secret: str,
    encryption_key_id: str = OUTBOX_KEY_ID,
    locale: str | None = None,
) -> PatientPortalOutboundDelivery:
    if result.account_id is None or result.reset_token_id is None or result.recipient is None:
        raise PasswordResetTokenInvalidError()
    message_id = _new_message_id()
    ciphertext, nonce = _encrypt_payload(
        {
            "recipient": result.recipient,
            "reset_url": reset_url,
            "expires_in_seconds": expires_in_seconds,
            **sender_locale_kwargs(locale),
        },
        encryption_secret=encryption_secret,
        kind=OUTBOX_KIND_PASSWORD_RESET,
        account_id=result.account_id,
        message_id=message_id,
    )
    delivery = PatientPortalOutboundDelivery(
        account_id=result.account_id,
        reset_token_id=result.reset_token_id,
        kind=OUTBOX_KIND_PASSWORD_RESET,
        status=OUTBOX_STATUS_PENDING,
        encrypted_payload=ciphertext,
        encryption_nonce=nonce,
        encryption_key_id=encryption_key_id,
        message_id=message_id,
        attempt_count=0,
        available_at=utc_now(),
        created_at=utc_now(),
    )
    session.add(delivery)
    session.flush()
    return delivery


def enqueue_password_reset_request(
    session: Session,
    *,
    username: str,
    email: str,
    client_reference_hash: str,
    encryption_secret: str,
    encryption_key_id: str = OUTBOX_KEY_ID,
    max_pending: int = 1_000,
    locale: str | None = None,
) -> PatientPortalOutboundDelivery:
    """Durably queue identity resolution without revealing whether the identity matched."""
    if max_pending < 1:
        raise ValueError("max_pending must be positive")
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        session.execute(select(func.pg_advisory_xact_lock(PASSWORD_RESET_QUEUE_ADMISSION_LOCK_ID)))
    active_count = session.scalar(
        select(func.count(PatientPortalOutboundDelivery.id)).where(
            PatientPortalOutboundDelivery.kind == OUTBOX_KIND_PASSWORD_RESET_REQUEST,
            PatientPortalOutboundDelivery.status.in_(
                (OUTBOX_STATUS_PENDING, OUTBOX_STATUS_PROCESSING)
            ),
        )
    )
    if active_count is not None and active_count >= max_pending:
        raise PasswordResetQueueFullError()
    message_id = _new_message_id()
    ciphertext, nonce = _encrypt_payload(
        {
            "username": username,
            "email": email,
            "client_reference_hash": client_reference_hash,
            **sender_locale_kwargs(locale),
        },
        encryption_secret=encryption_secret,
        kind=OUTBOX_KIND_PASSWORD_RESET_REQUEST,
        account_id=0,
        message_id=message_id,
    )
    delivery = PatientPortalOutboundDelivery(
        account_id=None,
        reset_token_id=None,
        kind=OUTBOX_KIND_PASSWORD_RESET_REQUEST,
        status=OUTBOX_STATUS_PENDING,
        encrypted_payload=ciphertext,
        encryption_nonce=nonce,
        encryption_key_id=encryption_key_id,
        message_id=message_id,
        attempt_count=0,
        available_at=utc_now(),
        created_at=utc_now(),
    )
    session.add(delivery)
    session.flush()
    return delivery


def enqueue_contact_change_delivery(
    session: Session,
    *,
    account_id: int,
    recipient: str,
    encryption_secret: str,
    encryption_key_id: str = OUTBOX_KEY_ID,
    locale: str | None = None,
) -> PatientPortalOutboundDelivery:
    message_id = _new_message_id()
    ciphertext, nonce = _encrypt_payload(
        {"recipient": recipient, **sender_locale_kwargs(locale)},
        encryption_secret=encryption_secret,
        kind=OUTBOX_KIND_CONTACT_CHANGE,
        account_id=account_id,
        message_id=message_id,
    )
    delivery = PatientPortalOutboundDelivery(
        account_id=account_id,
        kind=OUTBOX_KIND_CONTACT_CHANGE,
        status=OUTBOX_STATUS_PENDING,
        encrypted_payload=ciphertext,
        encryption_nonce=nonce,
        encryption_key_id=encryption_key_id,
        message_id=message_id,
        attempt_count=0,
        available_at=utc_now(),
        created_at=utc_now(),
    )
    session.add(delivery)
    session.flush()
    return delivery


def enqueue_booking_prompt_delivery(
    session: Session,
    *,
    account_id: int,
    booking_prompt_id: int,
    sign_in_url: str,
    encryption_secret: str,
    encryption_key_id: str = OUTBOX_KEY_ID,
) -> PatientPortalOutboundDelivery:
    """Queue the "message waiting" email for a booking prompt.

    The payload holds only the sign-in link: no prompt detail, and no address, because the notice
    goes to the account's email as it is when sent.
    """
    return _enqueue_booking_notice(
        session,
        kind=OUTBOX_KIND_BOOKING_PROMPT,
        account_id=account_id,
        booking_prompt_id=booking_prompt_id,
        sign_in_url=sign_in_url,
        encryption_secret=encryption_secret,
        encryption_key_id=encryption_key_id,
    )


def enqueue_booking_prompt_update_delivery(
    session: Session,
    *,
    account_id: int,
    booking_prompt_id: int,
    sign_in_url: str,
    encryption_secret: str,
    encryption_key_id: str = OUTBOX_KEY_ID,
) -> PatientPortalOutboundDelivery:
    """Queue the "there is an update" email once CARLOS answers a patient's chosen time.

    Like the first notice, the payload holds only the sign-in link: no time, provider, visit type,
    or location, and no address.
    """
    return _enqueue_booking_notice(
        session,
        kind=OUTBOX_KIND_BOOKING_PROMPT_UPDATE,
        account_id=account_id,
        booking_prompt_id=booking_prompt_id,
        sign_in_url=sign_in_url,
        encryption_secret=encryption_secret,
        encryption_key_id=encryption_key_id,
    )


def _enqueue_booking_notice(
    session: Session,
    *,
    kind: str,
    account_id: int,
    booking_prompt_id: int,
    sign_in_url: str,
    encryption_secret: str,
    encryption_key_id: str,
) -> PatientPortalOutboundDelivery:
    message_id = _new_message_id()
    ciphertext, nonce = _encrypt_payload(
        {"sign_in_url": sign_in_url},
        encryption_secret=encryption_secret,
        kind=kind,
        account_id=account_id,
        message_id=message_id,
    )
    delivery = PatientPortalOutboundDelivery(
        account_id=account_id,
        booking_prompt_id=booking_prompt_id,
        kind=kind,
        status=OUTBOX_STATUS_PENDING,
        encrypted_payload=ciphertext,
        encryption_nonce=nonce,
        encryption_key_id=encryption_key_id,
        message_id=message_id,
        attempt_count=0,
        available_at=utc_now(),
        created_at=utc_now(),
    )
    session.add(delivery)
    session.flush()
    return delivery


def _claim_delivery(
    session: Session,
    *,
    lease_seconds: int,
    delivery_id: int | None = None,
) -> PatientPortalOutboundDelivery | None:
    now = utc_now()
    statement = (
        select(PatientPortalOutboundDelivery)
        .where(
            PatientPortalOutboundDelivery.available_at <= now,
            or_(
                PatientPortalOutboundDelivery.status == OUTBOX_STATUS_PENDING,
                (
                    (PatientPortalOutboundDelivery.status == OUTBOX_STATUS_PROCESSING)
                    & (PatientPortalOutboundDelivery.lease_expires_at <= now)
                ),
            ),
        )
        .order_by(PatientPortalOutboundDelivery.available_at, PatientPortalOutboundDelivery.id)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if delivery_id is not None:
        statement = statement.where(PatientPortalOutboundDelivery.id == delivery_id)
    delivery = session.scalar(statement)
    if delivery is None:
        return None
    delivery.status = OUTBOX_STATUS_PROCESSING
    delivery.attempt_count += 1
    delivery.lease_expires_at = now + timedelta(seconds=lease_seconds)
    session.flush()
    return delivery


def _retry_delay_seconds(attempt_count: int) -> float:
    """Exponential backoff, capped, with jitter.

    Without jitter the delay is fully deterministic, so every row queued during an outage
    becomes available in the same instant and stampedes the relay the moment it recovers -
    the worst possible retry shape against a greylisting server, which will then defer the
    burst and start the cycle again. The jitter window is the full interval ("full jitter"),
    which is what actually decorrelates the queue rather than merely blurring it.
    """
    ceiling = min(OUTBOX_MAX_RETRY_DELAY_SECONDS, 2 ** min(attempt_count, 10))
    return ceiling * (0.5 + (SystemRandom().random() / 2))


def _mark_terminal_reset_failure(session: Session, delivery: PatientPortalOutboundDelivery) -> None:
    if delivery.reset_token_id is None:
        return
    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == delivery.account_id)
        .with_for_update()
    )
    reset_record = session.scalar(
        select(PatientPortalPasswordResetToken)
        .where(PatientPortalPasswordResetToken.id == delivery.reset_token_id)
        .with_for_update()
    )
    if (
        account is not None
        and reset_record is not None
        and reset_record.account_id == account.id
        and reset_record.status == PASSWORD_RESET_STATUS_PENDING
    ):
        reset_record.status = PASSWORD_RESET_STATUS_REVOKED
        session.flush()
    _record_reset_delivery_outcome_best_effort(
        session,
        delivery,
        outcome=AUDIT_OUTCOME_FAILURE,
    )


def _mark_terminal_contact_change_failure(
    session: Session,
    delivery: PatientPortalOutboundDelivery,
) -> None:
    """Record that a contact-change security notice was never delivered.

    The notice to the address a change moved away from is the only out-of-band alarm a patient gets,
    so exhausting the retry budget has to leave evidence. Without this the audit trail showed a
    successful contact update and nothing at all about the alarm that failed, which means a breach
    review cannot enumerate the patients who were never warned. The interactive development path in
    routes/portal.py already wrote this row; only the outbox-backed production path did not.
    """
    account = session.scalar(
        select(PatientPortalAccount).where(PatientPortalAccount.id == delivery.account_id)
    )
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE,
        outcome=AUDIT_OUTCOME_FAILURE,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=OUTBOX_AUDIT_ACTOR,
        clinic_id=account.clinic_id if account is not None else None,
        demographic_no=account.demographic_no if account is not None else None,
        account_id=delivery.account_id,
        reason=OUTBOX_REASON_DELIVERY_UNAVAILABLE,
    )
    session.flush()


def _record_reset_delivery_superseded(
    session: Session,
    delivery: PatientPortalOutboundDelivery,
    *,
    outcome: str,
) -> None:
    """Audit a delivery whose reset token was consumed or replaced while the send was in flight.

    The message physically left; the token it carried simply no longer owns the flow. Recording
    nothing here is what produced the gap this replaces - neither a SUCCESS nor a FAILURE row for
    an email that reached the patient's mailbox. record_mfa_delivery_outcome already resolves the
    equivalent MFA race this way, down to the ``:superseded`` reason suffix.
    """
    account = session.scalar(
        select(PatientPortalAccount).where(PatientPortalAccount.id == delivery.account_id)
    )
    if account is None:
        return
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PASSWORD_RESET_DELIVERY,
        outcome=outcome,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason="password_reset:superseded",
    )


def _record_reset_delivery_outcome_best_effort(
    session: Session,
    delivery: PatientPortalOutboundDelivery,
    *,
    outcome: str,
) -> bool:
    """Record the delivery outcome; report whether the row may be completed as-is.

    Returning False no longer means "mark this failed". It means the outcome could not be
    recorded, so the row must go back for another attempt rather than close with no audit
    trail. Duplicate delivery is the accepted cost: an unaudited password-reset email is the
    condition a breach review cannot reconstruct, and it is the one this function exists to
    prevent.
    """
    try:
        with session.begin_nested():
            record_password_reset_delivery_outcome(
                session,
                result=PasswordResetRequestResult(
                    reset_token=None,
                    recipient=None,
                    reset_token_id=delivery.reset_token_id,
                    account_id=delivery.account_id,
                ),
                outcome=outcome,
            )
            session.flush()
    except PasswordResetTokenInvalidError:
        # The patient completed the reset, or asked for another, between the send and this
        # write. The email still went out, so it is audited as superseded rather than recorded
        # as a delivery failure that would send operators after a nonexistent SMTP problem.
        try:
            with session.begin_nested():
                _record_reset_delivery_superseded(session, delivery, outcome=outcome)
                session.flush()
        except SQLAlchemyError as exc:
            # nosemgrep: python-logger-credential-disclosure -- identifiers and class only
            logger.error(  # NOSONAR - traceback details can contain database values
                "Password-reset superseded audit write failed for delivery %s: %s",
                delivery.id,
                type(exc).__name__,
            )
            return False
        return True
    except SQLAlchemyError as exc:
        # Previously this fell through to `return True`, so an audit-write failure still closed
        # the row as delivered: a live reset link reached the patient with no durable record.
        # Retrying keeps the invariant that every delivery carries an outcome row.
        # nosemgrep: python-logger-credential-disclosure -- identifiers and class only
        logger.error(  # NOSONAR - traceback details can contain database values
            "Password-reset delivery audit write failed for delivery %s (account %s): %s",
            delivery.id,
            delivery.account_id,
            type(exc).__name__,
        )
        return False
    return True


def _booking_prompt_notice_recipient(
    session: Session,
    booking_prompt_id: int | None,
) -> str | None:
    """Where the notice should go now, or None when it should not be sent at all.

    Checked at send time, not when queued. Not once the prompt is withdrawn, expired or already
    read, when the patient would find nothing new. Not once staff have disabled or locked the
    account: a disabled account can mean its mailbox is not the patient's, and even "you have a
    message" would tell that mailbox the patient attends the clinic. The address is the account's
    current email, so a notice queued before a contact change never reaches the old address;
    password-reset mail is stopped the same way when either happens.
    """
    if booking_prompt_id is None:
        return None
    account = session.scalar(
        select(PatientPortalAccount)
        .join(
            PatientPortalBookingPrompt,
            PatientPortalBookingPrompt.account_id == PatientPortalAccount.id,
        )
        .where(
            PatientPortalBookingPrompt.id == booking_prompt_id,
            PatientPortalBookingPrompt.status == BOOKING_PROMPT_STATUS_SENT,
            PatientPortalBookingPrompt.expires_at > utc_now(),
        )
    )
    return _deliverable_email(account)


def _booking_prompt_update_recipient(
    session: Session,
    booking_prompt_id: int | None,
) -> str | None:
    """Where the "there is an update" notice should go now, or None when it should not be sent.

    Checked at send time, as for the first notice. Not once the prompt is withdrawn, or has expired
    without being booked, when the patient would find nothing to act on (except a pick reported
    taken, or lapsed, after the expiry, which the patient is still shown); and not once staff have
    disabled or locked the account.
    """
    if booking_prompt_id is None:
        return None
    account = session.scalar(
        select(PatientPortalAccount)
        .join(
            PatientPortalBookingPrompt,
            PatientPortalBookingPrompt.account_id == PatientPortalAccount.id,
        )
        .where(
            PatientPortalBookingPrompt.id == booking_prompt_id,
            PatientPortalBookingPrompt.status != BOOKING_PROMPT_STATUS_WITHDRAWN,
            or_(
                and_(
                    PatientPortalBookingPrompt.status == BOOKING_PROMPT_STATUS_BOOKED,
                    select(PatientPortalBookingChoice.id)
                    .where(
                        PatientPortalBookingChoice.prompt_id == PatientPortalBookingPrompt.id,
                        PatientPortalBookingChoice.state == BOOKING_CHOICE_STATE_BOOKED,
                        PatientPortalBookingChoice.starts_at
                        > utc_now() - BOOKED_TIME_RETENTION_AFTER_START,
                    )
                    .exists(),
                ),
                and_(
                    PatientPortalBookingPrompt.status != BOOKING_PROMPT_STATUS_BOOKED,
                    or_(
                        PatientPortalBookingPrompt.expires_at > utc_now(),
                        closed_after_expiry_notice(utc_now()),
                    ),
                ),
            ),
        )
    )
    return _deliverable_email(account)


def _booking_notice_locale(session: Session, booking_prompt_id: int | None) -> str:
    """The language a booking notice is written in: the one the patient last signed in with.

    Read at send time, like the address, so a patient who signs in in another language before the
    notice goes out gets it in that one. The default language when none is kept (no sign-in since
    the language was first kept) or the kept one is no longer offered.
    """
    if booking_prompt_id is None:
        return DEFAULT_OUTBOUND_LOCALE
    kept = session.scalar(
        select(PatientPortalAccount.last_locale)
        .join(
            PatientPortalBookingPrompt,
            PatientPortalBookingPrompt.account_id == PatientPortalAccount.id,
        )
        .where(PatientPortalBookingPrompt.id == booking_prompt_id)
    )
    return stored_outbound_locale(kept)


def _deliverable_email(account: PatientPortalAccount | None) -> str | None:
    if (
        account is None
        or account.status != ACCOUNT_STATUS_ACTIVE
        or lock_is_staff_initiated(account)
    ):
        return None
    return account.email


def _record_booking_prompt_delivery(
    session: Session,
    delivery: PatientPortalOutboundDelivery,
    *,
    outcome: str,
    reason: str | None = None,
) -> None:
    prompt = session.scalar(
        select(PatientPortalBookingPrompt)
        .where(PatientPortalBookingPrompt.id == delivery.booking_prompt_id)
        .with_for_update()
    )
    if prompt is None:
        return
    is_update = delivery.kind == OUTBOX_KIND_BOOKING_PROMPT_UPDATE
    if outcome == AUDIT_OUTCOME_SUCCESS and not is_update:
        # `notified_at` answers "was the patient told about the prompt"; an update does not move it.
        prompt.notified_at = utc_now()
    if is_update:
        reason = "update_notice" if reason is None else f"update_notice:{reason}"
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_BOOKING_PROMPT_DELIVERY,
        outcome=outcome,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=OUTBOX_AUDIT_ACTOR,
        clinic_id=prompt.clinic_id,
        demographic_no=prompt.demographic_no,
        account_id=prompt.account_id,
        resource_type="booking_prompt",
        resource_id=str(prompt.id),
        reason=reason,
    )
    session.flush()


def _record_booking_prompt_delivery_best_effort(
    session: Session,
    delivery: PatientPortalOutboundDelivery,
    *,
    outcome: str,
    reason: str | None = None,
) -> bool:
    """Record a notice's outcome; report whether it was recorded.

    As for a password reset, a sent notice whose outcome could not be written goes back for another
    attempt rather than closing unrecorded: a duplicate "message waiting" email is the lesser cost.
    """
    try:
        with session.begin_nested():
            _record_booking_prompt_delivery(session, delivery, outcome=outcome, reason=reason)
    except SQLAlchemyError as exc:
        # nosemgrep: python-logger-credential-disclosure -- identifiers and class only
        logger.error(  # NOSONAR - traceback details can contain database values
            "Booking-prompt delivery audit write failed for delivery %s: %s",
            delivery.id,
            type(exc).__name__,
        )
        return False
    return True


def _finish_delivery(
    session: Session,
    *,
    delivery_id: int,
    succeeded: bool,
    max_attempts: int,
    expected_attempt_count: int,
    failure_code: str | None = None,
) -> str:
    delivery = session.scalar(
        select(PatientPortalOutboundDelivery)
        .where(PatientPortalOutboundDelivery.id == delivery_id)
        .with_for_update()
    )
    if delivery is None:
        return OUTBOX_STATUS_FAILED
    if (
        delivery.status != OUTBOX_STATUS_PROCESSING
        or delivery.attempt_count != expected_attempt_count
    ):
        # An expired lease was reclaimed. The newer worker exclusively owns completion now.
        return delivery.status
    now = utc_now()
    delivery.lease_expires_at = None
    if succeeded:
        # Completion is written optimistically before the audit call because the audit write
        # flushes, and ck_pp_outbound_delivery_lease_matches_status rejects a `processing` row
        # whose lease has just been cleared.
        delivery.status = OUTBOX_STATUS_DELIVERED
        delivery.delivered_at = now
        delivery.last_failure_code = None
        audit_recorded = True
        if delivery.kind == OUTBOX_KIND_PASSWORD_RESET and delivery.reset_token_id is not None:
            audit_recorded = _record_reset_delivery_outcome_best_effort(
                session,
                delivery,
                outcome=AUDIT_OUTCOME_SUCCESS,
            )
        elif delivery.kind in BOOKING_NOTICE_KINDS:
            audit_recorded = _record_booking_prompt_delivery_best_effort(
                session,
                delivery,
                outcome=AUDIT_OUTCOME_SUCCESS,
            )
        if audit_recorded:
            return delivery.status
        # The message left, but its outcome row could not be written. Closing the row here is
        # what produced a delivered reset link with no durable record, so the optimistic
        # completion is rolled back and the row goes for another attempt instead.
        delivery.delivered_at = None
        failure_code = OUTBOX_FAILURE_AUDIT_UNAVAILABLE
    delivery.last_failure_code = (failure_code or "delivery_failed")[:64]
    if failure_code == OUTBOX_FAILURE_BOOKING_PROMPT_NOT_NEEDED:
        # Nothing was sent and nothing should be; the withdrawal or read is already audited.
        delivery.status = OUTBOX_STATUS_FAILED
        return delivery.status
    if failure_code == OUTBOX_FAILURE_KEY_UNAVAILABLE:
        # Retrying cannot help: the key is not in the keyring, and every attempt would spend
        # budget that ends at _mark_terminal_reset_failure. Fail now and leave the token alone:
        # a previous worker may have sent the message before losing its audit transaction, so
        # revocation would invalidate a link already in the patient's mailbox. The failure still
        # needs a durable audit outcome; if that write fails, this transaction rolls back and the
        # expired lease makes the row retryable instead of closing it without evidence.
        # The audit helper flushes, so establish a constraint-valid terminal state before it does;
        # a processing row is required to retain its lease.
        delivery.status = OUTBOX_STATUS_FAILED
        if delivery.kind == OUTBOX_KIND_PASSWORD_RESET and delivery.reset_token_id is not None:
            record_password_reset_delivery_outcome(
                session,
                result=PasswordResetRequestResult(
                    reset_token=None,
                    recipient=None,
                    reset_token_id=delivery.reset_token_id,
                    account_id=delivery.account_id,
                ),
                outcome=AUDIT_OUTCOME_FAILURE,
                revoke_token_on_failure=False,
                reason=f"{MFA_DELIVERY_METHOD_EMAIL}:{OUTBOX_FAILURE_KEY_UNAVAILABLE}",
            )
            session.flush()
        elif delivery.kind == OUTBOX_KIND_CONTACT_CHANGE:
            _mark_terminal_contact_change_failure(session, delivery)
        elif delivery.kind in BOOKING_NOTICE_KINDS:
            _record_booking_prompt_delivery(
                session,
                delivery,
                outcome=AUDIT_OUTCOME_FAILURE,
                reason=OUTBOX_FAILURE_KEY_UNAVAILABLE,
            )
        return delivery.status
    if delivery.attempt_count >= max_attempts:
        delivery.status = OUTBOX_STATUS_FAILED
        if delivery.kind == OUTBOX_KIND_PASSWORD_RESET:
            # Exhausting attempts because the *audit* store was unreachable is not evidence the
            # patient never got the link - the send succeeded every time. Revoking the token
            # here would lock a patient out of a reset they can see in their mailbox, so the
            # terminal handler is skipped and the distinct failure code carries the reason.
            if failure_code != OUTBOX_FAILURE_AUDIT_UNAVAILABLE:
                _mark_terminal_reset_failure(session, delivery)
        elif delivery.kind == OUTBOX_KIND_CONTACT_CHANGE:
            _mark_terminal_contact_change_failure(session, delivery)
        elif (
            delivery.kind in BOOKING_NOTICE_KINDS
            and failure_code != OUTBOX_FAILURE_AUDIT_UNAVAILABLE
        ):
            # The prompt is still in the patient's messages; only the notice is missing. When the
            # attempts ran out because the audit store was down, every send succeeded, so this is
            # not a delivery failure, and a write that would fail again must not reopen the row.
            _record_booking_prompt_delivery(
                session,
                delivery,
                outcome=AUDIT_OUTCOME_FAILURE,
                reason=OUTBOX_REASON_DELIVERY_UNAVAILABLE,
            )
        return delivery.status
    delivery.status = OUTBOX_STATUS_PENDING
    delivery.available_at = now + timedelta(seconds=_retry_delay_seconds(delivery.attempt_count))
    return delivery.status


def _renew_delivery_lease(
    session_factory: sessionmaker[Session],
    *,
    delivery_id: int,
    expected_attempt_count: int,
    lease_seconds: int,
) -> bool:
    with session_factory() as session, session.begin():
        result = session.execute(
            update(PatientPortalOutboundDelivery)
            .where(
                PatientPortalOutboundDelivery.id == delivery_id,
                PatientPortalOutboundDelivery.status == OUTBOX_STATUS_PROCESSING,
                PatientPortalOutboundDelivery.attempt_count == expected_attempt_count,
            )
            .values(lease_expires_at=utc_now() + timedelta(seconds=lease_seconds))
        )
        return result.rowcount == 1


def _renew_delivery_lease_until_stopped(
    session_factory: sessionmaker[Session],
    *,
    stop: Event,
    delivery_id: int,
    expected_attempt_count: int,
    lease_seconds: int,
) -> None:
    interval_seconds = max(0.1, lease_seconds / 3)
    while not stop.wait(interval_seconds):
        try:
            if not _renew_delivery_lease(
                session_factory,
                delivery_id=delivery_id,
                expected_attempt_count=expected_attempt_count,
                lease_seconds=lease_seconds,
            ):
                return
        except SQLAlchemyError as exc:
            # Keep database statement and parameter values out of logs.
            logger.error(  # NOSONAR - traceback details can contain database values
                "Outbound delivery lease renewal failed for delivery %s: %s",
                delivery_id,
                type(exc).__name__,
            )
            return


@contextmanager
def _delivery_lease_heartbeat(
    session_factory: sessionmaker[Session],
    *,
    delivery_id: int,
    expected_attempt_count: int,
    lease_seconds: int,
) -> Iterator[None]:
    stop = Event()
    heartbeat = Thread(
        target=_renew_delivery_lease_until_stopped,
        name=f"portal-outbox-lease-{delivery_id}",
        daemon=True,
        kwargs={
            "session_factory": session_factory,
            "stop": stop,
            "delivery_id": delivery_id,
            "expected_attempt_count": expected_attempt_count,
            "lease_seconds": lease_seconds,
        },
    )
    heartbeat.start()
    try:
        yield
    finally:
        stop.set()
        heartbeat.join(timeout=max(1.0, lease_seconds / 3 + 1))


def _materialize_password_reset_request(
    session_factory: sessionmaker[Session],
    *,
    delivery_id: int,
    expected_attempt_count: int,
    payload: dict[str, object],
    context: PasswordResetRequestContext,
    outbox_encryption_secret: str,
) -> tuple[str, int | None]:
    """Resolve one encrypted identity and atomically replace it with a deliverable email."""
    username = payload.get("username")
    email = payload.get("email")
    client_reference_hash = payload.get("client_reference_hash")
    if not all(
        isinstance(value, str) and value for value in (username, email, client_reference_hash)
    ):
        raise OutboxPayloadError("password reset request payload is invalid")

    with session_factory() as session, session.begin():
        command = session.scalar(
            select(PatientPortalOutboundDelivery)
            .where(PatientPortalOutboundDelivery.id == delivery_id)
            .with_for_update()
        )
        if (
            command is None
            or command.kind != OUTBOX_KIND_PASSWORD_RESET_REQUEST
            or command.status != OUTBOX_STATUS_PROCESSING
            or command.attempt_count != expected_attempt_count
        ):
            return (command.status if command is not None else OUTBOX_STATUS_FAILED), None

        result = request_password_reset(
            session,
            username=username,
            email=email,
            client_reference_hash=client_reference_hash,
            policy=context.policy,
            reset_token_secret=context.reset_token_secret,
            clinic_id=context.clinic_id,
        )
        spawned_delivery_id = None
        if result.reset_token is not None and result.recipient is not None:
            encoded_token = quote(result.reset_token, safe="")
            reset_url = (
                f"{context.public_base_url.rstrip('/')}"
                f"/auth/password-reset/complete#token={encoded_token}"
            )
            spawned_delivery = enqueue_password_reset_delivery(
                session,
                result=result,
                reset_url=reset_url,
                expires_in_seconds=context.token_ttl_seconds,
                encryption_secret=outbox_encryption_secret,
                encryption_key_id=context.outbox_active_key_id,
                locale=stored_outbound_locale(payload.get("locale")),
            )
            spawned_delivery_id = spawned_delivery.id
        final_status = _finish_delivery(
            session,
            delivery_id=delivery_id,
            succeeded=True,
            max_attempts=1,
            expected_attempt_count=expected_attempt_count,
        )
        return final_status, spawned_delivery_id


def process_one_delivery(
    session_factory: sessionmaker[Session],
    *,
    email_sender: PortalEmailSender | None,
    encryption_secret: str,
    max_attempts: int,
    lease_seconds: int,
    delivery_id: int | None = None,
    operational_metrics: OutboxMetrics | None = None,
    encryption_keys: Mapping[str, str] | None = None,
    password_reset_request_context: PasswordResetRequestContext | None = None,
) -> DeliveryRunResult | None:
    with session_factory() as session:
        with session.begin():
            delivery = _claim_delivery(
                session,
                lease_seconds=lease_seconds,
                delivery_id=delivery_id,
            )
            if delivery is None:
                return None
            claimed_id = delivery.id
            claimed_attempt_count = delivery.attempt_count
            kind = delivery.kind
            reset_token_id = delivery.reset_token_id
            booking_prompt_id = delivery.booking_prompt_id
            message_id = delivery.message_id
            key_unavailable = False
            try:
                payload = _decrypt_payload(
                    delivery,
                    encryption_secret=encryption_secret,
                    encryption_keys=encryption_keys,
                )
            except OutboxKeyUnavailableError:
                payload = None
                key_unavailable = True
            except OutboxPayloadError:
                payload = None

    failure_code: str | None = None
    succeeded = False
    materialized_delivery_id: int | None = None
    materialized_status: str | None = None
    with _delivery_lease_heartbeat(
        session_factory,
        delivery_id=claimed_id,
        expected_attempt_count=claimed_attempt_count,
        lease_seconds=lease_seconds,
    ):
        if key_unavailable:
            failure_code = OUTBOX_FAILURE_KEY_UNAVAILABLE
        elif payload is None:
            failure_code = "payload_invalid"
        elif kind == OUTBOX_KIND_PASSWORD_RESET_REQUEST:
            if password_reset_request_context is None:
                failure_code = "reset_request_unconfigured"
            else:
                try:
                    materialized_status, materialized_delivery_id = (
                        _materialize_password_reset_request(
                            session_factory,
                            delivery_id=claimed_id,
                            expected_attempt_count=claimed_attempt_count,
                            payload=payload,
                            context=password_reset_request_context,
                            outbox_encryption_secret=encryption_secret,
                        )
                    )
                    succeeded = materialized_status == OUTBOX_STATUS_DELIVERED
                except OutboxPayloadError:
                    failure_code = "payload_invalid"
        elif email_sender is None:
            failure_code = "email_unconfigured"
        else:
            try:
                recipient = payload.get("recipient")
                # A booking-prompt notice carries no address: it goes to the account's current
                # email, looked up at send time.
                if kind not in BOOKING_NOTICE_KINDS and (
                    not isinstance(recipient, str) or not recipient
                ):
                    raise OutboxPayloadError("recipient is invalid")
                if kind == OUTBOX_KIND_PASSWORD_RESET:
                    with session_factory() as validation_session:
                        valid_reset = validation_session.scalar(
                            select(PatientPortalPasswordResetToken.id).where(
                                PatientPortalPasswordResetToken.id == reset_token_id,
                                PatientPortalPasswordResetToken.status
                                == PASSWORD_RESET_STATUS_PENDING,
                                PatientPortalPasswordResetToken.expires_at > utc_now(),
                            )
                        )
                    reset_url = payload.get("reset_url")
                    expires_in_seconds = payload.get("expires_in_seconds")
                    if valid_reset is None:
                        raise OutboxPayloadError("reset token is no longer deliverable")
                    if not isinstance(reset_url, str) or not isinstance(expires_in_seconds, int):
                        raise OutboxPayloadError("reset payload is invalid")
                    email_sender.send_password_reset(
                        recipient=recipient,
                        reset_url=reset_url,
                        expires_in_seconds=expires_in_seconds,
                        message_id=message_id,
                        **sender_locale_kwargs(stored_outbound_locale(payload.get("locale"))),
                    )
                elif kind == OUTBOX_KIND_CONTACT_CHANGE:
                    email_sender.send_contact_change_notice(
                        recipient=recipient,
                        message_id=message_id,
                        **sender_locale_kwargs(stored_outbound_locale(payload.get("locale"))),
                    )
                elif kind == OUTBOX_KIND_BOOKING_PROMPT:
                    # A withdrawal or disable landing between this check and the send still sends
                    # one notice, as for a password reset; the window is one SMTP round trip.
                    with session_factory() as validation_session:
                        current_recipient = _booking_prompt_notice_recipient(
                            validation_session,
                            booking_prompt_id,
                        )
                        notice_locale = _booking_notice_locale(
                            validation_session, booking_prompt_id
                        )
                    if current_recipient is None:
                        raise _BookingPromptNoticeNotNeeded()
                    sign_in_url = payload.get("sign_in_url")
                    if not isinstance(sign_in_url, str) or not sign_in_url:
                        raise OutboxPayloadError("booking prompt payload is invalid")
                    email_sender.send_booking_prompt_notice(
                        recipient=current_recipient,
                        sign_in_url=sign_in_url,
                        message_id=message_id,
                        **sender_locale_kwargs(notice_locale),
                    )
                elif kind == OUTBOX_KIND_BOOKING_PROMPT_UPDATE:
                    with session_factory() as validation_session:
                        current_recipient = _booking_prompt_update_recipient(
                            validation_session,
                            booking_prompt_id,
                        )
                        notice_locale = _booking_notice_locale(
                            validation_session, booking_prompt_id
                        )
                    if current_recipient is None:
                        raise _BookingPromptNoticeNotNeeded()
                    sign_in_url = payload.get("sign_in_url")
                    if not isinstance(sign_in_url, str) or not sign_in_url:
                        raise OutboxPayloadError("booking prompt payload is invalid")
                    email_sender.send_booking_prompt_update_notice(
                        recipient=current_recipient,
                        sign_in_url=sign_in_url,
                        message_id=message_id,
                        **sender_locale_kwargs(notice_locale),
                    )
                else:
                    raise OutboxPayloadError("delivery kind is invalid")
                succeeded = True
            except _BookingPromptNoticeNotNeeded:
                failure_code = OUTBOX_FAILURE_BOOKING_PROMPT_NOT_NEEDED
            except PortalEmailDeliveryError as exc:
                # A footer failure carries its own fixed code (clinic_footer_<reason>), so it
                # isn't recorded as the same failure as an SMTP outage.
                failure_code = getattr(exc, "failure_code", None) or type(exc).__name__
            except OutboxPayloadError:
                failure_code = "payload_invalid"

    if materialized_status is not None:
        if materialized_delivery_id is not None:
            # One wake-up processes the account-neutral command and the email it produced. The
            # standalone worker would pick the child on its next loop anyway, but this preserves
            # the web process's existing best-effort immediate delivery without making durability
            # depend on that process surviving after the public response.
            process_one_delivery(
                session_factory,
                email_sender=email_sender,
                encryption_secret=encryption_secret,
                encryption_keys=encryption_keys,
                max_attempts=max_attempts,
                lease_seconds=lease_seconds,
                delivery_id=materialized_delivery_id,
                operational_metrics=operational_metrics,
                password_reset_request_context=password_reset_request_context,
            )
        return DeliveryRunResult(delivery_id=claimed_id, status=materialized_status)

    with session_factory() as session:
        with session.begin():
            final_status = _finish_delivery(
                session,
                delivery_id=claimed_id,
                succeeded=succeeded,
                max_attempts=max_attempts,
                expected_attempt_count=claimed_attempt_count,
                failure_code=failure_code,
            )
    if failure_code == OUTBOX_FAILURE_BOOKING_PROMPT_NOT_NEEDED:
        logger.info(
            "Booking-prompt notice %s not sent: the prompt was withdrawn, expired or already read, "
            "so there is nothing new to show, or the account was disabled or locked by staff",
            claimed_id,
        )
        return DeliveryRunResult(delivery_id=claimed_id, status=final_status)
    if not succeeded:
        # Every field an operator needs to tell one stuck message from a clinic-wide outage,
        # and to find the row afterwards. The previous line carried only the failure code:
        # "Outbound delivery attempt failed: SMTPException" cannot distinguish one message
        # from ten thousand.
        logger.error(
            "Outbound delivery attempt failed: %s",
            json.dumps(
                {
                    "event": "outbox_delivery_failed",
                    "delivery_id": claimed_id,
                    "kind": kind,
                    "attempt_count": claimed_attempt_count,
                    "status": final_status,
                    "failure_code": failure_code or "delivery_failed",
                },
                separators=(",", ":"),
                sort_keys=True,
            ),
        )
        if operational_metrics is not None:
            # The development path recorded mfa_delivery/password_reset_delivery failures while
            # the durable path recorded nothing, so production had strictly less signal than
            # development for the same failure.
            operational_metrics.record_failure(f"outbox_{kind}")
    return DeliveryRunResult(delivery_id=claimed_id, status=final_status)
