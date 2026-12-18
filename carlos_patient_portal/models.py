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

"""The portal's tables and the fixed vocabularies they allow.

Owns every SQLAlchemy model: accounts, sessions, MFA challenges, reset tokens, email-change
requests, invites, sign-up requests, unlock secrets, booking prompts with their offered times and
choices, payment requests, outbound deliveries, audit events, the shared assertion-nonce table,
and the myCarlos device, key and mailbox tables. It also owns the constants for event types,
statuses, lengths and vocabularies. The vocabularies are closed lists enforced by check
constraints, so a prompt or a payment request is built from fixed values, never staff free text,
and carries no clinical detail. Patient credentials (session, MFA, reset and invite tokens) and
identity proofs are stored only as hashes or ciphertext.
Changing a vocabulary or a column needs an Alembic migration under `migrations/`, and
`database.check_database_schema_current` refuses to run against a schema that is not at its head.
"""

from datetime import UTC, date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from carlos_patient_portal.database import Base

INVITE_STATUS_PENDING = "pending"
INVITE_STATUS_PREPARED = "prepared"
INVITE_STATUS_REVOKED = "revoked"
INVITE_STATUS_ACCEPTED = "accepted"
INVITE_STATUS_SUPERSEDED = "superseded"
ACCOUNT_STATUS_ACTIVE = "active"
ACCOUNT_STATUS_DISABLED = "disabled"
AUDIT_ACTOR_TYPE_PATIENT = "patient"
AUDIT_ACTOR_TYPE_STAFF = "staff"
# The portal itself, for events no human initiated — a configuration policy recorded at startup.
AUDIT_ACTOR_TYPE_SYSTEM = "system"
AUDIT_EVENT_ACTIVATION = "activation"
AUDIT_EVENT_BOOKING_PROMPT_CHOICE = "booking_prompt.choice"
AUDIT_EVENT_BOOKING_PROMPT_CREATE = "booking_prompt.create"
AUDIT_EVENT_BOOKING_PROMPT_DECLINE = "booking_prompt.decline"
AUDIT_EVENT_BOOKING_PROMPT_DELIVERY = "booking_prompt.delivery"
AUDIT_EVENT_BOOKING_PROMPT_LIST = "booking_prompt.list"
AUDIT_EVENT_BOOKING_PROMPT_OFFER = "booking_prompt.offer"
AUDIT_EVENT_BOOKING_PROMPT_READ = "booking_prompt.read"
AUDIT_EVENT_BOOKING_PROMPT_RESULT = "booking_prompt.result"
AUDIT_EVENT_BOOKING_PROMPT_WITHDRAW = "booking_prompt.withdraw"
AUDIT_EVENT_PAYMENT_REQUEST_CREATE = "payment_request.create"
AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM = "payment_request.confirm"
AUDIT_EVENT_PAYMENT_REQUEST_LIST = "payment_request.list"
AUDIT_EVENT_PAYMENT_REQUEST_PAID = "payment_request.paid"
AUDIT_EVENT_PAYMENT_REQUEST_PURGE = "payment_request.purge"
AUDIT_EVENT_PAYMENT_REQUEST_READ = "payment_request.read"
AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW = "payment_request.withdraw"
AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE = "account.contact_update"
AUDIT_EVENT_ACCOUNT_DISABLE = "account.disable"
AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_CONFIRM = "account.email_change_confirm"
AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_REQUEST = "account.email_change_request"
AUDIT_EVENT_ACCOUNT_ENABLE = "account.enable"
AUDIT_EVENT_ACCOUNT_LOCK = "account.lock"
AUDIT_EVENT_ACCOUNT_MFA_UPDATE = "account.mfa_update"
AUDIT_EVENT_ACCOUNT_PASSWORD_CHANGE = "account.password_change"
AUDIT_EVENT_ACCOUNT_UNLOCK = "account.unlock"
AUDIT_EVENT_INVITE_CREATE = "invite.create"
AUDIT_EVENT_INVITE_LIST = "invite.list"
AUDIT_EVENT_INVITE_RESEND = "invite.resend"
AUDIT_EVENT_INVITE_REVOKE = "invite.revoke"
# A CARLOS job's signed call that verified but was refused (system_jobs.py, job_identity.py).
AUDIT_EVENT_JOB_AUTH_REFUSED = "job.auth_refused"
AUDIT_EVENT_LOGIN = "login"
# myCarlos linking (carlos-portal#41, M2). Refusals are the same type with outcome failure.
AUDIT_EVENT_MYCARLOS_CLINIC_KEYS_PUBLISH = "mycarlos.clinic_keys_publish"
AUDIT_EVENT_MYCARLOS_DEVICE_LIST = "mycarlos.device_list"
AUDIT_EVENT_MYCARLOS_DEVICE_REMOVE = "mycarlos.device_remove"
AUDIT_EVENT_MYCARLOS_LINK = "mycarlos.link"
AUDIT_EVENT_MYCARLOS_LINK_CODE_CREATE = "mycarlos.link_code_create"
# Sending to the clinic (mycarlos-send/1, carlos-portal#282): the clinic's inbox key statement as
# CARLOS's key-publish job stored it, and staff upload requests made and listed.
AUDIT_EVENT_MYCARLOS_INBOX_KEY_PUBLISH = "mycarlos.inbox_key_publish"
AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CREATE = "mycarlos.upload_request_create"
AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_LIST = "mycarlos.upload_request_list"
# A send completed against its window, claimed by CARLOS's upload-sync job, and its result.
AUDIT_EVENT_MYCARLOS_SEND_COMPLETE = "mycarlos.send_complete"
AUDIT_EVENT_MYCARLOS_SEND_CLAIM = "mycarlos.send_claim"
AUDIT_EVENT_MYCARLOS_SEND_RESULT = "mycarlos.send_result"
# A request withdrawn by staff, declined by the patient, and the closed requests CARLOS's
# upload-sync job read (with the expiry sweep that call runs).
AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_WITHDRAW = "mycarlos.upload_request_withdraw"
AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_DECLINE = "mycarlos.upload_request_decline"
AUDIT_EVENT_MYCARLOS_UPLOAD_REQUEST_CLOSED = "mycarlos.upload_request_closed"
AUDIT_EVENT_MFA_CHALLENGE = "mfa.challenge"
AUDIT_EVENT_MFA_DELIVERY = "mfa.delivery"
AUDIT_EVENT_MFA_RESEND = "mfa.resend"
AUDIT_EVENT_MFA_VERIFY = "mfa.verify"
AUDIT_EVENT_PASSWORD_RESET_COMPLETE = "password_reset.complete"
AUDIT_EVENT_PASSWORD_RESET_DELIVERY = "password_reset.delivery"
AUDIT_EVENT_PASSWORD_RESET_REQUEST = "password_reset.request"
AUDIT_EVENT_RETENTION_POLICY_OVERRIDE = "retention.policy_override"
AUDIT_EVENT_SESSION_LOGOUT = "session.logout"
# A self sign-up request from the public page (carlos-portal#15), stored or refused by a limit.
AUDIT_EVENT_SIGNUP_REQUEST = "signup.request"
# CARLOS collecting a stored request, and reporting what it did with it (carlos-portal#16).
AUDIT_EVENT_SIGNUP_CLAIM = "signup.claim"
AUDIT_EVENT_SIGNUP_RESULT = "signup.result"
AUDIT_EVENT_STAFF_ACTION = "staff.action"
AUDIT_EVENT_FHIR_READ = "fhir.read"
AUDIT_EVENT_FHIR_SEARCH = "fhir.search"
AUDIT_EVENT_UNLOCK_SECRET_CREATE = "unlock_secret.create"
AUDIT_EVENT_UNLOCK_SECRET_LIST = "unlock_secret.list"
AUDIT_EVENT_UNLOCK_SECRET_PUBLISH = "unlock_secret.publish"
AUDIT_EVENT_UNLOCK_SECRET_READ = "unlock_secret.read"
AUDIT_EVENT_UNLOCK_SECRET_REVOKE = "unlock_secret.revoke"
AUDIT_OUTCOME_FAILURE = "failure"
# A sign-in inside the code-send cooldown went back to the code page of the challenge that was
# already pending (no new code sent): its own outcome, apart from a throttled refusal (#147).
AUDIT_OUTCOME_RESUMED = "resumed"
AUDIT_OUTCOME_SUCCESS = "success"
AUDIT_OUTCOME_THROTTLED = "throttled"
MFA_DELIVERY_METHOD_EMAIL = "email"
MFA_DELIVERY_METHOD_SMS = "sms"
MFA_CHALLENGE_STATUS_CANCELLED = "cancelled"
MFA_CHALLENGE_STATUS_PENDING = "pending"
MFA_CHALLENGE_STATUS_VERIFIED = "verified"
PASSWORD_RESET_STATUS_PENDING = "pending"  # NOSONAR - workflow status, not a credential
PASSWORD_RESET_STATUS_REVOKED = "revoked"  # NOSONAR - workflow status, not a credential
PASSWORD_RESET_STATUS_USED = "used"
SESSION_REVOKED_REASON_LOGOUT = "logout"
SESSION_REVOKED_REASON_PASSWORD_CHANGE = "password_change"
SESSION_REVOKED_REASON_PASSWORD_RESET = "password_reset"
SESSION_REVOKED_REASON_ACCOUNT_DISABLED = "account_disabled"
SESSION_REVOKED_REASON_CONTACT_CHANGE = "contact_change"
SESSION_REVOKED_REASON_MFA_CHANGE = "mfa_change"
EMAIL_CHANGE_STATUS_PENDING = "pending"
EMAIL_CHANGE_STATUS_CONFIRMED = "confirmed"
EMAIL_CHANGE_STATUS_REVOKED = "revoked"
OUTBOX_STATUS_PENDING = "pending"
OUTBOX_STATUS_PROCESSING = "processing"
OUTBOX_STATUS_DELIVERED = "delivered"
OUTBOX_STATUS_FAILED = "failed"
OUTBOX_KIND_PASSWORD_RESET = "password_reset"
OUTBOX_KIND_PASSWORD_RESET_REQUEST = "password_reset_request"
OUTBOX_KIND_CONTACT_CHANGE = "contact_change"
OUTBOX_KIND_BOOKING_PROMPT = "booking_prompt"
# "There is an update in the portal": sent when CARLOS reports the result of a patient's choice.
OUTBOX_KIND_BOOKING_PROMPT_UPDATE = "booking_prompt_update"
BOOKING_PROMPT_STATUS_SENT = "sent"
BOOKING_PROMPT_STATUS_READ = "read"
BOOKING_PROMPT_STATUS_WITHDRAWN = "withdrawn"
# The patient picked one of the offered times and CARLOS has not answered yet.
BOOKING_PROMPT_STATUS_CHOICE_PENDING = "choice_pending"
# CARLOS booked the patient's choice. Terminal, and never reported as expired.
BOOKING_PROMPT_STATUS_BOOKED = "booked"
# The patient said none of the offered times work; they are told to contact the clinic.
BOOKING_PROMPT_STATUS_DECLINED_ALL = "declined_all"
# Not stored: a prompt past its expiry is reported as expired, unless it is booked or a choice is
# still waiting for CARLOS.
BOOKING_PROMPT_STATE_EXPIRED = "expired"
# A patient's pick of one offered time. `withdrawn` is a choice still pending when staff withdrew
# its prompt or turned the account off; `expired` is one whose time started before CARLOS answered.
# CARLOS can no longer report a result for either.
BOOKING_CHOICE_STATE_PENDING = "pending"
BOOKING_CHOICE_STATE_BOOKED = "booked"
BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE = "slot_unavailable"
BOOKING_CHOICE_STATE_WITHDRAWN = "withdrawn"
BOOKING_CHOICE_STATE_EXPIRED = "expired"
BOOKING_CHOICE_RESULTS = (BOOKING_CHOICE_STATE_BOOKED, BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE)
BOOKING_VISIT_MODES = ("in_person", "phone", "video")
MAX_OFFERED_SLOTS = 8
MAX_BOOKING_SLOT_ID_LENGTH = 64
MAX_BOOKING_LOCATION_CODE_LENGTH = 32
MIN_BOOKING_SLOT_DURATION_MINUTES = 5
MAX_BOOKING_SLOT_DURATION_MINUTES = 480
# Fixed vocabularies. A prompt is built from these, never from staff free text, so it carries no
# clinical detail and can be translated. Changing either list needs a migration for its constraint.
BOOKING_PROMPT_URGENCIES = ("routine", "soon", "as_soon_as_possible")
BOOKING_PROMPT_APPOINTMENT_TYPES = ("follow_up", "annual_exam", "lab_review")
# Payment requests (Phase 0 of billing through the portal): a clinic asks a patient to pay an amount
# the clinic recorded. A closed vocabulary and integers only, never a description, a name or free
# text: payment information about care is itself personal health information, so the portal holds
# the least it can (an opaque reference, an amount, a category, a status, times).
PAYMENT_REQUEST_CATEGORIES = ("uninsured_service", "form_or_note", "missed_appointment", "other")
# How the patient is told to pay. One value now (the clinic's own instructions: an Interac
# e-Transfer, cash at the desk); a processor's hosted page is a later value, added by a migration of
# this constraint and never as free text.
PAYMENT_REQUEST_METHODS = ("clinic_instructions",)
PAYMENT_REQUEST_CURRENCY = "CAD"
PAYMENT_REQUEST_STATUS_SENT = "sent"
PAYMENT_REQUEST_STATUS_READ = "read"
PAYMENT_REQUEST_STATUS_PAID = "paid"
PAYMENT_REQUEST_STATUS_WITHDRAWN = "withdrawn"
# Not stored: a sent or read request past its due-by expiry (see `payment_request_state`).
PAYMENT_REQUEST_STATE_EXPIRED = "expired"
# Cents: at least a cent, at most CA$100,000 (a request above that is a keying mistake).
MIN_PAYMENT_AMOUNT_CENTS = 1
MAX_PAYMENT_AMOUNT_CENTS = 10_000_000
# The invoice reference is an opaque random id CARLOS maps to its own invoice (a UUID is 36
# characters).
MAX_PAYMENT_INVOICE_REF_LENGTH = 64
CONTACT_REVIEW_STATUS_PENDING = "pending"
CONTACT_REVIEW_STATUS_REVIEWED = "reviewed"
CONTACT_REVIEW_DECISION_APPROVED = "approved"
CONTACT_REVIEW_DECISION_REJECTED = "rejected"
CONTACT_REVIEW_DECISION_SUPERSEDED = "superseded"
CONTACT_REVIEW_DECISION_LEGACY = "legacy"
UNLOCK_SECRET_STATUS_PENDING = "pending"
UNLOCK_SECRET_STATUS_AVAILABLE = "available"
UNLOCK_SECRET_STATUS_ACTIVE = UNLOCK_SECRET_STATUS_AVAILABLE
UNLOCK_SECRET_STATUS_REVOKED = "revoked"
UNLOCK_SECRET_TYPE_EMAIL = "email"
UNLOCK_SECRET_TYPE_PDF = "pdf"
MAX_CLINIC_ID_LENGTH = 64
# Every demographic_no column is a 32-bit Integer, as CARLOS's own demographic_no is. A larger
# number cannot name a patient, and PostgreSQL refuses it with "integer out of range".
MAX_DEMOGRAPHIC_NO = 2**31 - 1
MAX_EMAIL_LENGTH = 254
MAX_PHONE_NUMBER_LENGTH = 32
MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 64
HASH_LENGTH = 64
MAX_PROOF_SALT_LENGTH = 64
IDENTITY_PROOF_HASH_VERSION = "v1"
MAX_AUDIT_EVENT_TYPE_LENGTH = 64
MAX_AUDIT_OUTCOME_LENGTH = 16
MAX_AUDIT_ACTOR_TYPE_LENGTH = 16
MAX_AUDIT_ACTOR_ID_LENGTH = 128
MAX_AUDIT_RESOURCE_TYPE_LENGTH = 64
MAX_AUDIT_RESOURCE_ID_LENGTH = 128
MAX_AUDIT_REASON_LENGTH = 64
STAFF_ASSERTION_ID_LENGTH = 36
MAX_AUDIT_ASSERTION_KEY_ID_LENGTH = 64
MAX_UNLOCK_SECRET_LABEL_LENGTH = 128
MAX_UNLOCK_SECRET_SOURCE_REFERENCE_LENGTH = 128
MAX_UNLOCK_SECRET_ACTOR_LENGTH = 128
MAX_UNLOCK_SECRET_STATUS_LENGTH = 16
MAX_UNLOCK_SECRET_TYPE_LENGTH = 16
MAX_UNLOCK_SECRET_ALGORITHM_LENGTH = 32
MAX_UNLOCK_SECRET_KEY_ID_LENGTH = 64
MAX_UNLOCK_SECRET_REVOKE_REASON_LENGTH = 64
UNLOCK_SECRET_NONCE_LENGTH = 12
OUTBOX_NONCE_LENGTH = 12
SIGNUP_REQUEST_NONCE_LENGTH = 12
# What CARLOS reports for a claimed sign-up request (carlos-portal#16).
SIGNUP_RESULT_MATCHED = "matched"
SIGNUP_RESULT_NO_MATCH = "no_match"
SIGNUP_RESULT_INELIGIBLE = "ineligible"
MAX_INVITE_DELIVERY_OPERATION_ID_LENGTH = 64
MAX_INVITE_DELIVERY_REFERENCE_LENGTH = 128
MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH = 64
MAX_BOOKING_PROMPT_ACTOR_LENGTH = 128
ACCOUNT_FOREIGN_KEY_TARGET = "patient_portal_accounts.id"
# myCarlos linking (carlos-portal#41, M2; format in docs/architecture/mycarlos-delivery.md).
MAX_MYCARLOS_RECIPIENT_ID_LENGTH = 64
MYCARLOS_DEVICE_KEY_ID_LENGTH = 43
MYCARLOS_PUBLIC_KEY_LENGTH = 32
MAX_MYCARLOS_DEVICE_NAME_LENGTH = 64
MYCARLOS_VAULT_HEAD_LINK_LENGTH = 64
MYCARLOS_DEVICE_STATUS_ACTIVE = "active"
MYCARLOS_DEVICE_STATUS_REMOVED = "removed"
MYCARLOS_REMOVED_BY_PATIENT = "patient"
MYCARLOS_REMOVED_BY_STAFF = "staff"
MYCARLOS_LINK_ID_LENGTH = 8
MYCARLOS_LINK_CODE_LENGTH = 10
MYCARLOS_MAX_WRONG_CODES_PER_LINK = 5
# Not stored: a pending link past its expiry, with 5 wrong codes, or whose session ended is over.
MYCARLOS_LINK_STATUS_PENDING = "pending"
MYCARLOS_LINK_STATUS_USED = "used"
MYCARLOS_LINK_STATUS_REPLACED = "replaced"
CLINIC_KEY_ID_LENGTH = 43
MAX_CLINIC_KEY_SPKI_LENGTH = 512
MAX_CLINIC_KEY_REPLACEMENT_SIGNATURE_LENGTH = 512
# Only these two in v1: myCarlos refuses every key that is not active (mycarlos#55).
CLINIC_KEY_STATUS_ACTIVE = "active"
CLINIC_KEY_STATUS_REVOKED = "revoked"
DEMOGRAPHIC_NO_POSITIVE_SQL = "demographic_no > 0"
EXPIRY_AFTER_CREATION_SQL = "expires_at > created_at"
PENDING_STATUS_SQL = "status = 'pending'"
# Migration 0036 adds this check with the same text.
INVITE_PROOF_WIPED_WHEN_RETIRED_SQL = (
    "status not in ('revoked', 'superseded') or proof_salt is null"
)
BOOKING_CHOICE_PENDING_STATE_SQL = "state = 'pending'"


def utc_now() -> datetime:
    return datetime.now(UTC)


class PatientPortalStaffAssertionUse(Base):
    """A short-lived, globally unique CARLOS assertion nonce.

    The row is inserted before an internal request may execute. Keeping the nonce in PostgreSQL
    makes replay protection effective across every web worker and every portal instance; expired
    rows are removed opportunistically when a later assertion is consumed.
    """

    __tablename__ = "patient_portal_staff_assertion_uses"
    __table_args__ = (
        CheckConstraint(
            f"length(assertion_id) = {STAFF_ASSERTION_ID_LENGTH}",
            name="ck_pp_staff_assertion_use_id_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_pp_staff_assertion_use_expiry_after_creation",
        ),
        Index("ix_pp_staff_assertion_use_expires", "expires_at"),
    )

    assertion_id: Mapped[str] = mapped_column(
        String(STAFF_ASSERTION_ID_LENGTH),
        primary_key=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PatientPortalAccount(Base):
    """Patient-owned portal account created after invite activation."""

    __tablename__ = "patient_portal_accounts"
    __table_args__ = (
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_patient_portal_accounts_demographic_no_positive",
        ),
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_patient_portal_accounts_clinic_id_length",
        ),
        CheckConstraint(
            f"length(username) between {MIN_USERNAME_LENGTH} and {MAX_USERNAME_LENGTH}",
            name="ck_patient_portal_accounts_username_length",
        ),
        CheckConstraint(
            "status in ('active', 'disabled')",
            name="ck_patient_portal_accounts_status",
        ),
        CheckConstraint(
            "phone_number is null or length(phone_number) between 1 and 32",
            name="ck_patient_portal_accounts_phone_number_length",
        ),
        CheckConstraint(
            "preferred_mfa_method in ('email', 'sms')",
            name="ck_patient_portal_accounts_preferred_mfa_method",
        ),
        CheckConstraint(
            "failed_login_count >= 0",
            name="ck_patient_portal_accounts_failed_login_count_non_negative",
        ),
        CheckConstraint(
            "failed_mfa_count >= 0",
            name="ck_patient_portal_accounts_failed_mfa_count_non_negative",
        ),
        CheckConstraint(
            "locked_by is null or length(locked_by) between 1 and 128",
            name="ck_patient_portal_accounts_locked_by_length",
        ),
        CheckConstraint(
            "(locked_at is null and locked_by is null) or "
            "(locked_at is not null and locked_by is not null)",
            name="ck_patient_portal_accounts_lock_fields_complete",
        ),
        CheckConstraint(
            "(status = 'active' and disabled_at is null and disabled_by is null) or "
            "(status = 'disabled' and disabled_at is not null and disabled_by is not null)",
            name="ck_patient_portal_accounts_disabled_fields_complete",
        ),
        UniqueConstraint(
            "clinic_id",
            "demographic_no",
            name="ux_patient_portal_accounts_clinic_demographic",
        ),
        # Scoped by clinic like every other uniqueness rule in this file. The deployment model is
        # one database per clinic, under which a global index would also work — but leaving this
        # one rule single-tenant made the schema disagree with itself, and it is the constraint a
        # future shared-database mode would silently collide on.
        UniqueConstraint("clinic_id", "username", name="ux_patient_portal_accounts_username"),
        Index("ix_patient_portal_accounts_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    username: Mapped[str] = mapped_column(String(MAX_USERNAME_LENGTH), nullable=False)
    email: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    phone_number: Mapped[str | None] = mapped_column(
        String(MAX_PHONE_NUMBER_LENGTH),
        nullable=True,
    )
    preferred_mfa_method: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        default=MFA_DELIVERY_METHOD_EMAIL,
    )
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_mfa_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    locked_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    disabled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    disabled_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    disabled_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    disabled_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    force_password_reset: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # The display language the patient last signed in with, one of SUPPORTED_LOCALES' codes: the
    # clinic queues booking notices while the patient is away, and they are written in it. None
    # until the patient's first sign-in that records it: the default language.
    last_locale: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_mfa_email_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_mfa_sms_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
    password_updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class PatientPortalContactReviewRequest(Base):
    """Patient contact change waiting for staff review before CARLOS demographic sync."""

    __tablename__ = "patient_portal_contact_review_requests"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_patient_portal_contact_review_requests_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_pp_contact_review_demographic_positive",
        ),
        CheckConstraint(
            "status in ('pending', 'reviewed')",
            name="ck_patient_portal_contact_review_requests_status",
        ),
        CheckConstraint(
            f"length(email_before) between 1 and {MAX_EMAIL_LENGTH}",
            name="ck_patient_portal_contact_review_requests_email_before_length",
        ),
        CheckConstraint(
            f"length(email_after) between 1 and {MAX_EMAIL_LENGTH}",
            name="ck_patient_portal_contact_review_requests_email_after_length",
        ),
        CheckConstraint(
            "phone_number_before is null or length(phone_number_before) between 1 and 32",
            name="ck_patient_portal_contact_review_requests_phone_before_length",
        ),
        CheckConstraint(
            "phone_number_after is null or length(phone_number_after) between 1 and 32",
            name="ck_patient_portal_contact_review_requests_phone_after_length",
        ),
        CheckConstraint(
            "reviewed_by is null or length(reviewed_by) between 1 and 128",
            name="ck_patient_portal_contact_review_requests_reviewed_by_length",
        ),
        CheckConstraint(
            (
                "status = 'reviewed' or "
                "(reviewed_at is null and reviewed_by is null and reviewed_by_id is null and "
                "review_decision is null)"
            ),
            name="ck_pp_contact_review_unreviewed_null",
        ),
        CheckConstraint(
            (
                "status != 'reviewed' or "
                "(reviewed_at is not null and reviewed_by is not null and "
                "review_decision is not null and "
                "review_decision in ('approved', 'rejected', 'superseded', 'legacy') and "
                "(review_decision = 'legacy' or reviewed_by_id is not null))"
            ),
            name="ck_pp_contact_review_reviewed_present",
        ),
        Index(
            "ix_patient_portal_contact_review_requests_account_status",
            "account_id",
            "status",
        ),
        Index(
            "ux_portal_contact_review_pending_account",
            "account_id",
            unique=True,
            sqlite_where=text(PENDING_STATUS_SQL),
            postgresql_where=text(PENDING_STATUS_SQL),
        ),
        Index(
            "ix_pp_contact_review_clinic_status_requested",
            "clinic_id",
            "status",
            "requested_at",
        ),
        Index(
            "ux_pp_contact_review_revision",
            "revision",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=False,
    )
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    revision: Mapped[str] = mapped_column(String(64), nullable=False)
    email_before: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    email_after: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    phone_number_before: Mapped[str | None] = mapped_column(
        String(MAX_PHONE_NUMBER_LENGTH),
        nullable=True,
    )
    phone_number_after: Mapped[str | None] = mapped_column(
        String(MAX_PHONE_NUMBER_LENGTH),
        nullable=True,
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    review_decision: Mapped[str | None] = mapped_column(String(16), nullable=True)


class PatientPortalSession(Base):
    """Opaque bearer session created after password and MFA checks pass."""

    __tablename__ = "patient_portal_sessions"
    __table_args__ = (
        CheckConstraint(
            f"length(token_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_sessions_token_hash_length",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_patient_portal_sessions_expires_after_created",
        ),
        CheckConstraint(
            "revoked_reason is null or length(revoked_reason) between 1 and 64",
            name="ck_patient_portal_sessions_revoked_reason_length",
        ),
        # Authentication gates on revoked_at alone, so a row carrying a reason without a timestamp
        # is a live bearer session that the audit trail reports as revoked. revoke_account_sessions
        # writes the pair across two statements; this makes a half-written revocation impossible.
        CheckConstraint(
            "(revoked_at is null and revoked_reason is null) or "
            "(revoked_at is not null and revoked_reason is not null)",
            name="ck_patient_portal_sessions_revocation_fields_complete",
        ),
        Index("ux_patient_portal_sessions_token_hash", "token_hash", unique=True),
        Index("ix_patient_portal_sessions_account_expires", "account_id", "expires_at"),
        Index("ix_pp_sessions_expires", "expires_at", "id"),
        Index("ix_pp_sessions_revoked", "revoked_at", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)


class PatientPortalMfaChallenge(Base):
    """Short-lived MFA challenge with a hashed one-time code."""

    __tablename__ = "patient_portal_mfa_challenges"
    __table_args__ = (
        CheckConstraint(
            f"length(challenge_token_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_mfa_challenges_token_hash_length",
        ),
        CheckConstraint(
            f"length(code_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_mfa_challenges_code_hash_length",
        ),
        CheckConstraint(
            "delivery_method in ('email', 'sms')",
            name="ck_patient_portal_mfa_challenges_delivery_method",
        ),
        CheckConstraint(
            "status in ('pending', 'verified', 'cancelled')",
            name="ck_patient_portal_mfa_challenges_status",
        ),
        CheckConstraint(
            "failed_attempts >= 0",
            name="ck_patient_portal_mfa_challenges_failed_attempts_non_negative",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_patient_portal_mfa_challenges_expires_after_created",
        ),
        CheckConstraint(
            "status = 'verified' or verified_at is null",
            name="ck_patient_portal_mfa_challenges_unverified_verified_at_null",
        ),
        CheckConstraint(
            "status != 'verified' or verified_at is not null",
            name="ck_patient_portal_mfa_challenges_verified_at_present",
        ),
        Index(
            "ux_patient_portal_mfa_challenges_token_hash",
            "challenge_token_hash",
            unique=True,
        ),
        Index("ix_patient_portal_mfa_challenges_account_status", "account_id", "status"),
        Index("ix_pp_mfa_expires", "expires_at", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=False,
    )
    challenge_token_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    delivery_method: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_email_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_sms_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PatientPortalPasswordResetToken(Base):
    """Short-lived one-time token for patient password reset."""

    __tablename__ = "patient_portal_password_reset_tokens"
    __table_args__ = (
        CheckConstraint(
            f"length(token_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_password_reset_tokens_token_hash_length",
        ),
        CheckConstraint(
            "status in ('pending', 'used', 'revoked')",
            name="ck_patient_portal_password_reset_tokens_status",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_patient_portal_password_reset_tokens_expires_after_created",
        ),
        CheckConstraint(
            "status = 'used' or used_at is null",
            name="ck_patient_portal_password_reset_tokens_unused_used_at_null",
        ),
        CheckConstraint(
            "status != 'used' or used_at is not null",
            name="ck_patient_portal_password_reset_tokens_used_at_present",
        ),
        CheckConstraint(
            f"client_reference_hash is null or length(client_reference_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_password_reset_tokens_client_hash_length",
        ),
        Index(
            "ux_patient_portal_password_reset_tokens_token_hash",
            "token_hash",
            unique=True,
        ),
        Index(
            "ix_patient_portal_password_reset_tokens_account_status",
            "account_id",
            "status",
        ),
        Index("ix_pp_reset_expires", "expires_at", "id"),
        Index(
            "ux_portal_reset_pending_account",
            "account_id",
            unique=True,
            sqlite_where=text(PENDING_STATUS_SQL),
            postgresql_where=text(PENDING_STATUS_SQL),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    client_reference_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)


class PatientPortalEmailChangeRequest(Base):
    """A requested portal email address, held until the new mailbox proves it can receive mail.

    Mirrors `PatientPortalPasswordResetToken`: an opaque one-time token, stored only as a keyed
    hash, with a short expiry and a partial unique index allowing one pending request per account.

    The pending row carries the phone number too. A contact change is reviewed by staff against
    the CARLOS chart as a single before/after snapshot, so applying the phone immediately while the
    email waited would split one change into two reviews with an incoherent "before".
    """

    __tablename__ = "patient_portal_email_change_requests"
    __table_args__ = (
        CheckConstraint(
            f"length(token_hash) = {HASH_LENGTH}",
            name="ck_pp_email_change_token_hash_length",
        ),
        CheckConstraint(
            "status in ('pending', 'confirmed', 'revoked')",
            name="ck_pp_email_change_status",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_pp_email_change_expires_after_created",
        ),
        CheckConstraint(
            f"length(new_email) between 1 and {MAX_EMAIL_LENGTH}",
            name="ck_pp_email_change_new_email_length",
        ),
        CheckConstraint(
            "new_phone_number is null or length(new_phone_number) between 1 and 32",
            name="ck_pp_email_change_new_phone_length",
        ),
        CheckConstraint(
            "status = 'confirmed' or confirmed_at is null",
            name="ck_pp_email_change_unconfirmed_confirmed_at_null",
        ),
        CheckConstraint(
            "status != 'confirmed' or confirmed_at is not null",
            name="ck_pp_email_change_confirmed_at_present",
        ),
        # The applied contact change is what syncs to the CARLOS demographic record, and the phone
        # it moves to is where MFA codes will be sent. apply_confirmed_email_change already returns
        # early unless both proofs are present; this stops a future path reaching 'confirmed'
        # without them.
        CheckConstraint(
            "status != 'confirmed' or "
            "(email_confirmed_at is not null and phone_confirmed_at is not null)",
            name="ck_pp_email_change_confirmed_requires_both_proofs",
        ),
        CheckConstraint(
            f"phone_code_hash is null or length(phone_code_hash) = {HASH_LENGTH}",
            name="ck_pp_email_change_phone_code_hash_length",
        ),
        CheckConstraint(
            "phone_failed_attempts >= 0",
            name="ck_pp_email_change_phone_attempts_non_negative",
        ),
        Index("ux_pp_email_change_token_hash", "token_hash", unique=True),
        Index("ix_pp_email_change_account_status", "account_id", "status"),
        Index("ix_pp_email_change_expires", "expires_at", "id"),
        Index(
            "ux_pp_email_change_pending_account",
            "account_id",
            unique=True,
            sqlite_where=text(PENDING_STATUS_SQL),
            postgresql_where=text(PENDING_STATUS_SQL),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    new_email: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    new_phone_number: Mapped[str | None] = mapped_column(
        String(MAX_PHONE_NUMBER_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    email_confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    phone_code_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)
    phone_confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    phone_code_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    phone_failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PatientPortalOutboundDelivery(Base):
    """Durable encrypted handoff for non-interactive email delivery."""

    __tablename__ = "patient_portal_outbound_deliveries"
    __table_args__ = (
        CheckConstraint(
            "kind in ('password_reset_request', 'password_reset', 'contact_change', "
            "'booking_prompt', 'booking_prompt_update')",
            name="ck_pp_outbound_delivery_kind",
        ),
        CheckConstraint(
            "(kind = 'password_reset' and account_id is not null and "
            "reset_token_id is not null) or "
            "(kind = 'contact_change' and account_id is not null and "
            "reset_token_id is null) or "
            "(kind = 'password_reset_request' and account_id is null and "
            "reset_token_id is null) or "
            "(kind in ('booking_prompt', 'booking_prompt_update') and account_id is not null and "
            "reset_token_id is null)",
            name="ck_pp_outbound_delivery_reset_token_kind",
        ),
        # Only a booking-prompt notice names a prompt, and it always does.
        CheckConstraint(
            "(kind in ('booking_prompt', 'booking_prompt_update')) = "
            "(booking_prompt_id is not null)",
            name="ck_pp_outbound_delivery_booking_prompt_kind",
        ),
        CheckConstraint(
            "status in ('pending', 'processing', 'delivered', 'failed')",
            name="ck_pp_outbound_delivery_status",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_pp_outbound_delivery_attempts_non_negative",
        ),
        CheckConstraint(
            "length(encryption_key_id) between 1 and 64",
            name="ck_pp_outbound_delivery_key_id_length",
        ),
        CheckConstraint(
            f"length(encryption_nonce) = {OUTBOX_NONCE_LENGTH}",
            name="ck_pp_outbound_delivery_nonce_length",
        ),
        CheckConstraint(
            "length(message_id) between 1 and 255",
            name="ck_pp_outbound_delivery_message_id_length",
        ),
        CheckConstraint(
            "status != 'delivered' or delivered_at is not null",
            name="ck_pp_outbound_delivery_delivered_at_present",
        ),
        # The reclaim query is `status = 'processing' and lease_expires_at <= now`, which is NULL
        # (never true) for a processing row with no lease -- so such a row is never retried, never
        # reaches 'failed', and strands a password-reset message with no failure code and no alert.
        CheckConstraint(
            "(status = 'processing' and lease_expires_at is not null) or "
            "(status != 'processing' and lease_expires_at is null)",
            name="ck_pp_outbound_delivery_lease_matches_status",
        ),
        Index(
            "ix_pp_outbound_delivery_available",
            "status",
            "available_at",
            "id",
        ),
        Index("ux_pp_outbound_delivery_message_id", "message_id", unique=True),
        # reset_token_id is ON DELETE CASCADE and reset tokens are bulk-deleted by
        # cleanup-transient-auth. Without an index PostgreSQL enforces the cascade with a sequential
        # scan per deleted parent row, so the DELETE exceeds statement_timeout and cleanup stops
        # completing at all.
        Index("ix_pp_outbound_delivery_reset_token", "reset_token_id"),
        Index("ix_pp_outbound_delivery_account", "account_id"),
        # Same reason as the reset-token index: cleanup deletes expired prompts, and their notices
        # go with them through ON DELETE CASCADE.
        Index("ix_pp_outbound_delivery_booking_prompt", "booking_prompt_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=True,
    )
    reset_token_id: Mapped[int | None] = mapped_column(
        ForeignKey("patient_portal_password_reset_tokens.id", ondelete="CASCADE"),
        nullable=True,
    )
    booking_prompt_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "patient_portal_booking_prompts.id",
            ondelete="CASCADE",
            # Named as migration 0014 creates it, so its downgrade can drop it by name.
            name="fk_pp_outbound_delivery_booking_prompt",
        ),
        nullable=True,
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    encrypted_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    encryption_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    encryption_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    message_id: Mapped[str] = mapped_column(String(255), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PatientPortalInvite(Base):
    """Staff-created invite for a patient portal account."""

    __tablename__ = "patient_portal_invites"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_patient_portal_invites_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_patient_portal_invites_demographic_no_positive",
        ),
        CheckConstraint(
            "sent_count >= 0",
            name="ck_patient_portal_invites_sent_count_non_negative",
        ),
        CheckConstraint(
            f"length(token_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_invites_token_hash_length",
        ),
        CheckConstraint(
            f"proof_email_hash is null or length(proof_email_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_invites_proof_email_hash_length",
        ),
        CheckConstraint(
            f"proof_date_of_birth_hash is null or length(proof_date_of_birth_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_invites_proof_date_of_birth_hash_length",
        ),
        CheckConstraint(
            f"proof_health_card_hash is null or length(proof_health_card_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_invites_proof_health_card_hash_length",
        ),
        CheckConstraint(
            (f"proof_salt is null or length(proof_salt) between 1 and {MAX_PROOF_SALT_LENGTH}"),
            name="ck_patient_portal_invites_proof_salt_length",
        ),
        CheckConstraint(
            (
                "(proof_email_hash is null and proof_date_of_birth_hash is null and "
                "proof_health_card_hash is null and proof_salt is null and "
                "proof_hash_version is null) or "
                "(proof_email_hash is not null and proof_date_of_birth_hash is not null and "
                "proof_health_card_hash is not null and proof_salt is not null and "
                "proof_hash_version is not null)"
            ),
            name="ck_patient_portal_invites_proof_fields_complete",
        ),
        CheckConstraint(
            "proof_hash_version is null or proof_hash_version in ('v1')",
            name="ck_patient_portal_invites_proof_hash_version",
        ),
        CheckConstraint(
            # A revoked or superseded invite is never checked against its proof again, so the
            # transition must wipe it (with the check above, all five proof columns go together).
            # An accepted one may keep it briefly for a sign-up result; cleanup wipes it after.
            INVITE_PROOF_WIPED_WHEN_RETIRED_SQL,
            name="ck_pp_invites_proof_wiped_when_retired",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_patient_portal_invites_expires_after_created",
        ),
        CheckConstraint(
            "status in ('prepared', 'pending', 'revoked', 'accepted', 'superseded')",
            name="ck_patient_portal_invites_status",
        ),
        CheckConstraint(
            "(encrypted_invite_token is null and invite_token_nonce is null and "
            "invite_token_key_id is null) or "
            "(encrypted_invite_token is not null and invite_token_nonce is not null and "
            "invite_token_key_id is not null)",
            name="ck_pp_invites_prepared_token_fields_complete",
        ),
        CheckConstraint(
            "status != 'prepared' or (delivery_operation_id is not null and "
            "encrypted_invite_token is not null and delivery_reference is null)",
            name="ck_pp_invites_prepared_fields_present",
        ),
        CheckConstraint(
            "status = 'prepared' or encrypted_invite_token is null",
            name="ck_pp_invites_token_only_while_prepared",
        ),
        CheckConstraint(
            "delivery_reference is null or delivery_operation_id is not null",
            name="ck_pp_invites_delivery_reference_has_operation",
        ),
        CheckConstraint(
            "delivery_operation_id is null or length(delivery_operation_id) between 1 and 64",
            name="ck_pp_invites_delivery_operation_length",
        ),
        CheckConstraint(
            "delivery_reference is null or length(delivery_reference) between 1 and 128",
            name="ck_pp_invites_delivery_reference_length",
        ),
        CheckConstraint(
            f"invite_token_nonce is null or length(invite_token_nonce) = {OUTBOX_NONCE_LENGTH}",
            name="ck_pp_invites_token_nonce_length",
        ),
        CheckConstraint(
            "invite_token_key_id is null or length(invite_token_key_id) between 1 and 64",
            name="ck_pp_invites_token_key_id_length",
        ),
        CheckConstraint(
            ("status = 'accepted' or (accepted_at is null and accepted_account_id is null)"),
            name="ck_patient_portal_invites_nonaccepted_fields_null",
        ),
        CheckConstraint(
            (
                "status != 'accepted' or "
                "(accepted_at is not null and accepted_account_id is not null)"
            ),
            name="ck_patient_portal_invites_accepted_fields_present",
        ),
        CheckConstraint(
            "status = 'revoked' or (revoked_at is null and revoked_by is null)",
            name="ck_patient_portal_invites_nonrevoked_fields_null",
        ),
        CheckConstraint(
            "status != 'revoked' or (revoked_at is not null and revoked_by is not null)",
            name="ck_patient_portal_invites_revoked_fields_present",
        ),
        Index(
            "ix_patient_portal_invites_clinic_demographic",
            "clinic_id",
            "demographic_no",
        ),
        Index("ix_patient_portal_invites_clinic_expires_at", "clinic_id", "expires_at"),
        Index("ix_patient_portal_invites_clinic_status", "clinic_id", "status"),
        Index("ix_pp_invites_expires_status", "expires_at", "status", "id"),
        Index(
            "ix_patient_portal_invites_supersedes_invite_id",
            "supersedes_invite_id",
        ),
        Index("ux_patient_portal_invites_token_hash", "token_hash", unique=True),
        Index(
            "ux_pp_invites_clinic_delivery_operation",
            "clinic_id",
            "delivery_operation_id",
            unique=True,
        ),
        Index(
            "ux_pp_invites_clinic_delivery_reference",
            "clinic_id",
            "delivery_reference",
            unique=True,
        ),
        Index(
            "ux_pp_invites_one_prepared_per_patient",
            "clinic_id",
            "demographic_no",
            unique=True,
            sqlite_where=text("status = 'prepared'"),
            postgresql_where=text("status = 'prepared'"),
        ),
        Index(
            # A staged resend may coexist with the pending invite it replaces. A first
            # preparation must instead reserve the pending slot, including against writers
            # using the legacy immediate-create endpoint. It also allows only one pending
            # invite per patient, which a separate index enforced until migration 0013.
            "ux_pp_invites_first_delivery_per_patient",
            "clinic_id",
            "demographic_no",
            unique=True,
            sqlite_where=text(
                "status = 'pending' or (status = 'prepared' and supersedes_invite_id is null)"
            ),
            postgresql_where=text(
                "status = 'pending' or (status = 'prepared' and supersedes_invite_id is null)"
            ),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
    sent_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_sent_by: Mapped[str] = mapped_column(String(128), nullable=False)
    last_sent_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revoked_by_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    proof_email_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)
    proof_date_of_birth_hash: Mapped[str | None] = mapped_column(
        String(HASH_LENGTH),
        nullable=True,
    )
    proof_health_card_hash: Mapped[str | None] = mapped_column(
        String(HASH_LENGTH),
        nullable=True,
    )
    proof_salt: Mapped[str | None] = mapped_column(String(MAX_PROOF_SALT_LENGTH), nullable=True)
    proof_hash_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    accepted_account_id: Mapped[int | None] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=True,
    )
    supersedes_invite_id: Mapped[int | None] = mapped_column(
        ForeignKey("patient_portal_invites.id", ondelete="SET NULL"),
        nullable=True,
    )
    delivery_operation_id: Mapped[str | None] = mapped_column(
        String(MAX_INVITE_DELIVERY_OPERATION_ID_LENGTH), nullable=True
    )
    delivery_reference: Mapped[str | None] = mapped_column(
        String(MAX_INVITE_DELIVERY_REFERENCE_LENGTH), nullable=True
    )
    encrypted_invite_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    invite_token_nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    invite_token_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class PatientPortalUnlockSecret(Base):
    """Encrypted generated password for a patient email or PDF."""

    __tablename__ = "patient_portal_unlock_secrets"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_patient_portal_unlock_secrets_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_patient_portal_unlock_secrets_demographic_no_positive",
        ),
        CheckConstraint(
            "account_id is null or account_id > 0",
            name="ck_patient_portal_unlock_secrets_account_id_positive",
        ),
        CheckConstraint(
            "secret_type in ('email', 'pdf')",
            name="ck_patient_portal_unlock_secrets_secret_type",
        ),
        CheckConstraint(
            "status in ('pending', 'available', 'revoked')",
            name="ck_patient_portal_unlock_secrets_status",
        ),
        CheckConstraint(
            "label is null or length(label) between 1 and 128",
            name="ck_patient_portal_unlock_secrets_label_length",
        ),
        CheckConstraint(
            "source_reference is null or length(source_reference) between 1 and 128",
            name="ck_patient_portal_unlock_secrets_source_reference_length",
        ),
        CheckConstraint(
            "length(created_by) between 1 and 128",
            name="ck_patient_portal_unlock_secrets_created_by_length",
        ),
        CheckConstraint(
            "length(encryption_algorithm) between 1 and 32",
            name="ck_patient_portal_unlock_secrets_algorithm_length",
        ),
        CheckConstraint(
            "length(encryption_key_id) between 1 and 64",
            name="ck_patient_portal_unlock_secrets_key_id_length",
        ),
        CheckConstraint(
            "encryption_context is null or length(encryption_context) = 36",
            name="ck_patient_portal_unlock_secrets_context_length",
        ),
        CheckConstraint(
            f"length(encryption_nonce) = {UNLOCK_SECRET_NONCE_LENGTH}",
            name="ck_patient_portal_unlock_secrets_nonce_length",
        ),
        CheckConstraint(
            "length(encrypted_secret) > 0",
            name="ck_patient_portal_unlock_secrets_ciphertext_present",
        ),
        CheckConstraint(
            "revoked_by is null or length(revoked_by) between 1 and 128",
            name="ck_patient_portal_unlock_secrets_revoked_by_length",
        ),
        CheckConstraint(
            "revoke_reason is null or length(revoke_reason) between 1 and 64",
            name="ck_patient_portal_unlock_secrets_revoke_reason_length",
        ),
        CheckConstraint(
            "status = 'revoked' or "
            "(revoked_at is null and revoked_by is null and revoke_reason is null)",
            name="ck_patient_portal_unlock_secrets_nonrevoked_fields_null",
        ),
        CheckConstraint(
            "status != 'revoked' or (revoked_at is not null and revoked_by is not null)",
            name="ck_patient_portal_unlock_secrets_revoked_fields_present",
        ),
        Index(
            "ix_patient_portal_unlock_secrets_clinic_patient_status_created",
            "clinic_id",
            "demographic_no",
            "status",
            "created_at",
        ),
        Index(
            "ix_patient_portal_unlock_secrets_account_created",
            "account_id",
            "created_at",
        ),
        Index(
            "ix_patient_portal_unlock_secrets_key_id",
            "encryption_key_id",
        ),
        Index(
            "ux_pp_unlock_secrets_source_reference",
            "clinic_id",
            "secret_type",
            "source_reference",
            unique=True,
            sqlite_where=text("source_reference is not null"),
            postgresql_where=text("source_reference is not null"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET),
        nullable=True,
    )
    secret_type: Mapped[str] = mapped_column(String(MAX_UNLOCK_SECRET_TYPE_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(MAX_UNLOCK_SECRET_STATUS_LENGTH), nullable=False)
    label: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_LABEL_LENGTH),
        nullable=True,
    )
    source_reference: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_SOURCE_REFERENCE_LENGTH),
        nullable=True,
    )
    encrypted_secret: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    encryption_nonce: Mapped[bytes] = mapped_column(
        LargeBinary(UNLOCK_SECRET_NONCE_LENGTH),
        nullable=False,
    )
    encryption_algorithm: Mapped[str] = mapped_column(
        String(MAX_UNLOCK_SECRET_ALGORITHM_LENGTH),
        nullable=False,
    )
    encryption_key_id: Mapped[str] = mapped_column(
        String(MAX_UNLOCK_SECRET_KEY_ID_LENGTH),
        nullable=False,
    )
    encryption_context: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by: Mapped[str] = mapped_column(String(MAX_UNLOCK_SECRET_ACTOR_LENGTH), nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_ACTOR_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
    last_viewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_ACTOR_LENGTH),
        nullable=True,
    )
    revoked_by_id: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_ACTOR_LENGTH),
        nullable=True,
    )
    revoke_reason: Mapped[str | None] = mapped_column(
        String(MAX_UNLOCK_SECRET_REVOKE_REASON_LENGTH),
        nullable=True,
    )


class PatientPortalBookingPrompt(Base):
    """A clinic's request that a patient book an appointment, shown to them after sign-in.

    Built from fixed vocabularies rather than staff text, so it holds no clinical detail. The
    portal books nothing itself: the patient is told how to contact the clinic, or picks one of the
    times CARLOS offered with the prompt and CARLOS books it (carlos-portal#11).
    """

    __tablename__ = "patient_portal_booking_prompts"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_booking_prompts_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_pp_booking_prompts_demographic_no_positive",
        ),
        CheckConstraint(
            f"length(operation_id) between 1 and {MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH}",
            name="ck_pp_booking_prompts_operation_id_length",
        ),
        CheckConstraint(
            "urgency in ('routine', 'soon', 'as_soon_as_possible')",
            name="ck_pp_booking_prompts_urgency",
        ),
        CheckConstraint(
            "appointment_type in ('follow_up', 'annual_exam', 'lab_review')",
            name="ck_pp_booking_prompts_appointment_type",
        ),
        CheckConstraint(
            "status in ('sent', 'read', 'withdrawn', 'choice_pending', 'booked', 'declined_all')",
            name="ck_pp_booking_prompts_status",
        ),
        CheckConstraint(
            f"suggested_by is null or "
            f"length(suggested_by) between 1 and {MAX_BOOKING_PROMPT_ACTOR_LENGTH}",
            name="ck_pp_booking_prompts_suggested_by_length",
        ),
        CheckConstraint(
            f"length(created_by) between 1 and {MAX_BOOKING_PROMPT_ACTOR_LENGTH}",
            name="ck_pp_booking_prompts_created_by_length",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_pp_booking_prompts_expiry_after_creation",
        ),
        # Read stays recorded after a withdrawal, so staff can still see the patient saw it. A
        # patient chooses or declines only from an opened prompt, so those states are read too.
        CheckConstraint(
            "status not in ('read', 'choice_pending', 'booked', 'declined_all') "
            "or read_at is not null",
            name="ck_pp_booking_prompts_read_at_present",
        ),
        CheckConstraint(
            "status != 'sent' or read_at is null",
            name="ck_pp_booking_prompts_sent_is_unread",
        ),
        CheckConstraint(
            "(status = 'withdrawn' and withdrawn_at is not null and withdrawn_by is not null) or "
            "(status != 'withdrawn' and withdrawn_at is null and withdrawn_by is null and "
            "withdrawn_by_id is null)",
            name="ck_pp_booking_prompts_withdrawn_fields",
        ),
        CheckConstraint(
            f"offer_digest is null or length(offer_digest) = {HASH_LENGTH}",
            name="ck_pp_booking_prompts_offer_digest_length",
        ),
        Index(
            "ux_pp_booking_prompts_clinic_operation",
            "clinic_id",
            "operation_id",
            unique=True,
        ),
        Index(
            "ix_pp_booking_prompts_clinic_patient_created",
            "clinic_id",
            "demographic_no",
            "created_at",
        ),
        Index(
            "ix_pp_booking_prompts_account_status_expires",
            "account_id",
            "status",
            "expires_at",
        ),
        Index("ix_pp_booking_prompts_expires", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        nullable=False,
    )
    operation_id: Mapped[str] = mapped_column(
        String(MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH),
        nullable=False,
    )
    urgency: Mapped[str] = mapped_column(String(32), nullable=False)
    appointment_type: Mapped[str] = mapped_column(String(32), nullable=False)
    suggested_by: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by: Mapped[str] = mapped_column(String(MAX_BOOKING_PROMPT_ACTOR_LENGTH), nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    withdrawn_by: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    withdrawn_by_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    # A keyed hash of the times offered at creation, so a CARLOS retry of the same operation can be
    # recognised after the offered rows have changed or been deleted. Null for a prompt created
    # without times.
    offer_digest: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)


class PatientPortalPaymentRequest(Base):
    """A clinic's request that a patient pay an amount, shown to them after sign-in (Phase 0).

    Built from a closed vocabulary and integers only: an opaque invoice reference CARLOS maps to
    its own invoice, the amount due now in cents with its tax portion, a category, a due date and
    a status. No description, no patient name, no free text, because what a payment was for would
    tell a reader about the care. The portal takes no payment and holds no card data: the patient
    is shown how the clinic wants to be paid, staff record the payment in CARLOS, and CARLOS tells
    the portal when the request is paid.
    """

    __tablename__ = "patient_portal_payment_requests"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_payment_requests_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_pp_payment_requests_demographic_no_positive",
        ),
        CheckConstraint(
            f"length(operation_id) between 1 and {MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH}",
            name="ck_pp_payment_requests_operation_id_length",
        ),
        CheckConstraint(
            f"length(invoice_ref) between 1 and {MAX_PAYMENT_INVOICE_REF_LENGTH}",
            name="ck_pp_payment_requests_invoice_ref_length",
        ),
        CheckConstraint(
            "category in ('uninsured_service', 'form_or_note', 'missed_appointment', 'other')",
            name="ck_pp_payment_requests_category",
        ),
        CheckConstraint(
            "payment_method in ('clinic_instructions')",
            name="ck_pp_payment_requests_payment_method",
        ),
        CheckConstraint(
            f"currency = '{PAYMENT_REQUEST_CURRENCY}'",
            name="ck_pp_payment_requests_currency",
        ),
        CheckConstraint(
            f"amount_cents between {MIN_PAYMENT_AMOUNT_CENTS} and {MAX_PAYMENT_AMOUNT_CENTS}",
            name="ck_pp_payment_requests_amount",
        ),
        CheckConstraint(
            "tax_cents >= 0 and tax_cents <= amount_cents",
            name="ck_pp_payment_requests_tax",
        ),
        CheckConstraint(
            "status in ('sent', 'read', 'paid', 'withdrawn')",
            name="ck_pp_payment_requests_status",
        ),
        CheckConstraint(
            f"length(created_by) between 1 and {MAX_BOOKING_PROMPT_ACTOR_LENGTH}",
            name="ck_pp_payment_requests_created_by_length",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_pp_payment_requests_expiry_after_creation",
        ),
        # Read stays recorded after a withdrawal or payment, so staff can still see the patient saw
        # it; a paid request was necessarily opened or at least recorded by CARLOS as paid.
        CheckConstraint(
            "status != 'read' or read_at is not null",
            name="ck_pp_payment_requests_read_at_present",
        ),
        CheckConstraint(
            "status != 'sent' or read_at is null",
            name="ck_pp_payment_requests_sent_is_unread",
        ),
        CheckConstraint(
            "(status = 'withdrawn' and withdrawn_at is not null and withdrawn_by is not null) or "
            "(status != 'withdrawn' and withdrawn_at is null and withdrawn_by is null and "
            "withdrawn_by_id is null)",
            name="ck_pp_payment_requests_withdrawn_fields",
        ),
        CheckConstraint(
            "(status = 'paid' and paid_at is not null) or (status != 'paid' and paid_at is null)",
            name="ck_pp_payment_requests_paid_fields",
        ),
        # The patient never sees an unconfirmed request, so one cannot have been read.
        CheckConstraint(
            "status != 'read' or confirmed_at is not null",
            name="ck_pp_payment_requests_read_was_confirmed",
        ),
        Index(
            "ux_pp_payment_requests_clinic_operation",
            "clinic_id",
            "operation_id",
            unique=True,
        ),
        # One shown request per invoice. An unconfirmed request is outside the index, so one that
        # expired unseen (CARLOS never confirmed it) does not block the invoice's next request;
        # create_payment_request refuses a second request while any other one still stands.
        Index(
            "ux_pp_payment_requests_clinic_invoice_ref",
            "clinic_id",
            "invoice_ref",
            unique=True,
            postgresql_where=text("confirmed_at is not null"),
            sqlite_where=text("confirmed_at is not null"),
        ),
        # The settlement job's replacement names the request it withdrew; each has one replacement.
        Index(
            "ux_pp_payment_requests_replaces",
            "replaces_request_id",
            unique=True,
            postgresql_where=text("replaces_request_id is not null"),
            sqlite_where=text("replaces_request_id is not null"),
        ),
        Index(
            "ix_pp_payment_requests_clinic_patient_created",
            "clinic_id",
            "demographic_no",
            "created_at",
        ),
        Index(
            "ix_pp_payment_requests_account_status_expires",
            "account_id",
            "status",
            "expires_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        nullable=False,
    )
    operation_id: Mapped[str] = mapped_column(
        String(MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH),
        nullable=False,
    )
    invoice_ref: Mapped[str] = mapped_column(String(MAX_PAYMENT_INVOICE_REF_LENGTH), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    payment_method: Mapped[str] = mapped_column(String(32), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    # The amount due NOW, in cents, and the tax portion of it (a separate integer so a receipt can
    # show the split); never the invoice total.
    amount_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    tax_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by: Mapped[str] = mapped_column(String(MAX_BOOKING_PROMPT_ACTOR_LENGTH), nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    due_on: Mapped[date] = mapped_column(Date, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When CARLOS confirmed it saved the request; until then the patient does not see it (Ben,
    # 4 Dec 2026: "the portal waits to notify"). Set at creation for a CARLOS that does not ask to
    # confirm, so older clients keep today's behaviour.
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    withdrawn_by: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    withdrawn_by_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH),
        nullable=True,
    )
    # Set only on a request CARLOS's settlement job created: the request it withdrew because a
    # payment changed the invoice's balance (Ben, 15 Dec 2026: the job's key may create nothing
    # else). A staff request leaves it empty.
    replaces_request_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "patient_portal_payment_requests.id",
            name="fk_pp_payment_requests_replaces",
            ondelete="SET NULL",
        ),
        nullable=True,
    )


BOOKING_PROMPT_FOREIGN_KEY_TARGET = "patient_portal_booking_prompts.id"
BOOKING_SLOT_COPY_ABSENT_SQL = (
    "slot_id is null and starts_at is null and duration_minutes is null and "
    "visit_mode is null and location_code is null"
)
# A booked pick keeps its time for the patient but not CARLOS's slot id, which nothing needs after
# booking.
BOOKING_SLOT_COPY_PRESENT_SQL = (
    "(slot_id is not null or state = 'booked') and starts_at is not null and "
    "duration_minutes is not null and visit_mode is not null"
)


class PatientPortalBookingOfferedSlot(Base):
    """One time CARLOS offered with a booking prompt, for the patient to pick.

    The first appointment data the portal stores, so only what the patient must see: when, how
    long, how (in person, phone, video), and where as a configured location code. No provider, no
    reason for the visit, no free text. `slot_id` is issued by CARLOS and never interpreted here.
    Rows are deleted once the prompt is booked, withdrawn, declined, or expired.
    """

    __tablename__ = "patient_portal_booking_offered_slots"
    __table_args__ = (
        CheckConstraint("position >= 0", name="ck_pp_booking_offered_slots_position"),
        CheckConstraint(
            f"length(slot_id) between 1 and {MAX_BOOKING_SLOT_ID_LENGTH}",
            name="ck_pp_booking_offered_slots_slot_id_length",
        ),
        CheckConstraint(
            f"duration_minutes between {MIN_BOOKING_SLOT_DURATION_MINUTES} "
            f"and {MAX_BOOKING_SLOT_DURATION_MINUTES}",
            name="ck_pp_booking_offered_slots_duration",
        ),
        CheckConstraint(
            "visit_mode in ('in_person', 'phone', 'video')",
            name="ck_pp_booking_offered_slots_visit_mode",
        ),
        CheckConstraint(
            f"location_code is null or "
            f"length(location_code) between 1 and {MAX_BOOKING_LOCATION_CODE_LENGTH}",
            name="ck_pp_booking_offered_slots_location_code_length",
        ),
        Index(
            "ux_pp_booking_offered_slots_prompt_slot",
            "prompt_id",
            "slot_id",
            unique=True,
        ),
        Index(
            "ux_pp_booking_offered_slots_prompt_position",
            "prompt_id",
            "position",
            unique=True,
        ),
        Index("ix_pp_booking_offered_slots_starts", "starts_at"),
        # An old browser form must never select a replacement that reused a deleted row ID.
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    prompt_id: Mapped[int] = mapped_column(
        ForeignKey(
            BOOKING_PROMPT_FOREIGN_KEY_TARGET,
            ondelete="CASCADE",
            name="fk_pp_booking_offered_slots_prompt",
        ),
        nullable=False,
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    slot_id: Mapped[str] = mapped_column(String(MAX_BOOKING_SLOT_ID_LENGTH), nullable=False)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    duration_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    visit_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    location_code: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_LOCATION_CODE_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class PatientPortalBookingChoice(Base):
    """The patient's pick of one offered time, and what CARLOS answered.

    Holds a copy of the chosen time so the confirmation survives the offered rows being deleted.
    The copy is kept only while it is needed: it is cleared when CARLOS reports the time was taken,
    when the prompt is withdrawn or staff turn the account off, when the time starts unanswered
    (the pick lapses as `expired`), and one day after a booked appointment's start; CARLOS's
    `slot_id` is cleared as soon as the pick is booked.
    """

    __tablename__ = "patient_portal_booking_choices"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_booking_choices_clinic_id_length",
        ),
        CheckConstraint(
            "state in ('pending', 'booked', 'slot_unavailable', 'withdrawn', 'expired')",
            name="ck_pp_booking_choices_state",
        ),
        CheckConstraint(
            f"({BOOKING_SLOT_COPY_ABSENT_SQL}) or ({BOOKING_SLOT_COPY_PRESENT_SQL})",
            name="ck_pp_booking_choices_slot_copy_complete",
        ),
        # CARLOS polls a pending choice by its slot, and the patient is waiting on that time.
        CheckConstraint(
            "state != 'pending' or slot_id is not null",
            name="ck_pp_booking_choices_pending_has_slot",
        ),
        CheckConstraint(
            "(state = 'pending' and result_at is null) or "
            "(state != 'pending' and result_at is not null)",
            name="ck_pp_booking_choices_result_at_matches_state",
        ),
        CheckConstraint(
            f"slot_id is null or length(slot_id) between 1 and {MAX_BOOKING_SLOT_ID_LENGTH}",
            name="ck_pp_booking_choices_slot_id_length",
        ),
        CheckConstraint(
            f"duration_minutes is null or duration_minutes between "
            f"{MIN_BOOKING_SLOT_DURATION_MINUTES} and {MAX_BOOKING_SLOT_DURATION_MINUTES}",
            name="ck_pp_booking_choices_duration",
        ),
        CheckConstraint(
            "visit_mode is null or visit_mode in ('in_person', 'phone', 'video')",
            name="ck_pp_booking_choices_visit_mode",
        ),
        CheckConstraint(
            f"location_code is null or "
            f"length(location_code) between 1 and {MAX_BOOKING_LOCATION_CODE_LENGTH}",
            name="ck_pp_booking_choices_location_code_length",
        ),
        Index("ix_pp_booking_choices_prompt", "prompt_id", "id"),
        # One choice at a time: the row lock on the prompt serialises choosers, and this makes a
        # second pending choice impossible even for a writer that skipped the lock.
        Index(
            "ux_pp_booking_choices_pending_prompt",
            "prompt_id",
            unique=True,
            sqlite_where=text(BOOKING_CHOICE_PENDING_STATE_SQL),
            postgresql_where=text(BOOKING_CHOICE_PENDING_STATE_SQL),
        ),
        # CARLOS polls pending choices for its clinic, oldest first.
        Index("ix_pp_booking_choices_clinic_state_chosen", "clinic_id", "state", "chosen_at"),
        # Cleanup clears booked copies a day after the appointment.
        Index("ix_pp_booking_choices_state_starts", "state", "starts_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    prompt_id: Mapped[int] = mapped_column(
        ForeignKey(
            BOOKING_PROMPT_FOREIGN_KEY_TARGET,
            ondelete="CASCADE",
            name="fk_pp_booking_choices_prompt",
        ),
        nullable=False,
    )
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    slot_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_SLOT_ID_LENGTH),
        nullable=True,
    )
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    visit_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    location_code: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_LOCATION_CODE_LENGTH),
        nullable=True,
    )
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    chosen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    result_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PatientPortalSignupRequest(Base):
    """A patient's self sign-up request, waiting for CARLOS to collect it (carlos-portal#15).

    The portal never looks the details up or sends anything to them. CARLOS collects pending
    requests (carlos-portal#16), matches them against a chart, and invites the patient at the
    email address already on file. The health card number, date of birth and typed email exist
    only inside `encrypted_payload`, encrypted with the outbox keyring. `health_card_hash` is the
    keyed hash the per-card limit counts by (`PatientPortalSignupCardAttempt`); audit events name
    the request by its id and carry no card hash. A row, and so its `health_card_hash`, lives
    until `expires_at` passes, even after a result: until then a request id in the audit trail
    still joins to the card's hash here.

    CARLOS collects a request under a lease (carlos-portal#16): `lease_token_hash` is the SHA-256
    of the token only the claiming call was given, and `lease_expires_at` is when another claim may
    take the request. Reporting a result deletes the encrypted details (`encrypted_payload` and
    `encryption_nonce` become NULL, which a CHECK ties to `result`) and keeps what an identical
    repeat needs to be answered as a repeat: the lease, the result, and the invite id. The row is
    then deleted with the rest at `expires_at`.
    """

    __tablename__ = "patient_portal_signup_requests"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_signup_requests_clinic_id_length",
        ),
        CheckConstraint(
            f"length(health_card_hash) = {HASH_LENGTH}",
            name="ck_pp_signup_requests_health_card_hash_length",
        ),
        CheckConstraint(
            "length(encryption_key_id) between 1 and 64",
            name="ck_pp_signup_requests_key_id_length",
        ),
        CheckConstraint(
            f"length(encryption_nonce) = {SIGNUP_REQUEST_NONCE_LENGTH}",
            name="ck_pp_signup_requests_nonce_length",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_pp_signup_requests_expiry_after_creation",
        ),
        CheckConstraint(
            f"lease_token_hash is null or length(lease_token_hash) = {HASH_LENGTH}",
            name="ck_pp_signup_requests_lease_token_hash_length",
        ),
        CheckConstraint(
            "(lease_token_hash is null) = (lease_expires_at is null)",
            name="ck_pp_signup_requests_lease_complete",
        ),
        CheckConstraint(
            "result is null or result in ('matched', 'no_match', 'ineligible')",
            name="ck_pp_signup_requests_result_values",
        ),
        # A reported request holds a result, never its details; an open one holds its details.
        CheckConstraint(
            "(result is null and encrypted_payload is not null and encryption_nonce is not null "
            "and invite_id is null and resulted_at is null) or "
            "(result = 'matched' and encrypted_payload is null and encryption_nonce is null "
            "and invite_id is not null and invite_id > 0 and resulted_at is not null "
            "and lease_token_hash is not null) or "
            "(result in ('no_match', 'ineligible') and encrypted_payload is null "
            "and encryption_nonce is null and invite_id is null and resulted_at is not null "
            "and lease_token_hash is not null)",
            name="ck_pp_signup_requests_result_shape",
        ),
        CheckConstraint(
            "prepared_invite_id is null or prepared_invite_id > 0",
            name="ck_pp_signup_requests_prepared_invite_positive",
        ),
        # One invite belongs to one request: two requests can never share a prepared invite (the
        # NULLs of requests without one do not collide).
        Index("uq_pp_signup_requests_prepared_invite", "prepared_invite_id", unique=True),
        # The backlog count, the expiry purge, and the claim all filter on it.
        Index("ix_pp_signup_requests_expires", "expires_at"),
        # CARLOS reports a result by id. A reused id could delete a newer patient's request.
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    health_card_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    # NULL once CARLOS has reported a result: the details are deleted, the row is not.
    encrypted_payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    encryption_nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    encryption_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    lease_token_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # The one invite the sign-up job prepared for this request (carlos-portal#16's invite route).
    # A match can only be reported with this invite.
    prepared_invite_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # The invite CARLOS made for a match. Not a foreign key, as the audit trail's invite_id is not:
    # the portal checks the invite exists in this clinic when the result arrives.
    invite_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resulted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PatientPortalSignupCardAttempt(Base):
    """One stored sign-up request, as the per-card limit counts it: the card's keyed hash and when.

    The limit used to count `signup.request` audit events by the card hash in `resource_id`, which
    kept that hash for the whole audit retention. A row here lives at most the longest window the
    settings allow plus a margin (SIGNUP_CARD_PURGE_MARGIN), the age at which
    `cleanup-transient-auth` deletes it; each submission deletes rows older than its own per-card
    window plus the margin, so on a portal that takes sign-ups they go sooner. It holds nothing
    else, so the audit trail can say a request was stored without saying whose card it was.
    """

    __tablename__ = "patient_portal_signup_card_attempts"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_signup_card_attempts_clinic_id_length",
        ),
        CheckConstraint(
            f"length(health_card_hash) = {HASH_LENGTH}",
            name="ck_pp_signup_card_attempts_health_card_hash_length",
        ),
        # The per-card count.
        Index(
            "ix_pp_signup_card_attempts_card_created",
            "clinic_id",
            "health_card_hash",
            "created_at",
        ),
        # The purge of rows past the window.
        Index("ix_pp_signup_card_attempts_created", "created_at", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    health_card_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PatientPortalAuditEvent(Base):
    """Security-relevant event trail for portal-owned workflows."""

    __tablename__ = "patient_portal_audit_events"
    __table_args__ = (
        CheckConstraint(
            "clinic_id is null or length(clinic_id) between 1 and 64",
            name="ck_patient_portal_audit_events_clinic_id_length",
        ),
        CheckConstraint(
            "demographic_no is null or demographic_no > 0",
            name="ck_patient_portal_audit_events_demographic_no_positive",
        ),
        # Enumerated rather than free text, deliberately. It makes a typo'd event type impossible
        # to store, so a query filtering on a type can never silently miss rows -- which is the
        # whole value of an audit trail you reason about by event type. The cost is real and
        # accepted: adding a type needs an Alembic migration (and, per 0002, a preflight over
        # existing rows). A lookup table or a module constant plus a "constant is used" test were
        # both considered and rejected: each moves the guarantee from write time to review time.
        CheckConstraint(
            (
                "event_type in "
                "('activation', 'account.contact_update', 'account.disable', "
                "'account.email_change_confirm', 'account.email_change_request', "
                "'account.enable', 'account.lock', "
                "'account.mfa_update', 'account.password_change', 'account.unlock', "
                "'invite.create', 'invite.list', 'invite.resend', 'invite.revoke', "
                "'job.auth_refused', "
                "'mycarlos.clinic_keys_publish', 'mycarlos.device_list', "
                "'mycarlos.device_remove', 'mycarlos.link', 'mycarlos.link_code_create', "
                "'mycarlos.inbox_key_publish', 'mycarlos.upload_request_create', "
                "'mycarlos.upload_request_list', "
                "'mycarlos.send_complete', 'mycarlos.send_claim', 'mycarlos.send_result', "
                "'mycarlos.upload_request_withdraw', 'mycarlos.upload_request_decline', "
                "'mycarlos.upload_request_closed', "
                "'login','mfa.challenge', 'mfa.delivery', 'mfa.resend', 'mfa.verify', "
                "'password_reset.complete', 'password_reset.delivery', "
                "'password_reset.request', 'retention.policy_override', 'session.logout', "
                "'signup.request', 'signup.claim', 'signup.result', "
                "'staff.action', "
                "'fhir.read', 'fhir.search', "
                "'booking_prompt.create', 'booking_prompt.delivery', 'booking_prompt.list', "
                "'booking_prompt.read', 'booking_prompt.withdraw', "
                "'booking_prompt.offer', 'booking_prompt.choice', 'booking_prompt.result', "
                "'booking_prompt.decline', "
                "'payment_request.confirm', "
                "'payment_request.create', 'payment_request.list', 'payment_request.paid', "
                "'payment_request.purge', "
                "'payment_request.read', 'payment_request.withdraw', "
                "'unlock_secret.create', 'unlock_secret.list', 'unlock_secret.read', "
                "'unlock_secret.publish', 'unlock_secret.revoke')"
            ),
            name="ck_patient_portal_audit_events_event_type",
        ),
        CheckConstraint(
            "outcome in ('success', 'failure', 'throttled', 'resumed')",
            name="ck_patient_portal_audit_events_outcome",
        ),
        CheckConstraint(
            "actor_type in ('patient', 'staff', 'system')",
            name="ck_patient_portal_audit_events_actor_type",
        ),
        CheckConstraint(
            f"invite_token_hash is null or length(invite_token_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_audit_events_invite_token_hash_length",
        ),
        CheckConstraint(
            f"client_reference_hash is null or length(client_reference_hash) = {HASH_LENGTH}",
            name="ck_patient_portal_audit_events_client_reference_hash_length",
        ),
        CheckConstraint(
            "length(event_type) between 1 and 64",
            name="ck_patient_portal_audit_events_event_type_length",
        ),
        CheckConstraint(
            "length(outcome) between 1 and 16",
            name="ck_patient_portal_audit_events_outcome_length",
        ),
        CheckConstraint(
            "length(actor_type) between 1 and 16",
            name="ck_patient_portal_audit_events_actor_type_length",
        ),
        CheckConstraint(
            "reason is null or length(reason) between 1 and 64",
            name="ck_patient_portal_audit_events_reason_length",
        ),
        CheckConstraint(
            "actor_id is null or length(actor_id) between 1 and 128",
            name="ck_patient_portal_audit_events_actor_id_length",
        ),
        CheckConstraint(
            "resource_type is null or length(resource_type) between 1 and 64",
            name="ck_patient_portal_audit_events_resource_type_length",
        ),
        CheckConstraint(
            "resource_id is null or length(resource_id) between 1 and 128",
            name="ck_patient_portal_audit_events_resource_id_length",
        ),
        CheckConstraint(
            "assertion_key_id is null or length(assertion_key_id) between 1 and 64",
            name="ck_patient_portal_audit_events_assertion_key_id_length",
        ),
        CheckConstraint(
            f"assertion_id is null or length(assertion_id) = {STAFF_ASSERTION_ID_LENGTH}",
            name="ck_patient_portal_audit_events_assertion_id_length",
        ),
        Index(
            "ix_patient_portal_audit_events_activation_invite",
            "event_type",
            "invite_token_hash",
            "created_at",
        ),
        Index(
            "ix_patient_portal_audit_events_activation_client",
            "event_type",
            "client_reference_hash",
            "created_at",
        ),
        Index("ix_patient_portal_audit_events_clinic_created", "clinic_id", "created_at"),
        Index("ix_pp_audit_created", "created_at", "id"),
        Index("ix_patient_portal_audit_events_actor_id_created", "actor_id", "created_at"),
        Index(
            "ix_patient_portal_audit_events_resource_created",
            "resource_type",
            "resource_id",
            "created_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str | None] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=True)
    event_type: Mapped[str] = mapped_column(String(MAX_AUDIT_EVENT_TYPE_LENGTH), nullable=False)
    outcome: Mapped[str] = mapped_column(String(MAX_AUDIT_OUTCOME_LENGTH), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(MAX_AUDIT_ACTOR_TYPE_LENGTH), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_id: Mapped[str | None] = mapped_column(
        String(MAX_AUDIT_ACTOR_ID_LENGTH),
        nullable=True,
    )
    demographic_no: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Deliberately a plain Integer, not a ForeignKey. Audit rows have to outlive the rows they
    # describe: a cascading FK would delete history along with a pruned invite, and a restricting
    # one would block the retention cleanup that pruning exists for. So a reference here can dangle
    # once an expired invite is cleaned up, and that is the accepted trade — the event itself
    # carries the actor, outcome, reason, and hashed token needed to investigate without it.
    invite_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    account_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    invite_token_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)
    client_reference_hash: Mapped[str | None] = mapped_column(String(HASH_LENGTH), nullable=True)
    resource_type: Mapped[str | None] = mapped_column(
        String(MAX_AUDIT_RESOURCE_TYPE_LENGTH),
        nullable=True,
    )
    resource_id: Mapped[str | None] = mapped_column(
        String(MAX_AUDIT_RESOURCE_ID_LENGTH),
        nullable=True,
    )
    reason: Mapped[str | None] = mapped_column(String(MAX_AUDIT_REASON_LENGTH), nullable=True)
    # The signing key id and the one-time assertion id of a CARLOS job's call, so a job's rows can
    # be tied to the key that signed them and to one exact request.
    assertion_key_id: Mapped[str | None] = mapped_column(
        String(MAX_AUDIT_ASSERTION_KEY_ID_LENGTH),
        nullable=True,
    )
    assertion_id: Mapped[str | None] = mapped_column(
        String(STAFF_ASSERTION_ID_LENGTH),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


MYCARLOS_DEVICE_FOREIGN_KEY_TARGET = "patient_portal_mycarlos_devices.id"


class PatientPortalMyCarlosRecipient(Base):
    """The opaque recipient ID of one patient account, for Send to myCarlos.

    Shared by all of that patient's linked devices; CARLOS seals every copy for this ID. It is
    128 random bits as b64url, made on first use and never derived from the health card number,
    so the portal's mailbox and CARLOS's sends can't be joined to a person by the ID alone.
    """

    __tablename__ = "patient_portal_mycarlos_recipients"
    __table_args__ = (
        CheckConstraint(
            f"length(recipient_id) between 1 and {MAX_MYCARLOS_RECIPIENT_ID_LENGTH}",
            name="ck_pp_mycarlos_recipients_recipient_id_length",
        ),
        Index("ux_pp_mycarlos_recipients_recipient_id", "recipient_id", unique=True),
    )

    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_recipients_account"),
        primary_key=True,
        autoincrement=False,
    )
    recipient_id: Mapped[str] = mapped_column(
        String(MAX_MYCARLOS_RECIPIENT_ID_LENGTH),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class PatientPortalMyCarlosDevice(Base):
    """One linked myCarlos device: really one link, since myCarlos makes fresh keys per link.

    `device_key_id` is computed from the two public keys and is unique across every account, so
    one key pair can only ever be linked once. A removed device never comes back: linking again
    brings new keys and a new row. CARLOS still decides whether to send to a linked device.
    """

    __tablename__ = "patient_portal_mycarlos_devices"
    __table_args__ = (
        CheckConstraint(
            f"length(device_key_id) = {MYCARLOS_DEVICE_KEY_ID_LENGTH}",
            name="ck_pp_mycarlos_devices_device_key_id_length",
        ),
        CheckConstraint(
            f"length(x25519_public_key) = {MYCARLOS_PUBLIC_KEY_LENGTH}",
            name="ck_pp_mycarlos_devices_x25519_length",
        ),
        CheckConstraint(
            f"length(ed25519_public_key) = {MYCARLOS_PUBLIC_KEY_LENGTH}",
            name="ck_pp_mycarlos_devices_ed25519_length",
        ),
        CheckConstraint(
            f"length(device_name) between 1 and {MAX_MYCARLOS_DEVICE_NAME_LENGTH}",
            name="ck_pp_mycarlos_devices_device_name_length",
        ),
        CheckConstraint(
            "status in ('active', 'removed')",
            name="ck_pp_mycarlos_devices_status",
        ),
        CheckConstraint(
            "removed_by is null or removed_by in ('patient', 'staff')",
            name="ck_pp_mycarlos_devices_removed_by",
        ),
        # Who removed a device and when are recorded together, and only on a removed device.
        CheckConstraint(
            "(status = 'active' and removed_at is null and removed_by is null) or "
            "(status = 'removed' and removed_at is not null and removed_by is not null)",
            name="ck_pp_mycarlos_devices_removal_complete",
        ),
        CheckConstraint(
            "vault_head_link is null or "
            f"length(vault_head_link) = {MYCARLOS_VAULT_HEAD_LINK_LENGTH}",
            name="ck_pp_mycarlos_devices_vault_head_link_length",
        ),
        CheckConstraint(
            "(vault_head_link is null) = (vault_head_link_at is null)",
            name="ck_pp_mycarlos_devices_vault_head_link_at",
        ),
        Index("ux_pp_mycarlos_devices_device_key_id", "device_key_id", unique=True),
        Index("ix_pp_mycarlos_devices_account_status", "account_id", "status"),
        # A browser's Remove button names a row ID; a deleted ID must never point at a new device.
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_devices_account"),
        nullable=False,
    )
    device_key_id: Mapped[str] = mapped_column(
        String(MYCARLOS_DEVICE_KEY_ID_LENGTH),
        nullable=False,
    )
    x25519_public_key: Mapped[bytes] = mapped_column(
        LargeBinary(MYCARLOS_PUBLIC_KEY_LENGTH),
        nullable=False,
    )
    ed25519_public_key: Mapped[bytes] = mapped_column(
        LargeBinary(MYCARLOS_PUBLIC_KEY_LENGTH),
        nullable=False,
    )
    device_name: Mapped[str] = mapped_column(
        String(MAX_MYCARLOS_DEVICE_NAME_LENGTH),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    removed_by: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # The device's latest anchor of its vault history head (decision L). Stored, never checked.
    vault_head_link: Mapped[str | None] = mapped_column(
        String(MYCARLOS_VAULT_HEAD_LINK_LENGTH),
        nullable=True,
    )
    vault_head_link_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class PatientPortalMyCarlosLinkCode(Base):
    """A pending "Link myCarlos" code, made by a signed-in patient for one session.

    `link_id` is public and names the link; the 10-character code is the secret and is stored only
    as a keyed hash. A link is over once it is used or replaced, and also, without a status change,
    once it expires, reaches 5 wrong codes, or its session ends. Deleting the session deletes its
    links; an unknown `link_id` gets the same answer as an ended one.
    """

    __tablename__ = "patient_portal_mycarlos_link_codes"
    __table_args__ = (
        CheckConstraint(
            f"length(link_id) = {MYCARLOS_LINK_ID_LENGTH}",
            name="ck_pp_mycarlos_link_codes_link_id_length",
        ),
        CheckConstraint(
            f"length(code_hash) = {HASH_LENGTH}",
            name="ck_pp_mycarlos_link_codes_code_hash_length",
        ),
        CheckConstraint(
            "status in ('pending', 'used', 'replaced')",
            name="ck_pp_mycarlos_link_codes_status",
        ),
        CheckConstraint(
            f"wrong_codes between 0 and {MYCARLOS_MAX_WRONG_CODES_PER_LINK}",
            name="ck_pp_mycarlos_link_codes_wrong_codes",
        ),
        CheckConstraint(
            EXPIRY_AFTER_CREATION_SQL,
            name="ck_pp_mycarlos_link_codes_expiry_after_creation",
        ),
        # A used link names the device it linked, and only a used link does.
        CheckConstraint(
            "(status = 'used' and device_id is not null and used_at is not null) or "
            "(status != 'used' and device_id is null and used_at is null)",
            name="ck_pp_mycarlos_link_codes_used_complete",
        ),
        # Unique over every row, not just pending ones, so a link_id always names one link.
        Index("ux_pp_mycarlos_link_codes_link_id", "link_id", unique=True),
        Index(
            "ix_pp_mycarlos_link_codes_account_status_created",
            "account_id",
            "status",
            "created_at",
        ),
        Index("ix_pp_mycarlos_link_codes_expires", "expires_at"),
        # Deleting a session cascades here; PostgreSQL does not index a foreign key by itself.
        Index("ix_pp_mycarlos_link_codes_session", "session_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_link_codes_account"),
        nullable=False,
    )
    session_id: Mapped[int] = mapped_column(
        ForeignKey(
            "patient_portal_sessions.id",
            ondelete="CASCADE",
            name="fk_pp_mycarlos_link_codes_session",
        ),
        nullable=False,
    )
    link_id: Mapped[str] = mapped_column(String(MYCARLOS_LINK_ID_LENGTH), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(HASH_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    wrong_codes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    device_id: Mapped[int | None] = mapped_column(
        ForeignKey(MYCARLOS_DEVICE_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_link_codes_device"),
        nullable=True,
    )


class PatientPortalMyCarlosLinkFailure(Base):
    """One wrong link code on a pending link, for the per-account limit.

    10 within 24 hours stop linking for that account until 24 hours after the last one. Kept apart
    from the link rows, which may be deleted sooner, so pruning a link never resets the count.
    """

    __tablename__ = "patient_portal_mycarlos_link_failures"
    __table_args__ = (
        CheckConstraint(
            f"length(link_id) = {MYCARLOS_LINK_ID_LENGTH}",
            name="ck_pp_mycarlos_link_failures_link_id_length",
        ),
        Index("ix_pp_mycarlos_link_failures_account_failed", "account_id", "failed_at"),
        Index("ix_pp_mycarlos_link_failures_failed", "failed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_link_failures_account"),
        nullable=False,
    )
    link_id: Mapped[str] = mapped_column(String(MYCARLOS_LINK_ID_LENGTH), nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PatientPortalClinicKey(Base):
    """A CARLOS clinic signing public key, as CARLOS published it to the portal.

    The portal hands this list to myCarlos when a device links, and never signs or verifies with
    it. `kid` is b64url(SHA-256(SubjectPublicKeyInfo DER)). A replacement key carries the old key's
    signature over it, stored opaque for myCarlos to check (mycarlos#55).
    """

    __tablename__ = "patient_portal_clinic_keys"
    __table_args__ = (
        CheckConstraint(
            f"length(kid) = {CLINIC_KEY_ID_LENGTH}",
            name="ck_pp_clinic_keys_kid_length",
        ),
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_clinic_keys_clinic_id_length",
        ),
        CheckConstraint(
            f"length(spki) between 1 and {MAX_CLINIC_KEY_SPKI_LENGTH}",
            name="ck_pp_clinic_keys_spki_length",
        ),
        CheckConstraint(
            "status in ('active', 'revoked')",
            name="ck_pp_clinic_keys_status",
        ),
        CheckConstraint(
            "(status = 'revoked') = (revoked_at is not null)",
            name="ck_pp_clinic_keys_revoked_at",
        ),
        CheckConstraint(
            f"replaces_kid is null or length(replaces_kid) = {CLINIC_KEY_ID_LENGTH}",
            name="ck_pp_clinic_keys_replaces_kid_length",
        ),
        CheckConstraint(
            "replacement_signature is null or length(replacement_signature) between 1 and "
            f"{MAX_CLINIC_KEY_REPLACEMENT_SIGNATURE_LENGTH}",
            name="ck_pp_clinic_keys_replacement_signature_length",
        ),
        CheckConstraint(
            "(replaces_kid is null) = (replacement_signature is null)",
            name="ck_pp_clinic_keys_replacement_complete",
        ),
        Index("ix_pp_clinic_keys_clinic_status", "clinic_id", "status"),
    )

    kid: Mapped[str] = mapped_column(String(CLINIC_KEY_ID_LENGTH), primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    spki: Mapped[bytes] = mapped_column(LargeBinary(MAX_CLINIC_KEY_SPKI_LENGTH), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaces_kid: Mapped[str | None] = mapped_column(
        String(CLINIC_KEY_ID_LENGTH),
        nullable=True,
    )
    replacement_signature: Mapped[bytes | None] = mapped_column(
        LargeBinary(MAX_CLINIC_KEY_REPLACEMENT_SIGNATURE_LENGTH),
        nullable=True,
    )


# Sending to the clinic (mycarlos-send/1, docs/architecture/mycarlos-send.md). Unused while
# PATIENT_PORTAL_MYCARLOS_SEND_ENABLED is off.
UPLOAD_REQUEST_REF_LENGTH = 22
UPLOAD_REQUEST_STATES = ("open", "reserved", "submitted", "withdrawn", "expired", "declined")
UPLOAD_REQUEST_STATE_OPEN = "open"
UPLOAD_REQUEST_STATE_RESERVED = "reserved"
UPLOAD_REQUEST_STATE_EXPIRED = "expired"
UPLOAD_REQUEST_STATE_SUBMITTED = "submitted"
UPLOAD_REQUEST_STATE_WITHDRAWN = "withdrawn"
UPLOAD_REQUEST_STATE_DECLINED = "declined"
UPLOAD_REQUEST_MAX_FILES = 10
# The phase 1 message limit (64 MiB): a request's `max_bytes` is at most the phase's message limit.
UPLOAD_REQUEST_MAX_BYTES = 64 * 1024 * 1024
UPLOAD_REQUEST_MAX_DAYS = 30
# A sealed copy: `enc` (32 bytes), then the compact signed request (its canonical payload at most
# 2 KiB, so under 2,900 ASCII bytes once encoded and signed) and the 16-byte tag.
UPLOAD_REQUEST_MIN_SEALED_LENGTH = 32 + 16 + 1
UPLOAD_REQUEST_MAX_SEALED_LENGTH = 4096
# The compact signed inbox key statement: a 2 KiB canonical payload, encoded, and its signature.
MAX_INBOX_KEY_STATEMENT_LENGTH = 4096


class PatientPortalMyCarlosUploadRequest(Base):
    """A clinic's request that a patient send something (an upload request window).

    The portal holds only the opaque fields: the 22-character random `request_ref` CARLOS made,
    the times, the limits and the state. The words (who asks, what is needed and why) are in the
    clinic-signed request, which reaches the portal only sealed to each device. `created_at` and
    `expires_at` are the signed request's own Unix seconds. `body_sha256` is the digest of the
    create call's values, so the same create again is told apart from a different one
    (`request_conflict`). A request is fixed once made: never extended (Q15).
    """

    __tablename__ = "patient_portal_mycarlos_upload_requests"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_upload_requests_clinic_id_length",
        ),
        CheckConstraint(
            DEMOGRAPHIC_NO_POSITIVE_SQL,
            name="ck_pp_upload_requests_demographic_no_positive",
        ),
        CheckConstraint(
            f"length(request_ref) = {UPLOAD_REQUEST_REF_LENGTH}",
            name="ck_pp_upload_requests_request_ref_length",
        ),
        CheckConstraint("length(body_sha256) = 64", name="ck_pp_upload_requests_body_sha256"),
        CheckConstraint(
            "state in ('open', 'reserved', 'submitted', 'withdrawn', 'expired', 'declined')",
            name="ck_pp_upload_requests_state",
        ),
        CheckConstraint(
            f"max_files between 1 and {UPLOAD_REQUEST_MAX_FILES}",
            name="ck_pp_upload_requests_max_files",
        ),
        CheckConstraint(
            f"max_bytes between 1 and {UPLOAD_REQUEST_MAX_BYTES}",
            name="ck_pp_upload_requests_max_bytes",
        ),
        CheckConstraint(
            "expires_at > created_at and "
            f"expires_at - created_at <= {UPLOAD_REQUEST_MAX_DAYS * 86400}",
            name="ck_pp_upload_requests_window",
        ),
        CheckConstraint(
            f"length(created_by) between 1 and {MAX_BOOKING_PROMPT_ACTOR_LENGTH}",
            name="ck_pp_upload_requests_created_by_length",
        ),
        Index(
            "ux_pp_upload_requests_clinic_request_ref",
            "clinic_id",
            "request_ref",
            unique=True,
        ),
        Index(
            "ix_pp_upload_requests_clinic_patient_stored",
            "clinic_id",
            "demographic_no",
            "stored_at",
        ),
        Index("ix_pp_upload_requests_account_state", "account_id", "state"),
        CheckConstraint(
            "closed_seq is null or (closed_seq >= 1 and state in ('declined', 'expired'))",
            name="ck_pp_upload_requests_closed_seq",
        ),
        # A reserved request always names the send holding it and when that send last stored a
        # part (slice 2b): without them no rule can tell the holder or the lapse.
        CheckConstraint(
            "state <> 'reserved' or (reserved_send_id is not null and reserved_at is not null)",
            name="ck_pp_upload_requests_reserved_send",
        ),
        Index(
            "ux_pp_upload_requests_clinic_closed_seq",
            "clinic_id",
            "closed_seq",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    demographic_no: Mapped[int] = mapped_column(Integer, nullable=False)
    account_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        nullable=False,
    )
    request_ref: Mapped[str] = mapped_column(String(UPLOAD_REQUEST_REF_LENGTH), nullable=False)
    body_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    max_files: Mapped[int] = mapped_column(Integer, nullable=False)
    max_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_by: Mapped[str] = mapped_column(String(MAX_BOOKING_PROMPT_ACTOR_LENGTH), nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(MAX_BOOKING_PROMPT_ACTOR_LENGTH), nullable=True
    )
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The send holding the window (slice 1c): set by the first accepted create and kept once the
    # request is submitted, so the same send completing again is told apart from another. No
    # foreign key: the send names its request, and the two would otherwise point at each other.
    reserved_send_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Unix seconds of the last part that send stored (or of its create): the reservation lapses
    # after RESERVATION_IDLE_SECONDS without one.
    reserved_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # The order CARLOS reads requests that closed without a send (declined or expired) in, from
    # POST /internal/carlos/mycarlos/upload-requests/closed (slice 2). Only that route numbers
    # them, one call at a time per clinic, so a number is never given while a lower one is still
    # uncommitted and a reader's `after` cursor never skips a request.
    closed_seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class PatientPortalMyCarlosUploadRequestCopy(Base):
    """One device's sealed copy of a clinic-signed upload request.

    CARLOS seals the same signed request once to each of the patient's accepted devices; the
    portal stores each copy as it came and hands it only to that device, which opens it, checks
    the clinic's signature and then shows it. The portal cannot open a copy.
    """

    __tablename__ = "patient_portal_mycarlos_upload_request_copies"
    __table_args__ = (
        CheckConstraint(
            "length(sealed) between "
            f"{UPLOAD_REQUEST_MIN_SEALED_LENGTH} and {UPLOAD_REQUEST_MAX_SEALED_LENGTH}",
            name="ck_pp_upload_request_copies_sealed_length",
        ),
        Index(
            "ux_pp_upload_request_copies_request_device",
            "request_id",
            "device_id",
            unique=True,
        ),
        Index("ix_pp_upload_request_copies_device_request", "device_id", "request_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("patient_portal_mycarlos_upload_requests.id", ondelete="CASCADE"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("patient_portal_mycarlos_devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    sealed: Mapped[bytes] = mapped_column(
        LargeBinary(UPLOAD_REQUEST_MAX_SEALED_LENGTH), nullable=False
    )


class PatientPortalMyCarlosInboxKeyStatement(Base):
    """The clinic's latest signed inbox key statement, relayed in the send capabilities.

    CARLOS's key-publish job stores it; the portal never signs it and cannot change it unseen,
    since myCarlos verifies it against the clinic keys its link pinned. `serial` and `not_after`
    are copied from the statement so a lower serial is refused and an expired one is not served.
    """

    __tablename__ = "patient_portal_mycarlos_inbox_key_statements"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_inbox_key_statements_clinic_id_length",
        ),
        CheckConstraint(
            f"length(statement) between 1 and {MAX_INBOX_KEY_STATEMENT_LENGTH}",
            name="ck_pp_inbox_key_statements_statement_length",
        ),
        CheckConstraint("serial >= 1", name="ck_pp_inbox_key_statements_serial"),
    )

    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), primary_key=True)
    statement: Mapped[str] = mapped_column(String(MAX_INBOX_KEY_STATEMENT_LENGTH), nullable=False)
    serial: Mapped[int] = mapped_column(BigInteger, nullable=False)
    not_after: Mapped[int] = mapped_column(BigInteger, nullable=False)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# A send's states as the portal keeps them (docs/architecture/mycarlos-send.md, "What each state
# means"): `queued` from create until complete, `received` once every part chains, then what
# the clinic's signed acknowledgement says. `cancelled` is final and its id a tombstone.
SEND_STATES = ("queued", "received", "collected", "filed", "refused", "expired", "cancelled")
SEND_STATE_QUEUED = "queued"
SEND_STATE_RECEIVED = "received"
SEND_STATE_COLLECTED = "collected"
SEND_STATE_FILED = "filed"
SEND_STATE_REFUSED = "refused"
SEND_STATE_CANCELLED = "cancelled"
# The send's own `expires_at` passed before `complete` (#282 review): its parts are gone and the
# request it held is open again.
SEND_STATE_EXPIRED = "expired"
SEND_OUTER_MAX_LENGTH = 16 * 1024
# The compact signed acknowledgement: a 4 KiB canonical payload, encoded, and an ES256 signature.
SEND_ACK_MAX_LENGTH = 6 * 1024
# A part's place: the envelope is attachment -1, chunk 0; attachments are 0 to 9, chunks 0 to 127.
SEND_ENVELOPE_PART = -1
SEND_PART_MAX_LENGTH = 4 * 1024 * 1024 + 16


class PatientPortalMyCarlosSend(Base):
    """One message a device is sending to the clinic (`mycarlos-send/1`), phase 1.

    The portal holds the outer record exactly as the device signed it (sizes, hashes and random
    ids, nothing personal) and the copied fields it acts on. Ids are scoped to the device: the
    same `message_id` from another device is another send. `request_id` is the upload request
    the send answers, or None for an any-time message. The lease is CARLOS's upload-sync claim:
    the token itself is returned once and only its SHA-256 is kept.
    """

    __tablename__ = "patient_portal_mycarlos_sends"
    __table_args__ = (
        CheckConstraint(
            f"length(clinic_id) between 1 and {MAX_CLINIC_ID_LENGTH}",
            name="ck_pp_mycarlos_sends_clinic_id_length",
        ),
        CheckConstraint("length(message_id) = 36", name="ck_pp_mycarlos_sends_message_id"),
        CheckConstraint(
            "state in ('queued', 'received', 'collected', 'filed', 'refused', 'expired', "
            "'cancelled')",
            name="ck_pp_mycarlos_sends_state",
        ),
        CheckConstraint(
            f"length(outer_record) between 1 and {SEND_OUTER_MAX_LENGTH}",
            name="ck_pp_mycarlos_sends_outer_length",
        ),
        CheckConstraint("length(chain_head) = 64", name="ck_pp_mycarlos_sends_chain_head"),
        CheckConstraint(
            "attachment_count between 0 and 10", name="ck_pp_mycarlos_sends_attachment_count"
        ),
        CheckConstraint(
            "(lease_token_sha256 is null) = (lease_expires_at is null)",
            name="ck_pp_mycarlos_sends_lease_pair",
        ),
        CheckConstraint(
            f"ack is null or length(ack) between 3 and {SEND_ACK_MAX_LENGTH}",
            name="ck_pp_mycarlos_sends_ack_length",
        ),
        CheckConstraint("sealed_bytes >= 1", name="ck_pp_mycarlos_sends_sealed_bytes"),
        Index("ux_pp_mycarlos_sends_device_message", "device_id", "message_id", unique=True),
        Index("ix_pp_mycarlos_sends_clinic_state_received", "clinic_id", "state", "received_at"),
        Index("ix_pp_mycarlos_sends_request", "request_id"),
        # The waiting quotas count a device's and an account's sends by state (slice 2b); the
        # cleanup finds sends whose time ran out.
        Index("ix_pp_mycarlos_sends_device_state", "device_id", "state"),
        Index("ix_pp_mycarlos_sends_account_state", "account_id", "state"),
        Index("ix_pp_mycarlos_sends_state_expires", "state", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    clinic_id: Mapped[str] = mapped_column(String(MAX_CLINIC_ID_LENGTH), nullable=False)
    account_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey(MYCARLOS_DEVICE_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        nullable=False,
    )
    message_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("patient_portal_mycarlos_upload_requests.id", ondelete="CASCADE"),
        nullable=True,
    )
    outer_record: Mapped[bytes] = mapped_column(LargeBinary(SEND_OUTER_MAX_LENGTH), nullable=False)
    chain_head: Mapped[str] = mapped_column(String(64), nullable=False)
    attachment_count: Mapped[int] = mapped_column(Integer, nullable=False)
    # The outer record's `total_size`: every sealed byte the send will hold, envelope included.
    # The waiting-bytes quotas sum it, so a send counts in full from its create.
    sealed_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    state_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    lease_token_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # The clinic's signed acknowledgement as CARLOS sent it (compact form), relayed byte for byte.
    ack: Mapped[str | None] = mapped_column(String(SEND_ACK_MAX_LENGTH), nullable=True)


class PatientPortalMyCarlosSendPart(Base):
    """One sealed part of a send: the envelope (attachment -1, chunk 0) or one chunk.

    Phase 1 keeps the sealed bytes in the database. The portal cannot open them; it keeps each
    part's SHA-256 to answer a retry and to recompute the chain at `complete`. Parts are deleted
    when the send is filed, refused, expired or cancelled.
    """

    __tablename__ = "patient_portal_mycarlos_send_parts"
    __table_args__ = (
        CheckConstraint(
            "attachment_index between -1 and 9", name="ck_pp_mycarlos_send_parts_attachment"
        ),
        CheckConstraint("chunk_index between 0 and 127", name="ck_pp_mycarlos_send_parts_chunk"),
        CheckConstraint("length(sha256) = 64", name="ck_pp_mycarlos_send_parts_sha256"),
        CheckConstraint(
            f"length(data) between 1 and {SEND_PART_MAX_LENGTH}",
            name="ck_pp_mycarlos_send_parts_data_length",
        ),
        Index(
            "ux_pp_mycarlos_send_parts_place",
            "send_id",
            "attachment_index",
            "chunk_index",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    send_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("patient_portal_mycarlos_sends.id", ondelete="CASCADE"),
        nullable=False,
    )
    attachment_index: Mapped[int] = mapped_column(Integer, nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    data: Mapped[bytes] = mapped_column(LargeBinary(SEND_PART_MAX_LENGTH), nullable=False)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PatientPortalMyCarlosSendRate(Base):
    """One device's use of one per-minute cap of the send device routes (slice 2b).

    `parts` counts envelope and chunk uploads, `calls` every other send device route. The window
    is the fixed UTC minute `minute` (unix seconds // 60); a new minute starts the count again.
    Updated only under the device's account row lock, which every device route takes first.
    """

    __tablename__ = "patient_portal_mycarlos_send_rates"
    __table_args__ = (
        CheckConstraint("bucket in ('parts', 'calls')", name="ck_pp_mycarlos_send_rates_bucket"),
        CheckConstraint("count >= 0", name="ck_pp_mycarlos_send_rates_count"),
    )

    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey(MYCARLOS_DEVICE_FOREIGN_KEY_TARGET, ondelete="CASCADE"),
        primary_key=True,
    )
    bucket: Mapped[str] = mapped_column(String(16), primary_key=True)
    minute: Mapped[int] = mapped_column(BigInteger, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False)


# myCarlos document-availability notifications (carlos-portal#78, myCarlos#192): the durable
# enrollment and the outbox the policy core in mycarlos_availability needs. Unused while
# PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED is off; nothing here sends anything.
MYCARLOS_AVAILABILITY_PLATFORMS = ("android_fcm", "ios_apns", "macos_apns", "windows_wns")
MYCARLOS_AVAILABILITY_REVOKED_BY = ("device", "provider", "staff", "device_removed")
MYCARLOS_AVAILABILITY_OUTBOX_STATUSES = ("pending", "leased", "done")
UUID_TEXT_LENGTH = 36
MAX_AVAILABILITY_DECISION_LENGTH = 96


def _sql_list(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


class PatientPortalMyCarlosAvailabilitySubscription(Base):
    """One enrolled destination for a linked device's "documents ready" signal.

    The owner is the account and the linked device. `destination_id` is the device's opaque
    handle for its push registration; the provider token itself is never stored here. The
    consent fields record what the device said at enrollment: remote consent version 1 and an
    operating-system permission observed then. A revoked row stays as a tombstone, so a revoked
    subscription or destination id never comes back. Nothing here names a patient or a document.
    """

    __tablename__ = "patient_portal_mycarlos_availability_subscriptions"
    __table_args__ = (
        CheckConstraint(
            f"platform in ({_sql_list(MYCARLOS_AVAILABILITY_PLATFORMS)})",
            name="ck_pp_mycarlos_avail_subs_platform",
        ),
        CheckConstraint(
            f"length(subscription_id) = {UUID_TEXT_LENGTH} and "
            f"length(epoch) = {UUID_TEXT_LENGTH} and "
            f"length(destination_id) = {UUID_TEXT_LENGTH}",
            name="ck_pp_mycarlos_avail_subs_ids",
        ),
        CheckConstraint(
            "remote_consent_version = 1",
            name="ck_pp_mycarlos_avail_subs_consent",
        ),
        CheckConstraint(
            f"revoked_by is null or revoked_by in ({_sql_list(MYCARLOS_AVAILABILITY_REVOKED_BY)})",
            name="ck_pp_mycarlos_avail_subs_revoked_by",
        ),
        CheckConstraint(
            "(revoked_at is null) = (revoked_by is null)",
            name="ck_pp_mycarlos_avail_subs_revoked_complete",
        ),
        CheckConstraint(
            "revoked_at is null or not remote_enabled",
            name="ck_pp_mycarlos_avail_subs_revoked_off",
        ),
        Index("ux_pp_mycarlos_avail_subs_subscription", "subscription_id", unique=True),
        Index("ux_pp_mycarlos_avail_subs_destination", "destination_id", unique=True),
        Index("ix_pp_mycarlos_avail_subs_owner", "account_id", "device_id"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subscription_id: Mapped[str] = mapped_column(String(UUID_TEXT_LENGTH), nullable=False)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_avail_subs_account"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("patient_portal_mycarlos_devices.id", name="fk_pp_mycarlos_avail_subs_device"),
        nullable=False,
    )
    epoch: Mapped[str] = mapped_column(String(UUID_TEXT_LENGTH), nullable=False)
    destination_id: Mapped[str] = mapped_column(String(UUID_TEXT_LENGTH), nullable=False)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    remote_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Only consent version 1 exists; a later version rewrites this check and keeps
    # older rows as their history. A tombstone made for a revocation that overtook its
    # enrollment (P4) also holds 1, as the check requires, with permission_observed false and
    # created_at = revoked_at: anything that counts consent must skip such rows.
    remote_consent_version: Mapped[int] = mapped_column(Integer, nullable=False)
    permission_observed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(16), nullable=True)


class PatientPortalMyCarlosAvailabilityOutbox(Base):
    """A "documents ready" intent waiting for, or held by, the dispatch worker.

    One pending row per subscription and epoch at most; a newer mailbox copy coalesces into it
    (`mycarlos_availability.coalesce_pending`). A leased row is being sent and is never edited
    by queueing. Times are Unix seconds, as the policy core counts them. The row holds ids and
    counters only: no document id, no text, no provider token.
    """

    __tablename__ = "patient_portal_mycarlos_availability_outbox"
    __table_args__ = (
        CheckConstraint(
            f"status in ({_sql_list(MYCARLOS_AVAILABILITY_OUTBOX_STATUSES)})",
            name="ck_pp_mycarlos_avail_outbox_status",
        ),
        CheckConstraint(
            f"length(epoch) = {UUID_TEXT_LENGTH} and sequence > 0 and attempts >= 0 and "
            "expires_at > created_at",
            name="ck_pp_mycarlos_avail_outbox_values",
        ),
        CheckConstraint(
            "(lease_token is null) = (lease_until is null)",
            name="ck_pp_mycarlos_avail_outbox_lease_complete",
        ),
        CheckConstraint(
            "(status = 'leased') = (lease_token is not null)",
            name="ck_pp_mycarlos_avail_outbox_leased",
        ),
        CheckConstraint(
            f"lease_token is null or length(lease_token) = {UUID_TEXT_LENGTH}",
            name="ck_pp_mycarlos_avail_outbox_lease_token",
        ),
        Index(
            "ux_pp_mycarlos_avail_outbox_pending",
            "subscription_id",
            "epoch",
            unique=True,
            sqlite_where=text("status = 'pending'"),
            postgresql_where=text("status = 'pending'"),
        ),
        Index("ix_pp_mycarlos_avail_outbox_claim", "status", "next_attempt_at"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subscription_id: Mapped[str] = mapped_column(
        String(UUID_TEXT_LENGTH),
        ForeignKey(
            "patient_portal_mycarlos_availability_subscriptions.subscription_id",
            name="fk_pp_mycarlos_avail_outbox_subscription",
        ),
        nullable=False,
    )
    epoch: Mapped[str] = mapped_column(String(UUID_TEXT_LENGTH), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(UUID_TEXT_LENGTH), nullable=True)
    lease_until: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_decision: Mapped[str | None] = mapped_column(
        String(MAX_AVAILABILITY_DECISION_LENGTH), nullable=True
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


# The waiting key (carlos-portal#87): a second Ed25519 key a linked device registers so that,
# while its vault is locked, it can ask one thing, "is anything waiting for this device?", and
# get yes or no. Bound to the device row, so to one link. Only the public key is stored. A
# revoked key stays as a tombstone, so a revoked key id never comes back. ("Notice key" in the
# design note; the portal already uses that name for its own HMAC notice secrets.)
MYCARLOS_WAITING_KEY_REVOKED_BY = ("device", "waiting_key", "device_removed", "staff", "unlink")


class PatientPortalMyCarlosWaitingKey(Base):
    """One registered waiting key of a linked device; at most one live key per device."""

    __tablename__ = "patient_portal_mycarlos_waiting_keys"
    __table_args__ = (
        CheckConstraint(
            f"length(key_id) = {MYCARLOS_DEVICE_KEY_ID_LENGTH}",
            name="ck_pp_mycarlos_waiting_keys_kid",
        ),
        CheckConstraint(
            f"length(public_key) = {MYCARLOS_PUBLIC_KEY_LENGTH}",
            name="ck_pp_mycarlos_waiting_keys_key",
        ),
        CheckConstraint(
            f"revoked_by is null or revoked_by in ({_sql_list(MYCARLOS_WAITING_KEY_REVOKED_BY)})",
            name="ck_pp_mycarlos_waiting_keys_revoked_by",
        ),
        CheckConstraint(
            "(revoked_at is null) = (revoked_by is null)",
            name="ck_pp_mycarlos_waiting_keys_revoked_complete",
        ),
        Index("ux_pp_mycarlos_waiting_keys_kid", "key_id", unique=True),
        # One live key per device: a new one replaces it, the old stays as a tombstone.
        Index(
            "ux_pp_mycarlos_waiting_keys_live",
            "device_id",
            unique=True,
            sqlite_where=text("revoked_at is null"),
            postgresql_where=text("revoked_at is null"),
        ),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_id: Mapped[str] = mapped_column(String(MYCARLOS_DEVICE_KEY_ID_LENGTH), nullable=False)
    public_key: Mapped[bytes] = mapped_column(
        LargeBinary(MYCARLOS_PUBLIC_KEY_LENGTH), nullable=False
    )
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_waiting_keys_account"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("patient_portal_mycarlos_devices.id", name="fk_pp_mycarlos_waiting_keys_device"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    # The last "waiting" answer, for the one-answer-per-120-seconds rule.
    last_answered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(16), nullable=True)


# --- The push handle (carlos-portal, iPhone push piece 6) ---------------------------------------
# The provider's own handle for a destination (an APNs device token), kept apart from the policy
# tables and encrypted at rest. A destination has at most one, and a new token replaces the old.
MYCARLOS_PUSH_HANDLE_PLATFORMS = ("ios_apns", "macos_apns")
MYCARLOS_PUSH_HANDLE_ENVIRONMENTS = ("sandbox", "production")


class PatientPortalMyCarlosPushHandle(Base):
    """The encrypted APNs device token of one live destination.

    The token is AES-GCM encrypted under a key derived from the portal's keyring (`key_id` names
    the keyring entry, so a rotation can still read old rows); the destination, platform and
    environment are bound in as associated data, so a row copied under another destination or
    environment does not decrypt. The row goes with the destination's revocation and with an APNs
    410. Nothing here names a patient or a document.
    """

    __tablename__ = "patient_portal_mycarlos_push_handles"
    __table_args__ = (
        CheckConstraint(
            f"platform in ({_sql_list(MYCARLOS_PUSH_HANDLE_PLATFORMS)})",
            name="ck_pp_mycarlos_push_handles_platform",
        ),
        CheckConstraint(
            f"environment in ({_sql_list(MYCARLOS_PUSH_HANDLE_ENVIRONMENTS)})",
            name="ck_pp_mycarlos_push_handles_environment",
        ),
        CheckConstraint(
            f"length(destination_id) = {UUID_TEXT_LENGTH}",
            name="ck_pp_mycarlos_push_handles_destination",
        ),
        CheckConstraint("length(nonce) = 12", name="ck_pp_mycarlos_push_handles_nonce"),
        Index("ux_pp_mycarlos_push_handles_destination", "destination_id", unique=True),
        Index("ix_pp_mycarlos_push_handles_device", "device_id"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    destination_id: Mapped[str] = mapped_column(String(UUID_TEXT_LENGTH), nullable=False)
    account_id: Mapped[int] = mapped_column(
        ForeignKey(ACCOUNT_FOREIGN_KEY_TARGET, name="fk_pp_mycarlos_push_handles_account"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("patient_portal_mycarlos_devices.id", name="fk_pp_mycarlos_push_handles_device"),
        nullable=False,
    )
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    environment: Mapped[str] = mapped_column(String(10), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    # 256 bytes holds the longest token the route accepts: 200 hex characters + the 16-byte AES-GCM
    # tag = 216. Raise the column (and the migration) together with the token cap, never one alone.
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
