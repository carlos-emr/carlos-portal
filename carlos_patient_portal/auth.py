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

"""Patient sign-in, MFA, password reset and sessions, plus the staff lock and access switches.

Owns the login state machine: password check, MFA challenge (email or SMS code, resend cooldown,
attempt budget), password-reset tokens, bearer sessions with an absolute lifetime and an idle
timeout, and logout. Tokens and codes are random, and only their keyed hashes are stored, so a
database read discloses no usable credential. A failed sign-in for an unknown user verifies a
dummy Argon2 hash, so timing does not tell real usernames apart. Too many failures lock the
account: an automated lock expires after its term, and staff may unlock it sooner, which forces a
fresh password reset. Nothing sets a staff lock today; one would hold until staff unlock it (see
`lock_is_staff_initiated`). Locking, disabling or resetting revokes the
account's sessions, pending MFA challenges and reset tokens. The CARLOS-facing unlock and
enable/disable actions (`unlock_patient_account`, `set_patient_account_access`) live here too, so
every rule about who may sign in sits in one module. Password hashing itself is `credentials`.
"""

import logging
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from hashlib import sha256
from hmac import compare_digest
from hmac import new as new_hmac
from math import ceil
from secrets import randbelow, token_urlsafe

from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.credentials import (
    hash_password,
    password_needs_rehash,
    validate_password,
    validate_username,
    verify_password,
)
from carlos_patient_portal.i18n import normalize_locale
from carlos_patient_portal.identity import normalize_email
from carlos_patient_portal.invites import normalize_clinic_id, normalize_staff_actor
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_DISABLED,
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_STAFF,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_ACCOUNT_DISABLE,
    AUDIT_EVENT_ACCOUNT_ENABLE,
    AUDIT_EVENT_ACCOUNT_LOCK,
    AUDIT_EVENT_ACCOUNT_UNLOCK,
    AUDIT_EVENT_LOGIN,
    AUDIT_EVENT_MFA_CHALLENGE,
    AUDIT_EVENT_MFA_DELIVERY,
    AUDIT_EVENT_MFA_RESEND,
    AUDIT_EVENT_MFA_VERIFY,
    AUDIT_EVENT_PASSWORD_RESET_COMPLETE,
    AUDIT_EVENT_PASSWORD_RESET_DELIVERY,
    AUDIT_EVENT_PASSWORD_RESET_REQUEST,
    AUDIT_EVENT_SESSION_LOGOUT,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_RESUMED,
    AUDIT_OUTCOME_SUCCESS,
    AUDIT_OUTCOME_THROTTLED,
    EMAIL_CHANGE_STATUS_PENDING,
    EMAIL_CHANGE_STATUS_REVOKED,
    MAX_PHONE_NUMBER_LENGTH,
    MFA_CHALLENGE_STATUS_CANCELLED,
    MFA_CHALLENGE_STATUS_PENDING,
    MFA_CHALLENGE_STATUS_VERIFIED,
    MFA_DELIVERY_METHOD_EMAIL,
    MFA_DELIVERY_METHOD_SMS,
    PASSWORD_RESET_STATUS_PENDING,
    PASSWORD_RESET_STATUS_REVOKED,
    PASSWORD_RESET_STATUS_USED,
    SESSION_REVOKED_REASON_ACCOUNT_DISABLED,
    SESSION_REVOKED_REASON_LOGOUT,
    SESSION_REVOKED_REASON_PASSWORD_RESET,
    PatientPortalAccount,
    PatientPortalEmailChangeRequest,
    PatientPortalMfaChallenge,
    PatientPortalPasswordResetToken,
    PatientPortalSession,
    utc_now,
)

logger = logging.getLogger(__name__)

AUTH_LOCKED_BY_AUTOMATION = "portal-auth"
AUTH_REASON_ACCOUNT_LOCKED = "account_locked"
AUTH_REASON_DELIVERY_UNAVAILABLE = "delivery_unavailable"
AUTH_REASON_FORCE_PASSWORD_RESET = "force_password_reset"
AUTH_REASON_INVALID_CODE = "invalid_code"
AUTH_REASON_INVALID_CREDENTIALS = "invalid_credentials"
AUTH_REASON_INVALID_RESET_TOKEN = "invalid_reset_token"
AUTH_REASON_MFA_EXPIRED = "mfa_expired"
AUTH_REASON_MFA_REQUIRED = "mfa_required"
AUTH_REASON_LOCKOUT_EXPIRED = "lockout_expired"
AUTH_REASON_PASSWORD_FAILURES = "password_failures"
AUTH_REASON_PASSWORD_HASH_UNUSABLE = "password_hash_unusable"
AUTH_REASON_MFA_FAILURES = "mfa_failures"
AUTH_TOKEN_BYTES = 32
MFA_CODE_DIGITS = 6
MFA_CODE_MODULUS = 10**MFA_CODE_DIGITS
SESSION_LAST_SEEN_UPDATE_INTERVAL = timedelta(minutes=5)
# The page's keep-alive (#149) writes the session's moment at most this often; calls inside it only
# answer how long is left. The page itself sends at most one a minute.
SESSION_KEEPALIVE_MIN_INTERVAL = timedelta(seconds=10)
SESSION_REVOKED_REASON_IDLE_TIMEOUT = "idle_timeout"


class InvalidCredentialsError(Exception):
    """Raised when username and password cannot start a session."""


class AccountLockedError(Exception):
    """Raised when account access requires staff unlock."""


class PasswordResetRequiredError(Exception):
    """Raised when the account must complete password reset before sign-in."""


class MfaChallengeNotFoundError(Exception):
    """Raised when an MFA challenge token is invalid, expired, or already used."""


class MfaDeliveryUnavailableError(Exception):
    """Raised when the requested MFA channel is unavailable for the account."""


class MfaRateLimitedError(Exception):
    """Raised when MFA code delivery is requested too frequently."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__()
        self.retry_after_seconds = retry_after_seconds


class InvalidMfaCodeError(Exception):
    """Raised when an MFA challenge code does not match."""


class PasswordResetTokenInvalidError(Exception):
    """Raised when a reset token is invalid, expired, or already used."""


class PortalSessionInvalidError(Exception):
    """Raised when a bearer session token cannot authenticate a patient."""


class AccountNotFoundError(Exception):
    """Raised when a staff account-management action cannot find an account."""


@dataclass(frozen=True)
class AuthPolicy:
    """Runtime auth/session policy derived from portal settings."""

    max_failed_password_attempts: int
    mfa_max_failed_attempts: int
    session_ttl: timedelta
    session_idle_timeout: timedelta
    mfa_code_ttl: timedelta
    mfa_email_resend_cooldown: timedelta
    mfa_sms_resend_cooldown: timedelta
    password_reset_token_ttl: timedelta
    password_reset_request_cooldown: timedelta
    require_mfa: bool
    # Email is the password-recovery channel and therefore cannot also be an independent sign-in
    # factor outside local development. Default True preserves explicit unit-policy construction;
    # runtime policy sets it from the environment.
    allow_email_mfa: bool = True
    # None means an automated lockout never expires on its own and only staff can clear it.
    # Defaulted so existing AuthPolicy construction in tests keeps working unchanged.
    lockout_duration: timedelta | None = None


@dataclass(frozen=True)
class MfaChallengeDelivery:
    challenge_id: int
    # A live code and the token it is keyed to. Without repr suppression a single
    # logger call that formats this object writes both into the application log.
    challenge_token: str = field(repr=False)
    code: str = field(repr=False)
    delivery_method: str
    destination: str
    available_delivery_methods: tuple[str, ...]
    expires_at: datetime
    expected_code_hash: str = field(repr=False)
    previous_code_hash: str | None = field(default=None, repr=False)
    previous_delivery_method: str | None = None
    previous_expires_at: datetime | None = None
    # The account-level send cooldown is reserved before delivery is attempted. A failed send
    # shortens that reservation to a retry grace rather than releasing it, so the cooldown that
    # was reserved has to travel with the delivery to be shortened correctly.
    previous_account_email_sent_at: datetime | None = None
    previous_account_sms_sent_at: datetime | None = None
    reserved_cooldown: timedelta | None = None
    # The channel reservation this send created; display-only state has no ownership.
    expected_account_sent_at: datetime | None = None
    # Set when a sign-in inside the send cooldown went back to a challenge that was already
    # pending (#147): the time its code was sent. Nothing is sent for such a delivery.
    resumed_sent_at: datetime | None = None


@dataclass(frozen=True)
class LoginResult:
    status: str
    account: PatientPortalAccount
    session_token: str | None = field(default=None, repr=False)
    mfa_challenge: MfaChallengeDelivery | None = None


@dataclass(frozen=True)
class PasswordResetRequestResult:
    reset_token: str | None = field(repr=False)
    recipient: str | None
    reset_token_id: int | None = None
    account_id: int | None = None


@dataclass(frozen=True)
class AuthenticatedPortalSession:
    account: PatientPortalAccount
    portal_session: PatientPortalSession
    # The moment the idle clock counts from, as the server holds it AFTER this request: `now`
    # when this request wrote it, otherwise the stored value (the write is lazy, see
    # SESSION_LAST_SEEN_UPDATE_INTERVAL). `idle_remaining_seconds` reads it.
    last_seen_at: datetime | None = None


def hash_auth_token(secret: str, purpose: str, token: str) -> str:
    normalized_secret = secret.strip()
    if not normalized_secret:
        raise ValueError("secret must not be blank")
    normalized_token = token.strip()
    if not normalized_token:
        raise ValueError("token must not be blank")
    return new_hmac(
        normalized_secret.encode("utf-8"),
        f"auth_token:{purpose}:{normalized_token}".encode(),
        sha256,
    ).hexdigest()


def create_auth_token() -> str:
    return token_urlsafe(AUTH_TOKEN_BYTES)


def create_mfa_code() -> str:
    return f"{randbelow(MFA_CODE_MODULUS):0{MFA_CODE_DIGITS}d}"


def normalize_mfa_delivery_method(delivery_method: str | None) -> str:
    normalized_method = (delivery_method or MFA_DELIVERY_METHOD_EMAIL).strip().casefold()
    if normalized_method not in {MFA_DELIVERY_METHOD_EMAIL, MFA_DELIVERY_METHOD_SMS}:
        raise ValueError("delivery_method must be email or sms")
    return normalized_method


def normalize_phone_number(phone_number: str | None) -> str | None:
    if phone_number is None:
        return None

    normalized_number = phone_number.strip()
    if not normalized_number:
        return None
    if len(normalized_number) > MAX_PHONE_NUMBER_LENGTH:
        raise ValueError(f"phone_number must be {MAX_PHONE_NUMBER_LENGTH} characters or fewer")
    digits = "".join(character for character in normalized_number if character.isdigit())
    if normalized_number.startswith("+"):
        e164_number = f"+{digits}"
    elif len(digits) == 10:
        e164_number = f"+1{digits}"
    elif len(digits) == 11 and digits.startswith("1"):
        e164_number = f"+{digits}"
    else:
        raise ValueError("phone_number must use international format")
    if not 8 <= len(digits) <= 15:
        raise ValueError("phone_number must contain between 8 and 15 digits")
    return e164_number


def normalize_submitted_phone_number(phone_number: str | None) -> str | None:
    """Validate a new patient contact before dropping visual separators."""
    number = phone_number.strip().removeprefix("+") if phone_number is not None else ""
    if any(not (char in "0123456789().-" or char.isspace()) for char in number):
        raise ValueError(
            "phone_number must use ASCII digits, without extension or dialing instructions"
        )
    return normalize_phone_number(phone_number)


def hash_mfa_code(secret: str, challenge_token: str, code: str) -> str:
    normalized_code = code.strip()
    if len(normalized_code) != MFA_CODE_DIGITS or not normalized_code.isdigit():
        raise ValueError("MFA code must be six digits")
    # The challenge token has to be normalized exactly as hash_auth_token normalizes it. Stripping
    # for the lookup hash but not for the code hash let a padded token ("abc123\n") resolve to a
    # real challenge whose code_hash was then keyed on the padded form, so the correct code could
    # never verify -- and every rejected attempt spent the MFA failure budget toward a lockout.
    normalized_token = challenge_token.strip()
    if not normalized_token:
        raise ValueError("challenge token must not be blank")
    return new_hmac(
        secret.encode("utf-8"),
        f"mfa_code:{normalized_token}:{normalized_code}".encode(),
        sha256,
    ).hexdigest()


def is_past(value: datetime, now: datetime) -> bool:
    comparable_value = value
    comparable_now = now
    if comparable_value.tzinfo is None:
        comparable_value = comparable_value.replace(tzinfo=UTC)
    if comparable_now.tzinfo is None:
        comparable_now = comparable_now.replace(tzinfo=UTC)
    return comparable_value <= comparable_now


# How soon a patient may retry after a delivery the provider reported as failed. Short enough that
# a real outage does not strand them behind a full cooldown, long enough that a provider which
# delivers and *then* reports failure cannot be driven into flooding a mailbox or an SMS number.
MFA_DELIVERY_FAILURE_RETRY_GRACE = timedelta(seconds=5)


def shorten_delivery_reservation(
    *,
    previous_sent_at: datetime | None,
    now: datetime,
    cooldown: timedelta,
) -> datetime:
    """Move a failed send's cooldown reservation forward to expire after the retry grace.

    Never returns a value earlier than the reservation already in place. Reaching a send at all
    requires the previous reservation to have aged past the cooldown, so this only ever shortens
    the *new* reservation — it cannot be used to unblock an account sooner than it already was.
    """
    shortened = now - cooldown + MFA_DELIVERY_FAILURE_RETRY_GRACE
    if previous_sent_at is None:
        return shortened
    comparable_previous = previous_sent_at
    if comparable_previous.tzinfo is None:
        comparable_previous = comparable_previous.replace(tzinfo=UTC)
    return max(shortened, comparable_previous)


def seconds_until_allowed(last_sent_at: datetime, now: datetime, cooldown: timedelta) -> int:
    comparable_last_sent_at = last_sent_at
    comparable_now = now
    if comparable_last_sent_at.tzinfo is None:
        comparable_last_sent_at = comparable_last_sent_at.replace(tzinfo=UTC)
    if comparable_now.tzinfo is None:
        comparable_now = comparable_now.replace(tzinfo=UTC)

    elapsed_seconds = (comparable_now - comparable_last_sent_at).total_seconds()
    return max(1, ceil(cooldown.total_seconds() - elapsed_seconds))


def seconds_until(value: datetime, now: datetime) -> int:
    """Whole seconds from `now` until `value`, rounded up; 0 once `value` has passed."""
    comparable_value = value
    comparable_now = now
    if comparable_value.tzinfo is None:
        comparable_value = comparable_value.replace(tzinfo=UTC)
    if comparable_now.tzinfo is None:
        comparable_now = comparable_now.replace(tzinfo=UTC)
    return max(0, ceil((comparable_value - comparable_now).total_seconds()))


class PasswordHashUnusableError(Exception):
    """Raised when a stored password hash cannot be evaluated at all.

    This is a data-integrity fault (a truncated column, a partial restore, a non-Argon2 hash
    imported from elsewhere), not a wrong password. Collapsing it into "credentials invalid" would
    tell the patient they mistyped, burn their lockout budget, and record their own correct attempt
    in the audit trail as a failure.
    """


def password_matches(password_hash: str, password: str) -> bool:
    try:
        return verify_password(password_hash, password)
    except VerifyMismatchError:
        return False
    except (InvalidHashError, VerificationError) as exc:
        raise PasswordHashUnusableError() from exc


def verify_account_password(
    session: Session,
    account: PatientPortalAccount,
    password: str,
    *,
    client_reference_hash: str | None = None,
) -> bool:
    """Verify a real account password, distinguishing a wrong password from an unusable hash."""
    try:
        return password_matches(account.password_hash, password)
    except PasswordHashUnusableError:
        # Deliberately NOT counted against the lockout budget: the patient did nothing wrong.
        logger.error("Stored password hash is unusable; login cannot be evaluated")
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_PASSWORD_HASH_UNUSABLE,
        )
        # The request aborts with a 503, whose teardown rolls back; commit so the operational
        # evidence of the integrity fault survives the failure it is describing.
        session.commit()
        raise


@lru_cache(maxsize=1)
def dummy_password_hash() -> str:
    """Argon2 hash of an unguessable value, used only to equalise failed-login timing.

    Derived lazily rather than at import: hashing costs ~64 MiB and a deliberate time cost, and
    paying that during module import charged every process start, test collection, and CLI
    invocation for something only the login path uses.
    """
    return hash_password(token_urlsafe(AUTH_TOKEN_BYTES))


def verify_dummy_password(password: str) -> None:
    # The dummy hash is derived in-process from a fresh random value, so it can only fail if the
    # process itself is broken; equalising login timing must never surface as an error to the
    # caller.
    try:
        password_matches(dummy_password_hash(), password)
    except PasswordHashUnusableError:
        logger.error("Dummy password hash is unusable")


def ensure_mfa_delivery_available(
    account: PatientPortalAccount,
    delivery_method: str,
) -> None:
    if delivery_method == MFA_DELIVERY_METHOD_EMAIL and account.email:
        return
    if (
        delivery_method == MFA_DELIVERY_METHOD_SMS
        and normalize_phone_number(account.phone_number) is not None
    ):
        return
    raise MfaDeliveryUnavailableError()


def revoke_account_sessions(
    session: Session,
    account_id: int,
    *,
    reason: str,
    now: datetime,
    except_session_id: int | None = None,
) -> None:
    """Revoke the account's live sessions, all of them or all but `except_session_id`."""
    active_sessions = list(
        session.scalars(
            select(PatientPortalSession)
            .where(
                PatientPortalSession.account_id == account_id,
                PatientPortalSession.revoked_at.is_(None),
                *(
                    ()
                    if except_session_id is None
                    else (PatientPortalSession.id != except_session_id,)
                ),
            )
            .with_for_update()
        )
    )
    for portal_session in active_sessions:
        portal_session.revoked_at = now
        portal_session.revoked_reason = reason


def cancel_pending_mfa_challenges(
    session: Session,
    account_id: int,
    *,
    now: datetime,
) -> None:
    pending_challenges = list(
        session.scalars(
            select(PatientPortalMfaChallenge)
            .where(
                PatientPortalMfaChallenge.account_id == account_id,
                PatientPortalMfaChallenge.status == MFA_CHALLENGE_STATUS_PENDING,
            )
            .with_for_update()
        )
    )
    for challenge in pending_challenges:
        challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
        challenge.updated_at = now


def revoke_pending_password_reset_tokens(
    session: Session,
    account_id: int,
) -> None:
    pending_tokens = list(
        session.scalars(
            select(PatientPortalPasswordResetToken)
            .where(
                PatientPortalPasswordResetToken.account_id == account_id,
                PatientPortalPasswordResetToken.status == PASSWORD_RESET_STATUS_PENDING,
            )
            .with_for_update()
        )
    )
    for reset_token in pending_tokens:
        reset_token.status = PASSWORD_RESET_STATUS_REVOKED


def revoke_pending_contact_change(session: Session, account_id: int) -> None:
    """Require fresh authorization before a pending recovery destination can be applied."""
    session.execute(
        update(PatientPortalEmailChangeRequest)
        .where(
            PatientPortalEmailChangeRequest.account_id == account_id,
            PatientPortalEmailChangeRequest.status == EMAIL_CHANGE_STATUS_PENDING,
        )
        .values(status=EMAIL_CHANGE_STATUS_REVOKED)
    )


def lock_is_staff_initiated(account: PatientPortalAccount) -> bool:
    """Report whether a lock was applied by staff rather than by the failure-budget automation.

    Automated lockouts stamp locked_by with AUTH_LOCKED_BY_AUTOMATION. Anything else is a deliberate
    staff action, so neither the expiry below nor the self-service password-reset path may clear it.
    There is no staff lock path today -- staff disable an account through `status` -- but keeping
    the distinction here means adding one later cannot silently become self-recoverable.
    """
    return account.locked_at is not None and account.locked_by != AUTH_LOCKED_BY_AUTOMATION


def automation_lock_has_expired(
    account: PatientPortalAccount,
    *,
    policy: AuthPolicy,
    now: datetime,
) -> bool:
    """Report whether a time-boxed automated lockout has served its term."""
    if account.locked_at is None or policy.lockout_duration is None:
        return False
    if lock_is_staff_initiated(account):
        return False
    # Routed through is_past rather than compared directly: SQLite hands back naive datetimes for
    # locked_at, so a direct comparison raises TypeError on the dev/test backend.
    return is_past(account.locked_at + policy.lockout_duration, now)


def clear_expired_automation_lock(
    session: Session,
    account: PatientPortalAccount,
    *,
    now: datetime,
) -> None:
    """Release an expired automated lockout and reset the password-failure count.

    force_password_reset is deliberately left set. The lockout was reached through failed attempts,
    so the account has been under guessing pressure and requiring a credential refresh on the next
    successful sign-in is the conservative read. That flow is recoverable in-band, unlike the lock
    itself, so it restores access without discarding the signal.

    failed_mfa_count is deliberately kept (#206). It is the cumulative budget of wrong MFA codes,
    which only a passed check, a password reset or change, or a staff unlock may restore. Clearing
    it here let anyone holding the password spend all but one code, trip a password-failure
    lockout on purpose, wait it out, and start the MFA budget again, for ever. An expired MFA
    lockout loses nothing by keeping it: that lockout already requires a password reset, and the
    reset clears the count.
    """
    account.locked_at = None
    account.locked_by = None
    account.locked_by_id = None
    account.failed_login_count = 0
    account.updated_at = now
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_ACCOUNT_UNLOCK,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=AUTH_LOCKED_BY_AUTOMATION,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=AUTH_REASON_LOCKOUT_EXPIRED,
    )


def lock_account(
    session: Session,
    account: PatientPortalAccount,
    *,
    reason: str,
    now: datetime,
    force_password_reset: bool = True,
    revoke_sessions: bool = True,
) -> None:
    if account.locked_at is None:
        account.locked_at = now
        account.locked_by = AUTH_LOCKED_BY_AUTOMATION
        account.locked_by_id = AUTH_LOCKED_BY_AUTOMATION
        if force_password_reset:
            account.force_password_reset = True
        account.updated_at = now
        if revoke_sessions:
            revoke_account_sessions(
                session,
                account.id,
                reason=reason,
                now=now,
            )
        cancel_pending_mfa_challenges(session, account.id, now=now)
        revoke_pending_password_reset_tokens(session, account.id)
        revoke_pending_contact_change(session, account.id)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_ACCOUNT_LOCK,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=reason,
        )


def remember_sign_in_locale(account: PatientPortalAccount, locale: str | None) -> None:
    """Keep the display language the patient signed in with, for notices queued while away.

    Only at a completed sign-in: the language links are CSRF-free GETs that change only a cookie,
    so a forged one cannot write to the account directly. It can still set the cookie, which the
    patient's next sign-in then keeps, with the page in that language in front of them. A missing
    or unsupported value leaves the language kept before. A change of language while signed in
    reaches notices only at the next sign-in.
    """
    supported = normalize_locale(locale)
    if supported is not None:
        account.last_locale = supported


def create_patient_session(
    session: Session,
    account: PatientPortalAccount,
    *,
    policy: AuthPolicy,
    session_token_secret: str,
    now: datetime,
) -> str:
    session_token = create_auth_token()
    portal_session = PatientPortalSession(
        account_id=account.id,
        token_hash=hash_auth_token(session_token_secret, "session", session_token),
        created_at=now,
        expires_at=now + policy.session_ttl,
        last_seen_at=now,
    )
    session.add(portal_session)
    session.flush()
    return session_token


def create_mfa_challenge(
    session: Session,
    account: PatientPortalAccount,
    *,
    delivery_method: str,
    policy: AuthPolicy,
    challenge_token_secret: str,
    code_secret: str,
    now: datetime,
    resume_challenge_token: str | None = None,
) -> MfaChallengeDelivery:
    normalized_delivery_method = normalize_mfa_delivery_method(delivery_method)
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL and not policy.allow_email_mfa:
        raise MfaDeliveryUnavailableError()
    ensure_mfa_delivery_available(account, normalized_delivery_method)
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL:
        cooldown = policy.mfa_email_resend_cooldown
        last_sent_at = account.last_mfa_email_sent_at
    else:
        cooldown = policy.mfa_sms_resend_cooldown
        last_sent_at = account.last_mfa_sms_sent_at
    if last_sent_at is not None and not is_past(last_sent_at + cooldown, now):
        # Inside the send cooldown no new code may go out (that is what the limit is for). But a
        # patient who left the code page and signed in again still holds the code that was sent:
        # when the browser can name that challenge, it is still pending and unexpired and it is
        # this account's, the code page is shown again for it. Nothing is sent and no counter
        # changes (#147).
        if resume_challenge_token is not None:
            resumed = resume_pending_mfa_challenge(
                session,
                account,
                delivery_method=normalized_delivery_method,
                challenge_token=resume_challenge_token,
                challenge_token_secret=challenge_token_secret,
                allow_email=policy.allow_email_mfa,
                now=now,
            )
            if resumed is not None:
                record_audit_event(
                    session,
                    event_type=AUDIT_EVENT_MFA_CHALLENGE,
                    outcome=AUDIT_OUTCOME_RESUMED,
                    actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                    actor=account.username,
                    clinic_id=account.clinic_id,
                    demographic_no=account.demographic_no,
                    account_id=account.id,
                    reason=normalized_delivery_method,
                )
                return resumed
        retry_after_seconds = seconds_until_allowed(last_sent_at, now, cooldown)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_CHALLENGE,
            outcome=AUDIT_OUTCOME_THROTTLED,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=normalized_delivery_method,
        )
        raise MfaRateLimitedError(retry_after_seconds)

    previous_account_email_sent_at = account.last_mfa_email_sent_at
    previous_account_sms_sent_at = account.last_mfa_sms_sent_at
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL:
        account.last_mfa_email_sent_at = now
    else:
        account.last_mfa_sms_sent_at = now
    cancel_pending_mfa_challenges(session, account.id, now=now)

    challenge_token = create_auth_token()
    code = create_mfa_code()
    challenge = PatientPortalMfaChallenge(
        account_id=account.id,
        challenge_token_hash=hash_auth_token(
            challenge_token_secret, "mfa_challenge", challenge_token
        ),
        code_hash=hash_mfa_code(code_secret, challenge_token, code),
        delivery_method=normalized_delivery_method,
        status=MFA_CHALLENGE_STATUS_PENDING,
        failed_attempts=account.failed_mfa_count,
        created_at=now,
        updated_at=now,
        expires_at=now + policy.mfa_code_ttl,
        last_email_sent_at=None,
        last_sms_sent_at=None,
    )
    session.add(challenge)
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MFA_CHALLENGE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=normalized_delivery_method,
    )
    destination = (
        account.email
        if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL
        else normalize_phone_number(account.phone_number)
    )
    if destination is None:
        raise MfaDeliveryUnavailableError()
    return MfaChallengeDelivery(
        challenge_id=challenge.id,
        challenge_token=challenge_token,
        code=code,
        delivery_method=normalized_delivery_method,
        destination=destination,
        available_delivery_methods=available_mfa_delivery_methods(
            account,
            allow_email=policy.allow_email_mfa,
        ),
        expires_at=challenge.expires_at,
        expected_code_hash=challenge.code_hash,
        previous_account_email_sent_at=previous_account_email_sent_at,
        previous_account_sms_sent_at=previous_account_sms_sent_at,
        reserved_cooldown=cooldown,
        expected_account_sent_at=now,
    )


def start_login(
    session: Session,
    *,
    username: str,
    password: str,
    client_reference_hash: str,
    policy: AuthPolicy,
    session_token_secret: str,
    mfa_challenge_token_secret: str,
    mfa_code_secret: str,
    clinic_id: str,
    delivery_method: str | None = None,
    resume_challenge_token: str | None = None,
    locale: str | None = None,
) -> LoginResult:
    now = utc_now()
    try:
        normalized_username = validate_username(username)
    except ValueError:
        verify_dummy_password(password)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_INVALID_CREDENTIALS,
        )
        raise InvalidCredentialsError() from None

    # The row lock is taken before the Argon2 verification, not after, and is therefore held for
    # the full hash cost plus the MFA write path. That is deliberate: the failure counter and the
    # lockout transition it feeds have to be serialized, and a snapshot read followed by a lock
    # would let two concurrent wrong-password attempts each read the same count and write the same
    # increment — the lockout budget is the control, so it cannot be racy.
    #
    # The cost is that concurrent attempts against one username queue behind the hash. With
    # lock_timeout at 5s (database.py) roughly 40-50 simultaneous attempts on the same account
    # start timing out that account's legitimate logins into a 503. That is bounded per-account
    # rather than service-wide, and the per-client login limiter plus the Argon2 concurrency
    # semaphore in credentials.py cap how fast a single source can drive it — but a distributed
    # source aimed at one known username can still cause it. Revisit alongside the shared edge
    # limit docs/configuration.md requires in front of every production deployment.
    account = session.scalar(
        select(PatientPortalAccount)
        .where(
            PatientPortalAccount.username == normalized_username,
            PatientPortalAccount.clinic_id == clinic_id,
        )
        .with_for_update()
    )
    if account is None or account.status != ACCOUNT_STATUS_ACTIVE:
        verify_dummy_password(password)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_INVALID_CREDENTIALS,
        )
        raise InvalidCredentialsError()

    # Checked under the row lock taken above, so two concurrent sign-ins cannot both observe the
    # expired lock and race the clear.
    if automation_lock_has_expired(account, policy=policy, now=now):
        clear_expired_automation_lock(session, account, now=now)

    if account.locked_at is not None:
        password_is_valid = verify_account_password(
            session, account, password, client_reference_hash=client_reference_hash
        )
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
            reason=(
                AUTH_REASON_ACCOUNT_LOCKED if password_is_valid else AUTH_REASON_INVALID_CREDENTIALS
            ),
        )
        if password_is_valid:
            raise AccountLockedError()
        raise InvalidCredentialsError()

    if not verify_account_password(
        session, account, password, client_reference_hash=client_reference_hash
    ):
        account.failed_login_count += 1
        account.updated_at = now
        lockout_reached = account.failed_login_count >= policy.max_failed_password_attempts
        if lockout_reached:
            # An unauthenticated caller can spend the password-attempt budget. Temporarily
            # throttling the account is appropriate; revoking established sessions or forcing a
            # recovery ceremony would let those guesses terminate a victim's authenticated use.
            lock_account(
                session,
                account,
                reason=AUTH_REASON_PASSWORD_FAILURES,
                now=now,
                force_password_reset=False,
                revoke_sessions=False,
            )
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_ACCOUNT_LOCKED
            if lockout_reached
            else AUTH_REASON_INVALID_CREDENTIALS,
        )
        raise InvalidCredentialsError()

    if password_needs_rehash(account.password_hash):
        account.password_hash = hash_password(password)
    account.failed_login_count = 0
    account.updated_at = now

    if account.force_password_reset:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_FORCE_PASSWORD_RESET,
        )
        raise PasswordResetRequiredError()

    if policy.require_mfa:
        preferred_delivery_method = normalize_mfa_delivery_method(account.preferred_mfa_method)
        if (
            delivery_method is None
            and preferred_delivery_method
            not in available_mfa_delivery_methods(
                account,
                allow_email=policy.allow_email_mfa,
            )
        ):
            preferred_delivery_method = MFA_DELIVERY_METHOD_SMS
        requested_delivery_method = normalize_mfa_delivery_method(
            delivery_method or preferred_delivery_method
        )
        try:
            mfa_challenge = create_mfa_challenge(
                session,
                account,
                delivery_method=requested_delivery_method,
                policy=policy,
                challenge_token_secret=mfa_challenge_token_secret,
                code_secret=mfa_code_secret,
                now=now,
                resume_challenge_token=resume_challenge_token,
            )
        except (MfaDeliveryUnavailableError, MfaRateLimitedError) as exc:
            record_audit_event(
                session,
                event_type=AUDIT_EVENT_LOGIN,
                outcome=AUDIT_OUTCOME_FAILURE,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                actor=account.username,
                clinic_id=account.clinic_id,
                demographic_no=account.demographic_no,
                account_id=account.id,
                client_reference_hash=client_reference_hash,
                reason=(
                    AUTH_REASON_DELIVERY_UNAVAILABLE
                    if isinstance(exc, MfaDeliveryUnavailableError)
                    else "mfa_rate_limited"
                ),
            )
            raise
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_LOGIN,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_MFA_REQUIRED,
        )
        return LoginResult(
            status="mfa_required",
            account=account,
            mfa_challenge=mfa_challenge,
        )

    session_token = create_patient_session(
        session,
        account,
        policy=policy,
        session_token_secret=session_token_secret,
        now=now,
    )
    account.last_login_at = now
    remember_sign_in_locale(account, locale)
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_LOGIN,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        client_reference_hash=client_reference_hash,
    )
    return LoginResult(status="signed_in", account=account, session_token=session_token)


def get_mfa_challenge_for_token(
    session: Session,
    challenge_token: str,
    *,
    clinic_id: str,
    challenge_token_secret: str,
) -> PatientPortalMfaChallenge | None:
    return session.scalar(
        select(PatientPortalMfaChallenge)
        .join(PatientPortalAccount, PatientPortalAccount.id == PatientPortalMfaChallenge.account_id)
        .where(
            PatientPortalAccount.clinic_id == clinic_id,
            PatientPortalMfaChallenge.challenge_token_hash
            == hash_auth_token(challenge_token_secret, "mfa_challenge", challenge_token),
        )
    )


def lock_mfa_challenge(
    session: Session,
    challenge_id: int,
) -> PatientPortalMfaChallenge | None:
    return session.scalar(
        select(PatientPortalMfaChallenge)
        .where(PatientPortalMfaChallenge.id == challenge_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def available_mfa_delivery_methods(
    account: PatientPortalAccount,
    *,
    allow_email: bool = True,
) -> tuple[str, ...]:
    methods: list[str] = []
    if allow_email and account.email:
        methods.append(MFA_DELIVERY_METHOD_EMAIL)
    if normalize_phone_number(account.phone_number) is not None:
        methods.append(MFA_DELIVERY_METHOD_SMS)
    return tuple(methods)


def get_mfa_challenge_delivery_state(
    session: Session,
    challenge_token: str,
    *,
    clinic_id: str,
    challenge_token_secret: str,
    preferred_delivery_method: str | None = None,
    allow_email: bool = True,
) -> MfaChallengeDelivery | None:
    challenge = get_mfa_challenge_for_token(
        session,
        challenge_token,
        clinic_id=clinic_id,
        challenge_token_secret=challenge_token_secret,
    )
    if challenge is None or challenge.status != MFA_CHALLENGE_STATUS_PENDING:
        return None
    account = session.scalar(
        select(PatientPortalAccount).where(PatientPortalAccount.id == challenge.account_id)
    )
    if account is None or account.status != ACCOUNT_STATUS_ACTIVE:
        return None

    available_methods = available_mfa_delivery_methods(account, allow_email=allow_email)
    if challenge.delivery_method not in available_methods:
        return None
    delivery_method = challenge.delivery_method
    if preferred_delivery_method is not None:
        try:
            normalized_preferred_method = normalize_mfa_delivery_method(preferred_delivery_method)
        except ValueError:
            normalized_preferred_method = delivery_method
        if normalized_preferred_method in available_methods:
            delivery_method = normalized_preferred_method

    destination = (
        account.email
        if delivery_method == MFA_DELIVERY_METHOD_EMAIL
        else normalize_phone_number(account.phone_number)
    )
    if destination is None:
        return None
    return MfaChallengeDelivery(
        challenge_id=challenge.id,
        challenge_token=challenge_token,
        code="",
        delivery_method=delivery_method,
        destination=destination,
        available_delivery_methods=available_methods,
        expires_at=challenge.expires_at,
        expected_code_hash=challenge.code_hash,
    )


def resume_pending_mfa_challenge(
    session: Session,
    account: PatientPortalAccount,
    *,
    delivery_method: str,
    challenge_token: str,
    challenge_token_secret: str,
    allow_email: bool,
    now: datetime,
) -> MfaChallengeDelivery | None:
    """The still-valid challenge a sign-in inside the send cooldown may go back to, or None.

    Read-only: it sends nothing and changes no counter, expiry or attempt limit of the challenge
    (the code page's own verify and resend routes keep enforcing them). The challenge must be the
    one the browser named, belong to THIS account (the password just checked), still be pending
    and unexpired, and be of the delivery method that was asked for (the cooldown is per method);
    anything else is None, and the caller keeps the refusal. The token is only compared through
    its hash, as everywhere else.
    """
    challenge = get_mfa_challenge_for_token(
        session,
        challenge_token,
        clinic_id=account.clinic_id,
        challenge_token_secret=challenge_token_secret,
    )
    if (
        challenge is None
        or challenge.account_id != account.id
        or challenge.status != MFA_CHALLENGE_STATUS_PENDING
        or challenge.delivery_method != delivery_method
        or is_past(challenge.expires_at, now)
    ):
        return None
    delivery = get_mfa_challenge_delivery_state(
        session,
        challenge_token,
        clinic_id=account.clinic_id,
        challenge_token_secret=challenge_token_secret,
        preferred_delivery_method=delivery_method,
        allow_email=allow_email,
    )
    if delivery is None:
        return None
    return replace(delivery, resumed_sent_at=challenge.created_at)


def resend_mfa_challenge(
    session: Session,
    *,
    clinic_id: str,
    challenge_token: str,
    delivery_method: str,
    policy: AuthPolicy,
    challenge_token_secret: str,
    code_secret: str,
) -> MfaChallengeDelivery:
    now = utc_now()
    challenge = get_mfa_challenge_for_token(
        session,
        challenge_token,
        clinic_id=clinic_id,
        challenge_token_secret=challenge_token_secret,
    )
    if challenge is None:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_RESEND,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_MFA_EXPIRED,
        )
        raise MfaChallengeNotFoundError()

    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == challenge.account_id)
        .with_for_update()
    )
    if account is None or account.status != ACCOUNT_STATUS_ACTIVE:
        raise MfaChallengeNotFoundError()
    challenge = lock_mfa_challenge(session, challenge.id)
    if (
        challenge is None
        or challenge.status != MFA_CHALLENGE_STATUS_PENDING
        or is_past(challenge.expires_at, now)
    ):
        if challenge is not None and challenge.status == MFA_CHALLENGE_STATUS_PENDING:
            challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
            challenge.updated_at = now
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_RESEND,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_MFA_EXPIRED,
        )
        raise MfaChallengeNotFoundError()
    if account.locked_at is not None:
        raise AccountLockedError()
    if account.force_password_reset:
        raise PasswordResetRequiredError()

    normalized_delivery_method = normalize_mfa_delivery_method(delivery_method)
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL and not policy.allow_email_mfa:
        raise MfaDeliveryUnavailableError()
    try:
        ensure_mfa_delivery_available(account, normalized_delivery_method)
    except MfaDeliveryUnavailableError:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_RESEND,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=AUTH_REASON_DELIVERY_UNAVAILABLE,
        )
        raise
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL:
        cooldown = policy.mfa_email_resend_cooldown
        last_sent_at = account.last_mfa_email_sent_at
    else:
        cooldown = policy.mfa_sms_resend_cooldown
        last_sent_at = account.last_mfa_sms_sent_at

    if last_sent_at is not None and not is_past(last_sent_at + cooldown, now):
        retry_after_seconds = seconds_until_allowed(last_sent_at, now, cooldown)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_RESEND,
            outcome=AUDIT_OUTCOME_THROTTLED,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=normalized_delivery_method,
        )
        raise MfaRateLimitedError(retry_after_seconds)

    previous_account_email_sent_at = account.last_mfa_email_sent_at
    previous_account_sms_sent_at = account.last_mfa_sms_sent_at
    if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL:
        account.last_mfa_email_sent_at = now
    else:
        account.last_mfa_sms_sent_at = now
    previous_code_hash = challenge.code_hash
    previous_delivery_method = challenge.delivery_method
    previous_expires_at = challenge.expires_at
    code = create_mfa_code()
    challenge.code_hash = hash_mfa_code(code_secret, challenge_token, code)
    challenge.delivery_method = normalized_delivery_method
    challenge.expires_at = now + policy.mfa_code_ttl
    challenge.updated_at = now
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MFA_RESEND,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=normalized_delivery_method,
    )
    destination = (
        account.email
        if normalized_delivery_method == MFA_DELIVERY_METHOD_EMAIL
        else normalize_phone_number(account.phone_number)
    )
    if destination is None:
        raise MfaDeliveryUnavailableError()
    return MfaChallengeDelivery(
        challenge_id=challenge.id,
        challenge_token=challenge_token,
        code=code,
        delivery_method=normalized_delivery_method,
        destination=destination,
        available_delivery_methods=available_mfa_delivery_methods(
            account,
            allow_email=policy.allow_email_mfa,
        ),
        expires_at=challenge.expires_at,
        expected_code_hash=challenge.code_hash,
        previous_code_hash=previous_code_hash,
        previous_delivery_method=previous_delivery_method,
        previous_expires_at=previous_expires_at,
        previous_account_email_sent_at=previous_account_email_sent_at,
        previous_account_sms_sent_at=previous_account_sms_sent_at,
        reserved_cooldown=cooldown,
        expected_account_sent_at=now,
    )


def record_mfa_delivery_outcome(
    session: Session,
    *,
    delivery: MfaChallengeDelivery,
    outcome: str,
) -> None:
    if outcome not in {AUDIT_OUTCOME_SUCCESS, AUDIT_OUTCOME_FAILURE}:
        raise ValueError("delivery outcome must be success or failure")

    challenge_locator = session.scalar(
        select(PatientPortalMfaChallenge).where(
            PatientPortalMfaChallenge.id == delivery.challenge_id
        )
    )
    if challenge_locator is None:
        raise MfaChallengeNotFoundError()
    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == challenge_locator.account_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if account is None:
        raise MfaChallengeNotFoundError()
    challenge = lock_mfa_challenge(session, challenge_locator.id)
    if challenge is None or challenge.account_id != account.id:
        raise MfaChallengeNotFoundError()
    challenge_expiry = challenge.expires_at
    delivery_expiry = delivery.expires_at
    if challenge_expiry.tzinfo is None:
        challenge_expiry = challenge_expiry.replace(tzinfo=UTC)
    if delivery_expiry.tzinfo is None:
        delivery_expiry = delivery_expiry.replace(tzinfo=UTC)
    account_sent_at = (
        account.last_mfa_email_sent_at
        if delivery.delivery_method == MFA_DELIVERY_METHOD_EMAIL
        else account.last_mfa_sms_sent_at
    )
    expected_account_sent_at = delivery.expected_account_sent_at
    if account_sent_at is not None and account_sent_at.tzinfo is None:
        account_sent_at = account_sent_at.replace(tzinfo=UTC)
    if expected_account_sent_at is not None and expected_account_sent_at.tzinfo is None:
        expected_account_sent_at = expected_account_sent_at.replace(tzinfo=UTC)
    newer_challenge_id = None
    if (
        challenge.status == MFA_CHALLENGE_STATUS_VERIFIED
        and expected_account_sent_at is not None
        and account_sent_at != expected_account_sent_at
    ):
        # A failed resend can restore this same code before or after verification,
        # leaving a different retry reservation. A distinct newer login row is
        # needed to distinguish that legitimate acknowledgement from a stale one.
        newer_challenge_id = session.scalar(
            select(PatientPortalMfaChallenge.id)
            .where(
                PatientPortalMfaChallenge.account_id == account.id,
                PatientPortalMfaChallenge.id > challenge.id,
            )
            .limit(1)
        )
    if (
        not compare_digest(challenge.code_hash, delivery.expected_code_hash)
        or challenge.status == MFA_CHALLENGE_STATUS_CANCELLED
        or challenge.delivery_method != delivery.delivery_method
        or challenge_expiry != delivery_expiry
        or expected_account_sent_at is None
        or newer_challenge_id is not None
    ):
        # Bind repeated codes to their expiry/channel, and prevent an older
        # verified login from overwriting a newer login's channel reservation.
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_DELIVERY,
            outcome=outcome,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=f"{delivery.delivery_method}:superseded",
        )
        return

    if outcome == AUDIT_OUTCOME_SUCCESS:
        delivered_at = utc_now()
        challenge.updated_at = delivered_at
        if delivery.delivery_method == MFA_DELIVERY_METHOD_EMAIL:
            challenge.last_email_sent_at = delivered_at
            account.last_mfa_email_sent_at = delivered_at
        else:
            challenge.last_sms_sent_at = delivered_at
            account.last_mfa_sms_sent_at = delivered_at
    else:
        # A reported failure is not proof that nothing was delivered — greylisting, an SMTP
        # timeout after DATA is accepted, and a gateway that 5xx's after queueing all report
        # failure having sent. Releasing the reservation outright would therefore hand a degraded
        # provider an unbounded per-account send rate, because these timestamps are the only
        # account-scoped limit resend_mfa_challenge consults. Shorten the reservation instead: the
        # patient retries within seconds rather than a full window, and the rate stays bounded.
        failed_at = utc_now()
        cooldown = delivery.reserved_cooldown
        if delivery.delivery_method == MFA_DELIVERY_METHOD_EMAIL:
            account.last_mfa_email_sent_at = (
                shorten_delivery_reservation(
                    previous_sent_at=delivery.previous_account_email_sent_at,
                    now=failed_at,
                    cooldown=cooldown,
                )
                if cooldown is not None
                else delivery.previous_account_email_sent_at
            )
        else:
            account.last_mfa_sms_sent_at = (
                shorten_delivery_reservation(
                    previous_sent_at=delivery.previous_account_sms_sent_at,
                    now=failed_at,
                    cooldown=cooldown,
                )
                if cooldown is not None
                else delivery.previous_account_sms_sent_at
            )
        if (
            delivery.previous_code_hash is not None
            and delivery.previous_delivery_method is not None
            and delivery.previous_expires_at is not None
        ):
            # Resend failure: restore the code the patient still holds, alongside its cooldown.
            challenge.code_hash = delivery.previous_code_hash
            challenge.delivery_method = delivery.previous_delivery_method
            challenge.expires_at = delivery.previous_expires_at
            challenge.updated_at = utc_now()
        else:
            challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
            challenge.updated_at = utc_now()

    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MFA_DELIVERY,
        outcome=outcome,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=delivery.delivery_method,
    )


def verify_mfa_challenge(
    session: Session,
    *,
    clinic_id: str,
    challenge_token: str,
    code: str,
    policy: AuthPolicy,
    challenge_token_secret: str,
    session_token_secret: str,
    code_secret: str,
    locale: str | None = None,
) -> str:
    now = utc_now()
    challenge = get_mfa_challenge_for_token(
        session,
        challenge_token,
        clinic_id=clinic_id,
        challenge_token_secret=challenge_token_secret,
    )
    if challenge is None:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_VERIFY,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_MFA_EXPIRED,
        )
        raise MfaChallengeNotFoundError()

    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == challenge.account_id)
        .with_for_update()
    )
    if account is None or account.status != ACCOUNT_STATUS_ACTIVE:
        raise MfaChallengeNotFoundError()
    challenge = lock_mfa_challenge(session, challenge.id)
    if (
        challenge is None
        or challenge.status != MFA_CHALLENGE_STATUS_PENDING
        or is_past(challenge.expires_at, now)
    ):
        if challenge is not None and challenge.status == MFA_CHALLENGE_STATUS_PENDING:
            challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
            challenge.updated_at = now
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_VERIFY,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_MFA_EXPIRED,
        )
        raise MfaChallengeNotFoundError()
    if challenge.delivery_method == MFA_DELIVERY_METHOD_EMAIL and not policy.allow_email_mfa:
        challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
        challenge.updated_at = now
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_VERIFY,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=AUTH_REASON_DELIVERY_UNAVAILABLE,
        )
        raise MfaChallengeNotFoundError()
    if account.locked_at is not None:
        raise AccountLockedError()
    if account.force_password_reset:
        raise PasswordResetRequiredError()

    try:
        supplied_code_hash = hash_mfa_code(code_secret, challenge_token, code)
    except ValueError:
        supplied_code_hash = ""
    if not compare_digest(challenge.code_hash, supplied_code_hash):
        account.failed_mfa_count += 1
        challenge.failed_attempts = account.failed_mfa_count
        challenge.updated_at = now
        lockout_reached = account.failed_mfa_count >= policy.mfa_max_failed_attempts
        if lockout_reached:
            challenge.status = MFA_CHALLENGE_STATUS_CANCELLED
            lock_account(session, account, reason=AUTH_REASON_MFA_FAILURES, now=now)
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_MFA_VERIFY,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            reason=AUTH_REASON_ACCOUNT_LOCKED if lockout_reached else AUTH_REASON_INVALID_CODE,
        )
        if lockout_reached:
            raise AccountLockedError()
        raise InvalidMfaCodeError()

    challenge.status = MFA_CHALLENGE_STATUS_VERIFIED
    challenge.verified_at = now
    challenge.updated_at = now
    session_token = create_patient_session(
        session,
        account,
        policy=policy,
        session_token_secret=session_token_secret,
        now=now,
    )
    account.last_login_at = now
    remember_sign_in_locale(account, locale)
    account.failed_login_count = 0
    account.failed_mfa_count = 0
    account.updated_at = now
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_MFA_VERIFY,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=challenge.delivery_method,
    )
    return session_token


def request_password_reset(
    session: Session,
    *,
    username: str,
    email: str,
    client_reference_hash: str,
    policy: AuthPolicy,
    reset_token_secret: str,
    clinic_id: str,
) -> PasswordResetRequestResult:
    now = utc_now()
    try:
        normalized_username = validate_username(username)
        normalized_email = normalize_email(email)
    except ValueError:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_REQUEST,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_INVALID_CREDENTIALS,
        )
        return PasswordResetRequestResult(reset_token=None, recipient=None)

    # Scoped like login: a clinic runtime may only issue resets for its own accounts.
    account = session.scalar(
        select(PatientPortalAccount)
        .where(
            PatientPortalAccount.username == normalized_username,
            PatientPortalAccount.clinic_id == clinic_id,
        )
        .with_for_update()
    )
    # An automated lockout must not block the reset path: it is the patient's only self-service
    # route back in, and completing a reset already clears the lock, zeroes the failure counters and
    # revokes every session. Requiring possession of the emailed token means this cannot help the
    # attacker who caused the lockout. A staff-initiated lock still blocks, as does a disabled
    # account via `status`.
    account_is_eligible = (
        account is not None
        and account.email == normalized_email
        and account.status == ACCOUNT_STATUS_ACTIVE
        and not lock_is_staff_initiated(account)
    )
    existing_reset_tokens = list(
        session.scalars(
            select(PatientPortalPasswordResetToken)
            .where(
                PatientPortalPasswordResetToken.account_id
                == (account.id if account_is_eligible and account is not None else 0),
                PatientPortalPasswordResetToken.status == PASSWORD_RESET_STATUS_PENDING,
            )
            .with_for_update()
        )
    )
    # Generate and hash a candidate on both paths. Together with the identical locked lookup and
    # pending-token query above, this keeps an unknown/wrong-email identity from returning before
    # the database and cryptographic work performed for a matching identity.
    reset_token_value = create_auth_token()
    reset_token_hash = hash_auth_token(
        reset_token_secret,
        "password_reset",
        reset_token_value,
    )
    if not account_is_eligible or account is None:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_REQUEST,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            client_reference_hash=client_reference_hash,
            reason=AUTH_REASON_INVALID_CREDENTIALS,
        )
        return PasswordResetRequestResult(reset_token=None, recipient=None)

    if any(
        not is_past(
            reset_token.created_at + policy.password_reset_request_cooldown,
            now,
        )
        for reset_token in existing_reset_tokens
    ):
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_REQUEST,
            outcome=AUDIT_OUTCOME_THROTTLED,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            client_reference_hash=client_reference_hash,
        )
        return PasswordResetRequestResult(reset_token=None, recipient=None)
    for reset_token in existing_reset_tokens:
        reset_token.status = PASSWORD_RESET_STATUS_REVOKED

    reset_token = PatientPortalPasswordResetToken(
        account_id=account.id,
        token_hash=reset_token_hash,
        status=PASSWORD_RESET_STATUS_PENDING,
        created_at=now,
        expires_at=now + policy.password_reset_token_ttl,
        client_reference_hash=client_reference_hash,
    )
    session.add(reset_token)
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PASSWORD_RESET_REQUEST,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        client_reference_hash=client_reference_hash,
    )
    return PasswordResetRequestResult(
        reset_token=reset_token_value,
        recipient=account.email,
        reset_token_id=reset_token.id,
        account_id=account.id,
    )


def record_password_reset_delivery_outcome(
    session: Session,
    *,
    result: PasswordResetRequestResult,
    outcome: str,
    revoke_token_on_failure: bool = True,
    reason: str = MFA_DELIVERY_METHOD_EMAIL,
) -> None:
    if outcome not in {AUDIT_OUTCOME_SUCCESS, AUDIT_OUTCOME_FAILURE}:
        raise ValueError("delivery outcome must be success or failure")
    if result.reset_token_id is None or result.account_id is None:
        raise PasswordResetTokenInvalidError()

    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == result.account_id)
        .with_for_update()
    )
    reset_record = session.scalar(
        select(PatientPortalPasswordResetToken)
        .where(PatientPortalPasswordResetToken.id == result.reset_token_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if reset_record is None or account is None or reset_record.account_id != account.id:
        raise PasswordResetTokenInvalidError()
    if (
        outcome == AUDIT_OUTCOME_FAILURE
        and revoke_token_on_failure
        and reset_record.status == PASSWORD_RESET_STATUS_PENDING
    ):
        reset_record.status = PASSWORD_RESET_STATUS_REVOKED

    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PASSWORD_RESET_DELIVERY,
        outcome=outcome,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=reason,
    )


def complete_password_reset(
    session: Session,
    *,
    reset_token: str,
    new_password: str,
    reset_token_secret: str,
    clinic_id: str,
) -> PatientPortalAccount:
    now = utc_now()
    token_hash = hash_auth_token(reset_token_secret, "password_reset", reset_token)
    # Scope the lookup itself by the owning account's clinic so a foreign-clinic token is simply
    # never found here, rather than being located and then revoked by an unrelated runtime.
    reset_locator = session.execute(
        select(
            PatientPortalPasswordResetToken.id,
            PatientPortalPasswordResetToken.account_id,
        )
        .join(
            PatientPortalAccount,
            PatientPortalAccount.id == PatientPortalPasswordResetToken.account_id,
        )
        .where(
            PatientPortalPasswordResetToken.token_hash == token_hash,
            PatientPortalAccount.clinic_id == clinic_id,
        )
    ).one_or_none()
    if reset_locator is None:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_COMPLETE,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_INVALID_RESET_TOKEN,
        )
        raise PasswordResetTokenInvalidError()

    account = session.scalar(
        select(PatientPortalAccount)
        .where(PatientPortalAccount.id == reset_locator.account_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    reset_record = session.scalar(
        select(PatientPortalPasswordResetToken)
        .where(
            PatientPortalPasswordResetToken.id == reset_locator.id,
            PatientPortalPasswordResetToken.token_hash == token_hash,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        reset_record is None
        or reset_record.status != PASSWORD_RESET_STATUS_PENDING
        or is_past(reset_record.expires_at, now)
    ):
        if reset_record is not None and reset_record.status == PASSWORD_RESET_STATUS_PENDING:
            reset_record.status = PASSWORD_RESET_STATUS_REVOKED
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_COMPLETE,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_INVALID_RESET_TOKEN,
        )
        raise PasswordResetTokenInvalidError()

    if (
        account is None
        or reset_record.account_id != account.id
        or account.status != ACCOUNT_STATUS_ACTIVE
        # Mirrors the eligibility rule in request_password_reset: an automated lockout is cleared by
        # the assignment below, a staff-initiated lock is not self-recoverable.
        or lock_is_staff_initiated(account)
    ):
        reset_record.status = PASSWORD_RESET_STATUS_REVOKED
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PASSWORD_RESET_COMPLETE,
            outcome=AUDIT_OUTCOME_FAILURE,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            reason=AUTH_REASON_INVALID_RESET_TOKEN,
        )
        raise PasswordResetTokenInvalidError()

    validate_password(
        new_password,
        context_values=(account.username, account.email, account.clinic_id),
    )
    account.password_hash = hash_password(new_password)
    account.password_updated_at = now
    account.failed_login_count = 0
    account.failed_mfa_count = 0
    account.locked_at = None
    account.locked_by = None
    account.locked_by_id = None
    account.force_password_reset = False
    account.updated_at = now
    reset_record.status = PASSWORD_RESET_STATUS_USED
    reset_record.used_at = now
    revoke_pending_contact_change(session, account.id)
    revoke_account_sessions(
        session,
        account.id,
        reason=SESSION_REVOKED_REASON_PASSWORD_RESET,
        now=now,
    )
    cancel_pending_mfa_challenges(session, account.id, now=now)
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PASSWORD_RESET_COMPLETE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=account.username,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
    )
    return account


def authenticate_session_token(
    session: Session,
    *,
    clinic_id: str,
    session_token: str,
    session_token_secret: str,
    idle_timeout: timedelta,
) -> AuthenticatedPortalSession:
    if idle_timeout <= timedelta(0):
        raise ValueError("idle_timeout must be positive")
    now = utc_now()
    portal_session = session.scalar(
        select(PatientPortalSession)
        .join(PatientPortalAccount, PatientPortalAccount.id == PatientPortalSession.account_id)
        .where(
            PatientPortalAccount.clinic_id == clinic_id,
            PatientPortalSession.token_hash
            == hash_auth_token(session_token_secret, "session", session_token),
        )
    )
    if (
        portal_session is None
        or portal_session.revoked_at is not None
        or is_past(portal_session.expires_at, now)
    ):
        raise PortalSessionInvalidError()
    last_seen_at = portal_session.last_seen_at or portal_session.created_at
    if is_past(last_seen_at + idle_timeout, now):
        portal_session.revoked_at = now
        portal_session.revoked_reason = SESSION_REVOKED_REASON_IDLE_TIMEOUT
        raise PortalSessionInvalidError()

    account = session.get(PatientPortalAccount, portal_session.account_id)
    if (
        account is None
        or account.status != ACCOUNT_STATUS_ACTIVE
        # Anonymous password guesses create a time-boxed automated lock but deliberately leave
        # existing sessions alive. Staff locks and MFA-failure locks remain session-killing; the
        # latter carries force_password_reset=True.
        or (account.locked_at is not None and lock_is_staff_initiated(account))
        or account.force_password_reset
    ):
        portal_session.revoked_at = now
        portal_session.revoked_reason = AUTH_REASON_ACCOUNT_LOCKED
        raise PortalSessionInvalidError()

    last_seen_cutoff = now - min(SESSION_LAST_SEEN_UPDATE_INTERVAL, idle_timeout / 2)
    written = session.execute(
        update(PatientPortalSession)
        .where(
            PatientPortalSession.id == portal_session.id,
            PatientPortalSession.revoked_at.is_(None),
            or_(
                PatientPortalSession.last_seen_at.is_(None),
                PatientPortalSession.last_seen_at < last_seen_cutoff,
            ),
        )
        .values(last_seen_at=now)
        .execution_options(synchronize_session="fetch")
    )
    return AuthenticatedPortalSession(
        account=account,
        portal_session=portal_session,
        last_seen_at=now if written.rowcount else last_seen_at,
    )


def idle_remaining_seconds(
    authenticated_session: AuthenticatedPortalSession,
    *,
    idle_timeout: timedelta,
    now: datetime | None = None,
) -> int:
    """Whole seconds before this session ends, whichever limit comes first.

    The idle limit counts from the last moment the server saw the session; the absolute lifetime
    (`expires_at`) is never moved by anything and also ends it. A number of seconds, not a time,
    so that a patient's clock cannot make the page wrong. Never negative.
    """
    current = now or utc_now()
    portal_session = authenticated_session.portal_session
    last_seen_at = (
        authenticated_session.last_seen_at
        or portal_session.last_seen_at
        or portal_session.created_at
    )
    idle_ends = _as_utc(last_seen_at) + idle_timeout
    session_ends = _as_utc(portal_session.expires_at)
    remaining = min(idle_ends, session_ends) - _as_utc(current)
    return max(0, int(remaining.total_seconds()))


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def keep_session_alive(
    session: Session,
    *,
    clinic_id: str,
    session_token: str,
    session_token_secret: str,
    idle_timeout: timedelta,
) -> AuthenticatedPortalSession:
    """Restart the idle clock now, for the page's keep-alive (any activity on the page).

    Authenticates first, so a dead, revoked, idle-expired or locked session gets the same refusal
    (and the same idle revoke) as any other request. Only `last_seen_at` moves: `expires_at`, the
    absolute lifetime, is never extended. The write is skipped when the stored moment is already
    less than `SESSION_KEEPALIVE_MIN_INTERVAL` old, so a page that sends one per interaction costs
    the database at most one write per interval per session.
    """
    authenticated = authenticate_session_token(
        session,
        clinic_id=clinic_id,
        session_token=session_token,
        session_token_secret=session_token_secret,
        idle_timeout=idle_timeout,
    )
    now = utc_now()
    last_seen_at = authenticated.last_seen_at or authenticated.portal_session.created_at
    if _as_utc(now) - _as_utc(last_seen_at) < SESSION_KEEPALIVE_MIN_INTERVAL:
        return authenticated
    written = session.execute(
        update(PatientPortalSession)
        .where(
            PatientPortalSession.id == authenticated.portal_session.id,
            PatientPortalSession.revoked_at.is_(None),
        )
        .values(last_seen_at=now)
        .execution_options(synchronize_session="fetch")
    )
    if not written.rowcount:
        raise PortalSessionInvalidError()
    return AuthenticatedPortalSession(
        account=authenticated.account,
        portal_session=authenticated.portal_session,
        last_seen_at=now,
    )


def logout_patient_session(
    session: Session,
    *,
    clinic_id: str,
    session_token: str,
    session_token_secret: str,
    idle_timeout: timedelta,
) -> None:
    authenticated_session = authenticate_session_token(
        session,
        clinic_id=clinic_id,
        session_token=session_token,
        session_token_secret=session_token_secret,
        idle_timeout=idle_timeout,
    )
    portal_session = session.scalar(
        select(PatientPortalSession)
        .where(PatientPortalSession.id == authenticated_session.portal_session.id)
        .with_for_update()
    )
    if portal_session is None or portal_session.revoked_at is not None:
        raise PortalSessionInvalidError()
    now = utc_now()
    portal_session.revoked_at = now
    portal_session.revoked_reason = SESSION_REVOKED_REASON_LOGOUT
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_SESSION_LOGOUT,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_PATIENT,
        actor=authenticated_session.account.username,
        clinic_id=authenticated_session.account.clinic_id,
        demographic_no=authenticated_session.account.demographic_no,
        account_id=authenticated_session.account.id,
    )


def unlock_patient_account(
    session: Session,
    account_id: int,
    actor: str,
    *,
    clinic_id: str | None = None,
    actor_id: str | None = None,
) -> PatientPortalAccount:
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor(actor if actor_id is None else actor_id)
    statement = select(PatientPortalAccount).where(PatientPortalAccount.id == account_id)
    if clinic_id is not None:
        statement = statement.where(
            PatientPortalAccount.clinic_id == normalize_clinic_id(clinic_id)
        )
    account = session.scalar(statement.with_for_update())
    if account is None:
        raise AccountNotFoundError()

    now = utc_now()
    account.failed_login_count = 0
    account.failed_mfa_count = 0
    account.locked_at = None
    account.locked_by = None
    account.locked_by_id = None
    account.force_password_reset = True
    account.updated_at = now
    revoke_account_sessions(
        session,
        account.id,
        reason=AUTH_REASON_FORCE_PASSWORD_RESET,
        now=now,
    )
    cancel_pending_mfa_challenges(session, account.id, now=now)
    revoke_pending_password_reset_tokens(session, account.id)
    revoke_pending_contact_change(session, account.id)
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_ACCOUNT_UNLOCK,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=AUTH_REASON_FORCE_PASSWORD_RESET,
    )
    return account


def set_patient_account_access(
    session: Session,
    account_id: int,
    actor: str,
    *,
    enabled: bool,
    clinic_id: str,
    actor_id: str | None = None,
    reason: str | None = None,
) -> PatientPortalAccount:
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor(actor if actor_id is None else actor_id)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_reason = (reason or "staff_action").strip()
    if not normalized_reason or len(normalized_reason) > 64:
        raise ValueError("reason must contain 1 to 64 characters")
    account = session.scalar(
        select(PatientPortalAccount)
        .where(
            PatientPortalAccount.id == account_id,
            PatientPortalAccount.clinic_id == normalized_clinic_id,
        )
        # FOR NO KEY UPDATE: the status change touches no key, and it must not conflict with
        # the key-share lock a booking writer's outbox insert takes on this row (deadlock).
        .with_for_update(key_share=True)
    )
    if account is None:
        raise AccountNotFoundError()

    now = utc_now()
    desired_status = ACCOUNT_STATUS_ACTIVE if enabled else ACCOUNT_STATUS_DISABLED
    if account.status != desired_status:
        account.status = desired_status
        account.updated_at = now
        if enabled:
            account.disabled_at = None
            account.disabled_by = None
            account.disabled_by_id = None
            account.disabled_reason = None
            account.force_password_reset = True
        else:
            account.disabled_at = now
            account.disabled_by = normalized_actor
            account.disabled_by_id = normalized_actor_id
            account.disabled_reason = normalized_reason
            revoke_account_sessions(
                session,
                account.id,
                reason=SESSION_REVOKED_REASON_ACCOUNT_DISABLED,
                now=now,
            )
            cancel_pending_mfa_challenges(session, account.id, now=now)
            revoke_pending_password_reset_tokens(session, account.id)
            revoke_pending_contact_change(session, account.id)

    record_audit_event(
        session,
        event_type=(AUDIT_EVENT_ACCOUNT_ENABLE if enabled else AUDIT_EVENT_ACCOUNT_DISABLE),
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        account_id=account.id,
        reason=normalized_reason,
    )
    return account
