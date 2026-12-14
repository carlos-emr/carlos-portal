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

"""Patient portal invites: creating, preparing, resending and revoking them.

Owns the invite lifecycle for one clinic's patients:
- create and list;
- a two-step "prepare, then activate after CARLOS has durably recorded the email job";
- resend, which supersedes the old token only when the new one is committed;
- revoke.

A patient has at most one pending invite or first preparation, guarded by the database as well as
the checks here, and retries of a preparation get their own token back, audited. Only the token's
hash is stored for lookup. A prepared token waiting for CARLOS is kept encrypted (AES-GCM) under a
configured key and disclosed only to a retry of its own operation. The identity proof is stored as
salted hashes, carried to a replacement invite, and wiped once nothing will check it again. Audit
rows name a staff member or the system as actor, never a patient. Redeeming an invite is
`accounts`.
"""

from collections.abc import Mapping
from datetime import UTC, timedelta
from hashlib import sha256
from secrets import token_bytes, token_urlsafe

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.identity import (
    IdentityProof,
    build_identity_hashes,
    reject_control_characters,
    validate_identity_proof,
    verify_identity_proof,
)
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_STAFF,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_INVITE_CREATE,
    AUDIT_EVENT_INVITE_RESEND,
    AUDIT_EVENT_INVITE_REVOKE,
    AUDIT_EVENT_STAFF_ACTION,
    AUDIT_OUTCOME_SUCCESS,
    IDENTITY_PROOF_HASH_VERSION,
    INVITE_STATUS_ACCEPTED,
    INVITE_STATUS_PENDING,
    INVITE_STATUS_PREPARED,
    INVITE_STATUS_REVOKED,
    INVITE_STATUS_SUPERSEDED,
    MAX_CLINIC_ID_LENGTH,
    MAX_DEMOGRAPHIC_NO,
    OUTBOX_NONCE_LENGTH,
    PatientPortalAccount,
    PatientPortalInvite,
    PatientPortalSignupRequest,
    utc_now,
)

INVITE_TOKEN_BYTES = 32
DEFAULT_INVITE_TTL = timedelta(days=7)
DEFAULT_INVITE_LIST_LIMIT = 10
MAX_INVITE_LIST_LIMIT = 100
MAX_ACTOR_LENGTH = 128
PROOF_SALT_BYTES = 16
INVITE_PREPARATION_KEY_INFO = b"carlos-patient-portal:invite-preparation:v1"
INVITE_PREPARATION_AAD = "carlos-patient-portal.invite-preparation.v1"


class AccountAlreadyExistsError(Exception):
    """Raised when a patient already has a portal account."""


class PendingInviteExistsError(Exception):
    """Raised when another request creates a pending invite first."""


class InviteNotFoundError(Exception):
    """Raised when an invite id does not exist."""


class RevokedInviteError(Exception):
    """Raised when a revoked invite cannot be reused."""


class AcceptedInviteError(Exception):
    """Raised when an accepted invite cannot be reused."""


class SupersededInviteError(Exception):
    """Raised when a superseded invite cannot be issued again."""


class InvitePreparationConflictError(Exception):
    """Raised when a delivery operation cannot safely prepare or activate an invite."""


class InvitePreparationInProgressError(InvitePreparationConflictError):
    """Raised when another delivery operation still holds the patient's preparation slot."""


class InvitePreparationKeyUnavailableError(Exception):
    """Raised when a prepared token's encryption key is no longer configured."""


def create_invite_token() -> str:
    return token_urlsafe(INVITE_TOKEN_BYTES)


def create_proof_salt() -> str:
    return token_urlsafe(PROOF_SALT_BYTES)


def wipe_identity_proof(invite: PatientPortalInvite) -> None:
    """Forget the invite's identity proof: its three hashes, salt and hash version, all at once.

    Each hash is one HMAC of a short value under a per-invite salt, so whoever holds the database
    and the proof secret can recover a date of birth at once and a health card number in minutes.
    A proof is therefore kept only while it can still be checked: once the invite is revoked or
    superseded, or accepted with no sign-up result still to be checked against it, the caller
    wipes it in the same transaction as that change. The five columns go together, as
    `ck_patient_portal_invites_proof_fields_complete` requires.
    """
    invite.proof_email_hash = None
    invite.proof_date_of_birth_hash = None
    invite.proof_health_card_hash = None
    invite.proof_salt = None
    invite.proof_hash_version = None


def open_signup_request_needs_proof(session: Session, invite: PatientPortalInvite) -> bool:
    """Whether a sign-up request still waiting for its result was given this invite.

    `record_signup_result` accepts a match on an accepted invite only after checking that the
    invite's proof is exactly what the patient typed on the request. A patient can activate before
    CARLOS reports that result, so an accepted invite keeps its proof until the result is recorded
    (which wipes it) or the request is purged (after which transient cleanup wipes it).
    """
    return (
        session.scalar(
            select(PatientPortalSignupRequest.id).where(
                PatientPortalSignupRequest.prepared_invite_id == invite.id,
                PatientPortalSignupRequest.result.is_(None),
            )
        )
        is not None
    )


def normalize_clinic_id(clinic_id: str) -> str:
    normalized_clinic_id = clinic_id.strip()
    if not normalized_clinic_id:
        raise ValueError("clinic_id must not be blank")
    if len(normalized_clinic_id) > MAX_CLINIC_ID_LENGTH:
        raise ValueError(f"clinic_id must be {MAX_CLINIC_ID_LENGTH} characters or fewer")
    return normalized_clinic_id


def normalize_staff_actor(actor: str) -> str:
    normalized_actor = actor.strip()
    if not normalized_actor:
        raise ValueError("actor must not be blank")
    if len(normalized_actor) > MAX_ACTOR_LENGTH:
        raise ValueError(f"actor must be {MAX_ACTOR_LENGTH} characters or fewer")
    # Rejected here, on the way in, rather than only on the FHIR read path. The asymmetry was a
    # poison pill: this function accepted "O\x92Brien" from a CARLOS header, and
    # build_fhir_r4_document_reference then raised on every read, permanently 500ing that
    # patient's entire DocumentReference bundle and every Practitioner read with no
    # patient-side recovery. Failing at the write boundary makes it a 422 CARLOS can act on.
    reject_control_characters(normalized_actor, "actor")
    return normalized_actor


# Who an invite's audit rows may name as the actor: a staff member, or (for the sign-up job, which
# makes invites with no person involved) the system. Never a patient.
_INVITE_ACTOR_TYPES = frozenset({AUDIT_ACTOR_TYPE_STAFF, AUDIT_ACTOR_TYPE_SYSTEM})


def _checked_actor_type(actor_type: str) -> str:
    if actor_type not in _INVITE_ACTOR_TYPES:
        raise ValueError("actor_type must be staff or system")
    return actor_type


def normalize_staff_actor_id(actor_id: str | None, actor: str) -> str:
    return normalize_staff_actor(actor if actor_id is None else actor_id)


def validate_demographic_no(demographic_no: int) -> None:
    if not 0 < demographic_no <= MAX_DEMOGRAPHIC_NO:
        raise ValueError(f"demographic_no must be between 1 and {MAX_DEMOGRAPHIC_NO}")


def validate_list_pagination(limit: int, offset: int) -> None:
    if limit < 1 or limit > MAX_INVITE_LIST_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_INVITE_LIST_LIMIT}")
    if offset < 0 or offset > 100_000:
        raise ValueError("offset must be between 0 and 100000")


def hash_invite_token(token: str) -> str:
    """Hash an invite token for storage and lookup.

    Deliberately unkeyed, unlike `auth.hash_auth_token` and the identity-proof hashes in this file.
    The token is 32 random bytes, so an unkeyed digest is not brute-forceable, and keeping the
    lookup key independent of `PATIENT_PORTAL_IDENTITY_PROOF_SECRET` means rotating that secret
    invalidates only the proof comparison — an already-delivered invite link keeps resolving to its
    row and fails with a clean "details could not be verified" rather than "no such invite".
    """
    return sha256(token.encode("utf-8")).hexdigest()


def _invite_preparation_key(secret: str) -> bytes:
    normalized = secret.strip()
    if not normalized:
        raise ValueError("invite preparation encryption secret must not be blank")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=INVITE_PREPARATION_KEY_INFO,
    ).derive(normalized.encode("utf-8"))


def _invite_preparation_aad(invite: PatientPortalInvite) -> bytes:
    return (
        f"{INVITE_PREPARATION_AAD}:{invite.clinic_id}:"
        f"{invite.demographic_no}:{invite.delivery_operation_id}"
    ).encode()


def _protect_prepared_token(
    invite: PatientPortalInvite,
    token: str,
    *,
    encryption_secret: str,
    encryption_key_id: str,
) -> None:
    nonce = token_bytes(OUTBOX_NONCE_LENGTH)
    invite.encrypted_invite_token = AESGCM(_invite_preparation_key(encryption_secret)).encrypt(
        nonce, token.encode(), _invite_preparation_aad(invite)
    )
    invite.invite_token_nonce = nonce
    invite.invite_token_key_id = encryption_key_id


def _disclose_prepared_token(
    invite: PatientPortalInvite,
    *,
    encryption_keys: Mapping[str, str],
) -> str:
    if _is_expired(invite):
        raise InvitePreparationConflictError()
    key_id = invite.invite_token_key_id
    if key_id is None or key_id not in encryption_keys:
        raise InvitePreparationKeyUnavailableError()
    if invite.encrypted_invite_token is None or invite.invite_token_nonce is None:
        raise InvitePreparationConflictError()
    try:
        token = AESGCM(_invite_preparation_key(encryption_keys[key_id])).decrypt(
            invite.invite_token_nonce,
            invite.encrypted_invite_token,
            _invite_preparation_aad(invite),
        )
        return token.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError):
        raise InvitePreparationKeyUnavailableError() from None


def patient_has_account(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
) -> bool:
    return (
        session.scalar(
            select(PatientPortalAccount.id).where(
                PatientPortalAccount.clinic_id == clinic_id,
                PatientPortalAccount.demographic_no == demographic_no,
            )
        )
        is not None
    )


def revoke_pending_invites_for_patient(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    actor: str,
    actor_id: str | None = None,
) -> None:
    normalized_actor_id = normalize_staff_actor_id(actor_id, actor)
    now = utc_now()
    pending_invites = list(
        session.scalars(
            select(PatientPortalInvite)
            .where(
                PatientPortalInvite.clinic_id == clinic_id,
                PatientPortalInvite.demographic_no == demographic_no,
                PatientPortalInvite.status == INVITE_STATUS_PENDING,
            )
            .with_for_update()
        )
    )
    for invite in pending_invites:
        invite.status = INVITE_STATUS_REVOKED
        invite.revoked_at = now
        invite.revoked_by = actor
        invite.revoked_by_id = normalized_actor_id
        wipe_identity_proof(invite)
        invite.updated_at = now
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_INVITE_REVOKE,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_STAFF,
            actor=actor,
            actor_id=normalized_actor_id,
            clinic_id=clinic_id,
            demographic_no=demographic_no,
            invite_id=invite.id,
            reason="replaced_by_new_invite",
        )


def create_invite(
    session: Session,
    demographic_no: int,
    actor: str,
    *,
    identity_proof: IdentityProof,
    proof_secret: str,
    clinic_id: str = "default",
    actor_id: str | None = None,
) -> tuple[PatientPortalInvite, str]:
    validate_demographic_no(demographic_no)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    if not proof_secret or not proof_secret.strip():
        raise ValueError("proof_secret must not be blank")
    proof_salt = create_proof_salt()
    proof_hashes = build_identity_hashes(identity_proof, proof_secret, proof_salt)

    if patient_has_account(
        session,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
    ):
        raise AccountAlreadyExistsError()
    revoke_pending_invites_for_patient(
        session,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
    )
    # A first preparation reserves the pending slot. Report a live one accurately rather than as
    # a pending invite, and retire one that can no longer be committed.
    _release_preparation_slot(
        session,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        first_preparations_only=True,
    )
    if patient_has_account(
        session,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
    ):
        raise AccountAlreadyExistsError()

    invite_token = create_invite_token()
    now = utc_now()
    invite = PatientPortalInvite(
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        token_hash=hash_invite_token(invite_token),
        status=INVITE_STATUS_PENDING,
        created_by=normalized_actor,
        created_by_id=normalized_actor_id,
        created_at=now,
        updated_at=now,
        sent_count=1,
        last_sent_at=now,
        last_sent_by=normalized_actor,
        last_sent_by_id=normalized_actor_id,
        expires_at=now + DEFAULT_INVITE_TTL,
        proof_salt=proof_salt,
        proof_hash_version=IDENTITY_PROOF_HASH_VERSION,
        **proof_hashes,
    )
    try:
        with session.begin_nested():
            session.add(invite)
            session.flush()
    except IntegrityError as exc:
        # Another request took the patient's slot after the checks above: either a pending invite
        # or a first preparation. Report whichever it was.
        if _first_preparation_holds_slot(
            session, clinic_id=normalized_clinic_id, demographic_no=demographic_no
        ):
            raise InvitePreparationInProgressError() from exc
        raise PendingInviteExistsError() from exc
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_INVITE_CREATE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        invite_id=invite.id,
    )
    return invite, invite_token


def get_invite(
    session: Session,
    invite_id: int,
    *,
    clinic_id: str | None = None,
    lock: bool = False,
) -> PatientPortalInvite:
    statement = select(PatientPortalInvite).where(PatientPortalInvite.id == invite_id)
    if clinic_id is not None:
        statement = statement.where(PatientPortalInvite.clinic_id == normalize_clinic_id(clinic_id))
    if lock:
        statement = statement.with_for_update()
    invite = session.scalar(statement)
    if invite is None:
        raise InviteNotFoundError()
    return invite


def list_invites(
    session: Session,
    demographic_no: int | None = None,
    limit: int = DEFAULT_INVITE_LIST_LIMIT,
    offset: int = 0,
    *,
    clinic_id: str = "default",
) -> list[PatientPortalInvite]:
    validate_list_pagination(limit, offset)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    statement = select(PatientPortalInvite).where(
        PatientPortalInvite.clinic_id == normalized_clinic_id
    )
    if demographic_no is not None:
        validate_demographic_no(demographic_no)
        statement = statement.where(PatientPortalInvite.demographic_no == demographic_no)
    statement = statement.order_by(
        desc(PatientPortalInvite.created_at),
        desc(PatientPortalInvite.id),
    )
    return list(session.scalars(statement.offset(offset).limit(limit)))


def _prepared_for_operation(
    session: Session,
    *,
    clinic_id: str,
    delivery_operation_id: str,
    lock: bool = False,
) -> PatientPortalInvite | None:
    statement = select(PatientPortalInvite).where(
        PatientPortalInvite.clinic_id == clinic_id,
        PatientPortalInvite.delivery_operation_id == delivery_operation_id,
    )
    if lock:
        statement = statement.with_for_update()
    return session.scalar(statement)


def _new_prepared_invite(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    actor: str,
    actor_id: str,
    delivery_operation_id: str,
    proof_hashes: dict[str, str],
    proof_salt: str,
    proof_hash_version: str,
    encryption_secret: str,
    encryption_key_id: str,
    supersedes_invite_id: int | None,
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> tuple[PatientPortalInvite, str]:
    invite_token = create_invite_token()
    now = utc_now()
    invite = PatientPortalInvite(
        clinic_id=clinic_id,
        demographic_no=demographic_no,
        token_hash=hash_invite_token(invite_token),
        status=INVITE_STATUS_PREPARED,
        created_by=actor,
        created_by_id=actor_id,
        created_at=now,
        updated_at=now,
        sent_count=1,
        last_sent_at=now,
        last_sent_by=actor,
        last_sent_by_id=actor_id,
        expires_at=now + DEFAULT_INVITE_TTL,
        proof_salt=proof_salt,
        proof_hash_version=proof_hash_version,
        supersedes_invite_id=supersedes_invite_id,
        delivery_operation_id=delivery_operation_id,
        **proof_hashes,
    )
    _protect_prepared_token(
        invite,
        invite_token,
        encryption_secret=encryption_secret,
        encryption_key_id=encryption_key_id,
    )
    session.add(invite)
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_STAFF_ACTION,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=actor_type,
        actor=actor,
        actor_id=actor_id,
        clinic_id=clinic_id,
        demographic_no=demographic_no,
        invite_id=invite.id,
        resource_type="invite_preparation",
        reason="delivery_pending",
    )
    return invite, invite_token


def _redisclose_prepared_token(
    session: Session,
    prepared: PatientPortalInvite,
    *,
    actor: str,
    actor_id: str,
    encryption_keys: Mapping[str, str],
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> str:
    """Return a prepared token to a retry of its own operation and audit the disclosure."""
    invite_token = _disclose_prepared_token(prepared, encryption_keys=encryption_keys)
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_STAFF_ACTION,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=actor_type,
        actor=actor,
        actor_id=actor_id,
        clinic_id=prepared.clinic_id,
        demographic_no=prepared.demographic_no,
        invite_id=prepared.id,
        resource_type="invite_preparation",
        reason="token_redisclosed",
    )
    return invite_token


def _retry_first_preparation(
    session: Session,
    existing: PatientPortalInvite,
    *,
    demographic_no: int,
    actor: str,
    actor_id: str,
    identity_proof: IdentityProof,
    proof_secret: str,
    encryption_keys: Mapping[str, str],
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> tuple[PatientPortalInvite, str]:
    """Answer a repeated first preparation, whether it was found up front or lost the insert.

    Only the staff member who prepared the invite, repeating the same patient and identity
    details, gets the token back.
    """
    if (
        existing.status != INVITE_STATUS_PREPARED
        or existing.demographic_no != demographic_no
        or existing.created_by_id != actor_id
        or existing.supersedes_invite_id is not None
        or not verify_identity_proof(
            identity_proof,
            proof_secret,
            salt=existing.proof_salt,
            email_hash=existing.proof_email_hash,
            date_of_birth_hash=existing.proof_date_of_birth_hash,
            health_card_hash=existing.proof_health_card_hash,
        )
    ):
        raise InvitePreparationConflictError()
    return existing, _redisclose_prepared_token(
        session,
        existing,
        actor=actor,
        actor_id=actor_id,
        encryption_keys=encryption_keys,
        actor_type=actor_type,
    )


def _require_resend_retry(existing: PatientPortalInvite, *, invite_id: int, actor_id: str) -> None:
    """Reject a repeated resend preparation from another staff member or for another invite."""
    if (
        existing.status != INVITE_STATUS_PREPARED
        or existing.created_by_id != actor_id
        or existing.supersedes_invite_id != invite_id
    ):
        raise InvitePreparationConflictError()


def _is_expired(invite: PatientPortalInvite) -> bool:
    comparable_expiry = invite.expires_at
    if comparable_expiry.tzinfo is None:
        comparable_expiry = comparable_expiry.replace(tzinfo=UTC)
    return comparable_expiry <= utc_now()


def _preparation_is_abandoned(session: Session, prepared: PatientPortalInvite) -> bool:
    """Whether a prepared invite can never be committed.

    Commit rejects an expired preparation and a resend whose original is no longer pending, and
    no transition returns an invite to pending, so both states are permanent. The caller holds
    the preparation's row lock, which excludes a concurrent commit; the original is read without
    a lock to keep the prepared-then-original lock order used by commit and prepare retries.
    """
    if _is_expired(prepared):
        return True
    if prepared.supersedes_invite_id is None:
        return False
    original_status = session.scalar(
        select(PatientPortalInvite.status).where(
            PatientPortalInvite.id == prepared.supersedes_invite_id
        )
    )
    return original_status != INVITE_STATUS_PENDING


def _release_preparation_slot(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    actor: str,
    actor_id: str,
    delivery_operation_id: str | None = None,
    first_preparations_only: bool = False,
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> None:
    """Retire an abandoned preparation that would otherwise block a new invite for the patient.

    Only one invite per patient may be prepared, and a first preparation also reserves the
    pending slot. An abandoned preparation would hold those slots until transient cleanup, long
    after it stopped being committable, so it is revoked here instead. A preparation that can
    still be committed belongs to a live delivery and is never displaced.
    """
    statement = select(PatientPortalInvite).where(
        PatientPortalInvite.clinic_id == clinic_id,
        PatientPortalInvite.demographic_no == demographic_no,
        PatientPortalInvite.status == INVITE_STATUS_PREPARED,
    )
    if delivery_operation_id is not None:
        statement = statement.where(
            PatientPortalInvite.delivery_operation_id != delivery_operation_id
        )
    if first_preparations_only:
        statement = statement.where(PatientPortalInvite.supersedes_invite_id.is_(None))
    blocking = session.scalar(statement.with_for_update())
    if blocking is None:
        return
    if not _preparation_is_abandoned(session, blocking):
        raise InvitePreparationInProgressError()
    now = utc_now()
    blocking.status = INVITE_STATUS_REVOKED
    blocking.revoked_at = now
    blocking.revoked_by = actor
    blocking.revoked_by_id = actor_id
    blocking.encrypted_invite_token = None
    blocking.invite_token_nonce = None
    blocking.invite_token_key_id = None
    wipe_identity_proof(blocking)
    blocking.updated_at = now
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_INVITE_REVOKE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=actor_type,
        actor=actor,
        actor_id=actor_id,
        clinic_id=clinic_id,
        demographic_no=demographic_no,
        invite_id=blocking.id,
        reason="preparation_abandoned",
    )


def _first_preparation_holds_slot(session: Session, *, clinic_id: str, demographic_no: int) -> bool:
    """Whether a first preparation (not a resend) holds the patient's first-delivery slot."""
    return (
        session.scalar(
            select(PatientPortalInvite.id).where(
                PatientPortalInvite.clinic_id == clinic_id,
                PatientPortalInvite.demographic_no == demographic_no,
                PatientPortalInvite.status == INVITE_STATUS_PREPARED,
                PatientPortalInvite.supersedes_invite_id.is_(None),
            )
        )
        is not None
    )


def _preparation_insert_conflict(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    delivery_operation_id: str,
    first_preparation: bool,
) -> InvitePreparationConflictError | PendingInviteExistsError:
    """Classify a rejected insert: a concurrent request may have just taken the slot.

    For a first preparation that request may also be a legacy create, which leaves a pending
    invite. A resend always has a pending original, so only a first preparation checks for one.
    """
    concurrent = session.scalar(
        select(PatientPortalInvite.id).where(
            PatientPortalInvite.clinic_id == clinic_id,
            PatientPortalInvite.demographic_no == demographic_no,
            PatientPortalInvite.status == INVITE_STATUS_PREPARED,
            PatientPortalInvite.delivery_operation_id != delivery_operation_id,
        )
    )
    if concurrent is not None:
        return InvitePreparationInProgressError()
    if first_preparation:
        pending = session.scalar(
            select(PatientPortalInvite.id).where(
                PatientPortalInvite.clinic_id == clinic_id,
                PatientPortalInvite.demographic_no == demographic_no,
                PatientPortalInvite.status == INVITE_STATUS_PENDING,
            )
        )
        if pending is not None:
            return PendingInviteExistsError()
    return InvitePreparationConflictError()


def prepare_create_invite(
    session: Session,
    demographic_no: int,
    actor: str,
    *,
    delivery_operation_id: str,
    identity_proof: IdentityProof,
    proof_secret: str,
    encryption_secret: str,
    encryption_key_id: str,
    encryption_keys: Mapping[str, str],
    clinic_id: str = "default",
    actor_id: str | None = None,
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> tuple[PatientPortalInvite, str]:
    """Prepare a first invite without making it usable or replacing another token.

    Repeating the same operation returns the same one-time token while it remains prepared. This
    lets CARLOS recover when the HTTP response is lost before its durable email transaction is
    committed.
    """
    validate_demographic_no(demographic_no)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    actor_type = _checked_actor_type(actor_type)
    if not proof_secret or not proof_secret.strip():
        raise ValueError("proof_secret must not be blank")
    # Validate the proof up front, as before; only hashing it waits for a new preparation.
    validate_identity_proof(identity_proof)

    existing = _prepared_for_operation(
        session,
        clinic_id=normalized_clinic_id,
        delivery_operation_id=delivery_operation_id,
        lock=True,
    )
    if existing is not None:
        return _retry_first_preparation(
            session,
            existing,
            demographic_no=demographic_no,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            identity_proof=identity_proof,
            proof_secret=proof_secret,
            encryption_keys=encryption_keys,
            actor_type=actor_type,
        )

    if patient_has_account(session, clinic_id=normalized_clinic_id, demographic_no=demographic_no):
        raise AccountAlreadyExistsError()
    pending = session.scalar(
        select(PatientPortalInvite.id).where(
            PatientPortalInvite.clinic_id == normalized_clinic_id,
            PatientPortalInvite.demographic_no == demographic_no,
            PatientPortalInvite.status == INVITE_STATUS_PENDING,
        )
    )
    if pending is not None:
        raise PendingInviteExistsError()
    _release_preparation_slot(
        session,
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        delivery_operation_id=delivery_operation_id,
        actor_type=actor_type,
    )
    # Built only for a new preparation: a retry verifies against the stored proof instead.
    proof_salt = create_proof_salt()
    proof_hashes = build_identity_hashes(identity_proof, proof_secret, proof_salt)
    try:
        with session.begin_nested():
            return _new_prepared_invite(
                session,
                clinic_id=normalized_clinic_id,
                demographic_no=demographic_no,
                actor=normalized_actor,
                actor_id=normalized_actor_id,
                delivery_operation_id=delivery_operation_id,
                proof_hashes=proof_hashes,
                proof_salt=proof_salt,
                proof_hash_version=IDENTITY_PROOF_HASH_VERSION,
                encryption_secret=encryption_secret,
                encryption_key_id=encryption_key_id,
                supersedes_invite_id=None,
                actor_type=actor_type,
            )
    except IntegrityError as exc:
        # A retry sent while the first request was still in flight finds no row above and
        # loses the insert instead. It is still a retry, so it recovers the same token.
        raced = _prepared_for_operation(
            session,
            clinic_id=normalized_clinic_id,
            delivery_operation_id=delivery_operation_id,
            lock=True,
        )
        if raced is not None:
            return _retry_first_preparation(
                session,
                raced,
                demographic_no=demographic_no,
                actor=normalized_actor,
                actor_id=normalized_actor_id,
                identity_proof=identity_proof,
                proof_secret=proof_secret,
                encryption_keys=encryption_keys,
                actor_type=actor_type,
            )
        raise _preparation_insert_conflict(
            session,
            clinic_id=normalized_clinic_id,
            demographic_no=demographic_no,
            delivery_operation_id=delivery_operation_id,
            first_preparation=True,
        ) from exc


def prepare_resend_invite(
    session: Session,
    invite_id: int,
    actor: str,
    *,
    delivery_operation_id: str,
    encryption_secret: str,
    encryption_key_id: str,
    encryption_keys: Mapping[str, str],
    clinic_id: str = "default",
    actor_id: str | None = None,
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> tuple[PatientPortalInvite, str]:
    """Prepare a replacement while leaving the currently delivered token valid."""
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    actor_type = _checked_actor_type(actor_type)
    existing = _prepared_for_operation(
        session,
        clinic_id=normalized_clinic_id,
        delivery_operation_id=delivery_operation_id,
        lock=True,
    )
    if existing is not None:
        _require_resend_retry(existing, invite_id=invite_id, actor_id=normalized_actor_id)
    else:
        # Resolve the patient without locking the original: a blocking preparation must be
        # locked first, matching the prepared-then-original order used by commit.
        demographic_no = session.scalar(
            select(PatientPortalInvite.demographic_no).where(
                PatientPortalInvite.id == invite_id,
                PatientPortalInvite.clinic_id == normalized_clinic_id,
            )
        )
        if demographic_no is None:
            raise InviteNotFoundError()
        _release_preparation_slot(
            session,
            clinic_id=normalized_clinic_id,
            demographic_no=demographic_no,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            delivery_operation_id=delivery_operation_id,
            actor_type=actor_type,
        )

    invite = get_invite(session, invite_id, clinic_id=normalized_clinic_id, lock=True)
    if invite.status != INVITE_STATUS_PENDING:
        if invite.status == INVITE_STATUS_REVOKED:
            raise RevokedInviteError()
        if invite.status == INVITE_STATUS_ACCEPTED:
            raise AcceptedInviteError()
        raise SupersededInviteError()
    if existing is not None:
        return existing, _redisclose_prepared_token(
            session,
            existing,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            encryption_keys=encryption_keys,
            actor_type=actor_type,
        )
    if invite.proof_salt is None or invite.proof_hash_version is None:
        raise InvitePreparationConflictError()
    proof_hashes = {
        "proof_email_hash": invite.proof_email_hash,
        "proof_date_of_birth_hash": invite.proof_date_of_birth_hash,
        "proof_health_card_hash": invite.proof_health_card_hash,
    }
    if not all(proof_hashes.values()):
        raise InvitePreparationConflictError()
    try:
        with session.begin_nested():
            return _new_prepared_invite(
                session,
                clinic_id=normalized_clinic_id,
                demographic_no=invite.demographic_no,
                actor=normalized_actor,
                actor_id=normalized_actor_id,
                delivery_operation_id=delivery_operation_id,
                proof_hashes=proof_hashes,
                proof_salt=invite.proof_salt,
                # The copied hashes keep the version they were computed with.
                proof_hash_version=invite.proof_hash_version,
                encryption_secret=encryption_secret,
                encryption_key_id=encryption_key_id,
                supersedes_invite_id=invite.id,
                actor_type=actor_type,
            )
    except IntegrityError as exc:
        # A retry sent while the first request was still in flight loses the insert; recover
        # its token. This request already holds the original's lock, so the prepared row is
        # read unlocked: locking it here would invert the prepared-then-original order.
        raced = _prepared_for_operation(
            session,
            clinic_id=normalized_clinic_id,
            delivery_operation_id=delivery_operation_id,
        )
        if raced is not None:
            _require_resend_retry(raced, invite_id=invite_id, actor_id=normalized_actor_id)
            return raced, _redisclose_prepared_token(
                session,
                raced,
                actor=normalized_actor,
                actor_id=normalized_actor_id,
                encryption_keys=encryption_keys,
                actor_type=actor_type,
            )
        raise _preparation_insert_conflict(
            session,
            clinic_id=normalized_clinic_id,
            demographic_no=invite.demographic_no,
            delivery_operation_id=delivery_operation_id,
            first_preparation=False,
        ) from exc


def activate_prepared_invite(
    session: Session,
    invite_id: int,
    *,
    delivery_operation_id: str,
    delivery_reference: str,
    clinic_id: str,
    actor: str,
    actor_id: str | None = None,
    actor_type: str = AUDIT_ACTOR_TYPE_STAFF,
) -> PatientPortalInvite:
    """Atomically activate a prepared invite after CARLOS durably records its email job."""
    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    actor_type = _checked_actor_type(actor_type)
    invite = get_invite(session, invite_id, clinic_id=clinic_id, lock=True)
    if invite.delivery_operation_id != delivery_operation_id:
        raise InvitePreparationConflictError()
    if invite.status == INVITE_STATUS_PENDING:
        if invite.delivery_reference != delivery_reference:
            raise InvitePreparationConflictError()
        return invite
    if invite.status != INVITE_STATUS_PREPARED or _is_expired(invite):
        raise InvitePreparationConflictError()

    old_invite: PatientPortalInvite | None = None
    if invite.supersedes_invite_id is not None:
        old_invite = get_invite(
            session,
            invite.supersedes_invite_id,
            clinic_id=clinic_id,
            lock=True,
        )
        if old_invite.status != INVITE_STATUS_PENDING:
            raise InvitePreparationConflictError()
    else:
        old_invite = session.scalar(
            select(PatientPortalInvite)
            .where(
                PatientPortalInvite.clinic_id == invite.clinic_id,
                PatientPortalInvite.demographic_no == invite.demographic_no,
                PatientPortalInvite.status == INVITE_STATUS_PENDING,
                PatientPortalInvite.id != invite.id,
            )
            .with_for_update()
        )
        if old_invite is not None:
            raise InvitePreparationConflictError()

    try:
        with session.begin_nested():
            now = utc_now()
            if old_invite is not None:
                old_invite.status = INVITE_STATUS_SUPERSEDED
                # The replacement was prepared with its own copy of the proof.
                wipe_identity_proof(old_invite)
                old_invite.updated_at = now
                session.flush()
            invite.status = INVITE_STATUS_PENDING
            invite.delivery_reference = delivery_reference
            # The email is released now, so the patient's lifetime and the recorded send start
            # here rather than when the token was prepared.
            invite.expires_at = now + DEFAULT_INVITE_TTL
            invite.last_sent_at = now
            invite.last_sent_by = normalized_actor
            invite.last_sent_by_id = normalized_actor_id
            invite.encrypted_invite_token = None
            invite.invite_token_nonce = None
            invite.invite_token_key_id = None
            invite.updated_at = now
            session.flush()
    except IntegrityError as exc:
        raise InvitePreparationConflictError() from exc
    record_audit_event(
        session,
        event_type=(
            AUDIT_EVENT_INVITE_RESEND
            if invite.supersedes_invite_id is not None
            else AUDIT_EVENT_INVITE_CREATE
        ),
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=actor_type,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=invite.clinic_id,
        demographic_no=invite.demographic_no,
        invite_id=invite.id,
        resource_type="delivery_reference",
        resource_id=delivery_reference,
    )
    if old_invite is not None:
        # Invite rows are pruned long before audit events, so the replaced invite is recorded
        # here as the immediate resend path records it, not left to supersedes_invite_id.
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_STAFF_ACTION,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=actor_type,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            clinic_id=invite.clinic_id,
            demographic_no=invite.demographic_no,
            invite_id=invite.id,
            resource_type="superseded_invite",
            resource_id=str(old_invite.id),
            reason="delivery_committed",
        )
    return invite


def resend_invite(
    session: Session,
    invite_id: int,
    actor: str,
    *,
    clinic_id: str | None = None,
    actor_id: str | None = None,
) -> tuple[PatientPortalInvite, str]:
    invite = get_invite(session, invite_id, clinic_id=clinic_id, lock=True)
    if invite.status == INVITE_STATUS_PREPARED:
        raise InvitePreparationConflictError()
    if invite.status == INVITE_STATUS_REVOKED:
        raise RevokedInviteError()
    if invite.status == INVITE_STATUS_ACCEPTED:
        raise AcceptedInviteError()
    if invite.status == INVITE_STATUS_SUPERSEDED:
        raise SupersededInviteError()

    normalized_actor = normalize_staff_actor(actor)
    normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
    invite_token = create_invite_token()
    now = utc_now()
    # The replacement carries the proof forward; the superseded original keeps none of it.
    carried_proof = {
        "proof_email_hash": invite.proof_email_hash,
        "proof_date_of_birth_hash": invite.proof_date_of_birth_hash,
        "proof_health_card_hash": invite.proof_health_card_hash,
        "proof_salt": invite.proof_salt,
        "proof_hash_version": invite.proof_hash_version,
    }
    invite.status = INVITE_STATUS_SUPERSEDED
    wipe_identity_proof(invite)
    invite.updated_at = now
    session.flush()
    replacement = PatientPortalInvite(
        clinic_id=invite.clinic_id,
        demographic_no=invite.demographic_no,
        token_hash=hash_invite_token(invite_token),
        status=INVITE_STATUS_PENDING,
        created_by=normalized_actor,
        created_by_id=normalized_actor_id,
        created_at=now,
        updated_at=now,
        sent_count=1,
        last_sent_at=now,
        last_sent_by=normalized_actor,
        last_sent_by_id=normalized_actor_id,
        expires_at=now + DEFAULT_INVITE_TTL,
        **carried_proof,
        supersedes_invite_id=invite.id,
    )
    session.add(replacement)
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_INVITE_RESEND,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalized_actor_id,
        clinic_id=replacement.clinic_id,
        demographic_no=replacement.demographic_no,
        invite_id=replacement.id,
        resource_type="superseded_invite",
        resource_id=str(invite.id),
    )
    return replacement, invite_token


def revoke_invite(
    session: Session,
    invite_id: int,
    actor: str,
    *,
    clinic_id: str | None = None,
    actor_id: str | None = None,
) -> PatientPortalInvite:
    invite = get_invite(session, invite_id, clinic_id=clinic_id, lock=True)
    if invite.status == INVITE_STATUS_ACCEPTED:
        raise AcceptedInviteError()
    if invite.status == INVITE_STATUS_SUPERSEDED:
        raise SupersededInviteError()
    if invite.status != INVITE_STATUS_REVOKED:
        normalized_actor = normalize_staff_actor(actor)
        normalized_actor_id = normalize_staff_actor_id(actor_id, normalized_actor)
        now = utc_now()
        invite.status = INVITE_STATUS_REVOKED
        invite.revoked_at = now
        invite.revoked_by = normalized_actor
        invite.revoked_by_id = normalized_actor_id
        # A revoked preparation must not retain a recoverable one-time credential. The database
        # constraint also makes this erasure part of the state transition rather than cleanup.
        invite.encrypted_invite_token = None
        invite.invite_token_nonce = None
        invite.invite_token_key_id = None
        # Nor the identity proof: a revoked invite is never checked against it again.
        wipe_identity_proof(invite)
        invite.updated_at = now
        session.flush()
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_INVITE_REVOKE,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_STAFF,
            actor=normalized_actor,
            actor_id=normalized_actor_id,
            clinic_id=invite.clinic_id,
            demographic_no=invite.demographic_no,
            invite_id=invite.id,
        )
    return invite
