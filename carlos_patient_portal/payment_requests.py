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

"""Payment requests: a clinic asks a patient to pay an amount it recorded in CARLOS (Phase 0).

CARLOS creates a request through the internal API; the patient reads it after signing in, with the
clinic's own instructions for how to pay. The portal takes no payment and holds no card data: staff
record the payment in CARLOS, which then tells the portal the request is paid. A request is built
from a closed vocabulary and integers, never from staff text: an opaque invoice reference, the
amount due now in cents with its tax portion, a category, a due date and a status. What a payment
was for would tell a reader about the care, so it is not here.
"""

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.booking_offers import as_utc
from carlos_patient_portal.invites import (
    normalize_clinic_id,
    normalize_staff_actor,
    normalize_staff_actor_id,
    validate_demographic_no,
)
from carlos_patient_portal.job_identity import JobPrincipal
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_STAFF,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM,
    AUDIT_EVENT_PAYMENT_REQUEST_CREATE,
    AUDIT_EVENT_PAYMENT_REQUEST_LIST,
    AUDIT_EVENT_PAYMENT_REQUEST_PAID,
    AUDIT_EVENT_PAYMENT_REQUEST_READ,
    AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH,
    MAX_PAYMENT_AMOUNT_CENTS,
    MAX_PAYMENT_INVOICE_REF_LENGTH,
    MIN_PAYMENT_AMOUNT_CENTS,
    PAYMENT_REQUEST_CATEGORIES,
    PAYMENT_REQUEST_CURRENCY,
    PAYMENT_REQUEST_METHODS,
    PAYMENT_REQUEST_STATE_EXPIRED,
    PAYMENT_REQUEST_STATUS_PAID,
    PAYMENT_REQUEST_STATUS_READ,
    PAYMENT_REQUEST_STATUS_SENT,
    PAYMENT_REQUEST_STATUS_WITHDRAWN,
    PatientPortalAccount,
    PatientPortalPaymentRequest,
    utc_now,
)

# The staff list and the patient's messages are capped rather than paginated, as for booking
# prompts.
MAX_STAFF_PAYMENT_REQUEST_LIST = 100
MAX_PATIENT_PAYMENT_REQUEST_LIST = 50
# A due date is a plain date a person reads: today up to a year ahead.
MAX_DUE_DAYS_AHEAD = 365

# Audit `reason` of a signed settlement report that matched no request of the job's clinic.
PAYMENT_SETTLEMENT_REASON_NO_MATCH = "no_matching_request"

# Audit `reason`s of a settlement-job create the portal refused (Ben, 15 Dec 2026: the job's key
# may only create the replacement for a request it has just withdrawn). The first three are
# answered with the uniform 404, as for a settlement report that matched nothing; the others 409.
REPLACEMENT_REASON_NO_WITHDRAWN = "replaces_no_withdrawn_request"
REPLACEMENT_REASON_OTHER_PATIENT = "replaces_other_patient"
REPLACEMENT_REASON_OTHER_INVOICE = "replaces_other_invoice"
REPLACEMENT_REASON_ALREADY_REPLACED = "replaces_already_replaced"
REPLACEMENT_REASON_AMOUNT_ABOVE = "replaces_amount_above"
REPLACEMENT_REASON_OTHER_TERMS = "replaces_other_terms"
REPLACEMENT_REASON_OPERATION_IN_USE = "replaces_operation_in_use"
_REPLACEMENT_NOT_FOUND_REASONS = frozenset(
    {
        REPLACEMENT_REASON_NO_WITHDRAWN,
        REPLACEMENT_REASON_OTHER_PATIENT,
        REPLACEMENT_REASON_OTHER_INVOICE,
    }
)


@dataclass(frozen=True, slots=True)
class ReplacedRequest:
    """The request a settlement-job create replaces, as the job's withdraw answer named it."""

    operation_id: str
    invoice_ref: str
    request_id: int


class PaymentRequestNotFoundError(Exception):
    """Raised when a request does not exist in the caller's scope."""


class PaymentRequestPastDueError(ValueError):
    """No matching operation exists, and the clinic date precludes a later create."""


class PaymentRequestAccountUnavailableError(Exception):
    """Raised when the patient has no active portal account to receive a request."""


class PaymentRequestOperationConflictError(Exception):
    """Raised when an operation id or invoice reference is reused for a different request."""


class PaymentRequestStateConflictError(Exception):
    """Raised when a request's state cannot take the change (for example paying a withdrawn one)."""


class PaymentReplacementRefusedError(Exception):
    """A settlement-job create that is not the replacement of a request the job just withdrew.

    ``reason`` is one of the ``REPLACEMENT_REASON_*`` values, for the audit row; ``not_found``
    says whether the caller answers the uniform 404 (the named request did not match) or a 409.
    ``operation_in_use`` marks the one 409 that is a real operation conflict (the operation id
    already names another request), answered like any other; the other 409s say only that the
    replacement does not match the request it replaces. Nothing was stored.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.not_found = reason in _REPLACEMENT_NOT_FOUND_REASONS
        self.operation_in_use = reason == REPLACEMENT_REASON_OPERATION_IN_USE


@dataclass(frozen=True, slots=True)
class CreatedPaymentRequest:
    request: PatientPortalPaymentRequest
    created: bool


# Statuses that expiry does not override: a request that was paid or withdrawn stays so.
_STATUSES_THAT_DO_NOT_EXPIRE = frozenset(
    {PAYMENT_REQUEST_STATUS_PAID, PAYMENT_REQUEST_STATUS_WITHDRAWN}
)


def payment_request_state(
    request: PatientPortalPaymentRequest, *, now: datetime | None = None
) -> str:
    """The state CARLOS and the patient see: sent, read, paid, withdrawn, or expired.

    Expired is not stored: it is a sent or read request past its expiry.
    """
    if request.status in _STATUSES_THAT_DO_NOT_EXPIRE:
        return request.status
    if as_utc(request.expires_at) <= (now or utc_now()):
        return PAYMENT_REQUEST_STATE_EXPIRED
    return request.status


def _normalize_operation_id(operation_id: str) -> str:
    normalized = operation_id.strip()
    if not normalized or len(normalized) > MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH:
        raise ValueError(
            f"operation_id must be 1 to {MAX_BOOKING_PROMPT_OPERATION_ID_LENGTH} characters"
        )
    return normalized


def _normalize_invoice_ref(invoice_ref: str) -> str:
    """An opaque reference: letters, digits, dashes and underscores only, never free text."""
    normalized = invoice_ref.strip()
    if (
        not normalized
        or len(normalized) > MAX_PAYMENT_INVOICE_REF_LENGTH
        or not all(char.isascii() and (char.isalnum() or char in "-_") for char in normalized)
    ):
        raise ValueError("invoice_ref must be an opaque reference of letters, digits, - and _")
    return normalized


@dataclass(frozen=True, slots=True)
class _RequestValues:
    demographic_no: int
    invoice_ref: str
    category: str
    payment_method: str
    amount_cents: int
    tax_cents: int
    due_on: date

    def matches(self, request: PatientPortalPaymentRequest) -> bool:
        return (
            request.demographic_no == self.demographic_no
            and request.invoice_ref == self.invoice_ref
            and request.category == self.category
            and request.payment_method == self.payment_method
            and request.amount_cents == self.amount_cents
            and request.tax_cents == self.tax_cents
            and request.due_on == self.due_on
        )


def _request_for_operation(
    session: Session, *, clinic_id: str, operation_id: str
) -> PatientPortalPaymentRequest | None:
    return session.scalar(
        select(PatientPortalPaymentRequest)
        .where(
            PatientPortalPaymentRequest.clinic_id == clinic_id,
            PatientPortalPaymentRequest.operation_id == operation_id,
        )
        .with_for_update()
    )


def _expired_unseen(request: PatientPortalPaymentRequest, now: datetime) -> bool:
    """CARLOS never confirmed it and its window passed: the patient never saw it, and never will."""
    return (
        request.confirmed_at is None
        and request.status == PAYMENT_REQUEST_STATUS_SENT
        and payment_request_state(request, now=now) == PAYMENT_REQUEST_STATE_EXPIRED
    )


def _invoice_in_use(session: Session, *, clinic_id: str, invoice_ref: str, now: datetime) -> bool:
    """Whether another request for the invoice still stands.

    A request that expired unseen does not count: without this, a CARLOS that missed the confirm
    window (down, or its own save failed) could never send that invoice to the patient again.
    Every other request does, whatever its state, as before.
    """
    requests = session.scalars(
        select(PatientPortalPaymentRequest)
        .where(
            PatientPortalPaymentRequest.clinic_id == clinic_id,
            PatientPortalPaymentRequest.invoice_ref == invoice_ref,
        )
        .with_for_update()
    )
    return any(not _expired_unseen(request, now) for request in requests)


def _replaced_request(
    session: Session,
    job: JobPrincipal,
    *,
    clinic_id: str,
    replaces: ReplacedRequest | None,
    values: _RequestValues,
    existing: PatientPortalPaymentRequest | None,
) -> PatientPortalPaymentRequest:
    """The withdrawn request a settlement-job create replaces, or a refusal.

    Runs under the patient's account lock, which the job's withdraw also takes, so a withdraw and
    the create that follows it are seen in order. A repeat of the same replacement passes (the
    caller then returns the stored request); a second replacement of the same request does not.
    There is no time limit: CARLOS's 15-minute retry may finish a replacement the portal did not
    answer much later, and the request it names is still the one the job withdrew.
    """
    if replaces is None:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_NO_WITHDRAWN)
    predecessor = _request_for_operation(
        session, clinic_id=clinic_id, operation_id=replaces.operation_id
    )
    if predecessor is None or predecessor.id != replaces.request_id:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_NO_WITHDRAWN)
    if predecessor.demographic_no != values.demographic_no:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_OTHER_PATIENT)
    if predecessor.invoice_ref != replaces.invoice_ref:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_OTHER_INVOICE)
    # Withdrawn by this job: a request staff withdrew, or one still open or paid, is not the job's
    # to replace.
    if (
        predecessor.status != PAYMENT_REQUEST_STATUS_WITHDRAWN
        or predecessor.withdrawn_by_id != job.actor_id
    ):
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_NO_WITHDRAWN)
    successor = session.scalar(
        select(PatientPortalPaymentRequest)
        .where(PatientPortalPaymentRequest.replaces_request_id == predecessor.id)
        .with_for_update()
    )
    if successor is not None and (existing is None or successor.id != existing.id):
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_ALREADY_REPLACED)
    if existing is not None and successor is None:
        # The operation names some other request, not this one's replacement: refused like the
        # rest (409, with the same detail as any operation conflict), and audited.
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_OPERATION_IN_USE)
    if values.amount_cents > predecessor.amount_cents:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_AMOUNT_ABOVE)
    if values.category != predecessor.category or values.due_on > predecessor.due_on:
        raise PaymentReplacementRefusedError(REPLACEMENT_REASON_OTHER_TERMS)
    return predecessor


def record_refused_replacement(
    session: Session,
    principal: JobPrincipal,
    *,
    demographic_no: int,
    operation_id: str,
    reason: str,
) -> None:
    """The audit row of a settlement-job create the portal refused (``REPLACEMENT_REASON_*``).

    As for a settlement report that matched nothing: the job, its key and nonce, the clinic, the
    patient and the operation id the create named, never an invoice reference. The caller commits
    it before the refusal unwinds the request.
    """
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_CREATE,
        outcome=AUDIT_OUTCOME_FAILURE,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=principal.display_name,
        actor_id=principal.actor_id,
        clinic_id=principal.clinic_id,
        assertion_key_id=principal.key_id,
        assertion_id=principal.assertion_id,
        demographic_no=demographic_no,
        resource_type="payment_request",
        resource_id=operation_id,
        reason=reason,
    )


def _retry_result(
    request: PatientPortalPaymentRequest, values: _RequestValues
) -> CreatedPaymentRequest:
    """A repeated operation returns its request; the same id for a different request is refused."""
    if not values.matches(request):
        raise PaymentRequestOperationConflictError()
    return CreatedPaymentRequest(request=request, created=False)


def payment_account_conditions(
    clinic_id: str, demographic_no: int
) -> tuple[ColumnElement[bool], ...]:
    """Which account can receive a payment request: the patient's active account in this clinic."""
    return (
        PatientPortalAccount.clinic_id == clinic_id,
        PatientPortalAccount.demographic_no == demographic_no,
        PatientPortalAccount.status == ACCOUNT_STATUS_ACTIVE,
    )


def create_payment_request(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    operation_id: str,
    invoice_ref: str,
    category: str,
    payment_method: str,
    currency: str,
    amount_cents: int,
    tax_cents: int,
    due_on: date,
    created_by: str,
    created_by_id: str | None,
    ttl: timedelta,
    timezone_name: str = "UTC",
    lookup_only: bool = False,
    confirm_window: timedelta | None = None,
    today: date | None = None,
    now: datetime | None = None,
    job: JobPrincipal | None = None,
    replaces: ReplacedRequest | None = None,
) -> CreatedPaymentRequest:
    """Create a request in one transaction.

    Retrying the same operation returns the same request and writes nothing more. The same
    operation, or the same invoice reference, with different values is refused. A patient without
    an active account gets nothing stored, so CARLOS can tell staff to contact them another way.

    With ``confirm_window`` (CARLOS asked to confirm), the request is stored unconfirmed: the
    patient does not see it until CARLOS confirms it saved its own record
    (:func:`confirm_payment_request`, :func:`report_confirmed_operation`), and if no confirm comes
    within the window it expires unseen. Without it, the request is confirmed at once, as for a
    CARLOS from before the confirm. A retry returns the stored request either way.

    "Today" for the due date is the date in the clinic's time zone (``timezone_name``), not UTC:
    after about 19:00 in Ontario the UTC date is already tomorrow, and a due date of today must
    still be accepted then. ``today`` and ``now`` exist so a test can fix the clock.

    ``job`` is set when CARLOS's payment-settlement job asks, not a person: the replacement request
    for an invoice whose balance changed after a payment was saved. The staff rules apply, the
    audit row names the job (a system actor, with its key and nonce), and the job may create
    nothing but that replacement (Ben, 15 Dec 2026): ``replaces`` must name a request this job
    withdrew, for the same patient and the same invoice reference, with no replacement yet, and the
    new request asks no more than it did, in the same category and by no later a date. Anything
    else raises :class:`PaymentReplacementRefusedError` before anything is stored. CARLOS sends the
    invoice's new balance; the withdrawn request's amount is the bound the portal can check.
    """
    validate_demographic_no(demographic_no)
    if category not in PAYMENT_REQUEST_CATEGORIES:
        raise ValueError("category is not supported")
    if payment_method not in PAYMENT_REQUEST_METHODS:
        raise ValueError("payment_method is not supported")
    if currency != PAYMENT_REQUEST_CURRENCY:
        raise ValueError("currency is not supported")
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
        raise ValueError("amount_cents must be an integer")
    if isinstance(tax_cents, bool) or not isinstance(tax_cents, int):
        raise ValueError("tax_cents must be an integer")
    if not MIN_PAYMENT_AMOUNT_CENTS <= amount_cents <= MAX_PAYMENT_AMOUNT_CENTS:
        raise ValueError("amount_cents is out of range")
    if not 0 <= tax_cents <= amount_cents:
        raise ValueError("tax_cents must be between 0 and amount_cents")
    if ttl <= timedelta(0):
        raise ValueError("ttl must be positive")
    if confirm_window is not None and not timedelta(0) < confirm_window < ttl:
        raise ValueError("confirm_window must be positive and shorter than ttl")
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_operation_id = _normalize_operation_id(operation_id)
    normalized_invoice_ref = _normalize_invoice_ref(invoice_ref)
    normalized_created_by = normalize_staff_actor(created_by)
    normalized_created_by_id = normalize_staff_actor_id(created_by_id, normalized_created_by)
    values = _RequestValues(
        demographic_no=demographic_no,
        invoice_ref=normalized_invoice_ref,
        category=category,
        payment_method=payment_method,
        amount_cents=amount_cents,
        tax_cents=tax_cents,
        due_on=due_on,
    )

    # Serialize same-patient creates and probes before reading the operation and clinic clock.
    # A probe that reports a past-due miss must see any earlier writer's committed operation.
    account = session.scalar(
        select(PatientPortalAccount)
        .where(*payment_account_conditions(normalized_clinic_id, demographic_no))
        .with_for_update()
    )
    existing = _request_for_operation(
        session, clinic_id=normalized_clinic_id, operation_id=normalized_operation_id
    )
    replaced = None
    if job is not None:
        replaced = _replaced_request(
            session,
            job,
            clinic_id=normalized_clinic_id,
            replaces=replaces,
            values=values,
            existing=existing,
        )
    elif replaces is not None:
        raise ValueError("only the settlement job's create replaces a request")
    if existing is not None:
        return _retry_result(existing, values)
    now = now or utc_now()
    first_day = today or as_utc(now).astimezone(ZoneInfo(timezone_name)).date()
    if due_on < first_day:
        raise PaymentRequestPastDueError("due_on is before today")
    if lookup_only:
        raise PaymentRequestNotFoundError()
    if due_on > first_day + timedelta(days=MAX_DUE_DAYS_AHEAD):
        raise ValueError("due_on must be from today to a year ahead")
    # One request per invoice reference: a different operation for the same reference is a second
    # request for the same invoice, which staff withdraw and resend rather than stack. One that
    # expired unseen is not a request the patient has, so it does not stand in the way.
    if _invoice_in_use(
        session, clinic_id=normalized_clinic_id, invoice_ref=normalized_invoice_ref, now=now
    ):
        raise PaymentRequestOperationConflictError()

    if account is None:
        raise PaymentRequestAccountUnavailableError()

    request = PatientPortalPaymentRequest(
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        account_id=account.id,
        operation_id=normalized_operation_id,
        invoice_ref=normalized_invoice_ref,
        category=category,
        payment_method=payment_method,
        currency=currency,
        amount_cents=amount_cents,
        tax_cents=tax_cents,
        status=PAYMENT_REQUEST_STATUS_SENT,
        created_by=normalized_created_by,
        created_by_id=normalized_created_by_id,
        created_at=now,
        due_on=due_on,
        # Unconfirmed, the request lives only for the confirm window; the confirm extends it to ttl.
        expires_at=now + (confirm_window if confirm_window is not None else ttl),
        confirmed_at=None if confirm_window is not None else now,
        replaces_request_id=replaced.id if replaced is not None else None,
    )
    try:
        with session.begin_nested():
            session.add(request)
            session.flush()
    except IntegrityError:
        # A retry sent while the first request was in flight loses the insert; it returns the
        # request the first one created. A clash on the invoice reference alone is a conflict.
        raced = _request_for_operation(
            session, clinic_id=normalized_clinic_id, operation_id=normalized_operation_id
        )
        if raced is None:
            raise PaymentRequestOperationConflictError() from None
        return _retry_result(raced, values)

    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_CREATE,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM if job else AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_created_by,
        actor_id=normalized_created_by_id,
        clinic_id=normalized_clinic_id,
        assertion_key_id=job.key_id if job else None,
        assertion_id=job.assertion_id if job else None,
        demographic_no=demographic_no,
        account_id=account.id,
        resource_type="payment_request",
        resource_id=str(request.id),
    )
    return CreatedPaymentRequest(request=request, created=True)


def list_payment_requests(
    session: Session,
    *,
    clinic_id: str,
    demographic_no: int,
    actor: str,
    actor_id: str | None,
) -> list[PatientPortalPaymentRequest]:
    """The patient's requests, newest first, for staff; the listing itself is audited."""
    validate_demographic_no(demographic_no)
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(actor)
    requests = list(
        session.scalars(
            select(PatientPortalPaymentRequest)
            .where(
                PatientPortalPaymentRequest.clinic_id == normalized_clinic_id,
                PatientPortalPaymentRequest.demographic_no == demographic_no,
            )
            .order_by(
                PatientPortalPaymentRequest.created_at.desc(),
                PatientPortalPaymentRequest.id.desc(),
            )
            .limit(MAX_STAFF_PAYMENT_REQUEST_LIST)
        )
    )
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_LIST,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_STAFF,
        actor=normalized_actor,
        actor_id=normalize_staff_actor_id(actor_id, normalized_actor),
        clinic_id=normalized_clinic_id,
        demographic_no=demographic_no,
        resource_type="payment_request",
    )
    return requests


def _locked_request(
    session: Session, request_id: int, clinic_id: str
) -> PatientPortalPaymentRequest:
    request = session.scalar(
        select(PatientPortalPaymentRequest)
        .where(
            PatientPortalPaymentRequest.id == request_id,
            PatientPortalPaymentRequest.clinic_id == clinic_id,
        )
        .with_for_update()
    )
    if request is None:
        raise PaymentRequestNotFoundError()
    return request


def withdraw_payment_request(
    session: Session,
    request_id: int,
    *,
    clinic_id: str,
    withdrawn_by: str,
    withdrawn_by_id: str | None,
) -> PatientPortalPaymentRequest:
    """Withdraw a request, for example once the invoice changed. Withdrawing again is a no-op.

    A paid request cannot be withdrawn: the money is recorded, so it stays as a record of payment.
    """
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(withdrawn_by)
    normalized_actor_id = normalize_staff_actor_id(withdrawn_by_id, normalized_actor)
    request = _locked_request(session, request_id, normalized_clinic_id)
    if request.status == PAYMENT_REQUEST_STATUS_WITHDRAWN:
        return request
    if request.status == PAYMENT_REQUEST_STATUS_PAID:
        raise PaymentRequestStateConflictError()
    return _withdraw_locked_request(session, request, normalized_actor, normalized_actor_id)


def withdraw_operation(
    session: Session,
    principal: JobPrincipal,
    *,
    demographic_no: int,
    operation_id: str,
    invoice_ref: str,
    request_id: int | None,
) -> PatientPortalPaymentRequest:
    """CARLOS's settlement job withdraws the request its operation created.

    CARLOS does this when a payment saved there changed the invoice's balance while this request
    was still asking for the old amount; it then asks for the new balance with a new operation.
    Only the request whose clinic, patient and opaque references all match is touched, as for a
    settlement report. Withdrawing again is a no-op. A paid request is returned unchanged rather
    than refused: the payment stands, and CARLOS reads ``paid`` in the answer and sends no
    replacement.

    The patient's account is locked first, as a create locks it, so a create still in progress for
    this operation finishes before the lookup: a miss means the portal holds no such request, and
    CARLOS then sends no replacement (the job may not create a request it did not withdraw).
    """
    session.scalar(
        select(PatientPortalAccount)
        .where(*payment_account_conditions(principal.clinic_id, demographic_no))
        .with_for_update()
    )
    request = _request_for_operation(
        session, clinic_id=principal.clinic_id, operation_id=operation_id
    )
    if (
        request is None
        or request.demographic_no != demographic_no
        or request.invoice_ref != invoice_ref
        or (request_id is not None and request.id != request_id)
    ):
        raise PaymentRequestNotFoundError()
    if request.status in (PAYMENT_REQUEST_STATUS_WITHDRAWN, PAYMENT_REQUEST_STATUS_PAID):
        return request
    return _withdraw_locked_request(
        session, request, principal.display_name, principal.actor_id, principal
    )


def _withdraw_locked_request(
    session: Session,
    request: PatientPortalPaymentRequest,
    actor: str,
    actor_id: str,
    job: JobPrincipal | None = None,
) -> PatientPortalPaymentRequest:
    request.status = PAYMENT_REQUEST_STATUS_WITHDRAWN
    request.withdrawn_at = utc_now()
    request.withdrawn_by = actor
    request.withdrawn_by_id = actor_id
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_WITHDRAW,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM if job else AUDIT_ACTOR_TYPE_STAFF,
        actor=actor,
        actor_id=actor_id,
        clinic_id=request.clinic_id,
        assertion_key_id=job.key_id if job else None,
        assertion_id=job.assertion_id if job else None,
        demographic_no=request.demographic_no,
        account_id=request.account_id,
        resource_type="payment_request",
        resource_id=str(request.id),
    )
    return request


def mark_payment_request_paid(
    session: Session,
    request_id: int,
    *,
    clinic_id: str,
    paid_by: str,
    paid_by_id: str | None,
) -> PatientPortalPaymentRequest:
    """Record that CARLOS recorded the payment. Paying again is a no-op, so a retry is safe.

    A withdrawn request cannot be paid: staff withdrew it, so the payment belongs to a request the
    patient no longer sees; CARLOS must resend one. An expired but unpaid request can still be
    paid (the clinic took the money), and shows as paid.
    """
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(paid_by)
    normalized_actor_id = normalize_staff_actor_id(paid_by_id, normalized_actor)
    request = _locked_request(session, request_id, normalized_clinic_id)
    return _mark_locked_request_paid(session, request, normalized_actor, normalized_actor_id)


def report_paid_operation(
    session: Session,
    principal: JobPrincipal,
    *,
    demographic_no: int,
    operation_id: str,
    invoice_ref: str,
    request_id: int | None,
) -> PatientPortalPaymentRequest:
    """Only settle the existing request whose clinic, patient and opaque references match."""
    request = _request_for_operation(
        session, clinic_id=principal.clinic_id, operation_id=operation_id
    )
    if (
        request is None
        or request.demographic_no != demographic_no
        or request.invoice_ref != invoice_ref
        or (request_id is not None and request.id != request_id)
    ):
        raise PaymentRequestNotFoundError()
    if request.status == PAYMENT_REQUEST_STATUS_WITHDRAWN:
        return request
    return _mark_locked_request_paid(
        session, request, principal.display_name, principal.actor_id, principal
    )


def confirm_payment_request(
    session: Session,
    request_id: int,
    *,
    clinic_id: str,
    confirmed_by: str,
    confirmed_by_id: str | None,
    ttl: timedelta,
    now: datetime | None = None,
) -> PatientPortalPaymentRequest:
    """CARLOS saved its record of the request: from now on the patient sees it.

    Idempotent: confirming again changes nothing. A withdrawn, paid or expired request is returned
    unchanged and stays unseen; CARLOS reads its state from the answer and, for an expired one,
    sends a new request.
    """
    normalized_clinic_id = normalize_clinic_id(clinic_id)
    normalized_actor = normalize_staff_actor(confirmed_by)
    normalized_actor_id = normalize_staff_actor_id(confirmed_by_id, normalized_actor)
    request = _locked_request(session, request_id, normalized_clinic_id)
    return _confirm_locked_request(
        session, request, normalized_actor, normalized_actor_id, ttl, None, now
    )


def report_confirmed_operation(
    session: Session,
    principal: JobPrincipal,
    *,
    demographic_no: int,
    operation_id: str,
    invoice_ref: str,
    request_id: int | None,
    ttl: timedelta,
    now: datetime | None = None,
) -> PatientPortalPaymentRequest:
    """The hourly job's confirm of a request CARLOS saved: matched like a settlement report."""
    request = _request_for_operation(
        session, clinic_id=principal.clinic_id, operation_id=operation_id
    )
    if (
        request is None
        or request.demographic_no != demographic_no
        or request.invoice_ref != invoice_ref
        or (request_id is not None and request.id != request_id)
    ):
        raise PaymentRequestNotFoundError()
    return _confirm_locked_request(
        session, request, principal.display_name, principal.actor_id, ttl, principal, now
    )


def _confirm_locked_request(
    session: Session,
    request: PatientPortalPaymentRequest,
    actor: str,
    actor_id: str | None,
    ttl: timedelta,
    job: JobPrincipal | None,
    now: datetime | None,
) -> PatientPortalPaymentRequest:
    if ttl <= timedelta(0):
        raise ValueError("ttl must be positive")
    now = now or utc_now()
    if request.confirmed_at is not None or request.status in _STATUSES_THAT_DO_NOT_EXPIRE:
        return request
    if payment_request_state(request, now=now) == PAYMENT_REQUEST_STATE_EXPIRED:
        return request
    try:
        with session.begin_nested():
            request.confirmed_at = now
            request.expires_at = now + ttl
            session.flush()
    except IntegrityError:
        # Confirming would show a second request for an invoice another confirmed request holds
        # (the partial unique index). Create refuses that, so only a race reaches here.
        session.refresh(request)
        raise PaymentRequestStateConflictError() from None
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_CONFIRM,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM if job else AUDIT_ACTOR_TYPE_STAFF,
        actor=actor,
        actor_id=actor_id,
        clinic_id=request.clinic_id,
        assertion_key_id=job.key_id if job else None,
        assertion_id=job.assertion_id if job else None,
        demographic_no=request.demographic_no,
        account_id=request.account_id,
        resource_type="payment_request",
        resource_id=str(request.id),
    )
    return request


def record_unmatched_settlement(
    session: Session,
    principal: JobPrincipal,
    *,
    demographic_no: int,
    operation_id: str,
    event_type: str = AUDIT_EVENT_PAYMENT_REQUEST_PAID,
) -> None:
    """Leave a trace of a signed report that settled nothing, so probing with a job key shows.

    ``event_type`` names the report: a settlement (paid, the default) or a late confirm.

    The caller answers the same uniform 404 as before; this only adds the audit row. It stores
    the job, its key and nonce, the clinic, the patient and the operation id the report named,
    and never the invoice reference. The caller commits it before the 404 unwinds the request.
    """
    record_audit_event(
        session,
        event_type=event_type,
        outcome=AUDIT_OUTCOME_FAILURE,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
        actor=principal.display_name,
        actor_id=principal.actor_id,
        clinic_id=principal.clinic_id,
        assertion_key_id=principal.key_id,
        assertion_id=principal.assertion_id,
        demographic_no=demographic_no,
        resource_type="payment_request",
        resource_id=operation_id,
        reason=PAYMENT_SETTLEMENT_REASON_NO_MATCH,
    )


def _mark_locked_request_paid(
    session: Session,
    request: PatientPortalPaymentRequest,
    actor: str,
    actor_id: str,
    job: JobPrincipal | None = None,
) -> PatientPortalPaymentRequest:
    if request.status == PAYMENT_REQUEST_STATUS_PAID:
        return request
    if request.status == PAYMENT_REQUEST_STATUS_WITHDRAWN:
        raise PaymentRequestStateConflictError()
    request.status = PAYMENT_REQUEST_STATUS_PAID
    request.paid_at = utc_now()
    session.flush()
    record_audit_event(
        session,
        event_type=AUDIT_EVENT_PAYMENT_REQUEST_PAID,
        outcome=AUDIT_OUTCOME_SUCCESS,
        actor_type=AUDIT_ACTOR_TYPE_SYSTEM if job else AUDIT_ACTOR_TYPE_STAFF,
        actor=actor,
        actor_id=actor_id,
        clinic_id=request.clinic_id,
        assertion_key_id=job.key_id if job else None,
        assertion_id=job.assertion_id if job else None,
        demographic_no=request.demographic_no,
        account_id=request.account_id,
        resource_type="payment_request",
        resource_id=str(request.id),
    )
    return request


def _visible_to_account(account_id: int, now: datetime) -> tuple[ColumnElement[bool], ...]:
    """Which of an account's requests the patient sees.

    A sent or read request before its expiry, and a paid one (for a record of payment) for as long
    as the portal keeps it; a withdrawn or expired unpaid one drops out. Nothing CARLOS has not
    confirmed is ever shown, whatever its state.
    """
    return (
        PatientPortalPaymentRequest.account_id == account_id,
        PatientPortalPaymentRequest.confirmed_at.is_not(None),
        (PatientPortalPaymentRequest.status == PAYMENT_REQUEST_STATUS_PAID)
        | (
            PatientPortalPaymentRequest.status.in_(
                (PAYMENT_REQUEST_STATUS_SENT, PAYMENT_REQUEST_STATUS_READ)
            )
            & (PatientPortalPaymentRequest.expires_at > now)
        ),
    )


def list_visible_requests_for_account(
    session: Session, account_id: int
) -> list[PatientPortalPaymentRequest]:
    """The patient's requests, newest first."""
    return list(
        session.scalars(
            select(PatientPortalPaymentRequest)
            .where(*_visible_to_account(account_id, utc_now()))
            .order_by(
                PatientPortalPaymentRequest.created_at.desc(),
                PatientPortalPaymentRequest.id.desc(),
            )
            .limit(MAX_PATIENT_PAYMENT_REQUEST_LIST)
        )
    )


def count_unread_requests_for_account(session: Session, account_id: int) -> int:
    return (
        session.scalar(
            select(func.count(PatientPortalPaymentRequest.id)).where(
                *_visible_to_account(account_id, utc_now()),
                PatientPortalPaymentRequest.status == PAYMENT_REQUEST_STATUS_SENT,
            )
        )
        or 0
    )


def open_payment_request(
    session: Session,
    request_id: int,
    *,
    account: PatientPortalAccount,
) -> PatientPortalPaymentRequest:
    """Show one of the patient's requests, recording the first time they open it."""
    request = session.scalar(
        select(PatientPortalPaymentRequest)
        .where(
            PatientPortalPaymentRequest.id == request_id,
            PatientPortalPaymentRequest.clinic_id == account.clinic_id,
            *_visible_to_account(account.id, utc_now()),
        )
        .with_for_update()
    )
    if request is None:
        raise PaymentRequestNotFoundError()
    if request.status == PAYMENT_REQUEST_STATUS_SENT:
        request.status = PAYMENT_REQUEST_STATUS_READ
        request.read_at = utc_now()
        session.flush()
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PAYMENT_REQUEST_READ,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            actor_id=str(account.id),
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            resource_type="payment_request",
            resource_id=str(request.id),
        )
    return request
