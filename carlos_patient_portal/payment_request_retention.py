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

"""Deleting payment requests once the clinic no longer needs the portal's copy (#229).

A paid, withdrawn or expired payment request is kept
`PATIENT_PORTAL_PAYMENT_REQUEST_RETENTION_YEARS` (seven by default, and never fewer) calendar
years from the day it ended, then deleted by the scheduled `cleanup-transient-auth`. The reason for seven is in `config`: CRA requires business
records for six years after the end of the tax year they relate to, plus a year's margin. CARLOS,
not the portal, is the clinic's record of the payment; this table only lets the patient see what
they were asked to pay and what they paid.

The day a request ended is the day it was paid (`paid_at`), withdrawn (`withdrawn_at`) or, for a
request still marked sent or read, expired (`expires_at`). A request that is still open, meaning
sent or read and not yet past its expiry, is never deleted, and neither is one that ended inside the
window. The pass runs in batches of at most `batch_size` rows, so a first run over a large backlog
takes several scheduled runs rather than one long lock, and a run with nothing to delete changes
nothing, so it can be repeated freely. A run that deletes anything writes one audit event holding
only the counts by state, never an invoice reference, a patient number or an amount.

A late report that a deleted request was paid, or a create retried after its row went, answers
"not found" like any request the portal never held.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import ColumnElement, and_, delete, or_, select
from sqlalchemy.orm import Session

from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.config import (
    DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS,
    MAX_PAYMENT_REQUEST_RETENTION_YEARS,
)
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_PAYMENT_REQUEST_PURGE,
    AUDIT_OUTCOME_SUCCESS,
    PAYMENT_REQUEST_STATUS_PAID,
    PAYMENT_REQUEST_STATUS_READ,
    PAYMENT_REQUEST_STATUS_SENT,
    PAYMENT_REQUEST_STATUS_WITHDRAWN,
    PatientPortalPaymentRequest,
    utc_now,
)

AUDIT_ACTOR = "retention"


@dataclass(frozen=True)
class PaymentRequestPurge:
    """How many requests one pass deleted (or, in a dry run, would delete), by how they ended."""

    paid: int = 0
    withdrawn: int = 0
    expired: int = 0

    @property
    def total(self) -> int:
        return self.paid + self.withdrawn + self.expired


def payment_request_cutoff(retention_years: int, *, now: datetime | None = None) -> datetime:
    """The moment a request must have ended before to be deleted: `retention_years` calendar years
    before `now`. A 29 February counts back to 28 February in a year without one."""
    if not (
        DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS
        <= retention_years
        <= MAX_PAYMENT_REQUEST_RETENTION_YEARS
    ):
        raise ValueError(
            "retention_years must be between "
            f"{DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS} and {MAX_PAYMENT_REQUEST_RETENTION_YEARS}"
        )
    reference = now or utc_now()
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    year = reference.year - retention_years
    try:
        return reference.replace(year=year)
    except ValueError:
        return reference.replace(year=year, day=28)


def _ended_predicates(cutoff: datetime) -> dict[str, ColumnElement[bool]]:
    model = PatientPortalPaymentRequest
    return {
        "paid": and_(model.status == PAYMENT_REQUEST_STATUS_PAID, model.paid_at < cutoff),
        "withdrawn": and_(
            model.status == PAYMENT_REQUEST_STATUS_WITHDRAWN, model.withdrawn_at < cutoff
        ),
        # A request nobody paid or withdrew keeps the status it was last given. It is expired,
        # not open, once its expiry has passed; one still before its expiry is never in this set
        # because the cutoff lies years behind now.
        "expired": and_(
            model.status.in_((PAYMENT_REQUEST_STATUS_SENT, PAYMENT_REQUEST_STATUS_READ)),
            model.expires_at < cutoff,
        ),
    }


def purge_retained_payment_requests(
    session: Session,
    *,
    retention_years: int,
    batch_size: int,
    clinic_id: str | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
) -> PaymentRequestPurge:
    """Delete up to `batch_size` payment requests that ended more than `retention_years` ago.

    The caller commits. With `dry_run` nothing is deleted or audited and the counts are what a live
    run would delete now.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    cutoff = payment_request_cutoff(retention_years, now=now)
    predicates = _ended_predicates(cutoff)
    model = PatientPortalPaymentRequest
    candidates = session.execute(
        select(model.id, model.status)
        .where(or_(*predicates.values()))
        .order_by(model.id)
        .limit(batch_size)
    ).all()
    by_kind: dict[str, list[int]] = {"paid": [], "withdrawn": [], "expired": []}
    for request_id, status in candidates:
        if status == PAYMENT_REQUEST_STATUS_PAID:
            by_kind["paid"].append(request_id)
        elif status == PAYMENT_REQUEST_STATUS_WITHDRAWN:
            by_kind["withdrawn"].append(request_id)
        else:
            by_kind["expired"].append(request_id)
    if dry_run:
        return PaymentRequestPurge(**{kind: len(ids) for kind, ids in by_kind.items()})
    counts: dict[str, int] = {}
    for kind, ids in by_kind.items():
        if not ids:
            counts[kind] = 0
            continue
        # The DELETE re-applies the state test, so a request settled or changed between the
        # selection and now is not removed on a stale read; report what was actually removed.
        result = session.execute(
            delete(model)
            .where(model.id.in_(ids), predicates[kind])
            .execution_options(synchronize_session=False)
        )
        counts[kind] = int(result.rowcount or 0)
    purged = PaymentRequestPurge(**counts)
    if purged.total:
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_PAYMENT_REQUEST_PURGE,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
            actor=AUDIT_ACTOR,
            clinic_id=clinic_id,
            resource_type="payment_request",
            reason=f"paid={purged.paid} withdrawn={purged.withdrawn} expired={purged.expired}",
        )
    return purged
