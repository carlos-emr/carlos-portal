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

"""The patient's Messages list: clinic messages and payment requests as one list, a page at a time.

The two kinds live in their own tables, each with its own rule for what the patient still sees
(`booking_prompts._active_for_account`, `payment_requests._visible_to_account`). The list is one
UNION over both, newest first, so a payment request sits among the clinic messages of its day rather
than above all of them (#255), and it is paged in the database: the patient's whole history is never
loaded at once. The order ends on the kind and the id, so pages never overlap or skip a row.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, Select, String, func, literal, select, union_all
from sqlalchemy.orm import Session

from carlos_patient_portal.booking_prompts import _active_for_account, awaits_answer_condition
from carlos_patient_portal.message_search import (
    MessageSearch,
    payment_search_condition,
    prompt_search_condition,
)
from carlos_patient_portal.models import (
    BOOKING_PROMPT_STATUS_SENT,
    PAYMENT_REQUEST_STATUS_READ,
    PAYMENT_REQUEST_STATUS_SENT,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.payment_requests import _visible_to_account

MESSAGE_PAGE_SIZE = 25
KIND_PROMPT = "prompt"
KIND_PAYMENT = "payment"
# The list's filters, in the order the page shows them. "action": a booking request the patient has
# not answered yet, or a payment request not yet paid.
MESSAGE_FILTER_ALL = "all"
MESSAGE_FILTERS = (MESSAGE_FILTER_ALL, "action", "unread", "bookings", "payments")


@dataclass(frozen=True)
class MessagePage:
    prompts: dict[int, PatientPortalBookingPrompt]
    payment_requests: dict[int, PatientPortalPaymentRequest]
    # (kind, id) in list order.
    order: tuple[tuple[str, int], ...]
    page: int
    total_pages: int
    total: int
    # The page's prompts the patient can still answer here (`awaits_answer_condition`): their
    # "Needs action" badge, by the same rule as the "Needs action" filter.
    awaiting: frozenset[int] = frozenset()


def normalize_message_filter(value: str | None) -> str:
    """The filter asked for, or "all" for anything this list does not offer."""
    return value if value in MESSAGE_FILTERS else MESSAGE_FILTER_ALL


def _prompt_rows(
    account_id: int,
    now: datetime,
    message_filter: str,
    *,
    self_booking_on: bool,
    searched: ColumnElement[bool] | None = None,
) -> Select:
    status = PatientPortalBookingPrompt.status
    narrowed = {
        "unread": (status == BOOKING_PROMPT_STATUS_SENT,),
        # The same rule as the row's "Needs action" badge: times still to pick.
        "action": (awaits_answer_condition(now, self_booking_on=self_booking_on),),
    }.get(message_filter, ())
    return select(
        literal(KIND_PROMPT, String).label("kind"),
        PatientPortalBookingPrompt.id.label("id"),
        PatientPortalBookingPrompt.created_at.label("created_at"),
    ).where(
        *_active_for_account(account_id, now),
        *narrowed,
        *(() if searched is None else (searched,)),
    )


def _payment_rows(
    account_id: int,
    now: datetime,
    message_filter: str,
    searched: ColumnElement[bool] | None = None,
) -> Select:
    status = PatientPortalPaymentRequest.status
    narrowed = {
        "unread": (status == PAYMENT_REQUEST_STATUS_SENT,),
        "action": (status.in_((PAYMENT_REQUEST_STATUS_SENT, PAYMENT_REQUEST_STATUS_READ)),),
    }.get(message_filter, ())
    return select(
        literal(KIND_PAYMENT, String).label("kind"),
        PatientPortalPaymentRequest.id.label("id"),
        PatientPortalPaymentRequest.created_at.label("created_at"),
    ).where(
        *_visible_to_account(account_id, now),
        *narrowed,
        *(() if searched is None else (searched,)),
    )


def list_message_page(
    session: Session,
    account_id: int,
    *,
    now: datetime,
    message_filter: str = MESSAGE_FILTER_ALL,
    page: int = 1,
    prompts_on: bool = True,
    payment_requests_on: bool = True,
    self_booking_on: bool = True,
    page_size: int = MESSAGE_PAGE_SIZE,
    search: MessageSearch | None = None,
) -> MessagePage:
    """One page of the patient's messages, newest first. A page past the end is the last page.

    Each kind is listed only while its module is on (`prompts_on`, `payment_requests_on`). With the
    clinic's self-booking off, no prompt can be answered here, so none needs action. A `search`
    narrows each kind to the rows whose wording says it (`message_search`), on top of the filter,
    in the same ordered, paged query."""
    message_filter = normalize_message_filter(message_filter)
    parts = []
    if prompts_on and message_filter != "payments":
        parts.append(
            _prompt_rows(
                account_id,
                now,
                message_filter,
                self_booking_on=self_booking_on,
                searched=(
                    prompt_search_condition(session, account_id, now, search)
                    if search is not None
                    else None
                ),
            )
        )
    if payment_requests_on and message_filter != "bookings":
        parts.append(
            _payment_rows(
                account_id,
                now,
                message_filter,
                payment_search_condition(search) if search is not None else None,
            )
        )
    if not parts:
        return MessagePage({}, {}, (), 1, 1, 0)
    rows = union_all(*parts).subquery() if len(parts) > 1 else parts[0].subquery()
    total = session.scalar(select(func.count()).select_from(rows)) or 0
    total_pages = max(1, math.ceil(total / page_size))
    page = min(max(page, 1), total_pages)
    order = tuple(
        (kind, row_id)
        for kind, row_id in session.execute(
            select(rows.c.kind, rows.c.id)
            .order_by(rows.c.created_at.desc(), rows.c.kind, rows.c.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    prompt_ids = [row_id for kind, row_id in order if kind == KIND_PROMPT]
    payment_ids = [row_id for kind, row_id in order if kind == KIND_PAYMENT]
    prompts = (
        {
            prompt.id: prompt
            for prompt in session.scalars(
                select(PatientPortalBookingPrompt).where(
                    PatientPortalBookingPrompt.id.in_(prompt_ids)
                )
            )
        }
        if prompt_ids
        else {}
    )
    payment_requests = (
        {
            request.id: request
            for request in session.scalars(
                select(PatientPortalPaymentRequest).where(
                    PatientPortalPaymentRequest.id.in_(payment_ids)
                )
            )
        }
        if payment_ids
        else {}
    )
    awaiting = (
        frozenset(
            session.scalars(
                select(PatientPortalBookingPrompt.id).where(
                    PatientPortalBookingPrompt.id.in_(prompt_ids),
                    awaits_answer_condition(now, self_booking_on=self_booking_on),
                )
            )
        )
        if prompt_ids
        else frozenset()
    )
    return MessagePage(prompts, payment_requests, order, page, total_pages, total, awaiting)
