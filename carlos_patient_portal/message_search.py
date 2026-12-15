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

"""Search over the patient's Messages: the words each message is shown with, in their language.

Neither kind of message stores free text (a booking prompt and a payment request are closed
vocabularies, so what a patient would read about their care never sits in a column). What the
patient sees as a message's subject and body is catalog wording chosen by the row's type, urgency,
category and status, plus the provider's name on a prompt. So the search never asks the database
to look inside text, and never builds a pattern from the patient's input:

* the query is case- and accent-folded here, then compared with the folded catalog wording of every
  value a column can hold (a handful), and with the account's few distinct provider names;
* what matched reaches SQL only as bound `IN (...)` lists on the type, urgency, category, status and
  provider columns, so `%`, `_`, quotes and SQL fragments in the query are only characters to look
  for, never syntax (there is no `LIKE` to escape);
* the matching rows go through the same paged, ordered query as the filters, so paging, the total
  and the filters work with a search exactly as without.

What is searched is each row's own wording: the title, and the sentences that follow it (how soon
to book, who suggested it, how to book, whether a payment is still asked for). Amounts and dates
are formatted from numbers, not wording, and are not searched.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, false, or_, select, true
from sqlalchemy.orm import Session

from carlos_patient_portal.booking_prompts import _active_for_account
from carlos_patient_portal.models import (
    BOOKING_PROMPT_APPOINTMENT_TYPES,
    BOOKING_PROMPT_URGENCIES,
    PAYMENT_REQUEST_CATEGORIES,
    PAYMENT_REQUEST_STATUS_PAID,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)

SEARCH_MIN_LENGTH = 2
SEARCH_MAX_LENGTH = 64

# Letters Unicode does not decompose into a letter and a mark, so accent folding alone would leave
# them apart from the plain letter a patient types on a keyboard without them.
_LETTER_FOLDS = str.maketrans({"ł": "l", "ø": "o", "đ": "d", "ı": "i", "æ": "ae", "œ": "oe"})


def fold_text(value: str) -> str:
    """`value` without case, accents or runs of white space: how the search compares text."""
    decomposed = unicodedata.normalize("NFKD", value.casefold())
    stripped = "".join(char for char in decomposed if not unicodedata.combining(char))
    return " ".join(stripped.translate(_LETTER_FOLDS).casefold().split())


@dataclass(frozen=True)
class SearchQuery:
    """What the patient typed, and whether it is long enough to search with.

    ``shown`` goes back into the search box (the patient's own words, trimmed and limited), and
    ``folded`` is what is compared; it is None when nothing is applied: nothing typed, or fewer than
    `SEARCH_MIN_LENGTH` characters (``too_short``, so the page can say why nothing was narrowed).
    """

    shown: str = ""
    folded: str | None = None
    too_short: bool = False


def parse_search_query(raw: str | None) -> SearchQuery:
    shown = " ".join((raw or "").split())[:SEARCH_MAX_LENGTH]
    if not shown:
        return SearchQuery()
    if len(shown) < SEARCH_MIN_LENGTH:
        return SearchQuery(shown=shown, too_short=True)
    return SearchQuery(shown=shown, folded=fold_text(shown))


@dataclass(frozen=True)
class MessageSearch:
    """An applied search with the wording it is compared with (the patient's language)."""

    folded: str
    text: Mapping[str, str]
    clinic_name: str
    booking_phone: str | None


def prompt_suggested_by_text(text: Mapping[str, str], suggested_by: str | None) -> str:
    """The sentence naming who suggested a prompt: the provider, or the clinic."""
    return (
        text["booking_prompt_suggested_by"].format(provider=suggested_by)
        if suggested_by
        else text["booking_prompt_suggested_by_clinic"]
    )


def prompt_contact_text(
    text: Mapping[str, str], clinic_name: str, booking_phone: str | None
) -> str:
    """The sentence telling the patient how to book: call the clinic, or contact it."""
    return (
        text["booking_prompt_contact_phone"].format(clinic_name=clinic_name, phone=booking_phone)
        if booking_phone
        else text["booking_prompt_contact"].format(clinic_name=clinic_name)
    )


def prompt_search_condition(
    session: Session, account_id: int, now: datetime, search: MessageSearch
) -> ColumnElement[bool]:
    """Which of the patient's booking prompts say `search.folded` in their title or body."""

    def says(sentence: str) -> bool:
        return search.folded in fold_text(sentence)

    text = search.text
    # The same on every prompt: if it says the words, every prompt does.
    if says(prompt_contact_text(text, search.clinic_name, search.booking_phone)):
        return true()
    columns = PatientPortalBookingPrompt
    conditions: list[ColumnElement[bool]] = []
    types = [
        kind
        for kind in BOOKING_PROMPT_APPOINTMENT_TYPES
        if says(text[f"booking_prompt_title_{kind}"])
    ]
    if types:
        conditions.append(columns.appointment_type.in_(types))
    urgencies = [
        level for level in BOOKING_PROMPT_URGENCIES if says(text[f"booking_prompt_urgency_{level}"])
    ]
    if urgencies:
        conditions.append(columns.urgency.in_(urgencies))
    if says(prompt_suggested_by_text(text, None)):
        conditions.append(columns.suggested_by.is_(None))
    # The provider names this patient's own prompts carry: a few, never the whole history.
    providers = [
        provider
        for provider in session.scalars(
            select(columns.suggested_by)
            .where(*_active_for_account(account_id, now), columns.suggested_by.is_not(None))
            .distinct()
        )
        if says(prompt_suggested_by_text(text, provider))
    ]
    if providers:
        conditions.append(columns.suggested_by.in_(providers))
    return or_(*conditions) if conditions else false()


def payment_search_condition(search: MessageSearch) -> ColumnElement[bool]:
    """Which of the patient's payment requests say `search.folded` in their title or status."""

    def says(key: str) -> bool:
        return search.folded in fold_text(search.text[key])

    columns = PatientPortalPaymentRequest
    conditions: list[ColumnElement[bool]] = []
    categories = [
        kind for kind in PAYMENT_REQUEST_CATEGORIES if says(f"payment_request_{kind}_title")
    ]
    if categories:
        conditions.append(columns.category.in_(categories))
    if says("payment_request_status_paid"):
        conditions.append(columns.status == PAYMENT_REQUEST_STATUS_PAID)
    if says("payment_request_status_open"):
        conditions.append(columns.status != PAYMENT_REQUEST_STATUS_PAID)
    return or_(*conditions) if conditions else false()
