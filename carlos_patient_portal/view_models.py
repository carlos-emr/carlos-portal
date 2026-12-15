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

"""Immutable view state for the portal's browser templates.

These follow the CARLOS `*ViewModel` contract in `docs/architecture/layer-names.md`: one view
model per rendered page, immutable, with no behaviour beyond accessors. Templates read attributes
directly, so a field rename is a type error in the assembler rather than a silently empty cell in
the rendered page — the failure mode an untyped ``dict[str, object]`` context cannot catch.

Assembling these belongs to `presenters.py`; nothing here touches a database session or a request.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class EmailPasswordRowViewModel:
    """One rendered row of the email-password table."""

    id: int
    subject: str
    provider: str
    sent_at: str
    source_reference: str | None
    is_available: bool


@dataclass(frozen=True, slots=True)
class ProviderFilterOptionViewModel:
    """One entry of the dashboard's provider filter."""

    value: str
    label: str


@dataclass(frozen=True, slots=True)
class EmailPasswordDashboardViewModel:
    """View state for the email-password module of `dashboard.jinja`.

    ``provider_option_values`` is kept alongside ``provider_options`` so the template can decide
    whether a currently-selected provider fell outside the capped option list and therefore needs
    rendering as an extra selected entry.
    """

    rows: tuple[EmailPasswordRowViewModel, ...] = ()
    search: str = ""
    provider: str = ""
    provider_options: tuple[ProviderFilterOptionViewModel, ...] = ()
    provider_option_values: tuple[str, ...] = ()
    provider_options_truncated: bool = False
    date_from: str = ""
    date_to: str = ""
    has_filters: bool = False
    filter_error: str | None = None
    page: int = 1
    total_pages: int = 1
    empty_message: str = ""
    previous_href: str | None = None
    next_href: str | None = None


@dataclass(frozen=True, slots=True)
class BookingSlotViewModel:
    """One offered time as a radio option; `id` is the portal's row id, never CARLOS's slot id."""

    id: int
    when: str
    details: str


# What the booking part of an opened prompt shows.
BOOKING_VIEW_CONTACT = "contact"  # No times were offered: contact the clinic, as before.
BOOKING_VIEW_CLOSED = "closed"  # Times were offered but none can be picked now: contact the clinic.
BOOKING_VIEW_CHOOSE = "choose"  # Pick one of the offered times, or say none of them work.
BOOKING_VIEW_PENDING = "pending"  # Waiting for CARLOS to confirm the picked time.
BOOKING_VIEW_BOOKED = "booked"  # CARLOS booked the picked time.


@dataclass(frozen=True, slots=True)
class BookingOfferViewModel:
    """The booking part of an opened prompt.

    ``notice`` is the one status sentence for the state (confirming, booked, taken); ``chosen``
    describes the picked or booked time.
    """

    state: str
    notice: str | None = None
    chosen: str | None = None
    slots: tuple[BookingSlotViewModel, ...] = ()
    choice_href: str = ""
    decline_href: str = ""
    wait_remaining_ms: int | None = None
    overdue_notice: str = ""


@dataclass(frozen=True, slots=True)
class BookingPromptViewModel:
    """One booking prompt as the patient reads it: fixed wording, no clinical detail.

    ``booking`` is built only for the opened prompt, not for each row of the list.
    """

    id: int
    href: str
    title: str
    urgency: str
    suggested_by: str
    contact: str
    sent_at: str
    is_new: bool
    booking: BookingOfferViewModel | None = None
    # The sent time for a <time datetime> (UTC, ISO 8601); `sent_at` is the words.
    sent_iso: str = ""
    # Not answered yet: no time picked or declined (the list's "Needs action").
    needs_action: bool = False


@dataclass(frozen=True, slots=True)
class PaymentRequestViewModel:
    """One payment request as the patient reads it: fixed wording, an amount, a date, no detail.

    ``instructions`` is the clinic's own plain text for how to pay (a setting), shown only on the
    opened request; it is the clinic's words, escaped by the template like any other value.
    """

    id: int
    href: str
    title: str
    amount: str
    tax: str | None
    due: str
    status: str
    # "paid", "open" or "withdrawn" for the template's own classes; the words are in `status`.
    state: str
    sent_at: str
    is_new: bool
    instructions: str | None = None
    # The sent time for a <time datetime> (UTC, ISO 8601); `sent_at` is the words.
    sent_iso: str = ""


@dataclass(frozen=True, slots=True)
class MessageListItemViewModel:
    """One row of the Messages list: a clinic message (``prompt``) or a payment request."""

    prompt: BookingPromptViewModel | None = None
    payment: PaymentRequestViewModel | None = None


@dataclass(frozen=True, slots=True)
class MessageFilterViewModel:
    key: str
    label: str
    href: str
    selected: bool


@dataclass(frozen=True, slots=True)
class MessagesViewModel:
    """View state for the messages module of `dashboard.jinja`.

    ``items`` is one page of the list: clinic messages and payment requests together, newest first.
    ``selected`` is the booking prompt being read and ``selected_payment`` the payment request, or
    None on the list. ``not_found`` reports a link to a message that was withdrawn, expired, or is
    not the patient's. ``error`` reports a pick or decline that could not be saved.
    """

    items: tuple[MessageListItemViewModel, ...] = ()
    selected: BookingPromptViewModel | None = None
    not_found: bool = False
    no_online_booking: str = ""
    error: str | None = None
    selected_payment: PaymentRequestViewModel | None = None
    filters: tuple[MessageFilterViewModel, ...] = ()
    # The filter shown, and whether it narrows the list (an empty narrowed list says so).
    filter: str = "all"
    filtered: bool = False
    # The search box: the words typed (trimmed and limited), whether they narrow the list, whether
    # they were too short to, the result total across pages, and what its polite live region says.
    search: str = ""
    clear_search_href: str = ""
    searching: bool = False
    search_too_short: bool = False
    total: int = 0
    search_status: str = ""
    page: int = 1
    total_pages: int = 1
    previous_href: str | None = None
    next_href: str | None = None


@dataclass(frozen=True, slots=True)
class PhoneConfirmationViewModel:
    """View state for the phone confirmation block of the Account tab (#150).

    The presenter decides what is shown; the template only reads these. ``code_pending`` is true
    when a phone number was added, its code was sent, nothing was confirmed yet and the code is
    still valid: the code field, Confirm phone and Resend show. ``code_expired`` is true when the
    code ran out but the contact change itself is still open: only a notice and Resend show (the
    resend route still accepts it). Both false: nothing is pending and the block is hidden.
    ``masked_phone`` is the number the code went to with all but its last four digits hidden; the
    full number never reaches the page.
    """

    code_pending: bool = False
    code_expired: bool = False
    masked_phone: str = ""


@dataclass(frozen=True, slots=True)
class MyCarlosDeviceRowViewModel:
    device_key_id: str
    name: str
    linked_at: str
    last_seen_at: str
    remove_href: str
    # For the device card (#100): the two moments in ISO 8601 UTC (the page writes "3 days ago"
    # from them, the written date stays as the title and for a screen reader), and whether the
    # device has not been seen for STALE_DEVICE_DAYS ("Not seen recently").
    linked_iso: str = ""
    last_seen_iso: str = ""
    stale: bool = False


@dataclass(frozen=True, slots=True)
class ClinicContactViewModel:
    """The clinic's optional contact details on the Help page; only the ones configured are set.

    `phone_href` is the `tel:` link for `phone` (digits, a leading plus and an extension only);
    `url_label` is the address without its scheme, for the link's visible text.
    """

    phone: str | None = None
    phone_href: str | None = None
    email: str | None = None
    hours: str | None = None
    url: str | None = None
    url_label: str | None = None


@dataclass(frozen=True, slots=True)
class DocumentsTileViewModel:
    """The dashboard's Documents tile: a count of deliveries waiting, and nothing about them.

    `has_device` is False when no linked device is active, which turns the tile into a link to
    the Link myCarlos page. No document name, kind or clinic detail is ever carried here.
    """

    has_device: bool
    waiting_count: int = 0


@dataclass(frozen=True, slots=True)
class MyCarlosViewModel:
    devices: tuple[MyCarlosDeviceRowViewModel, ...] = ()
    portal_address: str | None = None
    code_display: str | None = field(default=None, repr=False)
    qr_png_data_uri: str | None = field(default=None, repr=False)
    error: str | None = None
    confirmation: MyCarlosDeviceRowViewModel | None = None
    mfa_required: bool = False
