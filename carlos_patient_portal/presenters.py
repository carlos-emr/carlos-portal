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

"""Read-only assemblers that build one view model for one rendered page.

These follow the CARLOS `*ViewModelAssembler` contract in `docs/architecture/layer-names.md`:
each function builds the view state for exactly one view and performs read-only orchestration.
Assemblers must not write: no audit events, no session mutation, no commits. A write that belongs
to a page render belongs in the route that owns the request, not here.
"""

from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from datetime import time as datetime_time
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from carlos_patient_portal.account_settings import current_contact_proposal
from carlos_patient_portal.booking_choices import latest_choice
from carlos_patient_portal.booking_offers import as_utc, current_offered_slots
from carlos_patient_portal.config import DEFAULT_BOOKING_CHOICE_WAIT_MINUTES
from carlos_patient_portal.i18n import (
    DEFAULT_LOCALE,
    format_booking_time,
    format_cad,
    format_portal_date,
    format_portal_datetime,
    plural_text,
    portal_text,
)
from carlos_patient_portal.message_list import (
    KIND_PROMPT,
    MESSAGE_FILTER_ALL,
    MESSAGE_FILTERS,
    list_message_page,
    normalize_message_filter,
)
from carlos_patient_portal.message_search import (
    MessageSearch,
    parse_search_query,
    prompt_contact_text,
    prompt_suggested_by_text,
)
from carlos_patient_portal.models import (
    BOOKING_CHOICE_STATE_BOOKED,
    BOOKING_CHOICE_STATE_EXPIRED,
    BOOKING_CHOICE_STATE_PENDING,
    BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE,
    BOOKING_PROMPT_STATUS_BOOKED,
    BOOKING_PROMPT_STATUS_CHOICE_PENDING,
    BOOKING_PROMPT_STATUS_READ,
    BOOKING_PROMPT_STATUS_SENT,
    MYCARLOS_DEVICE_STATUS_ACTIVE,
    PAYMENT_REQUEST_STATUS_PAID,
    PAYMENT_REQUEST_STATUS_SENT,
    UNLOCK_SECRET_STATUS_ACTIVE,
    UNLOCK_SECRET_TYPE_EMAIL,
    PatientPortalAccount,
    PatientPortalBookingChoice,
    PatientPortalBookingOfferedSlot,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
    PatientPortalUnlockSecret,
    utc_now,
)
from carlos_patient_portal.mycarlos_devices import devices_for_account
from carlos_patient_portal.runtime import MAX_DATABASE_ID
from carlos_patient_portal.unlock_secrets import (
    DEFAULT_UNLOCK_SECRET_LIST_LIMIT,
    MAX_UNLOCK_SECRET_SEARCH_LENGTH,
    list_unlock_secret_provider_options,
    page_unlock_secrets,
)
from carlos_patient_portal.view_models import (
    BOOKING_VIEW_BOOKED,
    BOOKING_VIEW_CHOOSE,
    BOOKING_VIEW_CLOSED,
    BOOKING_VIEW_CONTACT,
    BOOKING_VIEW_PENDING,
    BookingOfferViewModel,
    BookingPromptViewModel,
    BookingSlotViewModel,
    EmailPasswordDashboardViewModel,
    EmailPasswordRowViewModel,
    MessageFilterViewModel,
    MessageListItemViewModel,
    MessagesViewModel,
    MyCarlosDeviceRowViewModel,
    MyCarlosViewModel,
    PaymentRequestViewModel,
    PhoneConfirmationViewModel,
    ProviderFilterOptionViewModel,
)

EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE = DEFAULT_UNLOCK_SECRET_LIST_LIMIT
PORTAL_EMAIL_PASSWORD_PATH = "/portal/email-passwords"


def normalize_email_password_dashboard_search(search: str | None) -> str | None:
    if search is None:
        return None
    normalized_search = search.strip()
    if not normalized_search:
        return None
    return normalized_search[:MAX_UNLOCK_SECRET_SEARCH_LENGTH]


def normalize_email_password_dashboard_provider(provider: str | None) -> str | None:
    if provider is None:
        return None
    normalized_provider = provider.strip()
    if normalized_provider in {"id:", "name:"}:
        raise ValueError("structured provider filter must include a value")
    return normalized_provider or None


def dashboard_created_before(
    date_to: date | None,
    *,
    timezone_name: str = "UTC",
) -> datetime | None:
    """Return the exclusive upper bound for a local-date filter, expressed in UTC.

    Storage and FHIR instants stay in UTC while the patient filters by clinic-local dates, so the
    boundary is built in the clinic timezone and converted, not taken as a UTC midnight.
    """
    if date_to is None:
        return None
    if date_to == date.max:
        return datetime.max.replace(tzinfo=UTC)
    local_boundary = datetime.combine(
        date_to + timedelta(days=1),
        datetime_time.min,
        tzinfo=ZoneInfo(timezone_name),
    )
    return local_boundary.astimezone(UTC)


def _dashboard_created_from(
    date_from: date | None,
    *,
    timezone_name: str,
) -> datetime | None:
    if date_from is None:
        return None
    if date_from == date.min:
        return datetime.min.replace(tzinfo=UTC)
    return datetime.combine(
        date_from,
        datetime_time.min,
        tzinfo=ZoneInfo(timezone_name),
    ).astimezone(UTC)


def portal_email_password_page_href(
    *,
    search: str | None,
    provider: str | None,
    date_from: date | None,
    date_to: date | None,
    page: int,
    base_path: str = PORTAL_EMAIL_PASSWORD_PATH,
) -> str:
    query_params: dict[str, str] = {}
    normalized_search = normalize_email_password_dashboard_search(search)
    if normalized_search is not None:
        query_params["q"] = normalized_search
    normalized_provider = normalize_email_password_dashboard_provider(provider)
    if normalized_provider is not None:
        query_params["provider"] = normalized_provider
    if date_from is not None:
        query_params["date_from"] = date_from.isoformat()
    if date_to is not None:
        query_params["date_to"] = date_to.isoformat()
    if page > 1:
        query_params["page"] = str(page)
    query_string = urlencode(query_params)
    if not query_string:
        return base_path
    return f"{base_path}?{query_string}"


def assemble_email_password_row(
    unlock_secret: PatientPortalUnlockSecret,
    *,
    text: dict[str, str],
    timezone_name: str = "UTC",
    locale: str = DEFAULT_LOCALE,
) -> EmailPasswordRowViewModel:
    return EmailPasswordRowViewModel(
        id=unlock_secret.id,
        subject=unlock_secret.label or text["email_password"],
        provider=unlock_secret.created_by,
        sent_at=format_portal_datetime(
            unlock_secret.created_at,
            timezone_name=timezone_name,
            locale=locale,
        ),
        source_reference=unlock_secret.source_reference,
        is_available=unlock_secret.status == UNLOCK_SECRET_STATUS_ACTIVE,
    )


def assemble_email_password_dashboard(
    session: Session,
    account: PatientPortalAccount,
    *,
    search: str | None,
    provider: str | None,
    date_from: date | None,
    date_to: date | None,
    page: int,
    timezone_name: str = "UTC",
    filter_error: str | None = None,
    base_path: str = PORTAL_EMAIL_PASSWORD_PATH,
    locale: str = DEFAULT_LOCALE,
) -> EmailPasswordDashboardViewModel:
    """Build the email-password view state for `dashboard.jinja`."""
    text = portal_text(locale)
    normalized_search = normalize_email_password_dashboard_search(search)
    normalized_provider = normalize_email_password_dashboard_provider(provider)
    invalid_date_range = date_from is not None and date_to is not None and date_from > date_to
    has_filter_error = filter_error is not None or invalid_date_range
    has_filters = any((normalized_search, normalized_provider, date_from, date_to))
    created_from = _dashboard_created_from(date_from, timezone_name=timezone_name)
    created_before = dashboard_created_before(date_to, timezone_name=timezone_name)
    # An oversized page still clamps to the last page. Keep its SQL parameter in range.
    requested_offset = min((max(page, 1) - 1) * EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE, MAX_DATABASE_ID)
    # A rejected filter must not run a query whose bounds were never valid.
    total_records, records = (
        (0, [])
        if has_filter_error
        else page_unlock_secrets(
            session,
            clinic_id=account.clinic_id,
            account_id=account.id,
            demographic_no=account.demographic_no,
            secret_type=UNLOCK_SECRET_TYPE_EMAIL,
            search=normalized_search,
            provider=normalized_provider,
            created_from=created_from,
            created_before=created_before,
            limit=EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE,
            requested_offset=requested_offset,
        )
    )
    total_pages = max(
        1,
        (total_records + EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE - 1)
        // EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE,
    )
    normalized_page = min(max(page, 1), total_pages)
    provider_options = list_unlock_secret_provider_options(
        session,
        clinic_id=account.clinic_id,
        account_id=account.id,
        demographic_no=account.demographic_no,
        secret_type=UNLOCK_SECRET_TYPE_EMAIL,
    )
    return EmailPasswordDashboardViewModel(
        rows=tuple(
            assemble_email_password_row(
                record,
                text=text,
                timezone_name=timezone_name,
                locale=locale,
            )
            for record in records
        ),
        search=normalized_search or "",
        provider=normalized_provider or "",
        provider_options=tuple(
            ProviderFilterOptionViewModel(value=value, label=label)
            for value, label in provider_options.options
        ),
        provider_option_values=tuple(value for value, _ in provider_options.options),
        provider_options_truncated=provider_options.truncated,
        date_from=date_from.isoformat() if date_from is not None else "",
        date_to=date_to.isoformat() if date_to is not None else "",
        has_filters=has_filters,
        filter_error=filter_error or (text["date_range_error"] if invalid_date_range else None),
        page=normalized_page,
        total_pages=total_pages,
        empty_message=(
            text["no_matching_email_passwords"] if has_filters else text["no_email_passwords"]
        ),
        previous_href=(
            portal_email_password_page_href(
                search=normalized_search,
                provider=normalized_provider,
                date_from=date_from,
                date_to=date_to,
                page=normalized_page - 1,
                base_path=base_path,
            )
            if normalized_page > 1
            else None
        ),
        next_href=(
            portal_email_password_page_href(
                search=normalized_search,
                provider=normalized_provider,
                date_from=date_from,
                date_to=date_to,
                page=normalized_page + 1,
                base_path=base_path,
            )
            if normalized_page < total_pages
            else None
        ),
    )


def _booking_slot_text(
    slot: PatientPortalBookingOfferedSlot | PatientPortalBookingChoice,
    *,
    text: dict[str, str],
    booking_locations: Mapping[str, str],
    timezone_name: str,
    locale: str,
) -> tuple[str, str]:
    """When a time is, and its duration, visit mode, and location, in the patient's language."""
    if slot.starts_at is None or slot.duration_minutes is None or slot.visit_mode is None:
        raise ValueError("the time is no longer stored")
    date_text, time_text = format_booking_time(slot.starts_at, locale, timezone_name)
    details = [
        plural_text(text, "booking_slot_duration", slot.duration_minutes, locale).format(
            minutes=slot.duration_minutes
        ),
        text[f"booking_visit_mode_{slot.visit_mode}"],
    ]
    # A code removed from the configuration since the time was offered is simply not shown.
    location = booking_locations.get(slot.location_code or "")
    if location:
        details.append(location)
    return (
        text["booking_slot_when"].format(date=date_text, time=time_text),
        text["booking_slot_detail_separator"].join(details),
    )


def assemble_booking_offer(
    session: Session,
    prompt: PatientPortalBookingPrompt,
    *,
    text: dict[str, str],
    href: str,
    now: datetime,
    wait_minutes: int,
    booking_locations: Mapping[str, str],
    timezone_name: str,
    locale: str,
    booking_phone: str | None = None,
    self_booking_on: bool = True,
) -> BookingOfferViewModel:
    """The booking part of one opened prompt: the times to pick, the wait, or the booked time.

    With the clinic's self-booking off, the choice and decline routes are switched off with it, so
    an open prompt offers no times: it says to contact the clinic, as one that never offered any.
    A booked time or a pick already waiting for CARLOS is still shown; neither posts anything."""

    def slot_text(
        slot: PatientPortalBookingOfferedSlot | PatientPortalBookingChoice,
    ) -> tuple[str, str]:
        return _booking_slot_text(
            slot,
            text=text,
            booking_locations=booking_locations,
            timezone_name=timezone_name,
            locale=locale,
        )

    choice = latest_choice(session, prompt.id)
    if (
        prompt.status == BOOKING_PROMPT_STATUS_BOOKED
        and choice is not None
        and choice.state == BOOKING_CHOICE_STATE_BOOKED
        and choice.starts_at is not None
    ):
        date_text, time_text = format_booking_time(choice.starts_at, locale, timezone_name)
        return BookingOfferViewModel(
            state=BOOKING_VIEW_BOOKED,
            notice=text["booking_booked"].format(date=date_text, time=time_text),
            chosen=slot_text(choice)[1],
        )
    if (
        prompt.status == BOOKING_PROMPT_STATUS_CHOICE_PENDING
        and choice is not None
        and choice.state == BOOKING_CHOICE_STATE_PENDING
        and choice.starts_at is not None
    ):
        if as_utc(choice.starts_at) <= now:
            # The time started unanswered; the next poll or cleanup closes the pick.
            return BookingOfferViewModel(
                state=BOOKING_VIEW_CLOSED,
                notice=text["booking_choice_expired_contact"],
            )
        # Past the configured wait, the patient is told plainly rather than left on "confirming".
        remaining = as_utc(choice.chosen_at) + timedelta(minutes=wait_minutes) - now
        overdue = remaining <= timedelta(0)
        overdue_notice = (
            text["booking_choice_pending_overdue_phone"].format(phone=booking_phone)
            if booking_phone
            else text["booking_choice_pending_overdue"]
        )
        when, details = slot_text(choice)
        return BookingOfferViewModel(
            state=BOOKING_VIEW_PENDING,
            notice=overdue_notice if overdue else text["booking_choice_pending"],
            chosen=text["booking_slot_detail_separator"].join((when, details)),
            wait_remaining_ms=None if overdue else max(1, int(remaining.total_seconds() * 1000)),
            overdue_notice=overdue_notice,
        )
    open_for_choice = prompt.status in (BOOKING_PROMPT_STATUS_SENT, BOOKING_PROMPT_STATUS_READ)
    # The last pick was taken, or its time started before CARLOS answered.
    closed_unanswered = (
        choice.state
        if open_for_choice
        and choice is not None
        and choice.state in (BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE, BOOKING_CHOICE_STATE_EXPIRED)
        else None
    )
    # What to say about it: pick another while times remain, otherwise contact the clinic.
    pick_again_key, contact_key = {
        BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE: ("booking_slot_taken", "booking_slot_taken_contact"),
        BOOKING_CHOICE_STATE_EXPIRED: ("booking_choice_expired", "booking_choice_expired_contact"),
    }.get(closed_unanswered, (None, None))
    taken_notice = text[pick_again_key] if pick_again_key else None
    slots = current_offered_slots(session, prompt.id, now=now) if open_for_choice else []
    # Self-booking off changes only a prompt with times left to pick: the choice and decline routes
    # are off, so it says to contact the clinic. One with nothing left keeps its closed state below.
    if slots and not self_booking_on:
        return BookingOfferViewModel(state=BOOKING_VIEW_CONTACT)
    if slots:
        slot_views = []
        for slot in slots:
            when, details = slot_text(slot)
            slot_views.append(BookingSlotViewModel(id=slot.id, when=when, details=details))
        return BookingOfferViewModel(
            state=BOOKING_VIEW_CHOOSE,
            notice=taken_notice,
            slots=tuple(slot_views),
            choice_href=f"{href}/choice",
            decline_href=f"{href}/decline",
        )
    # Declined, or every offered time taken or past: contact the clinic, as for a prompt that never
    # offered times, but without saying the portal cannot book.
    return BookingOfferViewModel(
        state=BOOKING_VIEW_CONTACT if prompt.offer_digest is None else BOOKING_VIEW_CLOSED,
        notice=text[contact_key] if contact_key else None,
    )


def _booking_prompt_view(
    prompt: PatientPortalBookingPrompt,
    *,
    text: dict[str, str],
    href: str,
    clinic_name: str,
    booking_phone: str | None,
    timezone_name: str,
    locale: str,
    needs_action: bool,
    booking: BookingOfferViewModel | None = None,
) -> BookingPromptViewModel:
    # Every sentence comes from the catalog; the provider name is the only variable text, and it
    # is escaped by the template like any other value.
    return BookingPromptViewModel(
        id=prompt.id,
        href=href,
        title=text[f"booking_prompt_title_{prompt.appointment_type}"],
        urgency=text[f"booking_prompt_urgency_{prompt.urgency}"],
        # The same two sentences the Messages search compares with (`message_search`).
        suggested_by=prompt_suggested_by_text(text, prompt.suggested_by),
        contact=prompt_contact_text(text, clinic_name, booking_phone),
        sent_at=format_portal_datetime(prompt.created_at, locale, timezone_name),
        is_new=prompt.status == BOOKING_PROMPT_STATUS_SENT,
        booking=booking,
        sent_iso=_iso_utc(prompt.created_at),
        needs_action=needs_action,
    )


def _iso_utc(value: datetime) -> str:
    """A stored time as ISO 8601 in UTC (SQLite hands timestamps back without their zone)."""
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat(timespec="seconds")


def _payment_request_view(
    request: PatientPortalPaymentRequest,
    *,
    text: dict[str, str],
    href: str,
    clinic_name: str,
    payment_instructions: str | None,
    timezone_name: str,
    locale: str,
    opened: bool,
) -> PaymentRequestViewModel:
    """A payment request as the patient reads it: every sentence from the catalog.

    The amount and dates are formatted from integers and a date, never from text. The clinic's own
    instructions come only with the opened request; without any, the patient is told to contact the
    clinic.
    """
    paid = request.status == PAYMENT_REQUEST_STATUS_PAID
    return PaymentRequestViewModel(
        id=request.id,
        href=href,
        title=text[f"payment_request_{request.category}_title"],
        amount=format_cad(request.amount_cents, locale),
        tax=(
            text["payment_request_includes_tax"].format(tax=format_cad(request.tax_cents, locale))
            if request.tax_cents
            else None
        ),
        due=text["payment_request_due"].format(due=format_portal_date(request.due_on, locale)),
        status=text["payment_request_status_paid" if paid else "payment_request_status_open"],
        state="paid" if paid else "open",
        sent_at=format_portal_datetime(request.created_at, locale, timezone_name),
        sent_iso=_iso_utc(request.created_at),
        is_new=request.status == PAYMENT_REQUEST_STATUS_SENT,
        instructions=(
            None
            if not opened or paid
            else (
                payment_instructions
                if payment_instructions
                else text["payment_request_contact"].format(clinic_name=clinic_name)
            )
        ),
    )


def assemble_messages(
    session: Session,
    account: PatientPortalAccount,
    *,
    base_path: str,
    clinic_name: str,
    booking_phone: str | None,
    selected_prompt: PatientPortalBookingPrompt | None = None,
    selected_payment_request: PatientPortalPaymentRequest | None = None,
    payment_instructions: str | None = None,
    not_found: bool = False,
    timezone_name: str = "UTC",
    locale: str = DEFAULT_LOCALE,
    booking_locations: Mapping[str, str] | None = None,
    wait_minutes: int = DEFAULT_BOOKING_CHOICE_WAIT_MINUTES,
    error: str | None = None,
    messages_on: bool = True,
    payment_requests_on: bool = True,
    self_booking_on: bool = True,
    message_filter: str | None = None,
    page: int = 1,
    message_search: str | None = None,
) -> MessagesViewModel:
    """Build the messages view state for `dashboard.jinja`. Read-only: opening is the route's.

    The booking prompts (the clinic messages module) and the payment requests (their own module)
    share one list, newest first, a page at a time (`message_list.list_message_page`). Each kind
    is listed only while its own module is on, so a billing-only portal never lists a prompt whose
    link is switched off, and a portal with payments off never lists an amount or the clinic's
    payment instructions. The list is not built while a message is open: the page shows only it.
    """
    text = portal_text(locale)
    message_filter = normalize_message_filter(message_filter)
    query = parse_search_query(message_search)
    # One time for the page: the list's filter and each row's badge judge expiry at the same moment.
    now = utc_now()

    def href(prompt: PatientPortalBookingPrompt) -> str:
        return f"{base_path.rstrip('/')}/{prompt.id}"

    def view(
        prompt: PatientPortalBookingPrompt,
        *,
        needs_action: bool,
        booking: BookingOfferViewModel | None = None,
    ) -> BookingPromptViewModel:
        return _booking_prompt_view(
            prompt,
            text=text,
            href=href(prompt),
            clinic_name=clinic_name,
            booking_phone=booking_phone,
            timezone_name=timezone_name,
            locale=locale,
            needs_action=needs_action,
            booking=booking,
        )

    # Built from the prompt the route opened, not looked up in the list. The route that opens one
    # is gated with its module, so a selected prompt means the messages are on.
    selected_booking = (
        assemble_booking_offer(
            session,
            selected_prompt,
            text=text,
            href=href(selected_prompt),
            now=now,
            wait_minutes=wait_minutes,
            booking_locations=booking_locations or {},
            timezone_name=timezone_name,
            locale=locale,
            booking_phone=booking_phone,
            self_booking_on=self_booking_on,
        )
        if selected_prompt is not None
        else None
    )
    selected = (
        # An opened prompt needs action exactly when it shows times to pick: the list's rule.
        view(
            selected_prompt,
            needs_action=selected_booking.state == BOOKING_VIEW_CHOOSE,
            booking=selected_booking,
        )
        if selected_prompt is not None and selected_booking is not None
        else None
    )

    def payment_view(
        request: PatientPortalPaymentRequest, *, opened: bool
    ) -> PaymentRequestViewModel:
        return _payment_request_view(
            request,
            text=text,
            href=f"{base_path.rstrip('/')}/payment/{request.id}",
            clinic_name=clinic_name,
            payment_instructions=payment_instructions,
            timezone_name=timezone_name,
            locale=locale,
            opened=opened,
        )

    list_path = base_path.rstrip("/") or "/"

    def list_href(*, filter_key: str, page_number: int = 1, keep_search: bool = True) -> str:
        # The search travels with every filter and page link, so narrowing by a filter or turning
        # a page keeps the words the patient searched for (a search too short to apply is dropped).
        params = {
            key: value
            for key, value in (
                ("filter", filter_key if filter_key != MESSAGE_FILTER_ALL else None),
                ("q", query.shown if query.folded and keep_search else None),
                ("page", str(page_number) if page_number > 1 else None),
            )
            if value
        }
        return f"{list_path}?{urlencode(params)}" if params else list_path

    # Only the filters for kinds the portal lists: with payments off, no "Payments" button.
    offered = tuple(
        key
        for key in MESSAGE_FILTERS
        if (key != "bookings" or messages_on) and (key != "payments" or payment_requests_on)
    )
    if message_filter not in offered:
        message_filter = MESSAGE_FILTER_ALL
    items: tuple[MessageListItemViewModel, ...] = ()
    page_number, total_pages, total = 1, 1, 0
    if selected_prompt is None and selected_payment_request is None:
        listed = list_message_page(
            session,
            account.id,
            now=now,
            message_filter=message_filter,
            page=page,
            prompts_on=messages_on,
            payment_requests_on=payment_requests_on,
            self_booking_on=self_booking_on,
            search=(
                MessageSearch(query.folded, text, clinic_name, booking_phone)
                if query.folded
                else None
            ),
        )
        page_number, total_pages, total = listed.page, listed.total_pages, listed.total
        items = tuple(
            MessageListItemViewModel(
                prompt=view(listed.prompts[row_id], needs_action=row_id in listed.awaiting)
            )
            if kind == KIND_PROMPT
            else MessageListItemViewModel(
                payment=payment_view(listed.payment_requests[row_id], opened=False)
            )
            for kind, row_id in listed.order
            # A row withdrawn between the two reads is left out rather than failing the page.
            if row_id in (listed.prompts if kind == KIND_PROMPT else listed.payment_requests)
        )

    return MessagesViewModel(
        items=items,
        selected=selected,
        not_found=not_found,
        no_online_booking=text["booking_prompt_no_online_booking"],
        error=error,
        selected_payment=(
            payment_view(selected_payment_request, opened=True)
            if selected_payment_request is not None
            else None
        ),
        filters=tuple(
            MessageFilterViewModel(
                key=key,
                label=text[f"messages_filter_{key}"],
                href=list_href(filter_key=key),
                selected=key == message_filter,
            )
            for key in offered
        ),
        filter=message_filter,
        # A search narrows the list like a filter does: an empty result says so, and keeps the box.
        filtered=message_filter != MESSAGE_FILTER_ALL or query.folded is not None,
        search=query.shown,
        # Back to the same filter without the words.
        clear_search_href=list_href(filter_key=message_filter, keep_search=False),
        searching=query.folded is not None,
        search_too_short=query.too_short,
        total=total,
        # What the search box's polite live region says: the result count while a search is
        # applied, or why a search too short to apply narrowed nothing.
        search_status=(
            plural_text(text, "messages_search_count", total, locale).format(count=total)
            if query.folded
            else text["messages_search_too_short"]
            if query.too_short
            else ""
        ),
        page=page_number,
        total_pages=total_pages,
        previous_href=(
            list_href(filter_key=message_filter, page_number=page_number - 1)
            if page_number > 1
            else None
        ),
        next_href=(
            list_href(filter_key=message_filter, page_number=page_number + 1)
            if page_number < total_pages
            else None
        ),
    )


# A device not seen for this long is shown as "Not seen recently" (a device never seen is judged
# from when it was linked).
STALE_DEVICE_DAYS = 30


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def assemble_mycarlos_devices(
    session: Session,
    account: PatientPortalAccount,
    *,
    account_path: str,
    locale: str,
    timezone_name: str,
    portal_address: str | None = None,
) -> MyCarlosViewModel:
    text = portal_text(locale)
    return MyCarlosViewModel(
        portal_address=portal_address,
        devices=tuple(
            MyCarlosDeviceRowViewModel(
                device_key_id=device.device_key_id,
                name=device.device_name,
                linked_at=format_portal_datetime(device.linked_at, locale, timezone_name),
                last_seen_at=(
                    format_portal_datetime(device.last_seen_at, locale, timezone_name)
                    if device.last_seen_at is not None
                    else text["mycarlos_not_seen"]
                ),
                remove_href=(
                    f"{account_path}/mycarlos/devices/{quote(device.device_key_id, safe='')}/remove"
                ),
                linked_iso=_utc(device.linked_at).isoformat(),
                last_seen_iso=(
                    _utc(device.last_seen_at).isoformat() if device.last_seen_at is not None else ""
                ),
                stale=(
                    datetime.now(UTC) - _utc(device.last_seen_at or device.linked_at)
                    > timedelta(days=STALE_DEVICE_DAYS)
                ),
            )
            for device in devices_for_account(session, account.id)
            if device.status == MYCARLOS_DEVICE_STATUS_ACTIVE
        ),
    )


def mask_phone_number(phone_number: str) -> str:
    """A phone number as "••• ••• 1234": only its last four digits, or no digit at all when the
    number has fewer than four (a masked number can never be longer than what it hides)."""
    digits = "".join(character for character in phone_number if character.isdigit())
    return f"••• ••• {digits[-4:]}" if len(digits) >= 4 else "••• •••"


def assemble_phone_confirmation(
    session: Session,
    account: PatientPortalAccount,
    *,
    code_ttl: timedelta,
    now: datetime | None = None,
) -> PhoneConfirmationViewModel:
    """What the Account tab shows of a phone number waiting for its confirmation code (#150).

    Shown only for the account's open contact change that carries a new phone number whose code
    was sent and not yet confirmed: the code field, Confirm phone and Resend while the code is
    valid (``code_pending``), only a notice and Resend once the code ran out while the change
    itself is still open (``code_expired``). Anything else (no phone added, nothing pending, the
    number already confirmed, the whole change expired or cancelled) is the default model and the
    block is hidden. The rules are the ones the confirm and resend routes enforce, which keep
    refusing with nothing pending whatever the page shows: a hidden form is not the boundary.
    """
    moment = _utc(now or utc_now())
    request = session.scalar(current_contact_proposal(account))
    if (
        request is None
        or request.new_phone_number is None
        or request.phone_code_hash is None
        or request.phone_confirmed_at is not None
        or request.phone_code_sent_at is None
        or _utc(request.expires_at) <= moment
    ):
        return PhoneConfirmationViewModel()
    masked = mask_phone_number(request.new_phone_number)
    if _utc(request.phone_code_sent_at) + code_ttl <= moment:
        return PhoneConfirmationViewModel(code_expired=True, masked_phone=masked)
    return PhoneConfirmationViewModel(code_pending=True, masked_phone=masked)
