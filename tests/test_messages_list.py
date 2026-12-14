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

"""Messages lists the clinic messages and the payment requests as one list, newest first, a page at
a time, with filters (#255): a payment request sits among the messages of its day, not above all of
them. All data is FAKE."""

import re
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import update

from carlos_patient_portal.message_list import MESSAGE_PAGE_SIZE
from carlos_patient_portal.models import (
    BOOKING_PROMPT_STATUS_DECLINED_ALL,
    BOOKING_PROMPT_STATUS_READ,
    PAYMENT_REQUEST_STATUS_PAID,
    PAYMENT_REQUEST_STATUS_READ,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.modules import PortalModule
from tests.support import browser_sign_in_seeded_patient
from tests.test_booking_prompts import PATH as PROMPTS_PATH
from tests.test_booking_prompts import headers as prompt_headers
from tests.test_booking_prompts import prompt_request
from tests.test_payment_requests import PATH as PAYMENTS_PATH
from tests.test_payment_requests import headers as payment_headers
from tests.test_payment_requests import payment_app, request_body

ROW_HREF = re.compile(r'<a class="message-row[^"]*" href="([^"]+)">')
FILTER_LINK = re.compile(
    r'<a class="message-filter" href="([^"]+)"( aria-current="page")?>([^<]+)<'
)
NOW = datetime.now(UTC).replace(microsecond=0)


def patient_with(prompts: int, payments: int, *, amount_cents: int = 4500):
    """A signed-in patient with `prompts` clinic messages and `payments` payment requests, sent
    hours apart and interleaved: the prompts at even hours ago, the payments at odd ones."""
    app = payment_app()
    patient = TestClient(app)
    browser_sign_in_seeded_patient(app, patient)
    staff = TestClient(app)
    prompt_ids = [
        staff.post(
            PROMPTS_PATH,
            headers=prompt_headers(),
            json=prompt_request(operation_id=f"prompt-operation-{n}"),
        ).json()["id"]
        for n in range(prompts)
    ]
    payment_ids = [
        staff.post(
            PAYMENTS_PATH,
            headers=payment_headers(),
            json=request_body(
                operation_id=f"pay-operation-{n}",
                invoice_ref=f"inv-fake-{n}",
                amount_cents=amount_cents,
                tax_cents=0,
            ),
        ).json()["id"]
        for n in range(payments)
    ]
    with app.state.session_factory() as session, session.begin():
        for n, prompt_id in enumerate(prompt_ids):
            session.execute(
                update(PatientPortalBookingPrompt)
                .where(PatientPortalBookingPrompt.id == prompt_id)
                .values(created_at=NOW - timedelta(hours=2 * n))
            )
        for n, payment_id in enumerate(payment_ids):
            session.execute(
                update(PatientPortalPaymentRequest)
                .where(PatientPortalPaymentRequest.id == payment_id)
                .values(created_at=NOW - timedelta(hours=2 * n + 1))
            )
    return app, patient, prompt_ids, payment_ids


def hrefs(html: str) -> list[str]:
    return ROW_HREF.findall(html)


def prompt_href(prompt_id: int) -> str:
    return f"/portal/messages/{prompt_id}"


def payment_href(payment_id: int) -> str:
    return f"/portal/messages/payment/{payment_id}"


def set_status(app, model, row_id: int, status: str) -> None:
    with app.state.session_factory() as session, session.begin():
        session.execute(update(model).where(model.id == row_id).values(status=status))


def test_payment_requests_sit_among_the_clinic_messages_by_date_with_their_kind_named() -> None:
    _, patient, prompts, payments = patient_with(3, 3, amount_cents=9_999_901)

    page = patient.get("/portal/messages")

    assert page.status_code == 200
    # Newest first, whichever kind: before #255 every payment request came first.
    assert hrefs(page.text) == [
        prompt_href(prompts[0]),
        payment_href(payments[0]),
        prompt_href(prompts[1]),
        payment_href(payments[1]),
        prompt_href(prompts[2]),
        payment_href(payments[2]),
    ]
    assert page.text.count('<span class="message-kind">Payment request</span>') == 3
    assert page.text.count('<span class="message-kind">Appointment</span>') == 3
    # Thousands grouped in the list as on the opened request.
    assert '<span class="message-amount">99,999.01 CAD</span>' in page.text
    assert "99999.01" not in page.text
    # Each row carries its sent time for assistive technology, newest first.
    times = re.findall(r'<time datetime="([^"]+)"', page.text)
    assert len(times) == 6
    assert times == sorted(times, reverse=True)
    # Few enough for one page: no page bar.
    assert 'class="pagination-bar"' not in page.text


def test_the_list_is_paged_with_every_message_once_and_a_page_past_the_end_shows_the_last() -> None:
    _, patient, prompts, payments = patient_with(MESSAGE_PAGE_SIZE + 5, 5)
    every = {prompt_href(each) for each in prompts} | {payment_href(each) for each in payments}

    first = patient.get("/portal/messages")
    second = patient.get("/portal/messages?page=2")
    past_the_end = patient.get("/portal/messages?page=99")

    assert len(hrefs(first.text)) == MESSAGE_PAGE_SIZE
    assert len(hrefs(second.text)) == len(every) - MESSAGE_PAGE_SIZE
    # No duplicates and no gaps across the pages.
    assert sorted(hrefs(first.text) + hrefs(second.text)) == sorted(every)
    assert "Page 1 of 2" in first.text
    assert 'href="/portal/messages?page=2"' in first.text
    assert '<span class="pagination-disabled">Previous</span>' in first.text
    assert "Page 2 of 2" in second.text
    assert 'href="/portal/messages"' in second.text
    assert '<span class="pagination-disabled">Next</span>' in second.text
    assert past_the_end.status_code == 200
    assert hrefs(past_the_end.text) == hrefs(second.text)
    assert patient.get("/portal/messages?page=0").status_code == 422


def test_each_filter_lists_only_its_messages_and_keeps_its_place_across_pages() -> None:
    app, patient, prompts, payments = patient_with(4, 4)
    # Per kind: two unread, one read and still to answer, one done (declined, or paid).
    set_status(app, PatientPortalBookingPrompt, prompts[2], BOOKING_PROMPT_STATUS_READ)
    set_status(app, PatientPortalBookingPrompt, prompts[3], BOOKING_PROMPT_STATUS_DECLINED_ALL)
    set_status(app, PatientPortalPaymentRequest, payments[2], PAYMENT_REQUEST_STATUS_READ)
    set_status(app, PatientPortalPaymentRequest, payments[3], PAYMENT_REQUEST_STATUS_PAID)

    def listed(message_filter: str) -> set[str]:
        page = patient.get(f"/portal/messages?filter={message_filter}")
        assert page.status_code == 200
        chosen = [label for _, current, label in FILTER_LINK.findall(page.text) if current]
        assert len(chosen) == 1
        return set(hrefs(page.text))

    assert listed("all") == {prompt_href(each) for each in prompts} | {
        payment_href(each) for each in payments
    }
    assert listed("action") == {prompt_href(each) for each in prompts[:3]} | {
        payment_href(each) for each in payments[:3]
    }
    assert listed("unread") == {prompt_href(each) for each in prompts[:2]} | {
        payment_href(each) for each in payments[:2]
    }
    assert listed("bookings") == {prompt_href(each) for each in prompts}
    assert listed("payments") == {payment_href(each) for each in payments}
    # "Needs action" marks the rows still to answer, and only those.
    page = patient.get("/portal/messages").text
    assert page.count('<span class="message-badge action">Needs action</span>') == 6
    # The filters are links (bookmarkable, back-button safe), named for screen readers, the chosen
    # one marked current.
    assert '<nav class="message-filters" aria-label="Filter messages">' in page
    assert [label for _, _, label in FILTER_LINK.findall(page)] == [
        "All",
        "Needs action",
        "Unread",
        "Appointments",
        "Payments",
    ]
    assert re.search(r'href="/portal/messages" aria-current="page">All<', page)


def test_paging_keeps_the_filter_and_a_filter_with_no_matches_says_so() -> None:
    app, patient, prompts, _ = patient_with(MESSAGE_PAGE_SIZE + 1, 1)

    bookings = patient.get("/portal/messages?filter=bookings")
    assert 'href="/portal/messages?filter=bookings&amp;page=2"' in bookings.text
    second = patient.get("/portal/messages?filter=bookings&page=2")
    assert hrefs(second.text) == [prompt_href(prompts[-1])]
    assert 'href="/portal/messages?filter=bookings"' in second.text

    for prompt_id in prompts:
        set_status(app, PatientPortalBookingPrompt, prompt_id, BOOKING_PROMPT_STATUS_READ)
    with app.state.session_factory() as session, session.begin():
        session.execute(
            update(PatientPortalPaymentRequest).values(status=PAYMENT_REQUEST_STATUS_READ)
        )
    unread = patient.get("/portal/messages?filter=unread")
    assert hrefs(unread.text) == []
    assert "No messages match this filter." in unread.text
    assert "You have no messages from your clinic." not in unread.text
    assert 'class="message-filters"' in unread.text


def test_a_patient_without_messages_sees_the_empty_state_and_no_filters() -> None:
    _, patient, _, _ = patient_with(0, 0)

    page = patient.get("/portal/messages")

    assert "You have no messages from your clinic." in page.text
    assert 'class="message-filters"' not in page.text
    assert 'class="message-list"' not in page.text


def test_with_payments_off_there_is_no_payments_filter_and_asking_for_one_lists_all() -> None:
    app, patient, prompts, payments = patient_with(2, 2)
    app.state.module_switch_reader = lambda: {
        each: each != PortalModule.PAYMENT_REQUESTS for each in PortalModule
    }

    page = patient.get("/portal/messages?filter=payments")

    assert page.status_code == 200
    assert set(hrefs(page.text)) == {prompt_href(each) for each in prompts}
    assert "filter=payments" not in page.text
    assert [label for _, _, label in FILTER_LINK.findall(page.text)] == [
        "All",
        "Needs action",
        "Unread",
        "Appointments",
    ]
    assert re.search(r'href="/portal/messages" aria-current="page">All<', page.text)
    for payment_id in payments:
        assert payment_href(payment_id) not in page.text


def test_an_unknown_filter_lists_all_and_the_list_is_translated() -> None:
    _, patient, prompts, payments = patient_with(1, 1)

    unknown = patient.get("/portal/messages?filter=everything")
    french = patient.get("/portal/messages", headers={"Accept-Language": "fr"})

    assert unknown.status_code == 200
    assert len(hrefs(unknown.text)) == 2
    assert '<nav class="message-filters" aria-label="Filtrer les messages">' in french.text
    assert '<span class="message-kind">Demande de paiement</span>' in french.text
