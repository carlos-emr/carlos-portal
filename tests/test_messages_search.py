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

"""The Messages search: the words of a clinic message or payment request, found in the patient's
language, case- and accent-insensitively, on top of the filters and inside the same paging (#263).
Every query reaches the database only as bound values. All data is FAKE.

Neither kind of message stores free text, so what is searched is the catalog wording each row is
shown with, and the provider's name on a prompt.
"""

import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from carlos_patient_portal.message_list import MESSAGE_PAGE_SIZE
from carlos_patient_portal.message_search import (
    SEARCH_MAX_LENGTH,
    fold_text,
    parse_search_query,
)
from carlos_patient_portal.models import (
    PAYMENT_REQUEST_STATUS_PAID,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.modules import PortalModule
from tests.support import browser_sign_in_seeded_patient
from tests.test_booking_prompts import PATH as PROMPTS_PATH
from tests.test_booking_prompts import headers as prompt_headers
from tests.test_booking_prompts import prompt_request
from tests.test_documents_waiting_tile import add_account
from tests.test_messages_list import (
    NOW,
    hrefs,
    payment_href,
    prompt_href,
    set_status,
)
from tests.test_payment_requests import PATH as PAYMENTS_PATH
from tests.test_payment_requests import headers as payment_headers
from tests.test_payment_requests import payment_app, request_body

STATUS = re.compile(
    r'<p id="message-search-status" class="message-search-status" role="status" '
    r'aria-live="polite" aria-atomic="true">([^<]*)</p>'
)


def patient_with_messages(prompts: list[dict], payments: list[dict] = ()):
    """A signed-in patient with the given prompts and payment requests, interleaved a few hours
    apart (prompt n sent 2n hours ago, payment n 2n+1 hours ago), so that newest first is
    prompt 0, payment 0, prompt 1, payment 1, and so on."""
    app = payment_app()
    patient = TestClient(app)
    browser_sign_in_seeded_patient(app, patient)
    staff = TestClient(app)
    prompt_ids = []
    for number, fields in enumerate(prompts):
        created = staff.post(
            PROMPTS_PATH,
            headers=prompt_headers(),
            json=prompt_request(operation_id=f"prompt-operation-{number}", **fields),
        )
        assert created.status_code in (200, 201), created.text
        prompt_ids.append(created.json()["id"])
    payment_ids = []
    for number, fields in enumerate(payments):
        created = staff.post(
            PAYMENTS_PATH,
            headers=payment_headers(),
            json=request_body(
                operation_id=f"pay-operation-{number}", invoice_ref=f"inv-fake-{number}", **fields
            ),
        )
        assert created.status_code in (200, 201), created.text
        payment_ids.append(created.json()["id"])
    with app.state.session_factory() as session, session.begin():
        for number, prompt_id in enumerate(prompt_ids):
            session.execute(
                update(PatientPortalBookingPrompt)
                .where(PatientPortalBookingPrompt.id == prompt_id)
                .values(created_at=NOW - timedelta(hours=2 * number))
            )
        for number, payment_id in enumerate(payment_ids):
            session.execute(
                update(PatientPortalPaymentRequest)
                .where(PatientPortalPaymentRequest.id == payment_id)
                .values(created_at=NOW - timedelta(hours=2 * number + 1))
            )
    return app, patient, prompt_ids, payment_ids


# Six clinic messages and three payment requests. Their wording, in English:
#   p0 "Book a follow-up appointment", routine, Dr. Singh
#   p1 "Book your annual exam", soon, Dr. Müller
#   p2 "Book an appointment to review your lab results", as soon as possible, the clinic
#   p3 follow-up, Dr. Étienne Léveillé;  p4 follow-up, Dr. A_B;  p5 follow-up, Dr. AxB
#   y0 uninsured service (open), y1 missed appointment (open), y2 "other", paid
PROMPTS = [
    {"appointment_type": "follow_up", "urgency": "routine", "suggested_by": "Dr. Singh"},
    {"appointment_type": "annual_exam", "urgency": "soon", "suggested_by": "Dr. Müller"},
    {"appointment_type": "lab_review", "urgency": "as_soon_as_possible", "suggested_by": None},
    {"appointment_type": "follow_up", "urgency": "routine", "suggested_by": "Dr. Étienne Léveillé"},
    {"appointment_type": "follow_up", "urgency": "routine", "suggested_by": "Dr. A_B"},
    {"appointment_type": "follow_up", "urgency": "routine", "suggested_by": "Dr. AxB"},
]
PAYMENTS = [
    {"category": "uninsured_service"},
    {"category": "missed_appointment"},
    {"category": "other"},
]


def mixed_patient():
    app, patient, prompts, payments = patient_with_messages(PROMPTS, PAYMENTS)
    set_status(app, PatientPortalPaymentRequest, payments[2], PAYMENT_REQUEST_STATUS_PAID)
    rows = {f"p{n}": prompt_href(each) for n, each in enumerate(prompts)}
    rows |= {f"y{n}": payment_href(each) for n, each in enumerate(payments)}
    return app, patient, rows


def found(patient, query: str, **extra: str) -> list[str]:
    page = patient.get("/portal/messages", params={"q": query, **extra})
    assert page.status_code == 200
    return hrefs(page.text)


def status_text(html: str) -> str:
    matched = STATUS.search(html)
    assert matched, "the search status line is not a polite live region"
    return matched.group(1)


# --------------------------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------------------------


def test_a_search_lists_the_messages_whose_own_words_say_it_and_no_others() -> None:
    _, patient, rows = mixed_patient()
    everything = hrefs(patient.get("/portal/messages").text)
    # Control: with no search, all nine are listed, so each narrowing below is the search's doing.
    assert len(everything) == 9

    assert found(patient, "annual") == [rows["p1"]]
    assert found(patient, "uninsured") == [rows["y0"]]
    # Body sentences, not only titles: the urgency, who suggested it, and whether it is still due.
    assert found(patient, "as soon as possible") == [rows["p2"]]
    assert found(patient, "singh") == [rows["p0"]]
    assert found(patient, "your clinic suggested") == [rows["p2"]]
    assert found(patient, "received") == [rows["y2"]]
    # It is the words that are searched, not their stems.
    assert found(patient, "annual exams") == []


def test_a_search_for_the_words_of_an_open_request_lists_only_the_unpaid() -> None:
    _, patient, rows = mixed_patient()

    # "Payment requested" is what an unpaid request says of itself; the paid one says "received".
    assert found(patient, "payment requested") == [rows["y0"], rows["y1"]]
    assert found(patient, "payment received") == [rows["y2"]]


def test_a_search_lists_both_kinds_newest_first_and_a_phrase_every_prompt_says_lists_each() -> None:
    _, patient, rows = mixed_patient()
    everything = hrefs(patient.get("/portal/messages").text)

    # Every prompt says "appointment" (who suggested it), as does the missed-appointment request.
    appointment = found(patient, "appointment")
    assert set(appointment) == {rows[f"p{n}"] for n in range(6)} | {rows["y1"]}
    assert appointment == [href for href in everything if href in appointment]
    # The way to book is the same sentence on every prompt, and on no payment request.
    assert set(found(patient, "contact example clinic")) == {rows[f"p{n}"] for n in range(6)}


def test_a_search_ignores_case_accents_and_extra_spaces() -> None:
    _, patient, rows = mixed_patient()

    assert found(patient, "ANNUAL EXAM") == [rows["p1"]]
    assert found(patient, "  annual    exam ") == [rows["p1"]]
    assert found(patient, "muller") == [rows["p1"]]
    assert found(patient, "MÜLLER") == [rows["p1"]]
    # Accents the patient leaves out, and accents they add that the name does not carry.
    assert found(patient, "etienne leveille") == [rows["p3"]]
    assert found(patient, "dr. étienne") == [rows["p3"]]
    assert found(patient, "síngh") == [rows["p0"]]


def test_a_search_is_made_in_the_patients_language() -> None:
    _, patient, rows = mixed_patient()

    def listed(query: str, language: str) -> list[str]:
        page = patient.get(
            "/portal/messages", params={"q": query}, headers={"Accept-Language": language}
        )
        assert page.status_code == 200
        return hrefs(page.text)

    # French wording, typed without its accents ("Paiement reçu", "examen annuel").
    assert listed("recu", "fr") == [rows["y2"]]
    assert listed("examen annuel", "fr") == [rows["p1"]]
    # Polish wording, with letters Unicode does not decompose ("Płatność otrzymana").
    assert listed("platnosc otrzymana", "pl") == [rows["y2"]]
    assert listed("wizyte kontrolna", "pl") == [rows[f"p{n}"] for n in (0, 3, 4, 5)]
    # Control: the English wording finds nothing once the page speaks French.
    assert listed("annual", "fr") == []
    assert listed("annual", "en") == [rows["p1"]]


def test_a_search_with_no_match_says_so_and_keeps_the_box_and_filters() -> None:
    _, patient, rows = mixed_patient()

    page = patient.get("/portal/messages", params={"q": "zzzz"})

    assert hrefs(page.text) == []
    assert "No messages match your search." in page.text
    assert status_text(page.text) == "0 messages match your search."
    assert 'value="zzzz"' in page.text
    assert 'class="message-filters"' in page.text
    # Control: the same page without the search lists every message and no "no match" line.
    plain = patient.get("/portal/messages")
    assert len(hrefs(plain.text)) == 9
    assert "No messages match your search." not in plain.text


def test_a_search_shorter_than_two_characters_narrows_nothing_and_says_why() -> None:
    _, patient, rows = mixed_patient()

    one = patient.get("/portal/messages", params={"q": "a"})
    blank = patient.get("/portal/messages", params={"q": "   "})
    two = patient.get("/portal/messages", params={"q": "dr"})

    assert len(hrefs(one.text)) == 9
    assert status_text(one.text) == "Type at least 2 characters to search."
    # The words stay in the box for the patient to finish, but no link carries them.
    assert 'value="a"' in one.text
    assert not re.search(r"[?&;]q=", one.text)
    assert len(hrefs(blank.text)) == 9
    assert status_text(blank.text) == ""
    # Control: two characters do search ("Dr." is in the suggested-by sentence of five prompts).
    assert set(hrefs(two.text)) == {rows[f"p{n}"] for n in range(6)} - {rows["p2"]}
    assert status_text(two.text) == "5 messages match your search."


def test_the_search_box_and_its_count_are_a_labelled_search_and_a_polite_live_region() -> None:
    _, patient, _ = mixed_patient()

    one = patient.get("/portal/messages", params={"q": "annual"})
    several = patient.get("/portal/messages", params={"q": "appointment"})
    none = patient.get("/portal/messages")

    assert 'role="search"' in one.text
    assert re.search(
        r'<label class="search-field" for="message-search">\s*<span>Search messages</span>',
        one.text,
    )
    assert re.search(
        r'<input\s+id="message-search"\s+name="q"\s+type="search"\s+maxlength="64"', one.text
    )
    assert status_text(one.text) == "1 message matches your search."
    assert status_text(several.text) == "7 messages match your search."
    # The region is in the page from the start, empty, so that a later count is announced.
    assert status_text(none.text) == ""
    # The search box is described by the region.
    assert 'aria-describedby="message-search-status"' in one.text


# --------------------------------------------------------------------------------------------
# Paging and filters
# --------------------------------------------------------------------------------------------


def test_a_search_is_paged_with_its_results_and_keeps_its_words_in_the_page_links() -> None:
    annual = {"appointment_type": "annual_exam", "urgency": "soon", "suggested_by": "Dr. Singh"}
    follow_up = {"appointment_type": "follow_up", "urgency": "soon", "suggested_by": "Dr. Singh"}
    # Newest first: five follow-ups, then thirty annual exams.
    _, patient, prompts, _ = patient_with_messages([follow_up] * 5 + [annual] * 30)
    matching = {prompt_href(each) for each in prompts[5:]}

    first = patient.get("/portal/messages", params={"q": "annual"})
    second = patient.get("/portal/messages", params={"q": "annual", "page": 2})
    past_the_end = patient.get("/portal/messages", params={"q": "annual", "page": 99})

    assert len(hrefs(first.text)) == MESSAGE_PAGE_SIZE
    assert len(hrefs(second.text)) == 5
    # Every match once, no row twice, no other row.
    assert set(hrefs(first.text) + hrefs(second.text)) == matching
    assert len(set(hrefs(first.text)) & set(hrefs(second.text))) == 0
    assert "Page 1 of 2" in first.text
    assert 'href="/portal/messages?q=annual&amp;page=2"' in first.text
    assert "Page 2 of 2" in second.text
    assert 'href="/portal/messages?q=annual"' in second.text
    # The count is the total across the pages, not the page's rows.
    assert status_text(first.text) == "30 messages match your search."
    assert status_text(second.text) == "30 messages match your search."
    assert hrefs(past_the_end.text) == hrefs(second.text)
    # Control: without the search there are thirty-five messages on two pages of another shape.
    plain_first = patient.get("/portal/messages")
    plain_second = patient.get("/portal/messages", params={"page": 2})
    assert len(hrefs(plain_first.text)) + len(hrefs(plain_second.text)) == 35
    assert len(hrefs(plain_second.text)) == 10


def test_a_search_combines_with_each_filter_and_every_filter_link_carries_it() -> None:
    app, patient, rows = mixed_patient()
    prompt_id = int(rows["p1"].rsplit("/", 1)[1])
    # p1 has been read: it is not "unread" any more.
    set_status(app, PatientPortalBookingPrompt, prompt_id, "read")

    unread = found(patient, "appointment", filter="unread")
    bookings = found(patient, "appointment", filter="bookings")
    payments = found(patient, "appointment", filter="payments")
    annual_payments = patient.get("/portal/messages", params={"q": "annual", "filter": "payments"})

    assert set(unread) == {rows[each] for each in ("p0", "p2", "p3", "p4", "p5", "y1")}
    assert set(bookings) == {rows[f"p{n}"] for n in range(6)}
    assert payments == [rows["y1"]]
    assert hrefs(annual_payments.text) == []
    assert "No messages match your search." in annual_payments.text
    # The filters keep the words, the box keeps the filter, and "Clear search" keeps the filter.
    page = patient.get("/portal/messages", params={"q": "appointment", "filter": "payments"})
    assert 'href="/portal/messages?filter=bookings&amp;q=appointment"' in page.text
    assert 'href="/portal/messages?q=appointment"' in page.text
    assert '<input type="hidden" name="filter" value="payments">' in page.text
    assert re.search(
        r'<a class="secondary-action" href="/portal/messages\?filter=payments">Clear search</a>',
        page.text,
    )
    # Control: no search, no clear link and no "q" in the filter links.
    plain = patient.get("/portal/messages", params={"filter": "payments"})
    assert "Clear search" not in plain.text
    assert not re.search(r"[?&;]q=", plain.text)


# --------------------------------------------------------------------------------------------
# Hostile input and scope
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        "' OR 1=1 --",
        "x'); DROP TABLE patient_portal_booking_prompts; --",
        "a' UNION SELECT id FROM patient_portal_accounts --",
        "%%",
        "%_",
        "\\\\",
        "\\%",
        "\x00x",
        "<script>alert(1)</script>",
        "${7*7}",
        "{{7*7}}",
    ],
)
def test_input_that_looks_like_an_injection_is_only_words_to_look_for(hostile: str) -> None:
    app, patient, rows = mixed_patient()

    page = patient.get("/portal/messages", params={"q": hostile})

    assert page.status_code == 200
    assert hrefs(page.text) == []
    assert "No messages match your search." in page.text
    # Echoed in the box, escaped, never as markup or an evaluated template.
    assert "<script>alert(1)</script>" not in page.text
    assert "49" not in status_text(page.text)
    # Control: nothing was run against the database, and a real search still works afterwards.
    with app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(PatientPortalBookingPrompt)) == 6
    assert len(hrefs(patient.get("/portal/messages").text)) == 9
    assert found(patient, "annual") == [rows["p1"]]


def test_percent_and_underscore_are_characters_not_wildcards() -> None:
    _, patient, rows = mixed_patient()

    # "Dr. A_B" is a provider and "Dr. AxB" another: as a SQL LIKE pattern, "a_b" would match both
    # and "dr. a%" both again. Here they are the characters typed.
    assert found(patient, "a_b") == [rows["p4"]]
    assert found(patient, "dr. a_b") == [rows["p4"]]
    assert found(patient, "axb") == [rows["p5"]]
    assert found(patient, "a%b") == []
    assert found(patient, "dr. a%") == []
    assert found(patient, "%%") == []


def test_a_search_never_reaches_another_patients_messages_or_provider_names() -> None:
    app, patient, rows = mixed_patient()
    other = add_account(app, 1)
    with app.state.session_factory() as session, session.begin():
        session.execute(
            update(PatientPortalBookingPrompt)
            .where(PatientPortalBookingPrompt.id == int(rows["p0"].rsplit("/", 1)[1]))
            .values(account_id=other, suggested_by="Dr. Zorgwick")
        )

    assert found(patient, "zorgwick") == []
    # Their prompt is not listed under words every prompt says either (control: five of six remain).
    assert rows["p0"] not in found(patient, "appointment")
    assert set(found(patient, "singh")) == set()
    assert {rows[f"p{n}"] for n in range(1, 6)} <= set(found(patient, "appointment"))


def test_with_payments_off_a_search_lists_no_payment_request() -> None:
    app, patient, rows = mixed_patient()
    app.state.module_switch_reader = lambda: {
        each: each != PortalModule.PAYMENT_REQUESTS for each in PortalModule
    }

    assert set(found(patient, "appointment")) == {rows[f"p{n}"] for n in range(6)}
    assert found(patient, "uninsured") == []
    assert found(patient, "received") == []


def test_a_search_longer_than_the_limit_is_refused_and_the_limit_is_what_the_box_allows() -> None:
    _, patient, _ = mixed_patient()

    assert patient.get("/portal/messages", params={"q": "a" * SEARCH_MAX_LENGTH}).status_code == 200
    assert (
        patient.get("/portal/messages", params={"q": "a" * (SEARCH_MAX_LENGTH + 1)}).status_code
        == 422
    )


# --------------------------------------------------------------------------------------------
# Folding and the length rule
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("typed", "folded"),
    [
        ("ANNUAL", "annual"),
        ("Müller", "muller"),
        ("Étienne  Léveillé", "etienne leveille"),
        ("Łódź", "lodz"),
        ("Straße", "strasse"),
        ("Søren", "soren"),
        ("  a   b  ", "a b"),
        ("检查", "检查"),
        ("a_b%", "a_b%"),
    ],
)
def test_folding_drops_case_accents_and_extra_spaces_and_nothing_else(
    typed: str, folded: str
) -> None:
    assert fold_text(typed) == folded


def test_a_query_is_applied_from_two_characters_and_limited_in_length() -> None:
    assert parse_search_query(None).folded is None
    assert parse_search_query("   ").folded is None
    assert parse_search_query("   ").too_short is False
    short = parse_search_query(" a ")
    assert (short.folded, short.too_short, short.shown) == (None, True, "a")
    assert parse_search_query("ab").folded == "ab"
    # Two characters of Chinese are two characters.
    assert parse_search_query("检查").folded == "检查"
    assert len(parse_search_query("x" * 500).shown) == SEARCH_MAX_LENGTH
