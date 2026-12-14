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

"""The booking prompts (clinic messages) and the payment requests share one page and one
dashboard count, but are two modules: with either one off, the page lists nothing of it and the
count does not include it. All data is FAKE."""

import re

from fastapi.testclient import TestClient

from carlos_patient_portal.modules import PortalModule
from tests.support import browser_sign_in_seeded_patient
from tests.test_booking_prompts import PATH as PROMPTS_PATH
from tests.test_booking_prompts import headers as prompt_headers
from tests.test_booking_prompts import prompt_request
from tests.test_payment_requests import PATH as PAYMENTS_PATH
from tests.test_payment_requests import headers as payment_headers
from tests.test_payment_requests import payment_app, request_body

PROMPT_TITLE = "Book a follow-up appointment"
PAYMENT_TITLE = "A payment is requested for an uninsured service"
PAYMENT_AMOUNT = "45.00 CAD"
INSTRUCTIONS = "FAKE: pay at the front desk."
UNKNOWN_ID = 987654


def with_one_of_each():
    """A signed-in patient with one unread booking prompt and one unread payment request."""
    app = payment_app(payment_instructions=INSTRUCTIONS)
    patient = TestClient(app)
    browser_sign_in_seeded_patient(app, patient)
    staff = TestClient(app)
    prompt_id = staff.post(PROMPTS_PATH, headers=prompt_headers(), json=prompt_request()).json()[
        "id"
    ]
    payment_id = staff.post(PAYMENTS_PATH, headers=payment_headers(), json=request_body()).json()[
        "id"
    ]
    return app, patient, prompt_id, payment_id


def switch_off(app, module: PortalModule) -> None:
    app.state.module_switch_reader = lambda: {each: each != module for each in PortalModule}


def tile_count(dashboard_html: str) -> str | None:
    found = re.search(r'id="tile-messages-count">([^<]*)<', dashboard_html)
    return found.group(1).strip() if found else None


def test_with_both_modules_on_the_page_lists_both_and_the_dashboard_counts_both() -> None:
    app, patient, _, _ = with_one_of_each()

    page = patient.get("/portal/messages")

    assert PROMPT_TITLE in page.text
    assert PAYMENT_TITLE in page.text
    assert tile_count(patient.get("/portal").text) == "2 new"


def test_a_billing_only_portal_shows_the_payment_and_never_a_booking_prompt() -> None:
    app, patient, prompt_id, payment_id = with_one_of_each()
    switch_off(app, PortalModule.CLINIC_MESSAGES)

    # The dashboard first: opening the payment request below marks it read.
    dashboard = patient.get("/portal")
    opened = patient.get(f"/portal/messages/payment/{payment_id}")
    # A payment id the patient cannot open renders the page's list under the not-found notice:
    # the payment requests only.
    unknown = patient.get(f"/portal/messages/payment/{UNKNOWN_ID}")

    assert opened.status_code == 200
    assert PAYMENT_AMOUNT in opened.text
    assert INSTRUCTIONS in opened.text
    assert unknown.status_code == 404
    assert PAYMENT_TITLE in unknown.text
    for page in (opened, unknown, dashboard):
        assert PROMPT_TITLE not in page.text
        assert f"/portal/messages/{prompt_id}" not in page.text
    # The unread booking prompt is not counted; the unread payment request is.
    assert tile_count(dashboard.text) == "1 new"
    # Opened, the payment request is read; the switched-off prompt, still unread, stays uncounted.
    assert tile_count(patient.get("/portal").text) is None
    # The list stays on for the payment requests, so the tile and the payment page's way back to it
    # work; it lists no prompt. The prompt's own page is off with its module.
    listing = patient.get("/portal/messages")
    assert listing.status_code == 200
    assert PAYMENT_TITLE in listing.text
    assert PROMPT_TITLE not in listing.text
    # The opened payment's back link (an absolute URL from `url_for`) leads to the list.
    assert re.search(r'<a class="secondary-action" href="[^"]*/portal/messages">', opened.text)
    assert 'id="tile-messages-title"' in dashboard.text
    assert patient.get(f"/portal/messages/{prompt_id}").status_code == 404


def test_with_both_modules_off_the_list_is_gone_and_the_dashboard_has_no_messages_tile() -> None:
    app, patient, _, _ = with_one_of_each()
    app.state.module_switch_reader = lambda: {
        each: each not in (PortalModule.CLINIC_MESSAGES, PortalModule.PAYMENT_REQUESTS)
        for each in PortalModule
    }

    dashboard = patient.get("/portal")

    assert dashboard.status_code == 200
    assert 'id="tile-messages-title"' not in dashboard.text
    assert patient.get("/portal/messages").status_code == 404


def test_with_payments_off_the_messages_never_list_an_amount_or_the_payment_instructions() -> None:
    app, patient, prompt_id, payment_id = with_one_of_each()
    switch_off(app, PortalModule.PAYMENT_REQUESTS)

    # The dashboard first: opening the prompt below marks it read.
    dashboard = patient.get("/portal")
    listing = patient.get("/portal/messages")
    opened = patient.get(f"/portal/messages/{prompt_id}")
    # A prompt id the patient cannot open renders the page's list: the prompts only.
    unknown = patient.get(f"/portal/messages/{UNKNOWN_ID}")

    assert listing.status_code == 200
    assert PROMPT_TITLE in listing.text
    assert opened.status_code == 200
    assert unknown.status_code == 404
    assert PROMPT_TITLE in unknown.text
    for page in (listing, opened, unknown, dashboard):
        assert PAYMENT_TITLE not in page.text
        assert PAYMENT_AMOUNT not in page.text
        assert INSTRUCTIONS not in page.text
        assert f"/portal/messages/payment/{payment_id}" not in page.text
    assert tile_count(dashboard.text) == "1 new"
    # Opened, the prompt is read; the switched-off payment request, still unread, stays uncounted.
    assert tile_count(patient.get("/portal").text) is None
    # The payment's own page is off with its module.
    assert patient.get(f"/portal/messages/payment/{payment_id}").status_code == 404
