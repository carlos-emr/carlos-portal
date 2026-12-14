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

"""Account: the two-step verification method is two choice buttons, not a dropdown (#252).

It is a radio group shown as two cards. The form posts the same `preferred_mfa_method` value to
the same route. A text message that cannot be chosen stays on the page, disabled, with the reason
under it; email is offered only where email codes are.
"""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import carlos_patient_portal.main as portal_main
from carlos_patient_portal.i18n import LOCALE_COOKIE_NAME, SUPPORTED_LOCALES, portal_text
from carlos_patient_portal.models import PatientPortalAccount
from tests.support import (
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    csrf_token_from_response,
    migrated_development_app,
)

PHONE = "+16135550198"
REASON_ID = 'id="mfa-sms-unavailable"'
STYLES = Path(portal_main.__file__).parent / "static" / "styles.css"


def signed_in(*, sms: bool, phone: str | None, method: str = "email"):
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender() if sms else None,
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
    )
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    with app.state.session_factory() as session:
        account = session.scalars(select(PatientPortalAccount)).one()
        account.phone_number = phone
        account.preferred_mfa_method = method
        session.commit()
    return app, client


def saved_method(app) -> str:
    with app.state.session_factory() as session:
        return session.scalars(select(PatientPortalAccount)).one().preferred_mfa_method


def mfa_form(client: TestClient) -> str:
    """The two-step verification form on the Account page."""
    page = client.get("/portal/account")
    assert page.status_code == 200
    section = page.text[page.text.index('<section class="settings-section" id="mfa">') :]
    section = section[: section.index("</section>")]
    return section[section.index("<form") : section.index("</form>")]


def radios(form: str) -> dict[str, str]:
    """Each method radio button's opening tag, by its value."""
    tags = re.findall(r'<input type="radio" name="preferred_mfa_method"[^>]*>', form)
    return {re.search(r'value="([^"]+)"', tag).group(1): tag for tag in tags}


def test_both_methods_are_two_radio_cards_under_the_method_legend() -> None:
    _app, client = signed_in(sms=True, phone=PHONE, method="email")
    text = portal_text("en")

    form = mfa_form(client)
    found = radios(form)

    assert "<select" not in form and "<option" not in form
    assert f"<legend>{text['mfa_method']}</legend>" in form
    assert form.index("<fieldset") < form.index("<legend>") < form.index("</fieldset>")
    assert list(found) == ["email", "sms"]
    assert form.count('<label class="choice-card">') == 2
    assert " checked" in found["email"] and " checked" not in found["sms"]
    assert "disabled" not in found["email"] and "disabled" not in found["sms"]
    assert REASON_ID not in form
    assert text["mfa_sms_unavailable_no_phone"] not in form
    assert text["mfa_sms_unavailable_off"] not in form
    # The rest of the form is as it was.
    assert 'name="current_password"' in form and 'name="csrf_token"' in form
    assert text["update_mfa"] in form


def test_the_saved_method_is_the_one_shown_as_chosen() -> None:
    _app, client = signed_in(sms=True, phone=PHONE, method="sms")

    found = radios(mfa_form(client))

    assert " checked" in found["sms"] and " checked" not in found["email"]


def test_a_text_message_without_a_phone_number_is_disabled_and_says_to_add_one() -> None:
    _app, client = signed_in(sms=True, phone=None)
    text = portal_text("en")

    form = mfa_form(client)
    found = radios(form)

    assert list(found) == ["email", "sms"]
    assert " disabled" in found["sms"]
    assert 'aria-describedby="mfa-sms-unavailable"' in found["sms"]
    assert '<label class="choice-card disabled">' in form
    assert form.count(REASON_ID) == 1
    assert text["mfa_sms_unavailable_no_phone"] in form
    assert text["mfa_sms_unavailable_off"] not in form
    assert "disabled" not in found["email"]


def test_a_text_message_the_portal_cannot_send_is_disabled_and_says_so() -> None:
    _app, client = signed_in(sms=False, phone=PHONE)
    text = portal_text("en")

    form = mfa_form(client)
    found = radios(form)

    assert " disabled" in found["sms"]
    assert form.count(REASON_ID) == 1
    assert text["mfa_sms_unavailable_off"] in form
    assert text["mfa_sms_unavailable_no_phone"] not in form


def test_email_is_not_offered_where_email_codes_are_not(monkeypatch: pytest.MonkeyPatch) -> None:
    _app, client = signed_in(sms=True, phone=PHONE, method="sms")
    real_context = portal_main.portal_template_context

    def without_email(*args: object, **kwargs: object) -> dict[str, object]:
        # The page offers email codes in development only; this is that page anywhere else.
        context = real_context(*args, **kwargs)
        assert context["email_mfa_available"] is True
        context["email_mfa_available"] = False
        return context

    monkeypatch.setattr(portal_main, "portal_template_context", without_email)

    form = mfa_form(client)
    found = radios(form)

    assert list(found) == ["sms"]
    assert form.count("choice-card-name") == 1
    assert portal_text("en")["mfa_email"] not in form
    assert " checked" in found["sms"]
    assert "<select" not in form


@pytest.mark.parametrize("method", ["sms", "email"])
def test_choosing_a_card_saves_the_same_value_through_the_same_route(method: str) -> None:
    other = "email" if method == "sms" else "sms"
    app, client = signed_in(sms=True, phone=PHONE, method=other)
    form = mfa_form(client)
    assert 'action="/portal/account/mfa"' in form or "/portal/account/mfa" in form
    # The token comes from the page as it was last rendered, as it would in a browser.
    page = client.get("/portal/account")

    response = client.post(
        "/portal/account/mfa",
        data={
            "csrf_token": csrf_token_from_response(page),
            "preferred_mfa_method": re.search(r'value="([^"]+)"', radios(form)[method]).group(1),
            "current_password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/portal/account?status=mfa-updated#mfa"
    assert saved_method(app) == method
    assert " checked" in radios(mfa_form(client))[method]


@pytest.mark.parametrize("locale", [option.code for option in SUPPORTED_LOCALES])
def test_every_locale_has_both_reasons_and_shows_its_own(locale: str) -> None:
    text = portal_text(locale)
    for key in ("mfa_sms_unavailable_no_phone", "mfa_sms_unavailable_off"):
        assert text[key].strip()
        if locale != "en":
            assert text[key] != portal_text("en")[key], key
    assert text["mfa_sms_unavailable_no_phone"] != text["mfa_sms_unavailable_off"]

    _app, client = signed_in(sms=True, phone=None)
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    form = mfa_form(client)

    assert text["mfa_sms_unavailable_no_phone"] in form
    assert f"<legend>{text['mfa_method']}</legend>" in form


def test_the_cards_are_side_by_side_stack_at_390_px_and_are_large_enough_to_touch() -> None:
    styles = STYLES.read_text(encoding="utf-8")

    cards = styles[styles.index("\n.choice-cards {") :].split("}", 1)[0]
    card = styles[styles.index("\n.choice-card {") :].split("}", 1)[0]
    narrow = styles[styles.index("@media (max-width: 390px) {\n  .choice-cards {") :]
    narrow = narrow.split("}", 1)[0]

    assert "display: flex" in cards and "flex-direction" not in cards
    assert "flex-direction: column" in narrow
    height = int(re.search(r"min-height: (\d+)px", card).group(1))
    assert height >= 44
    # The radio button itself is kept, out of sight, so the keyboard and a screen reader use it.
    hidden = styles[styles.index("\n.choice-card input {") :].split("}", 1)[0]
    assert "display: none" not in hidden and "visibility" not in hidden
    assert ".choice-card:has(input:focus-visible)" in styles
    assert ".choice-card:has(input:checked)" in styles
