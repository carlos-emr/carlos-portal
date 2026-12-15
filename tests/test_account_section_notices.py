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

"""Each Account form's result is shown in its own section, not at the top of the page (#251).

Every result used to be one `role="status"` paragraph above all the sections, errors included.
Now the redirect names the section (its fragment), the page shows the message only there, an
error is a `role="alert"` styled as an error, and a success stays a `role="status"`.
"""

import pytest
from fastapi.testclient import TestClient
from markupsafe import escape

from carlos_patient_portal.i18n import LOCALE_COOKIE_NAME, SUPPORTED_LOCALES, portal_text
from carlos_patient_portal.web_support import (
    ACCOUNT_ERROR_STATUSES,
    ACCOUNT_NOTICE_MESSAGE_KEYS,
    ACCOUNT_NOTICE_SECTIONS,
    account_form_error_notice,
    account_notice_section,
    account_section_notice,
    account_status_location,
)
from tests.support import (
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    csrf_token_from_response,
    migrated_development_app,
)

NOTICE_ID = 'id="account-section-notice"'
SECTIONS = ("password", "contact", "phone-confirmation", "mfa")

# The table in #251: every status the Account page shows, and its section.
EXPECTED_SECTIONS = {
    "password-updated": "password",
    "contact-updated": "contact",
    "contact-updated-notice-failed": "contact",
    "contact-confirmation-required": "contact",
    "email-confirmation-required": "contact",
    "email-confirmation-notice-failed": "contact",
    "phone-confirmation-required": "phone-confirmation",
    "phone-confirmation-invalid": "phone-confirmation",
    "phone-confirmation-notice-failed": "phone-confirmation",
    "phone-confirmation-rate-limited": "phone-confirmation",
    "mfa-updated": "mfa",
}
EXPECTED_ERRORS = {
    "contact-updated-notice-failed",
    "email-confirmation-notice-failed",
    "phone-confirmation-invalid",
    "phone-confirmation-notice-failed",
    "phone-confirmation-rate-limited",
}


@pytest.fixture(scope="module")
def client() -> TestClient:
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
    )
    signed_in = TestClient(app)
    browser_sign_in_seeded_patient(app, signed_in)
    return signed_in


def account_page(client: TestClient, **params: str) -> str:
    page = client.get("/portal/account", params=params)
    assert page.status_code == 200
    return page.text


def section_parts(page: str) -> dict[str, str]:
    """The page cut into the top (above the sections) and each section's own HTML.

    The phone confirmation part is inside Contact information, so "contact" here is that section
    up to the phone part, and "phone-confirmation" is the phone part.
    """
    marks = {
        "password": page.index('<section class="settings-section" id="password">'),
        "contact": page.index('<section class="settings-section" id="contact">'),
        "phone-confirmation": page.index('<div id="phone-confirmation">'),
        "mfa": page.index('<section class="settings-section" id="mfa">'),
    }
    assert sorted(marks.values()) == [marks[name] for name in SECTIONS]
    end_of_sections = page.index("</section>", marks["mfa"])
    bounds = [marks[name] for name in SECTIONS] + [end_of_sections]
    parts = {name: page[bounds[i] : bounds[i + 1]] for i, name in enumerate(SECTIONS)}
    parts["top"] = page[: marks["password"]]
    parts["after"] = page[end_of_sections:]
    return parts


def notice_tag(html: str) -> str:
    """The opening tag of the section notice in ``html``."""
    end = html.index(NOTICE_ID)
    start = html.rindex("<p", 0, end)
    return html[start : html.index(">", end) + 1]


def assert_only_in(page: str, section: str, message: str) -> str:
    parts = section_parts(page)
    assert page.count(NOTICE_ID) == 1
    assert page.count(message) == 1
    for name, html in parts.items():
        if name == section:
            assert NOTICE_ID in html, name
            assert message in html, name
        else:
            assert NOTICE_ID not in html, name
            assert message not in html, name
    return notice_tag(parts[section])


def test_the_table_of_statuses_and_sections_is_the_one_in_the_issue() -> None:
    assert ACCOUNT_NOTICE_SECTIONS == EXPECTED_SECTIONS
    assert ACCOUNT_ERROR_STATUSES == EXPECTED_ERRORS
    # Every status with an Account text has a place, and nothing else does. The myCarlos removal
    # notice is shown on the myCarlos page, by its own route.
    assert set(ACCOUNT_NOTICE_MESSAGE_KEYS) - {"mycarlos-device-removed"} == (
        set(EXPECTED_SECTIONS) | {"no-change"}
    )
    assert account_notice_section("mycarlos-device-removed") is None


@pytest.mark.parametrize(("status", "section"), sorted(EXPECTED_SECTIONS.items()))
def test_each_status_shows_only_in_its_own_section(
    client: TestClient, status: str, section: str
) -> None:
    message = portal_text("en")[ACCOUNT_NOTICE_MESSAGE_KEYS[status]]

    tag = assert_only_in(account_page(client, status=status), section, message)

    # The focus can be moved to it, and the page script is told to do so.
    assert 'tabindex="-1"' in tag
    assert "data-focus-on-load" in tag
    if status in EXPECTED_ERRORS:
        assert 'role="alert"' in tag
        assert "form-error" in tag and "form-notice" not in tag
    else:
        assert 'role="status"' in tag
        assert "form-notice" in tag and "form-error" not in tag


@pytest.mark.parametrize("section", ["password", "contact", "mfa"])
def test_no_change_shows_in_the_section_that_was_submitted(
    client: TestClient, section: str
) -> None:
    message = portal_text("en")["account_status_no_change"]

    tag = assert_only_in(
        account_page(client, status="no-change", section=section), section, message
    )

    assert 'role="status"' in tag


@pytest.mark.parametrize("section", [None, "", "phone-confirmation", "top", "<script>", "x" * 32])
def test_no_change_without_a_known_section_shows_in_contact_information(
    client: TestClient, section: str | None
) -> None:
    message = portal_text("en")["account_status_no_change"]
    params = {"status": "no-change"} | ({} if section is None else {"section": section})

    page = account_page(client, **params)

    assert_only_in(page, "contact", message)
    assert "<script>" not in page.split("</head>", 1)[1].split("<script", 1)[0]


@pytest.mark.parametrize(
    "status", ["", "anything", "mycarlos-device-removed", "saved", "PASSWORD-UPDATED"]
)
def test_an_unknown_status_shows_nothing(client: TestClient, status: str) -> None:
    page = account_page(client, status=status)

    assert NOTICE_ID not in page
    assert "data-focus-on-load" not in page
    for key in ACCOUNT_NOTICE_MESSAGE_KEYS.values():
        assert portal_text("en")[key] not in page


def test_the_page_without_a_status_keeps_the_section_anchors_and_shows_no_notice(
    client: TestClient,
) -> None:
    page = account_page(client)

    parts = section_parts(page)
    assert NOTICE_ID not in page
    assert set(SECTIONS) <= set(parts)


@pytest.mark.parametrize("locale", [option.code for option in SUPPORTED_LOCALES])
def test_every_locale_shows_its_own_existing_text_in_the_section(
    client: TestClient, locale: str
) -> None:
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    try:
        for status, section in EXPECTED_SECTIONS.items():
            message = portal_text(locale)[ACCOUNT_NOTICE_MESSAGE_KEYS[status]]
            assert_only_in(account_page(client, status=status), section, message)
    finally:
        client.cookies.delete(LOCALE_COOKIE_NAME)


@pytest.mark.parametrize(("status", "section"), sorted(EXPECTED_SECTIONS.items()))
def test_the_redirect_names_the_status_and_opens_at_its_section(status: str, section: str) -> None:
    assert account_status_location("/portal/account", status) == (
        f"/portal/account?status={status}#{section}"
    )
    # A section is only ever read for "no-change".
    assert account_status_location("/portal/account", status, "mfa") == (
        f"/portal/account?status={status}#{section}"
    )


def test_the_no_change_redirect_carries_its_section() -> None:
    assert account_status_location("/portal/account", "no-change", "mfa") == (
        "/portal/account?status=no-change&section=mfa#mfa"
    )
    assert account_status_location("/portal/account", "no-change") == (
        "/portal/account?status=no-change&section=contact#contact"
    )
    assert account_status_location("/portal/account", "no-change", "elsewhere") == (
        "/portal/account?status=no-change&section=contact#contact"
    )


def test_the_notice_view_is_none_for_no_status_and_for_a_status_without_a_place() -> None:
    text = portal_text("en")

    assert account_section_notice(text, None) is None
    assert account_section_notice(text, "") is None
    assert account_section_notice(text, "mycarlos-device-removed") is None
    notice = account_section_notice(text, "phone-confirmation-invalid")
    assert notice is not None
    assert (notice.section, notice.is_error) == ("phone-confirmation", True)
    assert notice.message == text["account_status_phone_confirmation_invalid"]


# A refused form (wrong current password, or a value the form does not accept) is answered in
# place with 400 or 403 and no redirect. Its error belongs in the form's section too.
REFUSED_FORMS = {
    "password": (
        "/portal/account/password",
        {
            "current_password": "not-the-password",
            "new_password": "A-new-strong-password-91!",
            "new_password_confirmation": "A-new-strong-password-91!",
        },
        403,
        "account_current_password_wrong",
    ),
    "password-mismatch": (
        "/portal/account/password",
        {
            "current_password": "not-the-password",
            "new_password": "A-new-strong-password-91!",
            "new_password_confirmation": "another-one",
        },
        400,
        "account_password_mismatch",
    ),
    "contact": (
        "/portal/account/contact",
        {"current_password": "not-the-password", "email": "example.patient@example.com"},
        403,
        "account_current_password_wrong",
    ),
    "mfa": (
        "/portal/account/mfa",
        {"current_password": "not-the-password", "preferred_mfa_method": "email"},
        403,
        "account_current_password_wrong",
    ),
}


@pytest.mark.parametrize("form", sorted(REFUSED_FORMS))
def test_a_refused_form_shows_its_error_in_its_own_section(form: str) -> None:
    path, fields, expected_status, message_key = REFUSED_FORMS[form]
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
    )
    signed_in = TestClient(app)
    browser_sign_in_seeded_patient(app, signed_in)
    token = csrf_token_from_response(signed_in.get("/portal/account"))

    response = signed_in.post(path, data={"csrf_token": token, **fields})

    assert response.status_code == expected_status
    section = form.split("-")[0]
    # Each refusal says what to fix (#262); the text is HTML-escaped on the page.
    message = str(escape(portal_text("en")[message_key]))
    tag = assert_only_in(response.text, section, message)
    assert 'role="alert"' in tag
    assert "form-error" in tag and "form-notice" not in tag
    assert "data-focus-on-load" in tag


def test_a_form_error_for_an_address_that_is_no_form_has_no_section() -> None:
    assert account_form_error_notice("x", "/portal/account") is None
    assert account_form_error_notice("x", "/portal/account/contact/confirm-phone") is None
    notice = account_form_error_notice("x", "/portal/account/mfa")
    assert notice is not None
    assert (notice.message, notice.section, notice.is_error) == ("x", "mfa", True)
