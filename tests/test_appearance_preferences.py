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

"""The Preferences module: appearance (System, Light, Dark, and High contrast) and language.

The choice is one cookie, applied on the server as `data-theme` on `<html>` (so there is no
flash); High contrast is one of the four themes, not a switch. Each choice applies as it is made
(the page posts it and asks for JSON; the Save button is only for a browser without script), and
an earlier build's `portal_contrast=more` cookie reads as High contrast. The language buttons
moved here from the signed-in header. Synthetic accounts and values only.
"""

import re

import pytest
from fastapi import Response
from fastapi.testclient import TestClient

from carlos_patient_portal import web_support
from carlos_patient_portal.appearance import (
    APPEARANCE_COOKIE_MAX_AGE_SECONDS,
    LEGACY_CONTRAST_COOKIE_NAME,
    THEME_COOKIE_NAME,
    Appearance,
    normalize_theme,
    read_appearance,
    set_appearance_cookies,
)
from carlos_patient_portal.i18n import LOCALE_COOKIE_NAME, SUPPORTED_LOCALES, portal_text
from carlos_patient_portal.locales import en as locale_en
from tests.support import (
    CSRF_TOKEN_PATTERN,
    browser_sign_in_seeded_patient,
    migrated_development_app,
)

NEW_KEYS = (
    "preferences",
    "preferences_appearance",
    "preferences_appearance_legend",
    "appearance_system",
    "appearance_light",
    "appearance_dark",
    "appearance_high_contrast",
    "appearance_high_contrast_help",
    "preferences_save",
    "preferences_saved",
    "preferences_save_failed",
    "preferences_language",
)
HTML_TAG = re.compile(r"<html\b[^>]*>")
COLOR_SCHEME_META = re.compile(r'<meta name="color-scheme" content="([^"]*)">')


# --- The choice and its cookies (appearance.py) ---------------------------------------------------


def test_no_cookie_and_unknown_values_read_as_the_default() -> None:
    assert read_appearance({}) == Appearance("system")
    assert read_appearance(None) == Appearance()
    assert read_appearance(object()) == Appearance()
    hostile = {THEME_COOKIE_NAME: 'dark"><script>', LEGACY_CONTRAST_COOKIE_NAME: "MORE"}
    assert read_appearance(hostile) == Appearance()
    assert read_appearance({THEME_COOKIE_NAME: "Dark"}) == Appearance(), "values are exact"
    assert read_appearance({THEME_COOKIE_NAME: ""}).theme == "system"


@pytest.mark.parametrize(
    "value", [None, 7, ["dark"], b"dark", "", "dark ", "DARK", "auto", "High-Contrast", "more"]
)
def test_a_theme_that_is_not_on_the_allow_list_is_the_default(value) -> None:
    assert normalize_theme(value) == "system"


@pytest.mark.parametrize("theme", ["system", "light", "dark", "high-contrast"])
def test_each_of_the_four_choices_reads_back_as_itself(theme) -> None:
    assert normalize_theme(theme) == theme
    assert read_appearance({THEME_COOKIE_NAME: theme}) == Appearance(theme)


def test_the_html_attributes_are_set_only_for_what_was_explicitly_chosen() -> None:
    assert str(Appearance().html_attributes) == ""
    assert str(Appearance("system").html_attributes) == ""
    assert str(Appearance("dark").html_attributes) == ' data-theme="dark"'
    assert str(Appearance("light").html_attributes) == ' data-theme="light"'
    assert str(Appearance("high-contrast").html_attributes) == ' data-theme="high-contrast"'
    # There is no second attribute: High contrast is a theme, not a switch on top of one.
    assert "data-contrast" not in str(Appearance("high-contrast").html_attributes)


def test_the_color_scheme_meta_says_both_until_one_is_chosen() -> None:
    assert Appearance().color_scheme == "light dark"
    assert Appearance("light").color_scheme == "light"
    assert Appearance("dark").color_scheme == "dark"
    # High contrast is a black-ground palette: it says dark, as myCarlos's does.
    assert Appearance("high-contrast").color_scheme == "dark"


def test_an_earlier_builds_contrast_cookie_reads_as_the_high_contrast_theme() -> None:
    assert read_appearance({LEGACY_CONTRAST_COOKIE_NAME: "more"}) == Appearance("high-contrast")
    # Whatever theme cookie sits beside it, until a new choice replaces it.
    both = {THEME_COOKIE_NAME: "dark", LEGACY_CONTRAST_COOKIE_NAME: "more"}
    assert read_appearance(both) == Appearance("high-contrast")
    # The old "standard" value, or anything else, changes nothing.
    for value in ("standard", "MORE", "yes", "", "more "):
        beside = {THEME_COOKIE_NAME: "dark", LEGACY_CONTRAST_COOKIE_NAME: value}
        assert read_appearance(beside) == Appearance("dark"), value


@pytest.mark.parametrize("secure", [True, False])
def test_the_choice_is_a_year_long_http_only_lax_cookie_for_the_whole_site(secure) -> None:
    response = Response()
    set_appearance_cookies(response, Appearance("high-contrast"), secure=secure)
    cookies = {value.split("=", 1)[0]: value for value in response.headers.getlist("set-cookie")}
    assert set(cookies) == {THEME_COOKIE_NAME, LEGACY_CONTRAST_COOKIE_NAME}
    header = cookies[THEME_COOKIE_NAME]
    assert header.startswith(f"{THEME_COOKIE_NAME}=high-contrast;")
    assert f"Max-Age={APPEARANCE_COOKIE_MAX_AGE_SECONDS}" in header
    assert "Path=/" in header and "HttpOnly" in header and "SameSite=lax" in header
    assert ("Secure" in header) is secure
    # The earlier build's second cookie is deleted by the same answer.
    removed = cookies[LEGACY_CONTRAST_COOKIE_NAME]
    assert removed.startswith(f"{LEGACY_CONTRAST_COOKIE_NAME}=;") or '=""' in removed
    assert "Max-Age=0" in removed and "Path=/" in removed


# --- The strings: all seven languages -------------------------------------------------------------


@pytest.mark.parametrize("locale", [option.code for option in SUPPORTED_LOCALES])
def test_every_language_has_every_preferences_string(locale: str) -> None:
    text = portal_text(locale)
    for key in NEW_KEYS:
        assert text[key].strip(), f"{locale}: {key} is empty"
        if locale != "en":
            assert text[key] != locale_en.TEXT[key], f"{locale}: {key} is still English"


# --- The page, signed in --------------------------------------------------------------------------


def signed_in_client() -> tuple[TestClient, object]:
    app = migrated_development_app()
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    return client, app


def preferences_form_token(client: TestClient) -> str:
    match = CSRF_TOKEN_PATTERN.search(client.get("/portal/preferences").text)
    assert match is not None
    return match.group(1)


def save_preferences(client: TestClient, **fields: str):
    """Post the form with a fresh token: every page the portal renders rotates the CSRF cookie."""
    return client.post(
        "/portal/preferences",
        data={"csrf_token": preferences_form_token(client), **fields},
        follow_redirects=False,
    )


def test_the_sidebar_has_a_preferences_tab_right_after_help() -> None:
    client, _ = signed_in_client()
    page = client.get("/portal/preferences").text
    links = re.findall(r'<a\s+class="module-link[^"]*"\s+href="([^"]+)"', page)
    assert links.index("/portal/preferences") == links.index("/portal/help") + 1
    assert re.search(r'href="/portal/preferences"\s+aria-current="page"', page)
    assert "<title>Preferences - " in page
    # Every other module's page has the tab too.
    assert 'href="/portal/preferences"' in client.get("/portal/help").text


def test_appearance_is_one_named_radio_group_of_four_with_high_contrast_its_own_mode() -> None:
    client, _ = signed_in_client()
    page = client.get("/portal/preferences").text
    group = page[page.index('<fieldset class="preference-group">') : page.index("</fieldset>")]
    assert "<legend>Colour scheme</legend>" in group
    radios = re.findall(
        r'<input type="radio" name="theme" value="([\w-]+)"[^>]*?( checked)?>', group
    )
    assert radios == [("system", " checked"), ("light", ""), ("dark", ""), ("high-contrast", "")]
    for label in ("System", "Light", "Dark", "High contrast"):
        assert f"<span>{label}</span>" in group
    # High contrast is a radio like the others (no checkbox on top of Light or Dark), described by
    # the line under the group.
    assert 'type="checkbox"' not in page
    assert 'name="contrast"' not in page
    assert re.search(r'value="high-contrast" aria-describedby="preferences-contrast-help"', group)
    assert 'id="preferences-contrast-help"' in page
    # The form is a POST with the CSRF token, and the script's hooks.
    assert re.search(r'method="post" action="[^"]*/portal/preferences"', page)
    assert "data-appearance-form" in page and "data-saved-text=" in page
    assert "data-failed-text=" in page
    assert CSRF_TOKEN_PATTERN.search(page) is not None


def test_the_save_button_is_there_only_without_script() -> None:
    client, _ = signed_in_client()
    page = client.get("/portal/preferences").text
    # Inside <noscript>: a browser with script never shows it, since each choice applies at once.
    assert re.search(r"<noscript>\s*<button[^>]*>Save preferences</button>\s*</noscript>", page)
    assert page.count("Save preferences") == 1


def test_saving_high_contrast_sets_the_cookie_and_the_html_attribute() -> None:
    client, _ = signed_in_client()
    token = preferences_form_token(client)
    saved = client.post(
        "/portal/preferences",
        data={"csrf_token": token, "theme": "high-contrast"},
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert saved.headers["location"] == "/portal/preferences?status=saved"
    assert client.cookies.get(THEME_COOKIE_NAME) == "high-contrast"

    page = client.get("/portal/preferences?status=saved").text
    html = HTML_TAG.search(page).group(0)
    assert html == '<html lang="en" data-theme="high-contrast">'
    assert COLOR_SCHEME_META.search(page).group(1) == "dark"
    assert "Preferences saved." in page
    # The form shows what is chosen.
    assert re.search(r'name="theme" value="high-contrast"[^>]* checked', page)
    assert not re.search(r'name="theme" value="system"[^>]* checked', page)


def test_the_script_saves_a_choice_without_leaving_the_page() -> None:
    client, _ = signed_in_client()
    token = preferences_form_token(client)
    answer = client.post(
        "/portal/preferences",
        data={"csrf_token": token, "theme": "dark"},
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    # No redirect and no reload: a small JSON answer, and the cookie is set all the same.
    assert answer.status_code == 200
    assert answer.json() == {"theme": "dark"}
    assert answer.headers["cache-control"] == "no-store"
    assert client.cookies.get(THEME_COOKIE_NAME) == "dark"
    assert HTML_TAG.search(client.get("/portal/help").text).group(0) == (
        '<html lang="en" data-theme="dark">'
    )


def test_the_script_answer_still_needs_the_csrf_token() -> None:
    client, _ = signed_in_client()
    refused = client.post(
        "/portal/preferences",
        data={"theme": "dark"},
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    assert refused.status_code == 403
    assert THEME_COOKIE_NAME not in client.cookies


def test_a_hand_edited_theme_in_the_script_answer_is_the_default() -> None:
    client, _ = signed_in_client()
    answer = client.post(
        "/portal/preferences",
        data={"csrf_token": preferences_form_token(client), "theme": 'dark"><x'},
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    assert answer.status_code == 200
    assert answer.json() == {"theme": "system"}


def test_light_is_chosen_explicitly_and_system_sets_no_attribute_at_all() -> None:
    client, _ = signed_in_client()
    save_preferences(client, theme="light")
    page = client.get("/portal/help").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en" data-theme="light">'
    assert COLOR_SCHEME_META.search(page).group(1) == "light"
    # System again: the cookie is stored, but the page carries nothing and the device decides.
    save_preferences(client, theme="system")
    assert client.cookies.get(THEME_COOKIE_NAME) == "system"
    page = client.get("/portal/help").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en">'
    assert COLOR_SCHEME_META.search(page).group(1) == "light dark"


def test_choosing_another_theme_after_high_contrast_turns_it_off() -> None:
    client, _ = signed_in_client()
    save_preferences(client, theme="high-contrast")
    assert 'data-theme="high-contrast"' in client.get("/portal/help").text
    save_preferences(client, theme="dark")
    assert client.cookies.get(THEME_COOKIE_NAME) == "dark"
    page = client.get("/portal/help").text
    assert 'data-theme="dark"' in page and "high-contrast" not in HTML_TAG.search(page).group(0)


def test_an_earlier_builds_contrast_cookie_shows_as_high_contrast_until_a_new_choice() -> None:
    client, _ = signed_in_client()
    # Set for the host the portal answers as, as a browser that received them from it would hold
    # them, so the deletion below matches the same cookie.
    client.cookies.set(THEME_COOKIE_NAME, "dark", domain="testserver.local")
    client.cookies.set(LEGACY_CONTRAST_COOKIE_NAME, "more", domain="testserver.local")
    page = client.get("/portal/preferences").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en" data-theme="high-contrast">'
    assert COLOR_SCHEME_META.search(page).group(1) == "dark"
    # The form shows High contrast as the chosen mode, and nothing else.
    assert re.search(r'name="theme" value="high-contrast"[^>]* checked', page)
    assert not re.search(r'name="theme" value="dark"[^>]* checked', page)
    # Any new choice replaces it: the old cookie is deleted, so the new one is what is read.
    saved = save_preferences(client, theme="light")
    assert saved.status_code == 303
    assert LEGACY_CONTRAST_COOKIE_NAME not in client.cookies
    page = client.get("/portal/help").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en" data-theme="light">'


@pytest.mark.parametrize(
    "theme",
    [
        'dark"><script>alert(1)</script>',
        "DARK",
        "",
        "light\r\nSet-Cookie: x=1",
        "more",
        "High-Contrast",
    ],
)
def test_a_hand_edited_form_can_only_ever_get_the_default_look(theme: str) -> None:
    client, _ = signed_in_client()
    token = preferences_form_token(client)
    response = client.post(
        "/portal/preferences",
        # A "contrast" field from a page of the earlier build changes nothing: only theme counts.
        data={"csrf_token": token, "theme": theme, "contrast": "more"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert client.cookies.get(THEME_COOKIE_NAME) == "system"
    assert "<script>alert" not in client.get("/portal/preferences").text
    assert "x=1" not in "".join(response.headers.get_list("set-cookie"))


def test_a_hand_edited_cookie_is_never_echoed_into_the_page() -> None:
    client = TestClient(migrated_development_app())
    client.cookies.set(THEME_COOKIE_NAME, 'dark" onload="alert(1)')
    client.cookies.set(LEGACY_CONTRAST_COOKIE_NAME, "<b>more</b>")
    page = client.get("/").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en">'
    assert "onload" not in page and "<b>more</b>" not in page


def test_saving_needs_the_csrf_token_and_a_signed_in_session() -> None:
    client, _ = signed_in_client()
    refused = client.post("/portal/preferences", data={"theme": "dark"}, follow_redirects=False)
    assert refused.status_code == 403
    assert THEME_COOKIE_NAME not in client.cookies
    wrong = client.post(
        "/portal/preferences",
        data={"csrf_token": "FAKE-token", "theme": "dark"},
        follow_redirects=False,
    )
    assert wrong.status_code == 403
    # Signed out: the sign-in page, and no cookie is set for a stranger.
    stranger = TestClient(migrated_development_app())
    answer = stranger.post("/portal/preferences", data={"theme": "dark"}, follow_redirects=False)
    assert answer.status_code in {303, 403}
    assert THEME_COOKIE_NAME not in stranger.cookies
    assert stranger.get("/portal/preferences", follow_redirects=False).status_code == 303


def test_an_unknown_status_shows_no_notice() -> None:
    client, _ = signed_in_client()
    # The words are also in the form's data-saved-text (for the script), so look for the
    # notice itself.
    notice = '<p class="form-notice" role="status">Preferences saved.</p>'
    assert notice not in client.get("/portal/preferences?status=other").text
    assert notice in client.get("/portal/preferences?status=saved").text


# --- Where the choice applies ---------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/auth/password-reset"])
def test_the_choice_applies_to_the_pages_before_sign_in_too(path: str) -> None:
    client = TestClient(migrated_development_app())
    client.cookies.set(THEME_COOKIE_NAME, "high-contrast")
    response = client.get(path)
    assert response.status_code == 200
    assert HTML_TAG.search(response.text).group(0) == '<html lang="en" data-theme="high-contrast">'
    assert COLOR_SCHEME_META.search(response.text).group(1) == "dark"
    # Different per browser, so nothing may be cached and shared.
    assert response.headers["cache-control"] == "no-store"


def test_a_page_with_no_choice_has_a_plain_html_tag_and_both_schemes() -> None:
    client = TestClient(migrated_development_app())
    page = client.get("/").text
    assert HTML_TAG.search(page).group(0) == '<html lang="en">'
    assert COLOR_SCHEME_META.search(page).group(1) == "light dark"


def test_every_full_page_template_puts_the_attributes_on_its_html_tag() -> None:
    templates = web_support.PACKAGE_DIR / "templates"
    pages = [path for path in templates.glob("*.jinja") if "<html" in path.read_text()]
    assert len(pages) >= 11
    for path in pages:
        assert '<html lang="{{ locale }}"{{ appearance_html_attributes() }}>' in path.read_text(), (
            path.name
        )


# --- The language buttons moved -------------------------------------------------------------------


def test_the_sign_in_page_keeps_its_language_buttons() -> None:
    client = TestClient(migrated_development_app())
    page = client.get("/").text
    assert 'class="language-switch"' in page
    assert 'href="/locale/fr?next=/"' in page


def test_the_signed_in_header_no_longer_has_them_and_preferences_does() -> None:
    client, _ = signed_in_client()
    for path in ("/portal", "/portal/account", "/portal/help", "/portal/messages"):
        page = client.get(path).text
        assert 'class="language-switch"' not in page, path
    page = client.get("/portal/preferences").text
    assert page.count('class="language-switch"') == 1
    switch = page[page.index('class="language-switch"') :]
    switch = switch[: switch.index("</nav>")]
    for option in SUPPORTED_LOCALES:
        if option.code == "en":
            assert 'aria-current="true"' in switch and ">EN</span>" in switch
        else:
            assert f'href="/locale/{option.code}?next=/portal/preferences"' in switch
            assert f'lang="{option.code}"' in switch
    # It sits inside the main landmark, under its own heading, not in the top bar.
    assert page.index("<main") < page.index('class="language-switch"') < page.index("</main>")
    assert "<h2>Language</h2>" in page


def test_choosing_a_language_in_preferences_comes_back_to_preferences_in_that_language() -> None:
    client, _ = signed_in_client()
    chosen = client.get("/locale/fr?next=/portal/preferences", follow_redirects=False)
    assert chosen.status_code == 303
    assert chosen.headers["location"] == "/portal/preferences"
    assert client.cookies.get(LOCALE_COOKIE_NAME) == "fr"
    page = client.get("/portal/preferences").text
    assert '<html lang="fr"' in page
    assert "<h1>Préférences</h1>" in page and "Enregistrer les préférences" in page


@pytest.mark.parametrize("option", SUPPORTED_LOCALES, ids=lambda option: option.code)
def test_the_preferences_page_is_fully_translated_in_every_language(option) -> None:
    client, _ = signed_in_client()
    client.cookies.set(LOCALE_COOKIE_NAME, option.code)
    page = client.get("/portal/preferences").text
    text = portal_text(option.code)
    assert f'<html lang="{option.code}"' in page
    for key in (
        "preferences",
        "preferences_appearance",
        "preferences_appearance_legend",
        "appearance_system",
        "appearance_light",
        "appearance_dark",
        "appearance_high_contrast",
        "appearance_high_contrast_help",
        "preferences_save",
        "preferences_saved",
        "preferences_save_failed",
        "preferences_language",
    ):
        assert text[key] in page, f"{option.code}: {key}"
    # The appearance choice is kept across a language change: it is a different cookie.
    assert 'class="language-switch"' in page
