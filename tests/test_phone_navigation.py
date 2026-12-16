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
"""The signed-in navigation on a phone: no tab row, a card for every section on the dashboard and a
"← Dashboard" link at the top of every section, in every language. What the browser lays out at
390px and 1280px is checked by scripts/patient-portal-phone-nav-playwright-checks.js."""

import re
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from carlos_patient_portal.i18n import (
    DEFAULT_LOCALE,
    LOCALE_COOKIE_NAME,
    SUPPORTED_LOCALES,
    portal_text,
)
from tests.support import browser_sign_in_seeded_patient, migrated_development_app

STYLES = Path(__file__).resolve().parent.parent / "carlos_patient_portal" / "static" / "styles.css"
LOCALES = [entry.code for entry in SUPPORTED_LOCALES]
SECTIONS = [
    "/portal/account",
    "/portal/email-passwords",
    "/portal/messages",
    "/portal/help",
    "/portal/preferences",
    "/portal/mycarlos",
]


_VOID = {"area", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}


class _Links(HTMLParser):
    """Every link in the page, with its class, its path, its text and whether it is inside the
    module tabs or the section workspace."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, object]] = []
        self._open: list[str] = []
        self._link: dict[str, object] | None = None
        self._in_nav = 0
        self._in_workspace = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        classes = (values.get("class") or "").split()
        if tag == "nav" and "module-nav" in classes:
            self._in_nav += 1
        if values.get("id") == "module-content":
            self._in_workspace += 1
        if (self._in_nav or self._in_workspace) and tag not in _VOID:
            self._open.append(tag)
        if tag == "a" and values.get("href"):
            href = str(values["href"])
            self._link = {
                "classes": classes,
                "path": re.sub(r"^https?://[^/]+", "", href),
                "text": "",
                "in_nav": bool(self._in_nav),
                "in_workspace": bool(self._in_workspace),
            }
            self.links.append(self._link)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._link = None
        if self._open and self._open[-1] == tag:
            self._open.pop()
            if not self._open:
                self._in_nav = 0
                self._in_workspace = 0

    def handle_data(self, data: str) -> None:
        if self._link is not None:
            self._link["text"] = f"{self._link['text']}{data}"


def _links(page: str) -> list[dict[str, object]]:
    parser = _Links()
    parser.feed(page)
    return parser.links


def _text(link: dict[str, object]) -> str:
    return " ".join(unescape(str(link["text"])).split())


@pytest.fixture(scope="module")
def client() -> TestClient:
    # myCarlos on, so the seventh section (Link myCarlos) is there too.
    app = migrated_development_app(mycarlos_delivery_enabled=True)
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    return client


@pytest.mark.parametrize("locale", LOCALES)
def test_every_section_opens_with_a_link_back_to_the_dashboard(
    client: TestClient, locale: str
) -> None:
    text = portal_text(locale)
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    for path in SECTIONS:
        response = client.get(path)
        assert response.status_code == 200, (locale, path)
        workspace = [link for link in _links(response.text) if link["in_workspace"]]
        # The first link of the section, so it is the first thing after the skip link and the
        # header's sign-out button in the tab order.
        first = workspace[0]
        assert first["classes"] == ["dashboard-return"], (locale, path, first)
        assert first["path"] == "/portal", (locale, path)
        assert _text(first) == f"← {text['dashboard']}", (locale, path)
        # The arrow is for the eye only: the link is named by the dashboard's own name.
        assert '<span aria-hidden="true">←</span>' in response.text, (locale, path)


@pytest.mark.parametrize("locale", LOCALES)
def test_the_dashboard_itself_has_no_link_back_to_itself(client: TestClient, locale: str) -> None:
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    page = client.get("/portal").text
    assert not [link for link in _links(page) if "dashboard-return" in link["classes"]], locale


@pytest.mark.parametrize("locale", LOCALES)
def test_the_dashboard_has_one_card_for_every_section_tab(client: TestClient, locale: str) -> None:
    text = portal_text(locale)
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    links = _links(client.get("/portal").text)
    tabs = {link["path"]: _text(link) for link in links if link["in_nav"]}
    cards = [link for link in links if link["in_workspace"] and "module-tile" in link["classes"]]

    assert len(tabs) == 7, (locale, tabs)
    for path, label in tabs.items():
        if path == "/portal":
            continue
        matching = [card for card in cards if card["path"] == path]
        assert matching, (locale, path)
        # The card is named by the tab's own words (the documents count card also leads to
        # myCarlos; it is named Documents, and the myCarlos card is the one for the tab).
        assert any(_text(card).startswith(label) for card in matching), (locale, path, label)
    preferences = [card for card in cards if card["path"] == "/portal/preferences"]
    assert len(preferences) == 1, locale
    # Shown on a phone only: wider screens keep the sidebar tab and the grid they had.
    assert preferences[0]["classes"] == ["module-tile", "module-tile-phone-only"], locale
    assert text["dashboard_preferences_description"] in _text(preferences[0]), locale


def test_the_preferences_card_says_what_it_holds_in_each_language() -> None:
    english = portal_text(DEFAULT_LOCALE)["dashboard_preferences_description"]
    for code in LOCALES:
        description = portal_text(code)["dashboard_preferences_description"]
        assert 10 <= len(description) <= 120, code
        if code != DEFAULT_LOCALE:
            assert description != english, code


def _block(source: str, opening: str) -> str:
    """The text between the braces that follow `opening` (braces may nest one level)."""
    start = source.index(opening) + len(opening)
    depth = 1
    for index in range(start, len(source)):
        depth += {"{": 1, "}": -1}.get(source[index], 0)
        if depth == 0:
            return source[start:index]
    raise AssertionError(opening)


def _rule(source: str, selector: str) -> str:
    """The declarations of the rule whose whole selector is `selector` (not one it shares)."""
    match = re.search(rf"(?:^|\n\n|\{{\n|\*/\n)\s*{re.escape(selector)}\s*\{{([^}}]*)\}}", source)
    assert match, selector
    return match.group(1)


def test_a_phone_hides_the_tabs_and_shows_the_way_back_and_the_extra_card() -> None:
    css = STYLES.read_text(encoding="utf-8")
    phone = _block(css, "@media (max-width: 640px) {")
    assert "display: none;" in _rule(phone, ".module-nav")
    bar = _rule(phone, ".dashboard-return")
    # A bar across the whole workspace, opaque, so the list scrolling under it does not show.
    assert "display: flex;" in bar and "width: calc(100% + 20px);" in bar
    assert "background: var(--surface-subtle);" in bar
    # Issue 254: with no tabs, the way back must stay on screen on a long section.
    assert "position: sticky;" in bar and "top: 0;" in bar
    assert "scroll-padding-top: 4rem;" in _rule(phone, "html")
    # Large text must not take that padding away: the bar stays at the top at every text size.
    assert "scroll-padding-top" not in _block(css, "@media (max-width: 18em) {")
    assert "display: grid;" in _rule(phone, ".module-tile-phone-only")
    # With the tab row gone, the workspace is the layout's only row.
    assert "grid-template-rows: minmax(0, 1fr);" in _rule(phone, ".dashboard-layout")
    # A search box takes its field's width, not its default 20 characters, which at 200% text
    # are wider than a 360px phone.
    search_box = _rule(phone, ".module-toolbar .search-field input")
    assert "width: 100%;" in search_box and "min-width: 0;" in search_box


def test_wider_screens_keep_the_tabs_and_hide_the_phone_only_parts() -> None:
    css = STYLES.read_text(encoding="utf-8")
    outside = css.replace(_block(css, "@media (max-width: 640px) {"), "")
    assert "display: none;" in _rule(outside, ".dashboard-return,\n.module-tile-phone-only")
    assert "display: none" not in _rule(outside, ".module-nav")
    # The hiding rule comes after .module-tile, which it would otherwise lose to (both one class).
    assert outside.index(".module-tile-phone-only {") > outside.index("\n.module-tile {")


def test_the_link_back_is_a_44px_target_with_a_visible_focus_ring() -> None:
    css = STYLES.read_text(encoding="utf-8")
    link = _rule(css, ".dashboard-return")
    # 2.75rem is 44px at the default text size and grows with the reader's text size.
    assert "min-height: 2.75rem;" in link and "min-width: 2.75rem;" in link
    assert "outline: 3px solid var(--focus-ring);" in _rule(css, ".dashboard-return:focus-visible")
    # Drawn as a button, so the high-contrast theme keeps its colours like the other such links.
    high_contrast_links = r':root\[data-theme="high-contrast"\]\s+a:any-link:not\((.*?)\)'
    excluded = re.search(high_contrast_links, css, re.S)
    assert excluded and ".dashboard-return" in excluded.group(1)
