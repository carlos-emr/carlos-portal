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

"""The patient's appearance choice: System, Light, Dark or High contrast.

High contrast is a mode of its own, like myCarlos's high-contrast theme: black, white and strong
borders, not a switch on top of Light or Dark. The choice is kept per browser in one cookie, so it
works before anyone signs in and needs no migration. It is applied on the server as `data-theme` on
`<html>`, so the first paint is already right and nothing flashes. "System" is the default and sets
no attribute at all, which leaves the device's own colour scheme and contrast setting (the
stylesheet's media queries) in charge.

An earlier build kept High contrast in a second cookie, `portal_contrast=more`, on top of the theme.
That cookie still reads as the High contrast theme, so nobody who chose it loses it; the next
choice made in Preferences replaces it (`set_appearance_cookies` deletes it).

A cookie value is never trusted: anything that is not on the allow-list below reads as the default.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Response
from markupsafe import Markup

THEME_COOKIE_NAME = "portal_theme"
# The earlier build's second cookie (a High contrast switch on top of the theme): read as the High
# contrast theme, and deleted by the next save.
LEGACY_CONTRAST_COOKIE_NAME = "portal_contrast"
LEGACY_CONTRAST_MORE = "more"
APPEARANCE_COOKIE_MAX_AGE_SECONDS = 365 * 24 * 60 * 60

THEME_SYSTEM = "system"
THEME_LIGHT = "light"
THEME_DARK = "dark"
THEME_HIGH_CONTRAST = "high-contrast"
THEMES = (THEME_SYSTEM, THEME_LIGHT, THEME_DARK, THEME_HIGH_CONTRAST)
# What `data-theme` carries when something was chosen; System carries nothing.
CHOSEN_THEMES = (THEME_LIGHT, THEME_DARK, THEME_HIGH_CONTRAST)


@dataclass(frozen=True, slots=True)
class Appearance:
    theme: str = THEME_SYSTEM

    @property
    def color_scheme(self) -> str:
        """The `color-scheme` meta value: both while the device decides, one when it is chosen.

        High contrast is a dark palette (black ground, white text), so it says dark, as
        myCarlos's high-contrast theme does.
        """
        return {
            THEME_LIGHT: "light",
            THEME_DARK: "dark",
            THEME_HIGH_CONTRAST: "dark",
        }.get(self.theme, "light dark")

    @property
    def html_attributes(self) -> Markup:
        """` data-theme="dark"`, only for what was explicitly chosen."""
        if self.theme not in CHOSEN_THEMES:
            return Markup("")
        # The value comes from the allow-list above, never from the request.
        return Markup(f' data-theme="{self.theme}"')  # noqa: S704 - fixed strings only


def normalize_theme(value: object) -> str:
    return value if isinstance(value, str) and value in THEMES else THEME_SYSTEM


def read_appearance(cookies: object) -> Appearance:
    """The choice the browser sent; anything missing or unknown is the default.

    An earlier build's `portal_contrast=more` reads as High contrast, whatever theme cookie sits
    beside it, until a new choice replaces it.
    """
    get = getattr(cookies, "get", None)
    if get is None:
        return Appearance()
    if get(LEGACY_CONTRAST_COOKIE_NAME) == LEGACY_CONTRAST_MORE:
        return Appearance(theme=THEME_HIGH_CONTRAST)
    return Appearance(theme=normalize_theme(get(THEME_COOKIE_NAME)))


def set_appearance_cookies(response: Response, appearance: Appearance, *, secure: bool) -> None:
    """Remember a choice for a year, and forget the earlier build's second cookie.

    HttpOnly: nothing on the page reads this from script (the server applies it, and the page
    changes `data-theme` itself when a choice is made), so withholding it from JavaScript costs
    nothing. SameSite=Lax like the language cookie, so the choice follows a patient who arrives by
    a link. A default choice is stored too, so choosing System again undoes an earlier Dark.
    """
    response.set_cookie(
        THEME_COOKIE_NAME,
        appearance.theme,
        max_age=APPEARANCE_COOKIE_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
    # Without this, a browser that still holds `portal_contrast=more` would read High contrast
    # whatever was just chosen.
    response.delete_cookie(
        LEGACY_CONTRAST_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
