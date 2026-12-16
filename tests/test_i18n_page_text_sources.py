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

"""Every word a patient reads on a page comes from the translation catalog.

`test_i18n_catalog` checks the catalogs themselves and that every key a page reads exists. These
check the other two ways English can reach a page in every language:

- a template that writes visible text (a text node, or a `placeholder`, `title`, `aria-label` or
  `alt`, or a button's `value`) itself instead of through `text`;
- a page script's label (`data-...-label` and the like, read by `static/*.js`, which fall back to
  English when the attribute is missing) that the template leaves out or writes as a literal.

The templates are read as text with Jinja's tags, expressions and comments taken out, so what is
left is exactly what the page shows whatever the language.
"""

import re
from pathlib import Path

from carlos_patient_portal import i18n, web_support

PACKAGE_DIR = Path(web_support.PACKAGE_DIR)
TEMPLATES = sorted((PACKAGE_DIR / "templates").glob("*.jinja"))
SCRIPTS = sorted((PACKAGE_DIR / "static").glob("*.js"))
ENGLISH = i18n.TEXT_CATALOG["en"]

# Two letters in a row in any script the portal's languages use.
WORDS = re.compile(r"[A-Za-zÀ-ɏ一-鿿]{2,}")
VISIBLE_ATTRIBUTES = ("placeholder", "title", "aria-label", "alt")
# The whole value of an attribute that is text from the catalog: `{{ text.key }}` or
# `{{ text['key'] }}`, optionally filling its placeholders (`.format(...)`) or through a filter.
CATALOG_VALUE = re.compile(
    r"""^\{\{\s*text(?:\.([a-z0-9_]+)|\[['"]([a-z0-9_]+)['"]\])"""
    r"""(?:\.format\([^(){}]*\))?\s*(?:\|[^}]*)?\}\}$"""
)


def _shown(source: str) -> str:
    """The template as every language sees it: no Jinja, no script or style bodies, no entities."""
    shown = re.sub(r"\{#.*?#\}", " ", source, flags=re.S)
    shown = re.sub(r"<(script|style)\b.*?</\1\s*>", " ", shown, flags=re.S | re.I)
    shown = re.sub(r"\{%.*?%\}", " ", shown, flags=re.S)
    shown = re.sub(r"\{\{.*?\}\}", " ", shown, flags=re.S)
    return re.sub(r"&(?:[a-zA-Z]+|#\d+|#x[0-9a-fA-F]+);", " ", shown)


def _own_words(source: str) -> list[str]:
    """The visible text a template writes itself, one entry per place."""
    shown = _shown(source)
    found = []
    for text in re.findall(r">([^<>]*)<", shown):
        text = " ".join(text.split())
        if WORDS.search(text):
            found.append(f"text {text!r}")
    for name, value in re.findall(rf"""\b({"|".join(VISIBLE_ATTRIBUTES)})="([^"]*)\"""", shown):
        if WORDS.search(value):
            found.append(f"{name}={value!r}")
    for tag in re.findall(r"<(?:input|button)\b[^>]*>", shown, flags=re.I):
        kind = re.search(r'\btype="([^"]*)"', tag)
        value = re.search(r'\bvalue="([^"]*)"', tag)
        if kind and kind.group(1) in {"submit", "button", "reset"} and value:
            if WORDS.search(value.group(1)):
                found.append(f"button value={value.group(1)!r}")
    return found


def _script_label_attributes() -> set[str]:
    """`data-*` attributes the page scripts read as text to show (camelCase in `dataset`)."""
    names: set[str] = set()
    for script in SCRIPTS:
        for name in re.findall(
            r"dataset\.([a-z][A-Za-z]*(?:Label|Text|Message|Template))\b", script.read_text()
        ):
            names.add("data-" + re.sub(r"([A-Z])", lambda m: "-" + m.group(1).lower(), name))
    return names


def test_the_scans_find_the_pages_and_their_scripts() -> None:
    # A moved directory would make both tests below pass on nothing.
    assert len(TEMPLATES) >= 10
    assert {script.name for script in SCRIPTS} >= {"portal.js", "idle-session.js"}
    assert "data-reveal-label" in _script_label_attributes()


def test_templates_write_no_visible_text_of_their_own() -> None:
    own = {
        template.name: words
        for template in TEMPLATES
        if (words := _own_words(template.read_text(encoding="utf-8")))
    }
    assert not own, f"text shown in every language, not from the catalog: {own}"


def test_every_label_a_page_script_shows_comes_from_the_catalog() -> None:
    sources = {template.name: template.read_text(encoding="utf-8") for template in TEMPLATES}
    problems = []
    for attribute in sorted(_script_label_attributes()):
        values = [
            (name, value)
            for name, source in sources.items()
            for value in re.findall(rf'\b{attribute}="([^"]*)"', source)
        ]
        if not values:
            problems.append(f"{attribute}: no template sets it (the script's English is shown)")
        for name, value in values:
            match = CATALOG_VALUE.match(value.strip())
            if match is None:
                problems.append(f"{name}: {attribute}={value!r} is not catalog text")
            elif (key := match.group(1) or match.group(2)) not in ENGLISH:
                problems.append(f"{name}: {attribute} names {key!r}, not in the catalog")
    assert not problems, problems
