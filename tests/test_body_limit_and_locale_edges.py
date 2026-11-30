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

"""Edge cases of two small modules that the route tests reach only on their ordinary paths.

The body limit: an application that is still reading after the client was told it went away, and
one that fails, with and without the limit having been passed. The outbound locale helpers: the
default language and an unknown stored one.
"""

import asyncio

import pytest

from carlos_patient_portal.body_limit import REFUSAL_BODY, BodyLimitMiddleware
from carlos_patient_portal.outbound_messages import (
    DEFAULT_OUTBOUND_LOCALE,
    sender_locale_kwargs,
    stored_outbound_locale,
)

LIMIT = 10


def run_request(app, chunks: list[bytes]) -> list[dict]:
    """Drive `app` behind the middleware with a chunked body; return everything it sent."""
    scope = {"type": "http", "path": "/limited", "root_path": "", "headers": []}
    incoming = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]
    sent: list[dict] = []

    async def receive():
        return incoming.pop(0) if incoming else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    middleware = BodyLimitMiddleware(app, limit_for=lambda path: LIMIT)
    asyncio.run(middleware(scope, receive, send))
    return sent


def refusals(sent: list[dict]) -> list[dict]:
    return [m for m in sent if m["type"] == "http.response.start" and m["status"] == 413]


def test_an_application_that_keeps_reading_after_the_limit_is_told_the_client_went_away() -> None:
    seen: list[str] = []

    async def app(scope, receive, send):
        for _ in range(3):
            seen.append((await receive())["type"])

    sent = run_request(app, [b"x" * 6, b"y" * 6, b"z" * 6])

    # The first chunk is inside the limit; the second goes over it, and so does everything after it.
    assert seen == ["http.request", "http.disconnect", "http.disconnect"]
    assert len(refusals(sent)) == 1
    assert [m for m in sent if m["type"] == "http.response.body"][0]["body"] == REFUSAL_BODY


def test_a_failure_caused_by_the_refused_body_is_replaced_by_the_refusal() -> None:
    async def app(scope, receive, send):
        await receive()
        await receive()
        raise RuntimeError("could not read the body")

    sent = run_request(app, [b"x" * 6, b"y" * 6])

    assert len(refusals(sent)) == 1


def test_a_failure_with_the_body_inside_the_limit_is_not_hidden() -> None:
    async def app(scope, receive, send):
        await receive()
        raise RuntimeError("a real failure")

    with pytest.raises(RuntimeError, match="a real failure"):
        run_request(app, [b"small"])


@pytest.mark.parametrize("locale", [None, DEFAULT_OUTBOUND_LOCALE])
def test_the_default_language_needs_no_locale_argument(locale) -> None:
    assert sender_locale_kwargs(locale) == {}


def test_another_language_is_passed_to_the_sender() -> None:
    assert sender_locale_kwargs("fr") == {"locale": "fr"}


@pytest.mark.parametrize("stored", [None, 7, "", "xx", "FR-fake"])
def test_an_unknown_or_missing_stored_language_falls_back_to_the_default(stored) -> None:
    assert stored_outbound_locale(stored) == DEFAULT_OUTBOUND_LOCALE


def test_a_known_stored_language_is_kept() -> None:
    assert stored_outbound_locale("fr") == "fr"
