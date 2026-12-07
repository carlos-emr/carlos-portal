# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""The device mailbox list and anchor page refuse to answer past their frozen byte limits.

Each page is measured before it is sent: the delivery list may be at most 512 KiB and the anchor
page at most 1 MiB of canonical JSON. A page exactly at the limit is served; one byte more fails
loudly inside the mailbox transaction, so the request anchor that the same request recorded is
rolled back with it and nothing about the request is kept. No real page can be made that large
from the test seed, so the measurement itself is padded for that one page shape; the page sent is
the real one. FAKE device, keys and sealed bytes only (the M4 contract fixtures').
"""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from carlos_patient_portal.mailbox_models import MailboxAnchor
from carlos_patient_portal.routes import mycarlos_mailbox
from tests.test_mycarlos_mailbox_http import (  # noqa: F401
    BODY,
    LIST_PATH,
    PREFIX,
    UPLOAD_PATH,
    device_headers,
    http_mailbox,
    job_headers,
)

ANCHORS_PATH = PREFIX + "/api/mycarlos/anchors"
PAGES = [
    pytest.param(LIST_PATH, "deliveries", 524288, "Bounded mailbox list exceeded", id="list"),
    pytest.param(ANCHORS_PATH, "anchors", 1048576, "Bounded anchor page exceeded", id="anchors"),
]


def measured_as(monkeypatch, page_key: str, size: int) -> None:
    """Make the size check see `size` bytes for the page that has `page_key`, and only that page."""
    original = mycarlos_mailbox.json_bytes

    def measure(value):
        if isinstance(value, dict) and page_key in value:
            return b"x" * size
        return original(value)

    monkeypatch.setattr(mycarlos_mailbox, "json_bytes", measure)


def anchors_kept(app) -> int:
    with app.state.session_factory() as session:
        return session.scalar(select(func.count()).select_from(MailboxAnchor))


@pytest.mark.parametrize(("path", "page_key", "limit", "error"), PAGES)
def test_a_page_exactly_at_its_byte_limit_is_served_and_its_request_anchor_kept(
    http_mailbox,  # noqa: F811
    monkeypatch,
    path: str,
    page_key: str,
    limit: int,
    error: str,
) -> None:
    app, client, _proxy = http_mailbox
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    measured_as(monkeypatch, page_key, limit)

    served = client.get(path, headers=device_headers(path, anchor="22" * 32))

    assert served.status_code == 200
    assert page_key in served.json()
    assert anchors_kept(app) == 1


@pytest.mark.parametrize(("path", "page_key", "limit", "error"), PAGES)
def test_a_page_one_byte_over_its_limit_fails_and_keeps_nothing_of_the_request(
    http_mailbox,  # noqa: F811
    monkeypatch,
    path: str,
    page_key: str,
    limit: int,
    error: str,
) -> None:
    app, client, _proxy = http_mailbox
    assert client.post(UPLOAD_PATH, content=BODY, headers=job_headers()).status_code == 201
    measured_as(monkeypatch, page_key, limit + 1)

    with pytest.raises(RuntimeError, match=error):
        client.get(path, headers=device_headers(path, anchor="33" * 32))

    # The request anchor was recorded before the page was measured; it went with the rollback.
    assert anchors_kept(app) == 0
