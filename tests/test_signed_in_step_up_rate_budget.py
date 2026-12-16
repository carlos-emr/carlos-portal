# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""Signed-in POSTs that check the password or send a code have the strict auth budget.

Each such route gets the auth limiter (10 a minute by default, 2 here) in its own bucket per
client, as the recovery and MFA routes do, instead of the general budget (300 a minute): the
contact change and its phone code (#194), and the password, MFA-method, myCarlos MFA and
email-password reveal checks, each of which holds an Argon2id slot (#216). The budget is spent
before the route runs, so no session is needed to see it. The controls are an unlisted signed-in
POST, which keeps the general budget, and paths that are not one reveal. In-memory database; no
patient.
"""

import pytest
from fastapi.testclient import TestClient

from tests.test_auth_rate_budgets import rate_limited_app

STRICT_PATHS = (
    "/portal/account/contact",
    "/portal/account/contact/confirm-phone",
    "/portal/account/contact/resend-phone",
    # The password checks that hold an Argon2id slot (#216).
    "/portal/account/password",
    "/portal/account/mfa",
    "/portal/mycarlos/mfa",
    "/portal/email-passwords/7/reveal",
    "/api/patient/email-passwords/7/reveal",
)
# Spellings the reveal routes' int id also takes as 7, so each reaches the password check.
LAX_ID_SPELLINGS = ("+7", "07", "7.0", "1_0", "%207")


def test_both_reveal_routes_and_every_record_share_one_reveal_bucket() -> None:
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    with TestClient(app) as client:
        first = client.post("/portal/email-passwords/1/reveal", data={})
        second = client.post("/api/patient/email-passwords/2/reveal", json={})
        third = client.post("/portal/email-passwords/3/reveal", data={})

    assert 429 not in (first.status_code, second.status_code)
    assert third.status_code == 429


@pytest.mark.parametrize("spelling", LAX_ID_SPELLINGS)
@pytest.mark.parametrize("prefix", ["/portal", "/api/patient"])
def test_every_id_spelling_the_route_takes_spends_the_reveal_budget(
    prefix: str, spelling: str
) -> None:
    # Not only ASCII digits: the routes' int id takes these too, so the pattern must match them.
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    path = f"{prefix}/email-passwords/{spelling}/reveal"
    with TestClient(app) as client:
        statuses = [client.post(path, data={}).status_code for _ in range(3)]

    assert statuses[2] == 429 and 429 not in statuses[:2], statuses


def test_a_path_that_is_not_one_reveal_is_not_matched() -> None:
    # Control for the pattern: one id segment, then /reveal, and nothing after it.
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    with TestClient(app) as client:
        statuses = [
            client.post(path, data={}).status_code
            for path in (
                "/portal/email-passwords/1/reveal/FAKE",
                "/portal/email-passwords/1/2/reveal",
                "/portal/email-passwords/reveal",
                "/portal/email-passwords/1/reveal/FAKE",
            )
        ]

    assert 429 not in statuses, statuses


@pytest.mark.parametrize("path", STRICT_PATHS)
def test_the_third_post_in_a_minute_is_refused_before_the_route(path: str) -> None:
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    with TestClient(app) as client:
        allowed = [client.post(path, data={}).status_code for _ in range(2)]
        refused = client.post(path, data={})

    assert 429 not in allowed, allowed
    assert refused.status_code == 429
    assert 1 <= int(refused.headers["retry-after"]) <= 60


def test_each_path_has_its_own_bucket() -> None:
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    # Every path but the API reveal, which shares the page reveal's bucket (tested below).
    own_bucket = tuple(path for path in STRICT_PATHS if not path.startswith("/api/patient/"))
    with TestClient(app) as client:
        for path in own_bucket:
            statuses = [client.post(path, data={}).status_code for _ in range(3)]
            assert statuses[2] == 429 and 429 not in statuses[:2], (path, statuses)


def test_an_unlisted_signed_in_post_keeps_the_general_budget() -> None:
    # Control: the strict budget above comes from the list, not from every /portal POST.
    app = rate_limited_app(auth_rate_limit_max_requests=2, global_rate_limit_max_requests=100)
    with TestClient(app) as client:
        statuses = [
            client.post("/portal/account/FAKE-unlisted", data={}).status_code for _ in range(3)
        ]

    assert 429 not in statuses, statuses
