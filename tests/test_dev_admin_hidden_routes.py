# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""Every `/dev/admin/*` route is absent unless development, the flag and the bearer token all hold.

The development admin API takes its actor from a request header, which is exactly why it must
never answer outside a development portal that asked for it. `test_invites.py` checks that one
route (`POST /dev/admin/invites`) is hidden in a staging portal and in a development portal
without the flag, and `test_dev_admin_refusals.py` checks the bearer token on three more routes.
All five routes are registered inside one `if settings.is_dev_admin_enabled:` block, so a route
moved out of it would pass every one of those tests. These tests drive all five routes through
each way of being refused and assert the plain 404, with nothing of the configured token or of
the route's own state in the answer.
"""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from carlos_patient_portal import main
from carlos_patient_portal.web_support import NOT_FOUND_DETAIL
from tests.support import (
    DEV_ADMIN_TOKEN,
    IDENTITY_PROOF_SECRET,
    WRONG_DEV_ADMIN_TOKEN,
    dev_admin_headers,
    development_settings,
    migrated_development_app,
    seeded_invite_request,
    staging_settings,
)

# Every route the development admin block registers: (method, path, "invite" when the request
# carries a valid invite-creation body, else None).
DEV_ADMIN_ROUTES = (
    ("post", "/dev/admin/invites", "invite"),
    ("get", "/dev/admin/invites", None),
    ("post", "/dev/admin/invites/1/resend", None),
    ("post", "/dev/admin/invites/1/revoke", None),
    ("post", "/dev/admin/accounts/1/unlock", None),
)


def send(client: TestClient, method: str, path: str, body: str | None, headers=None):
    kwargs: dict[str, object] = {"headers": headers or {}}
    if body == "invite":
        kwargs["json"] = seeded_invite_request()
    return getattr(client, method)(path, **kwargs)


def assert_plain_not_found(response, *, secrets: tuple[str, ...] = ()) -> None:
    assert response.status_code == 404, response.text
    text = response.text.lower()
    for secret in secrets:
        assert secret.lower() not in text
    # The answer names neither the route's own subject nor what refused it.
    for word in ("invite", "account", "token", "bearer", "development", "admin"):
        assert word not in text, (word, response.text)


@pytest.mark.parametrize(("method", "path", "body"), DEV_ADMIN_ROUTES)
def test_a_staging_portal_answers_not_found_to_every_dev_admin_route(method, path, body) -> None:
    app = main.create_app(staging_settings())
    client = TestClient(app, base_url="https://portal.example.test")

    # Even a request that carries the right token and actor header gets nothing.
    response = send(client, method, path, body, dev_admin_headers())

    assert_plain_not_found(response, secrets=(DEV_ADMIN_TOKEN,))


@pytest.mark.parametrize(("method", "path", "body"), DEV_ADMIN_ROUTES)
def test_development_without_the_flag_answers_not_found_to_every_dev_admin_route(method, path, body) -> None:
    app = main.create_app(
        development_settings(
            database_url="sqlite+pysqlite:///:memory:",
            identity_proof_secret=IDENTITY_PROOF_SECRET,
        )
    )
    client = TestClient(app)

    response = send(client, method, path, body, dev_admin_headers())

    assert_plain_not_found(response, secrets=(DEV_ADMIN_TOKEN,))


@pytest.mark.parametrize(("method", "path", "body"), DEV_ADMIN_ROUTES)
def test_a_configured_token_does_not_open_dev_admin_routes_while_the_flag_is_off(
    method, path, body
) -> None:
    """Without a token the bearer check alone answers 404, so the flag needs a case of its own.

    A development portal may carry the token with the flag off. The routes must not exist then:
    the registration gate, not the bearer check, is what keeps the right token from working.
    """
    app = main.create_app(
        development_settings(
            database_url="sqlite+pysqlite:///:memory:",
            identity_proof_secret=IDENTITY_PROOF_SECRET,
            dev_admin_token=DEV_ADMIN_TOKEN,
        )
    )
    client = TestClient(app)

    response = send(client, method, path, body, dev_admin_headers())

    assert_plain_not_found(response, secrets=(DEV_ADMIN_TOKEN,))


@pytest.mark.parametrize(("method", "path", "body"), DEV_ADMIN_ROUTES)
@pytest.mark.parametrize(
    "headers",
    (
        pytest.param({}, id="no-authorization"),
        pytest.param(dev_admin_headers(WRONG_DEV_ADMIN_TOKEN), id="wrong-token"),
        pytest.param({"Authorization": f"Basic {DEV_ADMIN_TOKEN}"}, id="right-token-wrong-scheme"),
        pytest.param({"Authorization": "Bearer "}, id="empty-bearer"),
    ),
)
def test_an_enabled_dev_admin_route_answers_one_plain_not_found_without_the_token(
    method, path, body, headers
) -> None:
    client = TestClient(migrated_development_app())

    response = send(client, method, path, body, headers)

    assert_plain_not_found(response, secrets=(DEV_ADMIN_TOKEN, WRONG_DEV_ADMIN_TOKEN))
    assert response.json() == {"detail": NOT_FOUND_DETAIL}


# What each route answers on a fresh enabled portal when the right token is sent: (method, path,
# body, status, the whole JSON answer, or None to check only that the answer carries an id). The
# three routes that act on an invite or an account answer their own text for a target that does not
# exist, which is neither the plain gate refusal nor the framework's own "Not Found" for a route
# that is absent.
DEV_ADMIN_ANSWERS = (
    ("post", "/dev/admin/invites", "invite", 201, None),
    ("get", "/dev/admin/invites", None, 200, []),
    ("post", "/dev/admin/invites/1/resend", None, 404, {"detail": "invite not found"}),
    ("post", "/dev/admin/invites/1/revoke", None, 404, {"detail": "invite not found"}),
    ("post", "/dev/admin/accounts/1/unlock", None, 404, {"detail": "account not found"}),
)


@pytest.mark.parametrize(("method", "path", "body", "status", "answer"), DEV_ADMIN_ANSWERS)
def test_an_enabled_dev_admin_route_answers_with_its_own_result_for_the_token(
    method, path, body, status, answer
) -> None:
    """The refusals above would also hold if the routes never answered at all."""
    client = TestClient(migrated_development_app())

    response = send(client, method, path, body, dev_admin_headers())

    assert response.status_code == status, response.text
    if answer is None:
        assert isinstance(response.json()["id"], int)
    else:
        assert response.json() == answer


def test_a_rejected_dev_admin_token_setting_does_not_repeat_the_token() -> None:
    too_short = "short-dev-admin-token-value"

    with pytest.raises(ValidationError) as refused:
        development_settings(enable_dev_admin=True, dev_admin_token=too_short)

    assert "PATIENT_PORTAL_DEV_ADMIN_TOKEN" in str(refused.value)
    assert too_short not in str(refused.value)


def test_a_dev_admin_flag_without_a_token_names_the_setting_and_no_value() -> None:
    with pytest.raises(ValidationError) as refused:
        development_settings(enable_dev_admin=True)

    assert "PATIENT_PORTAL_DEV_ADMIN_TOKEN" in str(refused.value)
