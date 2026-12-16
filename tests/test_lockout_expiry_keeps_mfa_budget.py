# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""An expired password-failure lockout keeps the wrong-MFA-code count (carlos-portal#206).

The MFA code budget is cumulative across challenges: the tenth wrong code locks the account and
requires a password reset. An expiring password lockout used to zero that count, so someone with
the password could spend all but one code, lock the account with wrong passwords on purpose, wait
the lockout out and have the whole budget back. Here the budget is three codes and the password
lockout two passwords. FAKE patient; an in-memory database; the auth clock moved past the lockout.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from carlos_patient_portal import auth
from carlos_patient_portal.models import PatientPortalAccount, utc_now
from tests.support import (
    STRONG_PASSWORD,
    activate_seeded_patient_account,
    expire_email_mfa_cooldown,
    migrated_development_app,
)

USERNAME = "patient.user"
LOCKOUT = timedelta(seconds=901)  # just past the default 900-second automated lockout


def sign_in(client: TestClient, password: str = STRONG_PASSWORD):  # noqa: ANN201
    return client.post("/auth/login", json={"username": USERNAME, "password": password})


def wrong_code(client: TestClient, challenge_token: str):  # noqa: ANN201
    return client.post(
        "/auth/mfa/verify", json={"mfa_challenge_token": challenge_token, "code": "not-a-code"}
    )


def account_state(app, account_id: int) -> tuple:  # noqa: ANN001
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        assert account is not None
        return (
            account.locked_at is not None,
            account.failed_mfa_count,
            account.force_password_reset,
        )


def codes_then_lockout_then_one_more(monkeypatch, wrong_codes_before: int):  # noqa: ANN001, ANN201
    """`wrong_codes_before` wrong codes, a password lockout, its expiry, then one wrong code."""
    app = migrated_development_app(auth_max_failed_password_attempts=2, mfa_max_failed_attempts=3)
    client = TestClient(app)
    account_id = activate_seeded_patient_account(app, client)
    first = sign_in(client)
    assert first.json()["status"] == "mfa_required"
    for _ in range(wrong_codes_before):
        assert wrong_code(client, first.json()["mfa_challenge_token"]).status_code == 401
    for _ in range(2):
        sign_in(client, "Wrong1!password")
    # The password lockout is on: even the right password is refused until it expires.
    assert sign_in(client).status_code == 423

    started_at = utc_now()
    monkeypatch.setattr(auth, "utc_now", lambda: started_at + LOCKOUT)
    expire_email_mfa_cooldown(app)
    again = sign_in(client)
    assert again.status_code == 200, again.text
    assert again.json()["status"] == "mfa_required"
    # The lockout is released, and the codes already spent still count.
    assert account_state(app, account_id) == (False, wrong_codes_before, False)
    return app, account_id, wrong_code(client, again.json()["mfa_challenge_token"])


def test_the_code_budget_spent_before_a_password_lockout_still_counts_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, account_id, last = codes_then_lockout_then_one_more(monkeypatch, wrong_codes_before=2)

    # Third wrong code in all: the MFA lockout, which requires a password reset.
    assert last.status_code == 423
    assert account_state(app, account_id) == (True, 3, True)


def test_with_budget_left_after_the_lockout_one_more_wrong_code_is_only_wrong(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control: the lock above comes from the codes counted across the lockout, not from its expiry.
    app, account_id, last = codes_then_lockout_then_one_more(monkeypatch, wrong_codes_before=1)

    assert last.status_code == 401
    assert account_state(app, account_id) == (False, 2, False)
