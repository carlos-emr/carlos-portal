# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""Changing the MFA method signs out the account's other sessions (carlos-portal#191).

As a password or contact change does: a session elsewhere was signed in through the old factor.
The browser making the change stays signed in, and its proof of the old factor (the myCarlos MFA
proof cookie) is cleared. FAKE patient and phone number; an in-memory database.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal import web_support
from carlos_patient_portal.auth import create_patient_session, hash_auth_token
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalSession, utc_now
from carlos_patient_portal.runtime import auth_policy_from_settings
from carlos_patient_portal.token_keys import PortalTokenKeys
from tests.support import (
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    csrf_token_from_response,
    migrated_development_app,
)

PHONE = "+16135550198"
SESSION_SECRET = "FAKE-session-secret-mfa-method-test-0001"


def two_sessions():  # noqa: ANN201
    """This browser signed in by email code, and a second live session of the same account.

    Returns the app, this browser, the account, this browser's session id and the other's."""
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        # A fixed secret instead of development's per-process one, so the test can make a session.
        session_secret=SESSION_SECRET,
    )
    here = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, here)
    settings = app.state.settings
    keys = PortalTokenKeys.derive(SESSION_SECRET)
    here_hash = hash_auth_token(
        keys.session, "session", here.cookies.get(web_support.PORTAL_SESSION_COOKIE_NAME)
    )
    with app.state.session_factory() as session, session.begin():
        account = session.get(PatientPortalAccount, account_id)
        assert account is not None
        account.phone_number = PHONE
        account.preferred_mfa_method = "email"
        here_id = session.scalar(
            select(PatientPortalSession.id).where(PatientPortalSession.token_hash == here_hash)
        )
        other_token = create_patient_session(
            session,
            account,
            policy=auth_policy_from_settings(settings),
            session_token_secret=keys.session,
            now=utc_now(),
        )
        other_hash = hash_auth_token(keys.session, "session", other_token)
        session.flush()
        other_id = session.scalar(
            select(PatientPortalSession.id).where(PatientPortalSession.token_hash == other_hash)
        )
    assert here_id is not None and other_id is not None and here_id != other_id
    # A proof of the factor this browser passed, as the myCarlos page would have set it.
    here.cookies.set(web_support.PORTAL_MFA_PROOF_COOKIE_NAME, "email." + "0" * 64)
    return app, here, account_id, here_id, other_id


def choose(client: TestClient, method: str):  # noqa: ANN201
    page = client.get("/portal/account")
    return client.post(
        "/portal/account/mfa",
        data={
            "csrf_token": csrf_token_from_response(page),
            "preferred_mfa_method": method,
            "current_password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )


def revocations(app, account_id: int) -> dict[int, str | None]:  # noqa: ANN001
    """Each session's revocation reason by id (None while it is live)."""
    with app.state.session_factory() as session:
        return dict(
            session.execute(
                select(PatientPortalSession.id, PatientPortalSession.revoked_reason).where(
                    PatientPortalSession.account_id == account_id
                )
            ).all()
        )


def proof_cleared(response) -> bool:  # noqa: ANN001
    return any(
        header.startswith(f"{web_support.PORTAL_MFA_PROOF_COOKIE_NAME}=") and "Max-Age=0" in header
        for header in response.headers.get_list("set-cookie")
    )


def test_a_new_mfa_method_signs_out_the_other_session_and_keeps_this_one() -> None:
    app, here, account_id, here_id, other_id = two_sessions()
    before = revocations(app, account_id)
    assert before[here_id] is None and before[other_id] is None

    changed = choose(here, "sms")

    assert changed.status_code == 303, changed.text
    assert changed.headers["location"] == "/portal/account?status=mfa-updated#mfa"
    after = revocations(app, account_id)
    assert after[here_id] is None
    assert after[other_id] == "mfa_change"
    # Every other session that was live is revoked too, not only the one made here.
    assert all(
        after[number] == "mfa_change"
        for number, reason in before.items()
        if reason is None and number != here_id
    )
    assert proof_cleared(changed)
    assert here.get("/portal").status_code == 200


def test_saving_the_same_method_again_signs_nobody_out() -> None:
    # Control: the revocation follows a change of factor, not any save of the form.
    app, here, account_id, here_id, other_id = two_sessions()

    unchanged = choose(here, "email")

    assert unchanged.status_code == 303, unchanged.text
    after = revocations(app, account_id)
    assert (after[here_id], after[other_id]) == (None, None)
