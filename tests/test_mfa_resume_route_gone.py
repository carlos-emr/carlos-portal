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

"""A pending code is not resumed once the way it was sent is gone (#147's resume, its last check).

`resume_pending_mfa_challenge` goes back to a challenge only when that challenge can still be
delivered as it was: the account is still active and the method it was sent by is still offered.
Between the send and the second sign-in the clinic may switch emailed codes off, or the account
may be disabled; the resume then answers None and the sign-in keeps its cooldown refusal, rather
than showing a code page for a route the portal no longer allows.
"""

from datetime import UTC

from fastapi.testclient import TestClient

from carlos_patient_portal import auth
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_DISABLED,
    MFA_DELIVERY_METHOD_EMAIL,
    PatientPortalAccount,
    utc_now,
)
from carlos_patient_portal.token_keys import PortalTokenKeys
from tests.support import activate_seeded_patient_account, migrated_development_app
from tests.test_mfa_resume import challenge_and_account, first_sign_in


def pending_email_challenge():
    """An app with one emailed code pending; returns the app, its token and a resume function."""
    app = migrated_development_app(session_secret="r" * 32)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    _page, token, _code = first_sign_in(client)
    challenge, account = challenge_and_account(app)
    assert challenge.delivery_method == MFA_DELIVERY_METHOD_EMAIL
    session_secret = app.state.settings.session_secret
    assert session_secret is not None
    secret = PortalTokenKeys.derive(session_secret.get_secret_value()).mfa
    now = utc_now().astimezone(UTC)

    def resume(*, allow_email: bool = True):
        with app.state.session_factory() as session:
            return auth.resume_pending_mfa_challenge(
                session,
                account,
                delivery_method=MFA_DELIVERY_METHOD_EMAIL,
                challenge_token=token,
                challenge_token_secret=secret,
                allow_email=allow_email,
                now=now,
            )

    return app, account, resume


def test_an_emailed_code_is_not_resumed_once_emailed_codes_are_switched_off() -> None:
    _app, _account, resume = pending_email_challenge()
    # The same challenge, account and method: only the clinic's email setting differs.
    assert resume(allow_email=True) is not None
    assert resume(allow_email=False) is None


def test_a_pending_code_is_not_resumed_for_an_account_disabled_since_it_was_sent() -> None:
    app, account, resume = pending_email_challenge()
    assert resume() is not None
    with app.state.session_factory() as session, session.begin():
        stored = session.get(PatientPortalAccount, account.id)
        assert stored is not None and stored.status == ACCOUNT_STATUS_ACTIVE
        # A disabled account carries who disabled it and when (the table's check constraint).
        stored.status = ACCOUNT_STATUS_DISABLED
        stored.disabled_at = utc_now()
        stored.disabled_by = "staff-test"
    # The account object the password check holds still says active; the resume reads the stored
    # account, as the code page itself does.
    assert account.status == ACCOUNT_STATUS_ACTIVE
    assert resume() is None
