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
"""A keep-alive that loses a race with a sign-out, and the cooldown clock with a naive `now`.

The keep-alive authenticates first and writes `last_seen_at` after. A sign-out (or any revoke) that
commits in between must win: the write is conditional on the row still being live, and a write that
matches nothing is the same refusal as a dead session, so a revoked session is never kept alive and
its idle clock never moves. FAKE patient and session only.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from carlos_patient_portal import auth, web_support
from carlos_patient_portal.models import PatientPortalSession, utc_now
from tests.test_idle_signout import (
    KEEPALIVE,
    as_utc,
    page_token,
    session_row,
    set_session,
    signed_in,
)


def test_a_keepalive_that_loses_a_race_with_a_sign_out_is_refused_and_moves_nothing(
    monkeypatch,
) -> None:
    app, client = signed_in(600)
    token = page_token(client)
    old = utc_now() - timedelta(seconds=200)  # old enough that the keep-alive would write
    set_session(app, last_seen_at=old)
    real_authenticate = auth.authenticate_session_token

    def authenticate_then_signed_out_elsewhere(session, **kwargs):
        authenticated = real_authenticate(session, **kwargs)
        # The other request's sign-out lands after this one authenticated, before it writes.
        session.execute(
            update(PatientPortalSession)
            .where(PatientPortalSession.id == authenticated.portal_session.id)
            .values(revoked_at=utc_now(), revoked_reason=auth.SESSION_REVOKED_REASON_LOGOUT)
        )
        return authenticated

    monkeypatch.setattr(auth, "authenticate_session_token", authenticate_then_signed_out_elsewhere)

    response = client.post(KEEPALIVE, data={"csrf_token": token})

    assert response.status_code == 401
    assert response.headers["location"] == "/"
    assert web_support.PORTAL_SESSION_COOKIE_NAME in response.headers.get("set-cookie", "")
    row = session_row(app)
    assert row.revoked_reason == auth.SESSION_REVOKED_REASON_LOGOUT
    assert as_utc(row.last_seen_at) == as_utc(old)


def test_a_naive_now_is_read_as_utc_like_a_naive_stored_value() -> None:
    """SQLite hands back naive datetimes; either side may be naive, and both mean UTC."""
    allowed_at = datetime(2026, 1, 1, 12, 1, 30, tzinfo=UTC)

    assert auth.seconds_until(allowed_at, datetime(2026, 1, 1, 12, 0, 0)) == 90
    assert auth.seconds_until(allowed_at.replace(tzinfo=None), datetime(2026, 1, 1, 12, 0, 0)) == 90
    # Rounded up, and never negative once the moment has passed.
    assert auth.seconds_until(allowed_at, datetime(2026, 1, 1, 12, 1, 29, 500_000)) == 1
    assert auth.seconds_until(allowed_at, datetime(2026, 1, 1, 13, 0, 0)) == 0
