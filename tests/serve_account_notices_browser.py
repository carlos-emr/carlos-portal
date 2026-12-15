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

"""A throwaway portal for scripts/patient-portal-account-notices-playwright-checks.js (#251, #252).

An in-memory database with the seeded FAKE patient already signed in. ``with-phone`` gives the
account a phone number and the portal a recording SMS sender, so both two-step verification
methods can be chosen; ``no-phone`` leaves the text message method unavailable.

    python tests/serve_account_notices_browser.py <fixture.json> <port> with-phone|no-phone
"""

import json
import sys
from pathlib import Path

import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from carlos_patient_portal import web_support  # noqa: E402
from carlos_patient_portal.models import PatientPortalAccount  # noqa: E402
from tests.support import (  # noqa: E402
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    migrated_development_app,
)

# A 555-01xx number is reserved for fiction; nothing can receive it.
FAKE_PHONE = "+16135550198"


def main() -> None:
    fixture_path, port, mode = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    if mode not in ("with-phone", "no-phone"):
        raise SystemExit("mode is with-phone or no-phone")
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
    )
    client = TestClient(app)
    browser_sign_in_seeded_patient(app, client)
    with app.state.session_factory() as session:
        account = session.scalars(select(PatientPortalAccount)).one()
        account.phone_number = FAKE_PHONE if mode == "with-phone" else None
        account.preferred_mfa_method = "email"
        username = account.username
        session.commit()
    cookie = client.cookies.get(web_support.PORTAL_SESSION_COOKIE_NAME)
    if not cookie:
        raise SystemExit("the seeded patient did not get a portal session")
    fixture_path.write_text(
        json.dumps(
            {
                "cookie_name": web_support.PORTAL_SESSION_COOKIE_NAME,
                "cookie_value": cookie,
                "password": STRONG_PASSWORD,
                "username": username,
                "sections": web_support.ACCOUNT_NOTICE_SECTIONS,
                "errors": sorted(web_support.ACCOUNT_ERROR_STATUSES),
                "messages": web_support.ACCOUNT_NOTICE_MESSAGE_KEYS,
            }
        )
        + "\n"
    )
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
