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

"""A throwaway portal for the large-data browser check (scripts/...large-data...js, #253).

In-memory database, myCarlos on, a FAKE clinic with a long name and long payment instructions,
and the seeded FAKE patient signed in with the large history from tests/seed_large.py. Prints
nothing real; writes the session cookie and a few row ids to the fixture file it is given.

    python tests/serve_large_browser.py <fixture.json> <port>
"""

import json
import sys
from pathlib import Path

import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from carlos_patient_portal import web_support  # noqa: E402
from carlos_patient_portal.models import (  # noqa: E402
    PatientPortalAccount,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)
from tests.seed_large import MARKER, UNBROKEN, seed_large  # noqa: E402
from tests.support import (  # noqa: E402
    UNLOCK_SECRET_ENCRYPTION_SECRET,
    browser_sign_in_seeded_patient,
    migrated_development_app,
)


def main() -> None:
    fixture_path, port = Path(sys.argv[1]), int(sys.argv[2])
    app = migrated_development_app(
        clinic_id="clinic-a",
        clinic_name="FAKE Clinique de médecine familiale et de soins communautaires Saint-Exupéry",
        payment_instructions=(
            "FAKE: send an Interac e-Transfer to payments@example.invalid with the invoice "
            "reference shown on your visit summary, or pay at the front desk. "
            + UNBROKEN
            + " 请在付款备注中注明发票编号。"
        ),
        mycarlos_delivery_enabled=True,
        mycarlos_mailbox_enabled=True,
    )
    client = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, client)
    cookie = client.cookies.get(web_support.PORTAL_SESSION_COOKIE_NAME)
    if not cookie:
        raise SystemExit("the seeded patient did not get a portal session")
    settings = app.state.settings
    with app.state.session_factory() as session, session.begin():
        account = session.get(PatientPortalAccount, account_id)
        result = seed_large(
            session,
            account,
            encryption_secret=UNLOCK_SECRET_ENCRYPTION_SECRET,
            encryption_key_id=settings.unlock_secret_active_key_id,
        )
    with app.state.session_factory() as session:
        prompt_id = session.scalar(
            select(PatientPortalBookingPrompt.id).where(
                PatientPortalBookingPrompt.operation_id == f"{MARKER}prompt-0001"
            )
        )
        payment_id = session.scalar(
            select(PatientPortalPaymentRequest.id).where(
                PatientPortalPaymentRequest.operation_id == f"{MARKER}payment-0000"
            )
        )
    fixture_path.write_text(
        json.dumps(
            {
                "cookie_name": web_support.PORTAL_SESSION_COOKIE_NAME,
                "cookie_value": cookie,
                "prompt_id": prompt_id,
                "payment_id": payment_id,
                "seed_seconds": round(result.seconds, 2),
            }
        )
        + "\n"
    )
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
