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

"""The large-data FAKE seed (#253): its volumes, idempotence, speed, and the pages it fills."""

import re
import sys
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

import tests.seed_large as seed_large_module
from carlos_patient_portal import config
from carlos_patient_portal.message_list import MESSAGE_PAGE_SIZE
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalBookingPrompt,
    PatientPortalMyCarlosDevice,
    PatientPortalPaymentRequest,
    PatientPortalUnlockSecret,
)
from carlos_patient_portal.presenters import EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE
from tests.seed_large import (
    DEVICE_COUNT,
    EMAIL_PASSWORD_COUNT,
    PAYMENT_REQUEST_COUNT,
    PROMPT_COUNT,
    seed_large,
)
from tests.support import (
    UNLOCK_SECRET_ENCRYPTION_SECRET,
    browser_sign_in_seeded_patient,
    migrated_development_app,
)

MESSAGE_ROW = re.compile(r'class="message-row[ "]')
PASSWORD_ROW = re.compile(r'id="email-password-subject-\d+"')
DEVICE_CARD = re.compile(r'<li class="mycarlos-device-card"')


def _seeded_app(**overrides):
    app = migrated_development_app(
        mycarlos_delivery_enabled=True, mycarlos_mailbox_enabled=True, **overrides
    )
    client = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, client)
    return app, client, account_id


def _seed(app, account_id):
    with app.state.session_factory() as session, session.begin():
        return seed_large(
            session,
            session.get(PatientPortalAccount, account_id),
            encryption_secret=UNLOCK_SECRET_ENCRYPTION_SECRET,
            encryption_key_id=app.state.settings.unlock_secret_active_key_id,
        )


def _counts(app, account_id):
    with app.state.session_factory() as session:
        return {
            model.__name__: session.scalar(
                select(func.count(model.id)).where(model.account_id == account_id)
            )
            for model in (
                PatientPortalBookingPrompt,
                PatientPortalPaymentRequest,
                PatientPortalUnlockSecret,
                PatientPortalMyCarlosDevice,
            )
        }


def _run_main(monkeypatch, app, environment):
    """The command line, run against `app`'s database with its settings in `environment`."""
    settings = app.state.settings.model_copy(update={"environment": environment})
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["seed_large.py", "patient.user"])
    seed_large_module.main()


@pytest.mark.parametrize("environment", ["production", "staging", "test"])
def test_seed_large_command_should_refuse_and_write_nothing_outside_development(
    monkeypatch, tmp_path, environment
):
    app, _, account_id = _seeded_app(database_url=f"sqlite+pysqlite:///{tmp_path / 'portal.db'}")

    with pytest.raises(SystemExit, match="PATIENT_PORTAL_ENVIRONMENT=development"):
        _run_main(monkeypatch, app, environment)

    assert set(_counts(app, account_id).values()) == {0}


def test_seed_large_command_should_seed_the_named_account_in_development(monkeypatch, tmp_path):
    app, _, account_id = _seeded_app(database_url=f"sqlite+pysqlite:///{tmp_path / 'portal.db'}")

    _run_main(monkeypatch, app, "development")

    assert _counts(app, account_id)["PatientPortalBookingPrompt"] == PROMPT_COUNT


def test_seed_large_should_make_the_issue_volumes_quickly_and_only_once():
    app, _, account_id = _seeded_app()
    started = time.monotonic()

    first = _seed(app, account_id)
    second = _seed(app, account_id)

    assert time.monotonic() - started < 60
    assert not first.already_seeded and second.already_seeded
    counts = _counts(app, account_id)
    assert counts == {
        "PatientPortalBookingPrompt": PROMPT_COUNT,
        "PatientPortalPaymentRequest": PAYMENT_REQUEST_COUNT,
        "PatientPortalUnlockSecret": EMAIL_PASSWORD_COUNT,
        "PatientPortalMyCarlosDevice": DEVICE_COUNT,
    }
    assert PROMPT_COUNT >= 500 and EMAIL_PASSWORD_COUNT >= 300 and PAYMENT_REQUEST_COUNT >= 40
    with app.state.session_factory() as session:
        statuses = set(
            session.scalars(
                select(PatientPortalPaymentRequest.status).where(
                    PatientPortalPaymentRequest.account_id == account_id
                )
            )
        )
        oldest = session.scalar(
            select(func.min(PatientPortalBookingPrompt.created_at)).where(
                PatientPortalBookingPrompt.account_id == account_id
            )
        )
        newest = session.scalar(
            select(func.max(PatientPortalBookingPrompt.created_at)).where(
                PatientPortalBookingPrompt.account_id == account_id
            )
        )
    assert statuses == {"sent", "read", "paid", "withdrawn"}
    assert (newest - oldest).days >= 700


def test_seed_large_should_fill_every_list_page_to_its_limit():
    app, client, account_id = _seeded_app()
    _seed(app, account_id)

    messages = client.get("/portal/messages")
    passwords = client.get("/portal/email-passwords")
    devices = client.get("/portal/mycarlos")

    assert messages.status_code == passwords.status_code == devices.status_code == 200
    # One page of the clinic messages and payment requests together (#255): hundreds in all.
    assert len(MESSAGE_ROW.findall(messages.text)) == MESSAGE_PAGE_SIZE
    assert re.search(r"Page 1 of \d{2}", messages.text)
    # The document passwords page lists one page of its own size (10), not the API's maximum.
    assert len(PASSWORD_ROW.findall(passwords.text)) == EMAIL_PASSWORD_DASHBOARD_PAGE_SIZE
    assert len(DEVICE_CARD.findall(devices.text)) == DEVICE_COUNT - 2
    assert "FAKE 欧阳慕容司马诸葛医生" in passwords.text
