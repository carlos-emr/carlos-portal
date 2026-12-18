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

"""Booking notices are written in the language the patient last signed in with. FAKE data only."""

from types import SimpleNamespace

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select

from carlos_patient_portal.auth import remember_sign_in_locale
from carlos_patient_portal.delivery_outbox import OUTBOX_STATUS_DELIVERED
from carlos_patient_portal.models import PatientPortalAccount
from carlos_patient_portal.web_support import LOCALE_COOKIE_NAME
from tests.support import (
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    activate_seeded_patient_account,
    expire_email_mfa_cooldown,
    sign_in_patient_api_session,
)
from tests.test_booking_offered_slots import (
    deliver_all,
    only_choice,
    patient_with_offer,
    pick,
    report,
)
from tests.test_booking_prompts import PATH, booking_app, deliver_next, headers, prompt_request


def _kept_locale(app) -> str | None:
    with app.state.session_factory() as session:
        return session.scalar(
            select(PatientPortalAccount.last_locale).where(
                PatientPortalAccount.username == "patient.user"
            )
        )


def _sign_in_in(client: TestClient, locale: str) -> None:
    client.cookies.set(LOCALE_COOKIE_NAME, locale)
    sign_in_patient_api_session(client)


def test_a_sign_in_keeps_the_language_and_the_booking_notice_is_written_in_it() -> None:
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    _sign_in_in(client, "fr")
    assert _kept_locale(app) == "fr"
    client.post(PATH, headers=headers(), json=prompt_request())
    sender = RecordingPortalEmailSender()

    result = deliver_next(app, sender)

    assert result is not None
    assert result.status == OUTBOX_STATUS_DELIVERED
    assert sender.messages[-1]["type"] == "booking_prompt_notice"
    assert sender.messages[-1]["locale"] == "fr"


def test_a_sign_in_without_a_second_step_keeps_the_language_too() -> None:
    # Only outside production can the code step be off; that path keeps the language as well.
    app = booking_app(require_mfa=False)
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    client.cookies.set(LOCALE_COOKIE_NAME, "fr")

    response = client.post(
        "/auth/login", json={"username": "patient.user", "password": STRONG_PASSWORD}
    )

    assert response.status_code == 200
    assert response.json().get("session_token")
    assert _kept_locale(app) == "fr"


def test_the_there_is_an_update_notice_is_written_in_the_kept_language_too() -> None:
    app, patient, prompt_id = patient_with_offer()
    sender = RecordingPortalEmailSender()
    deliver_all(app, sender)
    assert pick(app, patient, prompt_id).status_code == 303
    assert report(app, prompt_id, only_choice(app).id, "booked").status_code == 200
    with app.state.session_factory() as session, session.begin():
        account = session.scalar(
            select(PatientPortalAccount).where(PatientPortalAccount.username == "patient.user")
        )
        account.last_locale = "fr"

    deliver_all(app, sender)

    assert sender.messages[-1]["type"] == "booking_prompt_update_notice"
    assert sender.messages[-1]["locale"] == "fr"


def test_the_language_is_read_when_the_notice_is_sent_not_when_it_is_queued() -> None:
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    _sign_in_in(client, "fr")
    client.post(PATH, headers=headers(), json=prompt_request())
    # The patient signs in again, in Brazilian Portuguese, before the notice goes out.
    expire_email_mfa_cooldown(app)
    _sign_in_in(client, "pt_BR")
    sender = RecordingPortalEmailSender()

    deliver_next(app, sender)

    assert _kept_locale(app) == "pt-BR"
    assert sender.messages[-1]["locale"] == "pt-BR"


def test_a_patient_who_has_not_signed_in_since_gets_the_default_language() -> None:
    app = booking_app()
    client = TestClient(app)
    # Activated, never signed in: nothing is kept.
    activate_seeded_patient_account(app, client)
    assert _kept_locale(app) is None
    client.post(PATH, headers=headers(), json=prompt_request())
    sender = RecordingPortalEmailSender()

    deliver_next(app, sender)

    assert sender.messages[-1]["type"] == "booking_prompt_notice"
    assert "locale" not in sender.messages[-1]


def test_a_language_link_changes_only_the_cookie_not_the_kept_language() -> None:
    # The language links are CSRF-free GETs: a forged one must not write to the account (it can set
    # the cookie, which only a later sign-in, in that language, keeps).
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    _sign_in_in(client, "fr")

    response = client.get("/locale/es", follow_redirects=False)

    assert response.status_code == 303
    assert _kept_locale(app) == "fr"


def test_only_a_supported_language_replaces_the_kept_one() -> None:
    account = SimpleNamespace(last_locale="fr")
    for refused in (None, "", "xx", "klingon"):
        remember_sign_in_locale(account, refused)
        assert account.last_locale == "fr", refused
    remember_sign_in_locale(account, "PT_br")
    assert account.last_locale == "pt-BR"
    remember_sign_in_locale(account, "zh-Hant-TW")
    assert account.last_locale == "zh-TW"


def test_0044_adds_the_column_empty_and_the_downgrade_drops_it(tmp_path) -> None:
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    database_url = f"sqlite+pysqlite:///{tmp_path / 'locale.db'}"
    config.set_main_option("sqlalchemy.url", database_url)
    engine = create_engine(database_url)
    command.upgrade(config, "0044_account_last_locale")
    columns = {
        column["name"]: column
        for column in sa.inspect(engine).get_columns("patient_portal_accounts")
    }
    assert columns["last_locale"]["nullable"] is True

    command.downgrade(config, "0039_payment_request_purge_audit")

    engine.dispose()
    names = {column["name"] for column in sa.inspect(engine).get_columns("patient_portal_accounts")}
    assert "last_locale" not in names
