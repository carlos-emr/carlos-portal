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

"""A refused Account change says what the patient can fix (#262).

The general "Account change could not be completed." stays for causes the patient cannot fix
from the form. A non-matching confirmation and each password rule get their own text, and "Check
your current password" is shown only when the current password was wrong and that attempt did not
lock the account (a revoked session or a locked, disabled or must-reset account says nothing
more). Wrong attempts still count toward the lockout.
"""

from html import unescape
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from carlos_patient_portal.account_settings import (
    AccountSettingsStepUpError,
    change_account_password,
    lock_account_for_settings,
    verify_current_password,
)
from carlos_patient_portal.credentials import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PASSWORD_RULE_ACCOUNT_INFORMATION,
    PASSWORD_RULE_TOO_COMMON,
    PASSWORD_RULE_TOO_LONG,
    PASSWORD_RULE_TOO_SHORT,
    PasswordPolicyError,
    validate_password,
)
from carlos_patient_portal.i18n import SUPPORTED_LOCALES, portal_text
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_DISABLED,
    AUDIT_EVENT_ACCOUNT_PASSWORD_CHANGE,
    PatientPortalAccount,
    utc_now,
)
from carlos_patient_portal.routes.portal import (
    PASSWORD_RULE_MESSAGE_KEYS,
    PASSWORD_RULE_MESSAGE_VALUES,
)
from tests.support import (
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    csrf_token_from_response,
    migrated_development_app,
)

NOTICE_ID = 'id="account-section-notice"'
GENERAL = portal_text("en")["account_change_error"]
WRONG_CURRENT = portal_text("en")["account_current_password_wrong"]
VALID_NEW_PASSWORD = "violet harbour lantern 47"
MAX_ATTEMPTS = 10


def signed_in_app() -> tuple[object, TestClient, int]:
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
        auth_max_failed_password_attempts=MAX_ATTEMPTS,
    )
    client = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, client)
    return app, client, account_id


def section_of_notice(page: str) -> str:
    """The id of the Account section that holds the one notice on the page."""
    assert page.count(NOTICE_ID) == 1
    at = page.index(NOTICE_ID)
    sections = {
        name: page.rfind(f'<section class="settings-section" id="{name}">', 0, at)
        for name in ("password", "contact", "mfa")
    }
    return max(sections, key=sections.__getitem__)


def post_password(
    client: TestClient,
    *,
    current: str = STRONG_PASSWORD,
    new: str = VALID_NEW_PASSWORD,
    confirmation: str | None = None,
):
    return client.post(
        "/portal/account/password",
        data={
            "csrf_token": csrf_token_from_response(client.get("/portal/account")),
            "current_password": current,
            "new_password": new,
            "new_password_confirmation": new if confirmation is None else confirmation,
        },
        follow_redirects=False,
    )


def failed_attempts(app, account_id: int) -> tuple[int, bool]:
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        return account.failed_login_count, account.locked_at is not None


def test_a_confirmation_that_does_not_match_says_so_in_the_password_section() -> None:
    _, client, _ = signed_in_app()

    response = post_password(client, confirmation="violet harbour lantern 48")

    assert response.status_code == 400
    # The page escapes the apostrophe in "don't".
    assert portal_text("en")["account_password_mismatch"] in unescape(response.text)
    assert GENERAL not in response.text
    assert section_of_notice(response.text) == "password"
    assert "violet harbour lantern" not in response.text


@pytest.mark.parametrize(
    ("new_password", "message_key"),
    [
        ("Zq7!wv", "account_password_too_short"),
        ("Zq7!wv" * 43, "account_password_too_long"),
        ("password1234", "account_password_too_common"),
        ("patient.user violet harbour", "account_password_account_information"),
    ],
)
def test_a_new_password_that_breaks_a_rule_names_the_rule(
    new_password: str, message_key: str
) -> None:
    app, client, account_id = signed_in_app()

    response = post_password(client, new=new_password)

    assert response.status_code == 400
    shown = portal_text("en")[message_key].format(**PASSWORD_RULE_MESSAGE_VALUES)
    assert shown in response.text
    # The lengths on the page are the rule's own (#262 review).
    if message_key == "account_password_too_short":
        assert f"at least {MIN_PASSWORD_LENGTH} characters" in response.text
    if message_key == "account_password_too_long":
        assert f"Use {MAX_PASSWORD_LENGTH} characters or fewer" in response.text
    assert GENERAL not in response.text
    assert section_of_notice(response.text) == "password"
    assert new_password not in response.text
    # The rule is checked before the current password, and costs no attempt.
    assert failed_attempts(app, account_id) == (0, False)


def test_a_wrong_current_password_asks_the_patient_to_check_it_and_counts_the_attempt() -> None:
    app, client, account_id = signed_in_app()

    response = post_password(client, current="not-the-password")

    assert response.status_code == 403
    assert WRONG_CURRENT in response.text
    assert GENERAL not in response.text
    assert section_of_notice(response.text) == "password"
    assert "not-the-password" not in response.text
    assert failed_attempts(app, account_id) == (1, False)


def test_the_attempt_that_locks_the_account_never_says_check_your_password() -> None:
    app, client, account_id = signed_in_app()
    with app.state.session_factory() as session:
        session.get(PatientPortalAccount, account_id).failed_login_count = MAX_ATTEMPTS - 1
        session.commit()

    response = post_password(client, current="not-the-password")

    # The lock ends the session, so the page sends the patient to sign in rather than drawing a
    # message; the step-up error itself carries no "wrong password" either (tested below).
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert WRONG_CURRENT not in response.text
    assert failed_attempts(app, account_id) == (MAX_ATTEMPTS, True)
    # The session really ended: the same browser is sent to sign in again.
    after = client.get("/portal/account", follow_redirects=False)
    assert after.status_code == 303
    assert after.headers["location"] == "/"


@pytest.mark.parametrize(
    ("form", "fields"),
    [
        ("contact", {"email": "new.patient@example.com", "phone_number": ""}),
        ("mfa", {"preferred_mfa_method": "email"}),
    ],
)
def test_the_other_forms_name_a_wrong_current_password_in_their_own_section(
    form: str, fields: dict[str, str]
) -> None:
    app, client, account_id = signed_in_app()

    response = client.post(
        f"/portal/account/{form}",
        data={
            "csrf_token": csrf_token_from_response(client.get("/portal/account")),
            "current_password": "not-the-password",
            **fields,
        },
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert WRONG_CURRENT in response.text
    assert GENERAL not in response.text
    assert section_of_notice(response.text) == form
    assert failed_attempts(app, account_id) == (1, False)


def test_a_step_up_refusal_for_another_cause_keeps_the_general_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Each other cause also ends the session today, so the page is not drawn; this pins what the
    # page says if one is ever answered in place (a race, or a new cause).
    app, client, _ = signed_in_app()

    def refused(*args: object, **kwargs: object) -> str:
        raise AccountSettingsStepUpError()

    monkeypatch.setattr("carlos_patient_portal.routes.portal.change_account_password", refused)

    response = post_password(client)

    assert response.status_code == 403
    assert GENERAL in response.text
    assert WRONG_CURRENT not in response.text
    assert section_of_notice(response.text) == "password"


def test_the_step_up_error_names_a_wrong_password_only_when_it_did_not_lock() -> None:
    app, _, account_id = signed_in_app()
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        account.failed_login_count = MAX_ATTEMPTS - 2
        with pytest.raises(AccountSettingsStepUpError) as not_locking:
            verify_current_password(
                session,
                account,
                current_password="not-the-password",
                event_type=AUDIT_EVENT_ACCOUNT_PASSWORD_CHANGE,
                max_failed_password_attempts=MAX_ATTEMPTS,
            )
        with pytest.raises(AccountSettingsStepUpError) as locking:
            verify_current_password(
                session,
                account,
                current_password="not-the-password",
                event_type=AUDIT_EVENT_ACCOUNT_PASSWORD_CHANGE,
                max_failed_password_attempts=MAX_ATTEMPTS,
            )

    assert not_locking.value.current_password_wrong is True
    assert locking.value.current_password_wrong is False


@pytest.mark.parametrize(
    "change",
    [
        {"locked_at": utc_now(), "locked_by": "FAKE test"},
        {"status": ACCOUNT_STATUS_DISABLED, "disabled_at": utc_now(), "disabled_by": "FAKE test"},
        {"force_password_reset": True},
    ],
)
def test_a_locked_disabled_or_must_reset_account_is_not_told_its_password_was_wrong(
    change: dict[str, object],
) -> None:
    app, _, account_id = signed_in_app()
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        for name, value in change.items():
            setattr(account, name, value)
        session.flush()
        with pytest.raises(AccountSettingsStepUpError) as refused:
            lock_account_for_settings(session, account_id)

    assert refused.value.current_password_wrong is False


def test_a_revoked_session_is_not_told_its_password_was_wrong() -> None:
    app, _, account_id = signed_in_app()
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        with pytest.raises(AccountSettingsStepUpError) as refused:
            change_account_password(
                session,
                account,
                SimpleNamespace(account_id=account_id, revoked_at=utc_now()),
                current_password=STRONG_PASSWORD,
                new_password=VALID_NEW_PASSWORD,
                max_failed_password_attempts=MAX_ATTEMPTS,
                policy=None,
                session_token_secret="unused",
            )

    assert refused.value.current_password_wrong is False


@pytest.mark.parametrize(
    ("password", "context", "rule"),
    [
        ("short", (), PASSWORD_RULE_TOO_SHORT),
        ("x" * 300, (), PASSWORD_RULE_TOO_LONG),
        ("password1234", (), PASSWORD_RULE_TOO_COMMON),
        ("aaaaaaaaaaaaaaaa", (), PASSWORD_RULE_TOO_COMMON),
        ("patient.user violet harbour", ("patient.user",), PASSWORD_RULE_ACCOUNT_INFORMATION),
    ],
)
def test_each_password_rule_is_named_and_still_a_value_error(
    password: str, context: tuple[str, ...], rule: str
) -> None:
    with pytest.raises(PasswordPolicyError) as refused:
        validate_password(password, context_values=context)

    assert refused.value.rule == rule
    assert isinstance(refused.value, ValueError)


def test_every_rule_has_an_account_text_in_every_language() -> None:
    assert set(PASSWORD_RULE_MESSAGE_KEYS) == {
        PASSWORD_RULE_TOO_SHORT,
        PASSWORD_RULE_TOO_LONG,
        PASSWORD_RULE_TOO_COMMON,
        PASSWORD_RULE_ACCOUNT_INFORMATION,
    }
    keys = {*PASSWORD_RULE_MESSAGE_KEYS.values()}
    keys |= {"account_password_mismatch", "account_current_password_wrong"}
    for option in SUPPORTED_LOCALES:
        text = portal_text(option.code)
        for key in keys:
            assert text[key].strip(), (option.code, key)
            if option.code != "en":
                assert text[key] != portal_text("en")[key], (option.code, key)
        # The lengths are not typed into any language: each text takes them from the rule.
        too_short, too_long = text["account_password_too_short"], text["account_password_too_long"]
        assert "{min_length}" in too_short and str(MIN_PASSWORD_LENGTH) not in too_short
        assert "{max_length}" in too_long and str(MAX_PASSWORD_LENGTH) not in too_long
        assert str(MIN_PASSWORD_LENGTH) in too_short.format(**PASSWORD_RULE_MESSAGE_VALUES)
        assert str(MAX_PASSWORD_LENGTH) in too_long.format(**PASSWORD_RULE_MESSAGE_VALUES)
