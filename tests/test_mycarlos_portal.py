# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""Real browser-form authentication, ownership and secret handling for patient linking."""

import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from starlette.responses import Response

from carlos_patient_portal import web_support
from carlos_patient_portal.auth import create_patient_session
from carlos_patient_portal.config import Settings
from carlos_patient_portal.credentials import hash_password
from carlos_patient_portal.device_identity import record_device_seen
from carlos_patient_portal.i18n import MYCARLOS_TEXT_CATALOG
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalClinicKey,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosLinkCode,
    PatientPortalSession,
    utc_now,
)
from carlos_patient_portal.mycarlos_links import IssuedLinkCode
from carlos_patient_portal.runtime import auth_policy_from_settings
from carlos_patient_portal.token_keys import PortalTokenKeys
from tests import delivery_contract_reference as ref
from tests.support import (
    MFA_CHALLENGE_TOKEN_PATTERN,
    NON_DEVELOPMENT_SESSION_SECRET,
    STRONG_PASSWORD,
    STRONG_RESET_PASSWORD,
    RecordingPortalSmsSender,
    csrf_token_from_response,
    development_settings,
    get_csrf_token,
    migrated_development_app,
    non_development_settings_values,
)


def make_portal(*, enabled=True, require_mfa=True, session_secret=None):
    sms = RecordingPortalSmsSender()
    app = migrated_development_app(
        sms_sender=sms,
        # These accounts sign in by SMS; the tests that want a mail path bring their own sender.
        no_email_sender=True,
        mycarlos_delivery_enabled=enabled,
        require_mfa=require_mfa,
        public_base_url="https://portal.example.test",
        session_secret=session_secret,
    )
    key = ref.ClinicKey("FAKE portal UI", app.state.settings.clinic_id)
    with app.state.session_factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id=app.state.settings.clinic_id,
            demographic_no=7001,
            username="fake.patient",
            email="fake.patient@example.test",
            phone_number="+15555550123",
            preferred_mfa_method="sms",
            password_hash=hash_password(STRONG_PASSWORD),
            status="active",
        )
        session.add(account)
        session.add(
            PatientPortalClinicKey(
                kid=key.kid,
                clinic_id=key.clinic_id,
                spki=key.spki,
                status="active",
                published_at=utc_now(),
            )
        )
        session.flush()
        account_id = account.id
    return app, TestClient(app, base_url="https://portal.example.test"), sms, account_id


def finish_sms(client, sms, page):
    challenge = MFA_CHALLENGE_TOKEN_PATTERN.search(page.text)
    assert challenge is not None
    result = client.post(
        "/auth/mfa/verify",
        data={
            "csrf_token": csrf_token_from_response(page),
            "mfa_challenge_token": challenge.group(1),
            "code": sms.messages[-1]["code"],
        },
        follow_redirects=False,
    )
    assert result.status_code == 303
    return result


def sign_in(client, sms, *, mfa=True):
    page = client.post(
        "/auth/login",
        data={
            "csrf_token": get_csrf_token(client),
            "username": "fake.patient",
            "password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )
    if mfa:
        assert page.status_code == 200
        finish_sms(client, sms, page)
    else:
        assert page.status_code == 303


def form_token(client):
    page = client.get("/portal/mycarlos")
    assert page.status_code == 200
    return csrf_token_from_response(page)


def code_count(app):
    with app.state.session_factory() as session:
        return session.scalar(select(func.count()).select_from(PatientPortalMyCarlosLinkCode))


def replace_browser_cookie(client, name, value):
    domain = next(
        cookie.domain
        for cookie in client.cookies.jar
        if cookie.name == web_support.PORTAL_SESSION_COOKIE_NAME
    )
    client.cookies.delete(name)
    client.cookies.set(name, value, domain=domain, path="/portal")


def stored_device(app, account_id, label, name="FAKE myCarlos on Windows"):
    keys = ref.DeviceKeys(label)
    with app.state.session_factory() as session, session.begin():
        device = PatientPortalMyCarlosDevice(
            account_id=account_id,
            device_key_id=keys.device_key_id,
            x25519_public_key=keys.x25519_public,
            ed25519_public_key=keys.ed25519_public,
            device_name=name,
            status="active",
            linked_at=utc_now(),
        )
        session.add(device)
    return keys.device_key_id


def test_sms_mfa_code_is_session_bound_hashed_not_cached_or_logged(caplog):
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    assert client.cookies.get(web_support.PORTAL_MFA_PROOF_COOKIE_NAME).startswith("sms.")
    csrf = form_token(client)
    assert "https://portal.example.test" in client.get("/portal/mycarlos").text
    csrf = form_token(client)
    assert code_count(app) == 0
    result = client.post("/portal/mycarlos/code", data={"csrf_token": csrf})
    assert result.status_code == 200
    displayed = re.search(
        r"[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}", result.text
    )
    assert displayed is not None
    link_id, first, second = displayed.group(0).split("-")
    secret = first + second
    assert result.headers["cache-control"] == "no-store"
    assert secret not in str(result.url) and secret not in caplog.text
    with app.state.session_factory() as session:
        row = session.scalar(select(PatientPortalMyCarlosLinkCode))
        assert row.account_id == account_id and row.link_id == link_id
        assert row.code_hash != secret and len(row.code_hash) == 64
        assert row.session_id == session.scalar(select(PatientPortalSession.id))
    assert secret not in repr(IssuedLinkCode(link_id, secret, utc_now()))


def test_password_only_session_must_complete_real_sms_step_up_before_code():
    app, client, sms, _account = make_portal(require_mfa=False)
    sign_in(client, sms, mfa=False)
    csrf = form_token(client)
    refused = client.post("/portal/mycarlos/code", data={"csrf_token": csrf})
    assert refused.status_code == 403 and code_count(app) == 0 and not sms.messages
    step_up = client.post(
        "/portal/mycarlos/mfa", data={"csrf_token": csrf_token_from_response(refused)}
    )
    assert step_up.status_code == 200 and len(sms.messages) == 1
    finish_sms(client, sms, step_up)
    issued = client.post("/portal/mycarlos/code", data={"csrf_token": form_token(client)})
    assert issued.status_code == 200 and code_count(app) == 1


@pytest.mark.parametrize(
    "proof", ["sms." + "0" * 64, "email.bad", "sms." + "a" * 65, "sms.%E2%98%83"]
)
def test_forged_or_malformed_proof_does_not_issue_code(proof):
    app, client, sms, _account = make_portal()
    sign_in(client, sms)
    replace_browser_cookie(client, web_support.PORTAL_MFA_PROOF_COOKIE_NAME, proof)
    result = client.post("/portal/mycarlos/code", data={"csrf_token": form_token(client)})
    assert result.status_code == 403 and code_count(app) == 0


def test_mfa_proof_cannot_be_moved_to_another_valid_session():
    # The development default generates a process-local secret without storing it in settings.
    # Configure this FAKE fixture explicitly so both legitimate sessions use the same real key.
    app, client, sms, account_id = make_portal(session_secret=NON_DEVELOPMENT_SESSION_SECRET)
    sign_in(client, sms)
    settings = app.state.settings
    assert settings.session_secret is not None
    keys = PortalTokenKeys.derive(settings.session_secret.get_secret_value())
    with app.state.session_factory() as session, session.begin():
        replacement = create_patient_session(
            session,
            session.get(PatientPortalAccount, account_id),
            policy=auth_policy_from_settings(settings),
            session_token_secret=keys.session,
            now=utc_now(),
        )
    replace_browser_cookie(client, web_support.PORTAL_SESSION_COOKIE_NAME, replacement)
    result = client.post("/portal/mycarlos/code", data={"csrf_token": form_token(client)})
    assert result.status_code == 403 and code_count(app) == 0


@pytest.mark.parametrize("state", ["expired", "revoked"])
def test_valid_mfa_mac_never_overrides_session_expiry_or_revocation(state):
    app, client, sms, _account = make_portal()
    sign_in(client, sms)
    csrf = form_token(client)
    with app.state.session_factory() as session, session.begin():
        row = session.scalar(select(PatientPortalSession))
        if state == "expired":
            row.created_at = utc_now() - timedelta(hours=2)
            row.expires_at = utc_now() - timedelta(seconds=1)
        else:
            row.revoked_at, row.revoked_reason = utc_now(), "FAKE test revocation"
    result = client.post("/portal/mycarlos/code", data={"csrf_token": csrf}, follow_redirects=False)
    assert result.status_code == 303 and code_count(app) == 0


def test_device_name_is_escaped_and_only_owned_device_can_be_removed():
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    key = stored_device(app, account_id, "FAKE owned", "<script>alert(1)</script>")
    page = client.get("/portal/mycarlos")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    path = f"/portal/account/mycarlos/devices/{key}/remove"
    confirmation = client.get(path)
    assert confirmation.status_code == 200
    with app.state.session_factory() as session:
        assert session.scalar(select(PatientPortalMyCarlosDevice.status)) == "active"
    assert client.post(path).status_code == 403
    for _attempt in range(2):
        result = client.post(
            path,
            data={"csrf_token": csrf_token_from_response(confirmation)},
            follow_redirects=False,
        )
        assert result.status_code == 303
    with app.state.session_factory() as session:
        device = session.scalar(select(PatientPortalMyCarlosDevice))
        assert (device.status, device.removed_by) == ("removed", "patient")
        assert device.removed_at is not None
    other = stored_device(app, account_id, "FAKE moved to another account")
    with app.state.session_factory() as session, session.begin():
        second = PatientPortalAccount(
            clinic_id=app.state.settings.clinic_id,
            demographic_no=7002,
            username="fake.other",
            email="other@example.test",
            password_hash="FAKE-not-used",
            status="active",
        )
        session.add(second)
        session.flush()
        row = session.scalar(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == other
            )
        )
        row.account_id = second.id
    other_path = f"/portal/account/mycarlos/devices/{other}/remove"
    assert client.get(other_path).status_code == 404
    assert client.post(other_path, data={"csrf_token": form_token(client)}).status_code == 404


def test_get_and_invalid_csrf_or_client_supplied_account_never_create_code():
    app, client, sms, _account = make_portal()
    sign_in(client, sms)
    for _ in range(2):
        form_token(client)
    assert code_count(app) == 0
    assert client.post("/portal/mycarlos/code", data={"csrf_token": "bad"}).status_code == 403
    assert (
        client.post(
            "/portal/mycarlos/code", data={"csrf_token": form_token(client), "account_id": "7002"}
        ).status_code
        == 400
    )
    assert code_count(app) == 0


def test_off_switch_hides_routes_navigation_and_does_not_issue_new_auth_cookie():
    app, client, sms, _account = make_portal(enabled=False)
    sign_in(client, sms)
    assert client.cookies.get(web_support.PORTAL_MFA_PROOF_COOKIE_NAME) is None
    assert client.get("/portal/mycarlos").status_code == 404
    assert client.post("/portal/mycarlos/code").status_code == 404
    assert "Link myCarlos" not in client.get("/portal").text
    assert code_count(app) == 0


def test_password_replacement_and_logout_clear_mfa_proof():
    _app, client, sms, _account = make_portal()
    sign_in(client, sms)
    account = client.get("/portal/account")
    result = client.post(
        "/portal/account/password",
        data={
            "csrf_token": csrf_token_from_response(account),
            "current_password": STRONG_PASSWORD,
            "new_password": STRONG_RESET_PASSWORD,
            "new_password_confirmation": STRONG_RESET_PASSWORD,
        },
        follow_redirects=False,
    )
    assert result.status_code == 303
    assert client.cookies.get(web_support.PORTAL_MFA_PROOF_COOKIE_NAME) is None
    assert (
        client.post("/portal/mycarlos/code", data={"csrf_token": form_token(client)}).status_code
        == 403
    )
    # A leftover or forged tag must also be cleared by the ordinary logout handler.
    replace_browser_cookie(client, web_support.PORTAL_MFA_PROOF_COOKIE_NAME, "sms." + "a" * 64)
    account = client.get("/portal/account")
    logout = client.post(
        "/portal/logout",
        data={"csrf_token": csrf_token_from_response(account)},
        follow_redirects=False,
    )
    assert logout.status_code == 303
    assert client.cookies.get(web_support.PORTAL_MFA_PROOF_COOKIE_NAME) is None


@pytest.mark.parametrize("locale", ["en", "fr", "es", "pl", "pt-BR"])
def test_linking_uses_real_locale_copy(locale):
    _app, client, sms, _account = make_portal()
    sign_in(client, sms)
    client.cookies.set("portal_locale", locale)
    result = client.get("/portal/mycarlos")
    assert result.status_code == 200
    assert MYCARLOS_TEXT_CATALOG[locale]["mycarlos_link"] in result.text
    assert MYCARLOS_TEXT_CATALOG[locale]["mycarlos_create"] in result.text


def test_email_proof_is_environment_bound_and_cookie_is_scoped_secure_and_cleared():
    settings = development_settings(
        mycarlos_delivery_enabled=True, public_base_url="https://portal.example.test/patients"
    )
    keys = PortalTokenKeys.derive("FAKE-session-secret" * 3)
    token = "a" * 43
    response = Response()
    web_support.set_portal_mfa_proof_cookie(
        response,
        token,
        delivery_method="email",
        proof_secret=keys.mycarlos_mfa_proof,
        settings=settings,
    )
    header = response.headers["set-cookie"]
    proof = header.split(";", 1)[0].split("=", 1)[1]
    assert (
        "HttpOnly" in header and "SameSite=strict" in header and "Path=/patients/portal" in header
    )
    assert web_support.is_valid_portal_mfa_proof(
        proof, token, proof_secret=keys.mycarlos_mfa_proof, allow_email=True
    )
    assert not web_support.is_valid_portal_mfa_proof(
        proof, token, proof_secret=keys.mycarlos_mfa_proof, allow_email=False
    )
    nondevelopment = non_development_settings_values("staging")
    nondevelopment["public_base_url"] = "https://portal.example.test/patients"
    secure_settings = Settings(**nondevelopment, mycarlos_delivery_enabled=True)
    secure_response = Response()
    web_support.set_portal_mfa_proof_cookie(
        secure_response,
        token,
        delivery_method="sms",
        proof_secret=keys.mycarlos_mfa_proof,
        settings=secure_settings,
    )
    assert "Secure" in secure_response.headers["set-cookie"]
    with pytest.raises(ValueError, match="not an independent production"):
        web_support.set_portal_mfa_proof_cookie(
            Response(),
            token,
            delivery_method="email",
            proof_secret=keys.mycarlos_mfa_proof,
            settings=secure_settings,
        )
    cleared = Response()
    web_support.set_portal_session_cookie(cleared, "b" * 43, settings=settings)
    assert any(
        web_support.PORTAL_MFA_PROOF_COOKIE_NAME in value and "Max-Age=0" in value
        for value in cleared.headers.getlist("set-cookie")
    )


def test_a_device_that_checks_in_shows_its_time_and_loses_the_not_seen_recently_chip():
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    key = stored_device(app, account_id, "FAKE card", "FAKE Pixel phone")
    with app.state.session_factory() as session, session.begin():
        device = session.scalar(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == key
            )
        )
        # Linked long ago and never seen: nothing was recorded, so it reads as unused for months.
        device.linked_at = utc_now() - timedelta(days=200)
        device_id = device.id
    before = client.get("/portal/mycarlos").text
    assert before.count("mycarlos-device-status-stale") == 1
    assert "Not yet seen" in before

    # One accepted device request records the check-in (the same call its route makes).
    record_device_seen(app.state.session_factory, device_id)

    after = client.get("/portal/mycarlos").text
    assert "mycarlos-device-status-stale" not in after
    assert after.count("mycarlos-device-status-active") == 1
    assert "Not yet seen" not in after
    # The card shows the moment as a <time> element, as for any seen device.
    assert after.count("<time ") == before.count("<time ") + 1


def test_linked_devices_are_cards_on_the_link_page_and_account_only_points_to_them():
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    key = stored_device(app, account_id, "FAKE card", "FAKE Pixel phone")
    stale_key = stored_device(app, account_id, "FAKE old card", "FAKE old laptop")
    with app.state.session_factory() as session, session.begin():
        old = session.scalar(
            select(PatientPortalMyCarlosDevice).where(
                PatientPortalMyCarlosDevice.device_key_id == stale_key
            )
        )
        old.linked_at = utc_now() - timedelta(days=200)
        old.last_seen_at = utc_now() - timedelta(days=90)
    link_page = client.get("/portal/mycarlos").text
    # A heading for the section, one list item for each device, named by its device.
    assert 'id="mycarlos-devices-heading"' in link_page
    assert link_page.count('class="mycarlos-device-card"') == 2
    assert 'aria-labelledby="mycarlos-device-name-1"' in link_page
    assert "FAKE Pixel phone" in link_page and "FAKE old laptop" in link_page
    # Each card has its state as words, its two moments as <time> with the date as the title, and
    # Remove naming its device.
    assert link_page.count("mycarlos-device-status-active") == 1
    assert link_page.count("mycarlos-device-status-stale") == 1
    # The never-seen device has no last-seen moment to write relatively.
    assert link_page.count("<time ") == 3 and "data-relative" in link_page
    assert f'href="/portal/account/mycarlos/devices/{key}/remove"' in link_page
    assert 'aria-label="Remove device: FAKE Pixel phone"' in link_page
    # The list is below the Create a code action, which the empty state would point to.
    assert link_page.index('id="mycarlos-link-action"') < link_page.index(
        'id="mycarlos-devices-heading"'
    )
    account_page = client.get("/portal/account").text
    assert "FAKE Pixel phone" not in account_page
    assert 'id="mycarlos-devices-heading"' not in account_page
    assert '/portal/mycarlos#mycarlos-devices-heading"' in account_page
    assert "Manage your linked devices on the Link myCarlos page." in account_page


def _devices_section(page_text):
    """The Linked devices section of the Link myCarlos page, from its heading to its end."""
    start = page_text.index('id="mycarlos-devices-heading"')
    return page_text[start : page_text.index("</section>", start)]


def test_linked_devices_with_none_show_a_card_with_no_second_create_a_code_action():
    app, client, sms, _account = make_portal()
    sign_in(client, sms)
    link_page = client.get("/portal/mycarlos").text
    assert "mycarlos-devices-empty" in link_page
    assert "No linked devices yet" in link_page
    # The page's one Create a code button is the one under the code, above the devices section.
    assert re.search(
        r'<button[^>]*id="mycarlos-link-action"[^>]*>Create a code</button>', link_page
    )
    assert link_page.count("Create a code</button>") == 1
    assert link_page.index('id="mycarlos-link-action"') < link_page.index(
        'id="mycarlos-devices-heading"'
    )
    # The card keeps its title and text and has no action of its own: no link, no button, nothing
    # that points at the one above.
    section = _devices_section(link_page)
    assert "No linked devices yet" in section
    assert MYCARLOS_TEXT_CATALOG["en"]["mycarlos_devices_empty_body"] in section
    assert "<a " not in section and "<button" not in section
    assert "primary-action" not in section
    assert 'href="#mycarlos-link-action"' not in link_page
    # Only the empty-state card: no device cards.
    assert 'class="mycarlos-device-card"' not in link_page


def test_linked_devices_empty_card_has_no_verify_action_either_when_a_step_up_is_needed():
    app, client, sms, _account = make_portal(require_mfa=False)
    sign_in(client, sms, mfa=False)
    link_page = client.get("/portal/mycarlos").text
    # Without the MFA proof the page offers Verify, not Create a code, once, under the code area.
    assert "mycarlos-devices-empty" in link_page
    assert link_page.count('id="mycarlos-link-action"') == 1
    verify = re.search(r'<button[^>]*id="mycarlos-link-action"[^>]*>([^<]+)</button>', link_page)
    assert verify is not None and verify.group(1) == MYCARLOS_TEXT_CATALOG["en"]["mycarlos_verify"]
    assert 'action="/portal/mycarlos/code"' not in link_page
    section = _devices_section(link_page)
    assert "<a " not in section and "<button" not in section
    assert 'href="#mycarlos-link-action"' not in link_page


def test_no_state_of_the_link_page_offers_create_a_code_in_the_devices_section():
    # Normal state, a code just issued (Create another code), a list of devices, the removal
    # confirmation (no list at all) and the verify state: the action exists once where there is one,
    # and the Linked devices section never carries a second.
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    normal = client.get("/portal/mycarlos").text
    assert normal.count('id="mycarlos-link-action"') == 1
    csrf = form_token(client)
    issued = client.post("/portal/mycarlos/code", data={"csrf_token": csrf}).text
    assert MYCARLOS_TEXT_CATALOG["en"]["mycarlos_another"] in issued
    assert issued.count('id="mycarlos-link-action"') == 1
    assert issued.count(MYCARLOS_TEXT_CATALOG["en"]["mycarlos_another"]) == 1
    assert 'href="#mycarlos-link-action"' not in issued
    key = stored_device(app, account_id, "FAKE confirm card", "FAKE confirm phone")
    with_device = client.get("/portal/mycarlos").text
    section = _devices_section(with_device)
    # A list of devices carries each card's own Remove link and nothing that creates a code.
    assert "Create a code" not in section and "Create another code" not in section
    assert "primary-action" not in section
    confirmation = client.get(f"/portal/account/mycarlos/devices/{key}/remove").text
    assert "mycarlos-devices-heading" not in confirmation
    assert 'href="#mycarlos-link-action"' not in confirmation
    app2, client2, sms2, _account2 = make_portal(require_mfa=False)
    sign_in(client2, sms2, mfa=False)
    needs_verify = client2.get("/portal/mycarlos").text
    assert needs_verify.count('id="mycarlos-link-action"') == 1
    assert 'href="#mycarlos-link-action"' not in needs_verify


@pytest.mark.parametrize("locale", sorted(MYCARLOS_TEXT_CATALOG))
def test_the_verify_to_create_label_is_gone_from_every_language(locale):
    # The empty card's second action was the only user of this label.
    assert "mycarlos_verify_to_create" not in MYCARLOS_TEXT_CATALOG[locale]


def test_removing_a_device_comes_back_to_the_link_page_with_the_result_announced():
    app, client, sms, account_id = make_portal()
    sign_in(client, sms)
    key = stored_device(app, account_id, "FAKE removable", "FAKE removable phone")
    path = f"/portal/account/mycarlos/devices/{key}/remove"
    confirmation = client.get(path)
    # Keep returns to the Link page, where the list now is.
    assert re.search(r'href="[^"]*/portal/mycarlos"', confirmation.text)
    result = client.post(
        path, data={"csrf_token": csrf_token_from_response(confirmation)}, follow_redirects=False
    )
    assert result.status_code == 303
    assert result.headers["location"] == (
        "/portal/mycarlos?status=mycarlos-device-removed#mycarlos-devices-heading"
    )
    after = client.get("/portal/mycarlos?status=mycarlos-device-removed")
    # The result is in a polite status region, and the removed device is gone.
    notice = re.search(
        r'<p class="form-notice" role="status" id="mycarlos-devices-notice">([^<]+)</p>', after.text
    )
    assert notice is not None and notice.group(1) == "Device removed."
    assert "FAKE removable phone" not in after.text
    # A status region already in the page is not announced, so the notice sits right under the
    # heading the redirect focuses and is that heading's description, read out with the focus.
    heading = re.search(r'<h2 id="mycarlos-devices-heading"[^>]*>', after.text)
    assert heading is not None
    assert 'tabindex="-1"' in heading.group(0)
    assert 'aria-describedby="mycarlos-devices-notice"' in heading.group(0)
    section = after.text[heading.end() :]
    assert re.match(r"[^<]*</h2>\s*<p class=\"form-notice\" role=\"status\"", section)
    # Without a removal there is nothing to describe the heading with.
    assert 'aria-describedby="mycarlos-devices-notice"' not in client.get("/portal/mycarlos").text
    # An unknown status says nothing.
    assert (
        'class="form-notice" role="status"'
        not in client.get("/portal/mycarlos?status=anything").text
    )
