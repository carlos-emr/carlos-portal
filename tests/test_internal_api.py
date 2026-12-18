import json
from base64 import urlsafe_b64encode
from datetime import date, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from carlos_patient_portal import internal_routes
from carlos_patient_portal.account_settings import (
    confirm_email_change,
    confirm_phone_change,
    update_account_contact,
)
from carlos_patient_portal.body_limit import INTERNAL_BODY_LIMIT
from carlos_patient_portal.config import MIN_PRODUCTION_SECRET_LENGTH, Settings
from carlos_patient_portal.credentials import hash_password
from carlos_patient_portal.identity import IdentityProof
from carlos_patient_portal.invites import create_invite, validate_demographic_no
from carlos_patient_portal.main import create_app
from carlos_patient_portal.models import (
    AUDIT_EVENT_ACCOUNT_UNLOCK,
    AUDIT_EVENT_INVITE_CREATE,
    AUDIT_EVENT_INVITE_RESEND,
    AUDIT_EVENT_JOB_AUTH_REFUSED,
    AUDIT_EVENT_STAFF_ACTION,
    AUDIT_EVENT_UNLOCK_SECRET_CREATE,
    AUDIT_EVENT_UNLOCK_SECRET_PUBLISH,
    AUDIT_EVENT_UNLOCK_SECRET_READ,
    AUDIT_EVENT_UNLOCK_SECRET_REVOKE,
    MAX_DEMOGRAPHIC_NO,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalContactReviewRequest,
    PatientPortalInvite,
    PatientPortalPasswordResetToken,
    PatientPortalSession,
    PatientPortalStaffAssertionUse,
    PatientPortalUnlockSecret,
    utc_now,
)
from carlos_patient_portal.schemas import InviteCreateRequest
from carlos_patient_portal.staff_identity import staff_request_hash
from tests.support import (
    TEST_JOB_ASSERTION_KEY_IDS,
    TEST_JOB_ASSERTION_PUBLIC_KEYRING,
    TEST_STAFF_ASSERTION_KEY_ID,
    TEST_STAFF_ASSERTION_PUBLIC_KEY,
    TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    RecordingPortalEmailSender,
    activation_request,
    carlos_job_headers,
    carlos_staff_headers,
    migrated_staging_app,
    sent_mfa_code,
    sign_staff_assertion,
    upgrade_to_head,
)

INTERNAL_API_TOKEN = "c" * MIN_PRODUCTION_SECRET_LENGTH
IDENTITY_PROOF_SECRET = "i" * MIN_PRODUCTION_SECRET_LENGTH
AUDIT_HASH_SECRET = "a" * MIN_PRODUCTION_SECRET_LENGTH
UNLOCK_SECRET = "u" * MIN_PRODUCTION_SECRET_LENGTH
PASSWORD = "Stronger1!word"
EMAIL_CHANGE_TOKEN_SECRET = "e" * MIN_PRODUCTION_SECRET_LENGTH


def apply_contact_change(
    session,
    account: PatientPortalAccount,
    *,
    email: str,
    phone_number: str | None = None,
    clinic_id: str = "clinic-a",
) -> PatientPortalContactReviewRequest:
    """Run a contact change end to end, the way a patient does.

    An email change is a two-step flow — request, then confirm from the new mailbox — and the
    CARLOS review these tests operate on is only created by the second step.
    """
    contact_update = update_account_contact(
        session,
        account,
        current_password=PASSWORD,
        email=email,
        phone_number=phone_number,
        max_failed_password_attempts=10,
        email_change_token_secret=EMAIL_CHANGE_TOKEN_SECRET,
        email_change_token_ttl=timedelta(days=1),
        phone_change_code_ttl=timedelta(minutes=10),
    )
    assert contact_update.confirmation_token is not None
    confirmation = confirm_email_change(
        session,
        confirmation_token=contact_update.confirmation_token,
        token_secret=EMAIL_CHANGE_TOKEN_SECRET,
        clinic_id=clinic_id,
        token_ttl=timedelta(days=1),
    )
    if contact_update.phone_confirmation_code is not None:
        confirmation = confirm_phone_change(
            session,
            account,
            code=contact_update.phone_confirmation_code,
            token_secret=EMAIL_CHANGE_TOKEN_SECRET,
            max_failed_attempts=10,
            code_ttl=timedelta(minutes=10),
        )
    assert confirmation.review_request is not None
    return confirmation.review_request


def internal_app(**overrides: object):
    settings_values = {
        "environment": "development",
        "clinic_id": "clinic-a",
        "clinic_name": "Clinic A",
        "database_url": "sqlite+pysqlite:///:memory:",
        "internal_api_token": INTERNAL_API_TOKEN,
        "internal_staff_assertion_public_key": TEST_STAFF_ASSERTION_PUBLIC_KEY,
        "internal_job_assertion_public_keyring": TEST_JOB_ASSERTION_PUBLIC_KEYRING,
        "identity_proof_secret": IDENTITY_PROOF_SECRET,
        "audit_hash_secret": AUDIT_HASH_SECRET,
        "unlock_secret_encryption_secret": UNLOCK_SECRET,
        **overrides,
    }
    # A development portal returns and prints no code (#135): a test reads what was emailed.
    sender = RecordingPortalEmailSender()
    app = create_app(
        Settings(**settings_values),
        email_sender=sender,
    )
    app.state.test_email_sender = sender
    upgrade_to_head(app.state.database_engine)
    return app


def carlos_headers(
    *permissions: str,
    clinic_id: str = "clinic-a",
    token: str = INTERNAL_API_TOKEN,
) -> dict[str, str]:
    return carlos_staff_headers(*permissions, clinic_id=clinic_id, token=token)


def bound_carlos_headers(
    *permissions: str,
    method: str,
    path: str,
    body: bytes = b"",
    key_id: str = TEST_STAFF_ASSERTION_KEY_ID,
    signing_key: Ed25519PrivateKey | None = None,
) -> dict[str, str]:
    request_hash = staff_request_hash(method, path.encode(), b"", body)
    assertion_options: dict[str, object] = {}
    if signing_key is not None:
        assertion_options["signing_key"] = signing_key
    return {
        "Authorization": f"Bearer {INTERNAL_API_TOKEN}",
        "X-CARLOS-Staff-Assertion": sign_staff_assertion(
            *permissions,
            clinic_id="clinic-a",
            key_id=key_id,
            request_hash=request_hash,
            **assertion_options,
        ),
    }


def invite_request(demographic_no: int = 1234) -> dict[str, object]:
    return {
        "demographic_no": demographic_no,
        "email": "example.patient@example.com",
        "date_of_birth": "1980-05-20",
        "health_card_number": "ABCD 1234-5678",
    }


def test_internal_api_rejects_a_non_ascii_bearer_token_without_a_server_error() -> None:
    """A byte >= 0x80 in the Authorization header must fail closed, not 500.

    Starlette latin-1 decodes header bytes, and `compare_digest` raises TypeError on str operands
    outside ASCII. Comparing str therefore turned an unauthenticated request into a 500, which
    tells the caller its token reached the comparison at all. Sent as raw bytes because that is
    what a real client puts on the wire.
    """
    app = internal_app()
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get(
        "/internal/carlos/contact-reviews",
        headers={
            b"Authorization": b"Bearer tok\xe9n",
        },
    )

    assert response.status_code == 404


def test_internal_api_requires_service_authentication_and_permission() -> None:
    client = TestClient(internal_app())

    missing_auth = client.post(
        "/internal/carlos/patients/1234/invites",
        json=invite_request(),
    )
    wrong_token = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage", token="x" * 32),
        json=invite_request(),
    )
    missing_permission = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.account.unlock"),
        json=invite_request(),
    )

    assert missing_auth.status_code == 404
    assert wrong_token.status_code == 404
    assert missing_permission.status_code == 403
    with client.app.state.session_factory() as session:
        failures = list(
            session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == AUDIT_EVENT_STAFF_ACTION)
                .order_by(PatientPortalAuditEvent.id)
            )
        )
        assert [event.reason for event in failures] == [
            "authentication_failed",
            "authentication_failed",
            "authorization_failed",
        ]


def test_internal_api_rejects_legacy_unsigned_identity_headers() -> None:
    client = TestClient(internal_app())

    response = client.get(
        "/internal/carlos/contact-reviews",
        headers={
            "Authorization": f"Bearer {INTERNAL_API_TOKEN}",
            "X-CARLOS-Provider-ID": "provider-42",
            "X-CARLOS-Provider-Name": "CarlosDoc",
            "X-CARLOS-Clinic-ID": "clinic-a",
            "X-CARLOS-Permissions": "portal.contact.review",
        },
    )

    assert response.status_code == 404


def test_internal_api_rejects_tampered_expired_and_wrong_audience_assertions() -> None:
    client = TestClient(internal_app())
    path = "/internal/carlos/contact-reviews"
    valid = sign_staff_assertion("portal.contact.review", clinic_id="clinic-a")
    payload, signature = valid.split(".")
    tampered_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    now = int(utc_now().timestamp())

    for assertion in (
        f"{payload}.{tampered_signature}",
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            issued_at=now - 120,
            expires_at=now - 60,
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            audience="another-service",
        ),
        sign_staff_assertion(
            "portal.contact.review,portal.secret.manage",
            clinic_id="clinic-a",
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            issued_at=now + 120,
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            issued_at=now,
            expires_at=now + 121,
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            claim_overrides={"jti": "not-a-uuid"},
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            claim_overrides={"permissions": ["portal.contact.review", "portal.contact.review"]},
        ),
        sign_staff_assertion(
            "portal.contact.review",
            clinic_id="clinic-a",
            claim_overrides={"unexpected": "claim"},
        ),
    ):
        response = client.get(
            path,
            headers={
                "Authorization": f"Bearer {INTERNAL_API_TOKEN}",
                "X-CARLOS-Staff-Assertion": assertion,
            },
        )
        assert response.status_code == 404


def test_request_bound_staff_assertion_is_consumed_once() -> None:
    path = "/internal/carlos/contact-reviews"
    app = internal_app(
        internal_staff_assertion_public_key=None,
        internal_staff_assertion_public_keyring=TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    )
    client = TestClient(app)
    headers = bound_carlos_headers(
        "portal.contact.review",
        method="GET",
        path=path,
    )

    first = client.get(path, headers=headers)
    replay = client.get(path, headers=headers)

    assert first.status_code == 200
    assert replay.status_code == 404
    with app.state.session_factory() as session:
        assert len(list(session.scalars(select(PatientPortalStaffAssertionUse)))) == 1


def test_staff_request_hash_binds_method_path_query_and_body() -> None:
    baseline = staff_request_hash("POST", b"/internal/carlos/example", b"page=1", b"{}")

    assert staff_request_hash("GET", b"/internal/carlos/example", b"page=1", b"{}") != baseline
    assert staff_request_hash("POST", b"/internal/carlos/other", b"page=1", b"{}") != baseline
    assert staff_request_hash("POST", b"/internal/carlos/example", b"page=2", b"{}") != baseline
    assert staff_request_hash("POST", b"/internal/carlos/example", b"page=1", b"[]") != baseline


def test_request_bound_staff_assertion_rejects_a_changed_body() -> None:
    path = "/internal/carlos/patients/1234/invites"
    payload = invite_request()
    body = json.dumps(payload, separators=(",", ":")).encode()
    app = internal_app(
        internal_staff_assertion_public_key=None,
        internal_staff_assertion_public_keyring=TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    )
    client = TestClient(app)
    headers = {
        **bound_carlos_headers(
            "portal.invite.manage",
            method="POST",
            path=path,
            body=body,
        ),
        "Content-Type": "application/json",
    }
    changed_body = json.dumps(
        {**payload, "email": "attacker@example.test"},
        separators=(",", ":"),
    ).encode()

    changed = client.post(path, headers=headers, content=changed_body)
    original = client.post(path, headers=headers, content=body)

    assert changed.status_code == 404
    assert original.status_code == 201


def test_staff_assertion_keyring_accepts_overlapping_rotation_keys() -> None:
    alternate_private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
    alternate_public_key = (
        urlsafe_b64encode(
            alternate_private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    keyring = json.dumps(
        {
            TEST_STAFF_ASSERTION_KEY_ID: TEST_STAFF_ASSERTION_PUBLIC_KEY,
            "next-2026": alternate_public_key,
        }
    )
    path = "/internal/carlos/contact-reviews"
    client = TestClient(
        internal_app(
            internal_staff_assertion_public_key=None,
            internal_staff_assertion_public_keyring=keyring,
        )
    )

    current = client.get(
        path,
        headers=bound_carlos_headers(
            "portal.contact.review",
            method="GET",
            path=path,
        ),
    )
    next_key = client.get(
        path,
        headers=bound_carlos_headers(
            "portal.contact.review",
            method="GET",
            path=path,
            key_id="next-2026",
            signing_key=alternate_private_key,
        ),
    )

    assert current.status_code == 200
    assert next_key.status_code == 200


def test_non_development_rejects_legacy_unbound_staff_assertions() -> None:
    client = TestClient(
        migrated_staging_app(),
        base_url="https://portal.example.test",
    )

    response = client.get(
        "/internal/carlos/contact-reviews",
        headers=carlos_staff_headers("portal.contact.review"),
    )

    assert response.status_code == 404


def test_internal_mutations_reject_unknown_or_blank_fields_and_publish_schemas() -> None:
    client = TestClient(internal_app())
    invite_payload = {**invite_request(), "unexpected": "value"}

    extra_field = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_payload,
    )
    blank_reason = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=carlos_headers("portal.account.manage"),
        json={"enabled": False, "reason": "  "},
    )
    typo = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=carlos_headers("portal.account.manage"),
        json={"enabled": False, "reasno": "staff request"},
    )
    openapi = client.get("/api/openapi.json").json()

    assert extra_field.status_code == 422
    assert blank_reason.status_code == 422
    assert typo.status_code == 422
    invite_operation = openapi["paths"]["/internal/carlos/patients/{demographic_no}/invites"][
        "post"
    ]
    assert invite_operation["responses"]["201"]["content"]["application/json"]["schema"]
    access_operation = openapi["paths"][
        "/internal/carlos/patients/{demographic_no}/portal-account/access"
    ]["post"]
    assert access_operation["responses"]["200"]["content"]["application/json"]["schema"]


HIDDEN_CHARACTER_TEXT = [
    pytest.param("moved\naway", id="line-feed"),
    pytest.param("moved\taway", id="tab"),
    pytest.param("moved\x85away", id="c1-next-line"),
    pytest.param("moved\u2028away", id="line-separator"),
    pytest.param("moved\u2029away", id="paragraph-separator"),
    pytest.param("moved\u202eyawa", id="right-to-left-override"),
    pytest.param("moved\u2066away", id="left-to-right-isolate"),
    pytest.param("moved\u200baway", id="zero-width-space"),
    pytest.param("moved\ufeffaway", id="byte-order-mark"),
    pytest.param("moved\U000e0041away", id="tag-character"),
]


@pytest.mark.parametrize("text", HIDDEN_CHARACTER_TEXT)
@pytest.mark.parametrize(
    ("path", "permission", "body"),
    [
        pytest.param(
            "/internal/carlos/patients/1234/portal-account/access",
            "portal.account.manage",
            lambda text: {"enabled": False, "reason": text},
            id="access-reason",
        ),
        pytest.param(
            "/internal/carlos/unlock-secrets/1/revoke",
            "portal.secret.manage",
            lambda text: {"reason": text},
            id="revoke-reason",
        ),
        pytest.param(
            "/internal/carlos/patients/1234/unlock-secrets",
            "portal.secret.manage",
            lambda text: {"source_reference": "email-message-1", "label": text},
            id="secret-label",
        ),
        pytest.param(
            "/internal/carlos/patients/1234/unlock-secrets",
            "portal.secret.manage",
            lambda text: {"source_reference": text, "label": "Email password"},
            id="secret-source-reference",
        ),
    ],
)
def test_internal_staff_text_refuses_hidden_characters(path, permission, body, text) -> None:
    client = TestClient(internal_app())

    response = client.post(path, headers=carlos_headers(permission), json=body(text))

    assert response.status_code == 422
    assert "formatting characters" in response.text


def test_internal_staff_text_refuses_a_lone_surrogate_while_parsing() -> None:
    # A JSON client can send an unpaired surrogate escape; PostgreSQL could not store it. Pydantic
    # refuses it while parsing, before the hidden-character check, which therefore omits it.
    client = TestClient(internal_app())

    response = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers={**carlos_headers("portal.account.manage"), "Content-Type": "application/json"},
        content=json.dumps({"enabled": False, "reason": "moved\ud800away"}),
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "string_unicode"


def test_internal_staff_text_keeps_script_joiners_and_trims_surrounding_whitespace() -> None:
    app = internal_app()
    client = TestClient(app)
    # Persian needs the zero-width non-joiner, emoji sequences the joiner; both are allowed, as
    # is a soft hyphen. Surrounding whitespace, a trailing line break included, is trimmed.
    label = "می\u200cخواهم 👨\u200d👩\u200d👧 co\u00adop"

    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json={"source_reference": "  email-message-joiners\n", "label": label},
    )

    assert created.status_code == 201
    with app.state.session_factory() as session:
        stored = session.get(PatientPortalUnlockSecret, created.json()["id"])
        assert stored.label == label
        assert stored.source_reference == "email-message-joiners"


def test_internal_access_reason_keeps_plain_non_latin_text_and_refusals_change_nothing() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    headers = carlos_headers("portal.account.manage")

    refused = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=headers,
        json={"enabled": False, "reason": "moved\u202eyawa"},
    )
    still_active = client.get("/internal/carlos/patients/1234/portal-account", headers=headers)
    disabled = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=headers,
        json={"enabled": False, "reason": "  Déménagé — 患者の依頼  "},
    )
    account = client.get("/internal/carlos/patients/1234/portal-account", headers=headers)

    assert refused.status_code == 422
    assert still_active.json()["status"] == "active"
    assert disabled.status_code == 200
    assert account.json()["status"] == "disabled"
    assert account.json()["disabled_reason"] == "Déménagé — 患者の依頼"


def test_maintenance_mode_blocks_internal_business_mutations() -> None:
    client = TestClient(internal_app(maintenance_mode=True))

    mutation = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    health = client.get("/health")

    assert mutation.status_code == 503
    assert health.status_code == 200


def test_internal_invite_records_stable_provider_identity() -> None:
    app = internal_app()
    client = TestClient(app)

    response = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )

    assert response.status_code == 201
    assert response.json()["invite_token"]
    with app.state.session_factory() as session:
        invite = session.scalar(select(PatientPortalInvite))
        audit = session.scalar(
            select(PatientPortalAuditEvent).where(
                PatientPortalAuditEvent.event_type == AUDIT_EVENT_INVITE_CREATE
            )
        )
        assert invite is not None
        assert invite.created_by_id == "provider-42"
        assert invite.created_by == "CarlosDoc"
        assert audit is not None
        assert audit.actor_id == "provider-42"
        assert audit.actor == "CarlosDoc"


def test_internal_invite_list_resend_and_revoke_lifecycle() -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    created = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=headers,
        json=invite_request(),
    )
    invite_id = created.json()["id"]

    listed = client.get(
        "/internal/carlos/patients/1234/invites",
        headers=headers,
    )
    resent = client.post(
        f"/internal/carlos/invites/{invite_id}/resend",
        headers=headers,
    )
    resent_id = resent.json()["id"]
    revoked = client.post(
        f"/internal/carlos/invites/{resent_id}/revoke",
        headers=headers,
    )
    rejected_resend = client.post(
        f"/internal/carlos/invites/{resent_id}/resend",
        headers=headers,
    )
    missing_revoke = client.post(
        "/internal/carlos/invites/999999/revoke",
        headers=headers,
    )

    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [invite_id]
    assert resent.status_code == 200
    assert resent_id != invite_id
    assert resent.json()["supersedes_invite_id"] == invite_id
    assert resent.json()["invite_token"] != created.json()["invite_token"]
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    assert rejected_resend.status_code == 409
    assert missing_revoke.status_code == 404


def test_internal_prepared_invite_is_idempotent_and_inactive_until_delivery_commit() -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    request = {**invite_request(), "delivery_operation_id": "invite-email:operation-1"}

    prepared = client.post(
        "/internal/carlos/patients/1234/invites/prepare",
        headers=headers,
        json=request,
    )
    repeated = client.post(
        "/internal/carlos/patients/1234/invites/prepare",
        headers=headers,
        json=request,
    )

    assert prepared.status_code == 201
    assert repeated.status_code == 201
    assert prepared.json()["status"] == "prepared"
    assert repeated.json()["id"] == prepared.json()["id"]
    assert repeated.json()["invite_token"] == prepared.json()["invite_token"]
    assert prepared.json()["delivery_reference"] is None
    assert (
        client.post(
            "/auth/activate",
            json=activation_request(prepared.json()["invite_token"]),
        ).status_code
        == 400
    )

    commit_body = {
        "delivery_operation_id": request["delivery_operation_id"],
        "delivery_reference": "email-outbox:42",
    }
    committed = client.post(
        f"/internal/carlos/invites/{prepared.json()['id']}/commit-delivery",
        headers=headers,
        json=commit_body,
    )
    repeated_commit = client.post(
        f"/internal/carlos/invites/{prepared.json()['id']}/commit-delivery",
        headers=headers,
        json=commit_body,
    )

    assert committed.status_code == 200
    assert committed.json()["status"] == "pending"
    assert committed.json()["delivery_reference"] == "email-outbox:42"
    assert repeated_commit.status_code == 200
    with app.state.session_factory() as session:
        persisted = session.get(PatientPortalInvite, prepared.json()["id"])
        assert persisted is not None
        assert persisted.encrypted_invite_token is None
        assert persisted.invite_token_nonce is None
        assert persisted.invite_token_key_id is None


def test_internal_prepared_resend_keeps_old_invite_valid_until_delivery_commit() -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    created = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=headers,
        json=invite_request(),
    )
    old_id = created.json()["id"]
    prepared = client.post(
        f"/internal/carlos/invites/{old_id}/resend/prepare",
        headers=headers,
        json={"delivery_operation_id": "invite-email:operation-2"},
    )

    assert prepared.status_code == 201
    assert prepared.json()["status"] == "prepared"
    assert prepared.json()["supersedes_invite_id"] == old_id
    with app.state.session_factory() as session:
        assert session.get(PatientPortalInvite, old_id).status == "pending"

    committed = client.post(
        f"/internal/carlos/invites/{prepared.json()['id']}/commit-delivery",
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:operation-2",
            "delivery_reference": "email-outbox:43",
        },
    )

    assert committed.status_code == 200
    with app.state.session_factory() as session:
        assert session.get(PatientPortalInvite, old_id).status == "superseded"
        assert session.get(PatientPortalInvite, prepared.json()["id"]).status == "pending"


def test_internal_invite_delivery_commit_rejects_mismatched_operation_or_reference() -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    prepared = client.post(
        "/internal/carlos/patients/1234/invites/prepare",
        headers=headers,
        json={**invite_request(), "delivery_operation_id": "invite-email:operation-3"},
    )
    path = f"/internal/carlos/invites/{prepared.json()['id']}/commit-delivery"

    wrong_operation = client.post(
        path,
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:wrong",
            "delivery_reference": "email-outbox:44",
        },
    )
    committed = client.post(
        path,
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:operation-3",
            "delivery_reference": "email-outbox:44",
        },
    )
    wrong_replay = client.post(
        path,
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:operation-3",
            "delivery_reference": "email-outbox:45",
        },
    )

    assert wrong_operation.status_code == 409
    assert committed.status_code == 200
    assert wrong_replay.status_code == 409


def test_internal_invite_delivery_reference_cannot_activate_two_invites() -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    first = client.post(
        "/internal/carlos/patients/1234/invites/prepare",
        headers=headers,
        json={**invite_request(), "delivery_operation_id": "invite-email:first"},
    )
    second = client.post(
        "/internal/carlos/patients/5678/invites/prepare",
        headers=headers,
        json={
            **invite_request(5678),
            "email": "second.patient@example.com",
            "delivery_operation_id": "invite-email:second",
        },
    )
    reference = "email-outbox:shared"

    first_commit = client.post(
        f"/internal/carlos/invites/{first.json()['id']}/commit-delivery",
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:first",
            "delivery_reference": reference,
        },
    )
    second_commit = client.post(
        f"/internal/carlos/invites/{second.json()['id']}/commit-delivery",
        headers=headers,
        json={
            "delivery_operation_id": "invite-email:second",
            "delivery_reference": reference,
        },
    )

    assert first_commit.status_code == 200
    assert second_commit.status_code == 409
    with app.state.session_factory() as session:
        assert session.get(PatientPortalInvite, second.json()["id"]).status == "prepared"


@pytest.mark.parametrize("resend", [False, True])
def test_internal_expired_preparation_retry_conflicts_without_disclosing_token(resend) -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    request = {"delivery_operation_id": "expired-preparation"}
    if resend:
        original = client.post(
            "/internal/carlos/patients/1234/invites", headers=headers, json=invite_request()
        )
        path = f"/internal/carlos/invites/{original.json()['id']}/resend/prepare"
    else:
        path = "/internal/carlos/patients/1234/invites/prepare"
        request.update(invite_request())
    prepared = client.post(path, headers=headers, json=request)
    assert prepared.status_code == 201
    with app.state.session_factory.begin() as session:
        invite = session.get(PatientPortalInvite, prepared.json()["id"])
        invite.created_at = utc_now() - timedelta(days=8)
        invite.expires_at = utc_now() - timedelta(seconds=1)

    repeated = client.post(path, headers=headers, json=request)

    assert repeated.status_code == 409
    assert repeated.json() == {"detail": "invite preparation conflicts"}
    assert prepared.json()["invite_token"] not in repeated.text
    with app.state.session_factory() as session:
        assert session.get(PatientPortalInvite, prepared.json()["id"]).status == "prepared"
        if resend:
            assert session.get(PatientPortalInvite, original.json()["id"]).status == "pending"


@pytest.mark.parametrize("resend", [False, True])
def test_internal_delivery_commit_audits_committing_staff_once(resend) -> None:
    app = internal_app()
    client = TestClient(app)
    prepare_headers = carlos_headers("portal.invite.manage")
    request = {"delivery_operation_id": "audited-delivery"}
    if resend:
        original = client.post(
            "/internal/carlos/patients/1234/invites", headers=prepare_headers, json=invite_request()
        )
        path = f"/internal/carlos/invites/{original.json()['id']}/resend/prepare"
    else:
        path = "/internal/carlos/patients/1234/invites/prepare"
        request.update(invite_request())
    prepared = client.post(path, headers=prepare_headers, json=request)
    assert prepared.status_code == 201
    invite_id = prepared.json()["id"]
    commit_headers = carlos_staff_headers(
        "portal.invite.manage",
        clinic_id="clinic-a",
        token=INTERNAL_API_TOKEN,
        provider_id="committing-provider",
        provider_name="Committing Staff",
    )
    commit_request = {
        "delivery_operation_id": request["delivery_operation_id"],
        "delivery_reference": "email:audited-delivery",
    }
    for _ in range(2):
        committed = client.post(
            f"/internal/carlos/invites/{invite_id}/commit-delivery",
            headers=commit_headers,
            json=commit_request,
        )
        assert committed.status_code == 200
    with app.state.session_factory() as session:
        events = list(
            session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.invite_id == invite_id,
                    PatientPortalAuditEvent.resource_type == "delivery_reference",
                )
            )
        )
        assert len(events) == 1
        assert events[0].event_type == (
            AUDIT_EVENT_INVITE_RESEND if resend else AUDIT_EVENT_INVITE_CREATE
        )
        assert events[0].actor == "Committing Staff"
        assert events[0].actor_id == "committing-provider"
        assert session.get(PatientPortalInvite, invite_id).created_by_id != events[0].actor_id


@pytest.mark.parametrize("prepare_first", [False, True])
def test_internal_first_preparation_and_legacy_invite_are_mutually_exclusive(prepare_first) -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.invite.manage")
    legacy_path = "/internal/carlos/patients/1234/invites"
    prepare_path = f"{legacy_path}/prepare"
    legacy_request = invite_request()
    prepare_request = {**legacy_request, "delivery_operation_id": "exclusive-first-invite"}
    operations = [(legacy_path, legacy_request), (prepare_path, prepare_request)]
    if prepare_first:
        operations.reverse()
    first = client.post(operations[0][0], headers=headers, json=operations[0][1])
    second = client.post(operations[1][0], headers=headers, json=operations[1][1])
    assert first.status_code == 201
    assert second.status_code == 409
    if prepare_first:
        committed = client.post(
            f"/internal/carlos/invites/{first.json()['id']}/commit-delivery",
            headers=headers,
            json={
                "delivery_operation_id": prepare_request["delivery_operation_id"],
                "delivery_reference": "email:exclusive-first-invite",
            },
        )
        assert committed.status_code == 200
    with app.state.session_factory() as session:
        invites = list(session.scalars(select(PatientPortalInvite)))
        assert len(invites) == 1
        assert invites[0].status == "pending"


def test_internal_invite_rejects_scope_conflicts_and_superseded_revocation(
    monkeypatch,
) -> None:
    client = TestClient(internal_app())
    headers = carlos_headers("portal.invite.manage")

    scope_mismatch = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=headers,
        json=invite_request(demographic_no=5678),
    )
    created = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=headers,
        json=invite_request(),
    )
    resent = client.post(
        f"/internal/carlos/invites/{created.json()['id']}/resend",
        headers=headers,
    )
    superseded_revoke = client.post(
        f"/internal/carlos/invites/{created.json()['id']}/revoke",
        headers=headers,
    )

    assert scope_mismatch.status_code == 400
    assert created.status_code == 201
    assert resent.status_code == 200
    assert superseded_revoke.status_code == 409
    assert superseded_revoke.json()["detail"] == "superseded invite cannot be revoked"

    def reject_concurrent_invite(*args, **kwargs):
        raise internal_routes.PendingInviteExistsError()

    monkeypatch.setattr(internal_routes, "create_invite", reject_concurrent_invite)
    concurrent = client.post(
        "/internal/carlos/patients/5678/invites",
        headers=headers,
        json=invite_request(demographic_no=5678),
    )
    assert concurrent.status_code == 409
    assert concurrent.json()["detail"] == "pending invite already exists"


def test_internal_resource_lookups_hide_missing_records() -> None:
    client = TestClient(internal_app())

    unlock = client.post(
        "/internal/carlos/patients/1234/unlock",
        headers=carlos_headers("portal.account.unlock"),
    )
    account = client.get(
        "/internal/carlos/patients/1234/portal-account",
        headers=carlos_headers("portal.account.manage"),
    )
    publish_secret = client.post(
        "/internal/carlos/unlock-secrets/999999/publish",
        headers=carlos_headers("portal.secret.manage"),
    )
    revoke_secret = client.post(
        "/internal/carlos/unlock-secrets/999999/revoke",
        headers=carlos_headers("portal.secret.manage"),
        json={"reason": "message_recalled"},
    )
    review = client.post(
        "/internal/carlos/contact-reviews/999999/decision",
        headers=carlos_headers("portal.contact.review"),
        json={"approve": True, "revision": "missing-revision"},
    )

    assert unlock.status_code == 404
    assert account.status_code == 404
    assert publish_secret.status_code == 404
    assert revoke_secret.status_code == 404
    assert review.status_code == 404


def test_internal_unlock_secret_is_idempotent_scoped_and_target_audited() -> None:
    app = internal_app()
    client = TestClient(app)
    request = {
        "source_reference": "email-message-123",
        "label": "Care plan",
        "secret_type": "email",
    }
    headers = carlos_headers("portal.secret.manage")

    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=request,
    )
    repeated = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=request,
    )
    published = client.post(
        f"/internal/carlos/unlock-secrets/{created.json()['id']}/publish",
        headers=headers,
    )
    cross_patient_replay = client.post(
        "/internal/carlos/patients/5678/unlock-secrets",
        headers=headers,
        json=request,
    )
    cross_clinic_revoke = client.post(
        f"/internal/carlos/unlock-secrets/{created.json()['id']}/revoke",
        headers=carlos_headers("portal.secret.manage", clinic_id="clinic-b"),
        json={"reason": "message_recalled"},
    )
    revoked = client.post(
        f"/internal/carlos/unlock-secrets/{created.json()['id']}/revoke",
        headers=headers,
        json={"reason": "message_recalled"},
    )

    assert created.status_code == 201
    assert created.json()["created"] is True
    assert created.json()["status"] == "pending"
    assert repeated.status_code == 201
    assert repeated.json()["created"] is False
    assert repeated.json()["secret"] == created.json()["secret"]
    assert published.status_code == 200
    assert published.json()["status"] == "available"
    assert cross_patient_replay.status_code == 409
    assert cross_clinic_revoke.status_code == 404
    assert revoked.status_code == 200
    with app.state.session_factory() as session:
        secret = session.get(PatientPortalUnlockSecret, created.json()["id"])
        events = list(
            session.scalars(
                select(PatientPortalAuditEvent)
                .where(
                    PatientPortalAuditEvent.event_type.in_(
                        {
                            AUDIT_EVENT_UNLOCK_SECRET_CREATE,
                            AUDIT_EVENT_UNLOCK_SECRET_PUBLISH,
                            AUDIT_EVENT_UNLOCK_SECRET_READ,
                            AUDIT_EVENT_UNLOCK_SECRET_REVOKE,
                        }
                    )
                )
                .order_by(PatientPortalAuditEvent.id)
            )
        )
        assert secret is not None
        assert secret.created_by_id == "provider-42"
        assert secret.revoked_by_id == "provider-42"
        assert [(event.resource_type, event.resource_id) for event in events] == [
            ("unlock_secret", str(secret.id)),
            ("unlock_secret", str(secret.id)),
            ("unlock_secret", str(secret.id)),
            ("unlock_secret", str(secret.id)),
        ]


@pytest.mark.parametrize("force_integrity_race", [False, True])
def test_internal_unlock_secret_retry_decryption_failure_is_stable_and_audited(
    monkeypatch: pytest.MonkeyPatch,
    force_integrity_race: bool,
) -> None:
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.secret.manage")
    payload = {
        "source_reference": "corrupted-idempotent-retry",
        "secret_type": "email",
    }
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=payload,
    )
    secret_id = created.json()["id"]
    with app.state.session_factory() as session:
        secret = session.get(PatientPortalUnlockSecret, secret_id)
        assert secret is not None
        secret.encrypted_secret = bytes(len(secret.encrypted_secret))
        session.commit()

    if force_integrity_race:
        monkeypatch.setattr(
            internal_routes,
            "get_unlock_secret_by_source_reference",
            lambda *args, **kwargs: None,
        )

        def raise_integrity_error(*args, **kwargs):
            raise IntegrityError("insert", {}, RuntimeError("simulated uniqueness race"))

        monkeypatch.setattr(internal_routes, "create_unlock_secret", raise_integrity_error)

    repeated = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=payload,
    )

    assert repeated.status_code == 503
    assert repeated.json() == {"detail": "unlock secret is temporarily unavailable"}
    assert app.state.operational_metrics.snapshot()["failures"]["unlock_secret_decryption"] == 1
    with app.state.session_factory() as session:
        failure = session.scalar(
            select(PatientPortalAuditEvent)
            .where(
                PatientPortalAuditEvent.event_type == AUDIT_EVENT_UNLOCK_SECRET_READ,
                PatientPortalAuditEvent.outcome == "failure",
                PatientPortalAuditEvent.resource_id == str(secret_id),
            )
            .order_by(PatientPortalAuditEvent.id.desc())
        )
        assert failure is not None
        assert failure.actor_id == "provider-42"
        assert failure.reason == "decryption_failed"


def test_internal_unlock_secret_rejects_caller_plaintext_and_pdf_type() -> None:
    client = TestClient(internal_app())
    headers = carlos_headers("portal.secret.manage")

    supplied_secret = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json={
            "source_reference": "weak-message",
            "secret_type": "email",
            "secret": "x",
        },
    )
    pdf_type = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json={
            "source_reference": "pdf-message",
            "secret_type": "pdf",
        },
    )

    assert supplied_secret.status_code == 422
    assert pdf_type.status_code == 422


def test_internal_unlock_secret_is_hidden_until_carlos_publishes_it() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    login = client.post(
        "/auth/login",
        json={"username": "patient.user", "password": PASSWORD},
    )
    verified = client.post(
        "/auth/mfa/verify",
        json={
            "mfa_challenge_token": login.json()["mfa_challenge_token"],
            "code": sent_mfa_code(app),
        },
    )
    patient_headers = {
        "Authorization": f"Bearer {verified.json()['session_token']}",
    }
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json={"source_reference": "delivery-pending", "secret_type": "email"},
    )
    before_publish = client.get(
        "/api/patient/email-passwords",
        headers=patient_headers,
    )
    published = client.post(
        f"/internal/carlos/unlock-secrets/{created.json()['id']}/publish",
        headers=carlos_headers("portal.secret.manage"),
    )
    after_publish = client.get(
        "/api/patient/email-passwords",
        headers=patient_headers,
    )

    assert before_publish.json()["items"] == []
    assert published.json()["status"] == "available"
    assert [item["id"] for item in after_publish.json()["items"]] == [created.json()["id"]]


def test_pending_unlock_secret_cannot_be_retrieved_by_id_before_publication() -> None:
    """A known/guessed pending ID must not disclose a passphrase for an unsent message."""
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    login = client.post(
        "/auth/login",
        json={"username": "patient.user", "password": PASSWORD},
    )
    verified = client.post(
        "/auth/mfa/verify",
        json={
            "mfa_challenge_token": login.json()["mfa_challenge_token"],
            "code": sent_mfa_code(app),
        },
    )
    patient_headers = {"Authorization": f"Bearer {verified.json()['session_token']}"}
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json={"source_reference": "delivery-pending", "secret_type": "email"},
    )
    secret_id = created.json()["id"]

    before_publish = client.post(
        f"/api/patient/email-passwords/{secret_id}/reveal",
        json={"current_password": PASSWORD},
        headers=patient_headers,
    )
    client.post(
        f"/internal/carlos/unlock-secrets/{secret_id}/publish",
        headers=carlos_headers("portal.secret.manage"),
    )
    after_publish = client.post(
        f"/api/patient/email-passwords/{secret_id}/reveal",
        json={"current_password": PASSWORD},
        headers=patient_headers,
    )

    assert created.json()["status"] == "pending"
    # Indistinguishable from revoked/not-found, so the ID space leaks nothing.
    assert before_publish.status_code == 404
    assert before_publish.json() == {"detail": "email password not found"}
    assert after_publish.status_code == 200
    assert after_publish.json()["passphrase"] == created.json()["secret"]


def test_internal_retry_still_reads_its_own_pending_unlock_secret() -> None:
    """The pending read guard must not break idempotent CARLOS create retries."""
    app = internal_app()
    client = TestClient(app)
    payload = {"source_reference": "delivery-retry", "secret_type": "email"}
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json=payload,
    )
    retried = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json=payload,
    )

    assert created.status_code == 201
    assert created.json()["created"] is True
    assert retried.json()["created"] is False
    assert retried.json()["id"] == created.json()["id"]
    assert retried.json()["secret"] == created.json()["secret"]
    assert retried.json()["status"] == "pending"


@pytest.mark.parametrize("force_integrity_race", [False, True])
def test_internal_create_will_not_redisclose_a_published_unlock_secret(
    monkeypatch: pytest.MonkeyPatch,
    force_integrity_race: bool,
) -> None:
    """Re-POSTing a published source_reference must 409, not return the live passphrase.

    Both create branches reach `disclose_unlock_secret`: the direct lookup and the
    IntegrityError race. The race branch is exercised by forcing the pre-check to miss.
    """
    app = internal_app()
    client = TestClient(app)
    headers = carlos_headers("portal.secret.manage")
    payload = {"source_reference": "published-doc-1", "secret_type": "email"}
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=payload,
    )
    assert created.status_code == 201
    published = client.post(
        f"/internal/carlos/unlock-secrets/{created.json()['id']}/publish",
        headers=headers,
    )
    assert published.status_code == 200

    if force_integrity_race:
        monkeypatch.setattr(
            internal_routes,
            "get_unlock_secret_by_source_reference",
            lambda *args, **kwargs: None,
        )

    replayed = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=headers,
        json=payload,
    )

    assert replayed.status_code == 409
    assert replayed.json()["detail"] == "source reference was already published"
    assert "secret" not in replayed.json()
    assert created.json()["secret"] not in replayed.text


def test_foreign_clinic_invite_cannot_be_activated_through_this_runtime() -> None:
    """A Clinic B invite must not be redeemable under Clinic A branding/origin."""
    app = internal_app()
    client = TestClient(app)
    # The internal API is already clinic-locked, so a foreign invite can only reach this runtime
    # through a database shared with another clinic's portal instance.
    with app.state.session_factory() as session:
        _, foreign_token = create_invite(
            session,
            1234,
            "Clinic B Staff",
            clinic_id="clinic-b",
            identity_proof=IdentityProof(
                email="example.patient@example.com",
                date_of_birth=date(1980, 5, 20),
                health_card_number="ABCD 1234-5678",
            ),
            proof_secret=IDENTITY_PROOF_SECRET,
        )
        session.commit()

    activation = client.post(
        "/auth/activate",
        json={
            "invite_code": foreign_token,
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )

    assert activation.status_code == 400
    with app.state.session_factory() as session:
        assert session.scalars(select(PatientPortalAccount)).all() == []


def test_password_reset_does_not_cross_clinic_boundaries() -> None:
    """Clinic A must neither issue nor redeem a reset for a Clinic B account."""
    app = internal_app()
    client = TestClient(app)
    with app.state.session_factory() as session:
        session.add(
            PatientPortalAccount(
                clinic_id="clinic-b",
                demographic_no=4321,
                username="foreign.patient",
                email="foreign.patient@example.com",
                password_hash=hash_password(PASSWORD),
                status="active",
            )
        )
        session.commit()

    reset_request = client.post(
        "/auth/password-reset/request",
        json={"username": "foreign.patient", "email": "foreign.patient@example.com"},
    )

    # The external response stays generic; only the absence of a token proves the scope check.
    assert reset_request.status_code == 202
    assert reset_request.json() == {"status": "reset_requested"}
    assert app.state.test_email_sender.messages == []
    with app.state.session_factory() as session:
        assert session.scalars(select(PatientPortalPasswordResetToken)).all() == []


def test_internal_staff_unlock_forces_fresh_password_reset() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    activation = client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    assert activation.status_code == 201
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        assert account is not None
        account.locked_at = utc_now()
        account.locked_by = "security-policy"
        account.locked_by_id = "security-policy"
        session.commit()

    response = client.post(
        "/internal/carlos/patients/1234/unlock",
        headers=carlos_headers("portal.account.unlock"),
    )

    assert response.status_code == 200
    assert response.json()["force_password_reset"] is True
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        audit = session.scalar(
            select(PatientPortalAuditEvent).where(
                PatientPortalAuditEvent.event_type == AUDIT_EVENT_ACCOUNT_UNLOCK
            )
        )
        assert account is not None
        assert account.locked_at is None
        assert account.locked_by_id is None
        assert audit is not None
        assert audit.actor_id == "provider-42"


def test_internal_staff_can_disable_and_reenable_portal_access() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    headers = carlos_headers("portal.account.manage")

    initial = client.get(
        "/internal/carlos/patients/1234/portal-account",
        headers=headers,
    )
    disabled = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=headers,
        json={"enabled": False, "reason": "patient_requested"},
    )
    disabled_login = client.post(
        "/auth/login",
        json={"username": "patient.user", "password": PASSWORD},
    )
    cross_clinic = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=carlos_headers("portal.account.manage", clinic_id="clinic-b"),
        json={"enabled": True, "reason": "staff_reviewed"},
    )
    enabled = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=headers,
        json={"enabled": True, "reason": "staff_reviewed"},
    )

    assert initial.json()["status"] == "active"
    assert disabled.json()["status"] == "disabled"
    assert disabled_login.status_code == 401
    assert cross_clinic.status_code == 404
    assert enabled.json() == {
        "id": initial.json()["id"],
        "status": "active",
        "force_password_reset": True,
    }
    with app.state.session_factory() as session:
        status_read = session.scalar(
            select(PatientPortalAuditEvent).where(
                PatientPortalAuditEvent.event_type == AUDIT_EVENT_STAFF_ACTION,
                PatientPortalAuditEvent.reason == "status_viewed",
            )
        )
        assert status_read is not None
        assert status_read.actor_id == "provider-42"
        assert status_read.demographic_no == 1234
        assert status_read.account_id == initial.json()["id"]


def test_internal_contact_review_is_clinic_scoped_and_applies_staff_decision() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    activation = client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    assert activation.status_code == 201
    with app.state.session_factory() as session:
        with session.begin():
            account = session.scalar(select(PatientPortalAccount))
            assert account is not None
            review = apply_contact_change(
                session,
                account,
                email="updated.patient@example.com",
                phone_number="+16135550199",
            )
            review_id = review.id
            review_revision = review.revision

    cross_clinic = client.get(
        "/internal/carlos/contact-reviews",
        headers=carlos_headers("portal.contact.review", clinic_id="clinic-b"),
    )
    pending = client.get(
        "/internal/carlos/contact-reviews",
        headers=carlos_headers("portal.contact.review"),
    )
    approved = client.post(
        f"/internal/carlos/contact-reviews/{review_id}/decision",
        headers=carlos_headers("portal.contact.review"),
        json={"approve": True, "revision": review_revision},
    )
    replay = client.post(
        f"/internal/carlos/contact-reviews/{review_id}/decision",
        headers=carlos_headers("portal.contact.review"),
        json={"approve": True, "revision": review_revision},
    )

    assert cross_clinic.status_code == 404
    assert pending.status_code == 200
    assert [item["id"] for item in pending.json()["items"]] == [review_id]
    assert approved.status_code == 200
    assert approved.json()["decision"] == "approved"
    assert replay.status_code == 200
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        list_audit = session.scalar(
            select(PatientPortalAuditEvent).where(
                PatientPortalAuditEvent.event_type == AUDIT_EVENT_STAFF_ACTION,
                PatientPortalAuditEvent.reason == "pending_list_viewed",
            )
        )
        assert account is not None
        assert account.email == "updated.patient@example.com"
        assert account.phone_number == "+16135550199"
        assert list_audit is not None
        assert list_audit.actor_id == "provider-42"
        assert list_audit.resource_id == "offset:0:limit:50"


def test_internal_contact_review_rejection_retains_current_contact() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    with app.state.session_factory() as session:
        with session.begin():
            account = session.scalar(select(PatientPortalAccount))
            assert account is not None
            review = apply_contact_change(
                session,
                account,
                email="rejected.patient@example.com",
            )
            review_id = review.id
            review_revision = review.revision

    rejected = client.post(
        f"/internal/carlos/contact-reviews/{review_id}/decision",
        headers=carlos_headers("portal.contact.review"),
        json={"approve": False, "revision": review_revision},
    )

    assert rejected.status_code == 200
    assert rejected.json()["decision"] == "rejected"
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        assert account is not None
        assert account.email == "rejected.patient@example.com"


def test_internal_contact_review_rejects_superseded_revision() -> None:
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    with app.state.session_factory() as session:
        with session.begin():
            account = session.scalar(select(PatientPortalAccount))
            assert account is not None
            first = apply_contact_change(
                session,
                account,
                email="first.patient@example.com",
            )
            apply_contact_change(
                session,
                account,
                email="second.patient@example.com",
            )
            first_id = first.id
            first_revision = first.revision

    stale = client.post(
        f"/internal/carlos/contact-reviews/{first_id}/decision",
        headers=carlos_headers("portal.contact.review"),
        json={"approve": True, "revision": first_revision},
    )

    assert stale.status_code == 409
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        assert account is not None
        assert account.email == "second.patient@example.com"


def test_internal_contact_review_feed_pages_beyond_one_hundred_requests() -> None:
    app = internal_app()
    client = TestClient(app)
    now = utc_now()
    password_hash = hash_password(PASSWORD)
    with app.state.session_factory() as session:
        with session.begin():
            accounts = [
                PatientPortalAccount(
                    clinic_id="clinic-a",
                    demographic_no=10_000 + index,
                    username=f"review.patient.{index}",
                    email=f"review.patient.{index}@example.com",
                    preferred_mfa_method="email",
                    password_hash=password_hash,
                    status="active",
                    created_at=now,
                    updated_at=now,
                    password_updated_at=now,
                )
                for index in range(101)
            ]
            session.add_all(accounts)
            session.flush()
            session.add_all(
                [
                    PatientPortalContactReviewRequest(
                        account_id=account.id,
                        clinic_id=account.clinic_id,
                        demographic_no=account.demographic_no,
                        status="pending",
                        revision=f"review-revision-{index}",
                        email_before=account.email,
                        email_after=f"updated.{account.email}",
                        requested_at=now,
                    )
                    for index, account in enumerate(accounts)
                ]
            )

    first_page = client.get(
        "/internal/carlos/contact-reviews",
        headers=carlos_headers("portal.contact.review"),
        params={"limit": 100, "offset": 0},
    )
    second_page = client.get(
        "/internal/carlos/contact-reviews",
        headers=carlos_headers("portal.contact.review"),
        params={"limit": 100, "offset": 100},
    )

    assert first_page.status_code == 200
    assert len(first_page.json()["items"]) == 100
    assert first_page.json()["total"] == 101
    assert first_page.json()["next_offset"] == 100
    assert second_page.status_code == 200
    assert len(second_page.json()["items"]) == 1
    assert second_page.json()["total"] == 101
    assert second_page.json()["next_offset"] is None


# (method, path, caller, required permission). Kept in lockstep with the registered internal routes
# by the two manifest tests below, so a new CARLOS endpoint fails the build until its callers and
# authorization expectation are declared here. `caller` is "staff" (the default: CARLOS providers
# only) or "job:<name>" (that one registered CARLOS job, and nobody else). No request bodies are
# needed: authorization runs in the dependency phase, so a caller lacking the permission is
# rejected before the request model is ever validated. That ordering is itself asserted below.
STAFF = "staff"
BOOKING_SYNC_JOB = "job:booking-sync"
SIGNUP_POLL_JOB = "job:signup-poll"
INTERNAL_ROUTE_PERMISSIONS = (
    ("GET", "/internal/carlos/email-footer-attempts", STAFF, "portal.email.audit.read"),
    ("POST", "/internal/carlos/patients/1234/invites", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/patients/1234/invites/prepare", STAFF, "portal.invite.manage"),
    ("GET", "/internal/carlos/patients/1234/invites", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/invites/1/resend", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/invites/1/resend/prepare", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/invites/1/commit-delivery", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/invites/1/revoke", STAFF, "portal.invite.manage"),
    ("POST", "/internal/carlos/patients/1234/unlock", STAFF, "portal.account.unlock"),
    ("GET", "/internal/carlos/patients/1234/portal-account", STAFF, "portal.account.manage"),
    (
        "POST",
        "/internal/carlos/patients/1234/portal-account/access",
        STAFF,
        "portal.account.manage",
    ),
    ("POST", "/internal/carlos/patients/1234/unlock-secrets", STAFF, "portal.secret.manage"),
    ("POST", "/internal/carlos/unlock-secrets/1/publish", STAFF, "portal.secret.manage"),
    ("POST", "/internal/carlos/unlock-secrets/1/revoke", STAFF, "portal.secret.manage"),
    ("GET", "/internal/carlos/contact-reviews", STAFF, "portal.contact.review"),
    ("POST", "/internal/carlos/contact-reviews/1/decision", STAFF, "portal.contact.review"),
    (
        "GET",
        "/internal/carlos/patients/1234/booking-eligibility",
        STAFF,
        "portal.booking_prompt.manage",
    ),
    (
        "POST",
        "/internal/carlos/patients/1234/booking-prompts",
        STAFF,
        "portal.booking_prompt.manage",
    ),
    (
        "GET",
        "/internal/carlos/patients/1234/booking-prompts",
        STAFF,
        "portal.booking_prompt.manage",
    ),
    ("POST", "/internal/carlos/booking-prompts/1/withdraw", STAFF, "portal.booking_prompt.manage"),
    ("POST", "/internal/carlos/patients/1234/payment-requests", STAFF, "portal.payment.manage"),
    ("GET", "/internal/carlos/patients/1234/payment-requests", STAFF, "portal.payment.manage"),
    ("POST", "/internal/carlos/payment-requests/1/withdraw", STAFF, "portal.payment.manage"),
    ("POST", "/internal/carlos/payment-requests/1/paid", STAFF, "portal.payment.manage"),
    ("POST", "/internal/carlos/payment-requests/1/confirm", STAFF, "portal.payment.manage"),
    (
        "POST",
        "/internal/carlos/patients/1234/payment-settlements",
        "job:payment-settlement",
        "portal.payment.report_paid",
    ),
    (
        "POST",
        "/internal/carlos/patients/1234/payment-confirmations",
        "job:payment-settlement",
        "portal.payment.confirm",
    ),
    (
        "POST",
        "/internal/carlos/patients/1234/payment-withdrawals",
        "job:payment-settlement",
        "portal.payment.withdraw",
    ),
    (
        "POST",
        "/internal/carlos/patients/1234/system-payment-requests",
        "job:payment-settlement",
        "portal.payment.request",
    ),
    (
        "GET",
        "/internal/carlos/booking-prompts/choices",
        BOOKING_SYNC_JOB,
        "portal.booking_prompt.sync",
    ),
    (
        "POST",
        "/internal/carlos/booking-prompts/1/choice-result",
        BOOKING_SYNC_JOB,
        "portal.booking_prompt.sync",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/claim",
        SIGNUP_POLL_JOB,
        "portal.signup.manage",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/1/result",
        SIGNUP_POLL_JOB,
        "portal.signup.manage",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/1/invite/prepare",
        SIGNUP_POLL_JOB,
        "portal.invite.manage",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/1/invite/commit-delivery",
        SIGNUP_POLL_JOB,
        "portal.invite.manage",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/1/invite/resend",
        SIGNUP_POLL_JOB,
        "portal.invite.manage",
    ),
    (
        "POST",
        "/internal/carlos/signup-requests/1/invite/resend/commit-delivery",
        SIGNUP_POLL_JOB,
        "portal.invite.manage",
    ),
)
STAFF_ROUTES = tuple(route for route in INTERNAL_ROUTE_PERMISSIONS if route[2] == STAFF)
JOB_ROUTES = tuple(route for route in INTERNAL_ROUTE_PERMISSIONS if route[2] != STAFF)
STAFF_PERMISSIONS = tuple(sorted({route[3] for route in STAFF_ROUTES}))
UNRELATED_PERMISSION = "portal.something.else"


def test_internal_openapi_contract_is_stable() -> None:
    """Pin the CARLOS-facing contract so a registrar refactor cannot move it silently.

    The routes are registered by four per-domain registrars now. That split was intended to be
    behaviour-free, and this is what makes "behaviour-free" checkable: paths, methods, status
    codes, and response model names are the contract CARLOS integrates against.
    """
    app = internal_app()
    paths = {
        path: sorted(operations)
        for path, operations in app.openapi()["paths"].items()
        if path.startswith("/internal/carlos/")
    }

    assert paths == {
        "/internal/carlos/booking-prompts/choices": ["get"],
        "/internal/carlos/booking-prompts/{prompt_id}/choice-result": ["post"],
        "/internal/carlos/booking-prompts/{prompt_id}/withdraw": ["post"],
        "/internal/carlos/contact-reviews": ["get"],
        "/internal/carlos/contact-reviews/{review_request_id}/decision": ["post"],
        "/internal/carlos/email-footer-attempts": ["get"],
        "/internal/carlos/payment-requests/{request_id}/confirm": ["post"],
        "/internal/carlos/payment-requests/{request_id}/paid": ["post"],
        "/internal/carlos/payment-requests/{request_id}/withdraw": ["post"],
        "/internal/carlos/invites/{invite_id}/commit-delivery": ["post"],
        "/internal/carlos/invites/{invite_id}/resend": ["post"],
        "/internal/carlos/invites/{invite_id}/resend/prepare": ["post"],
        "/internal/carlos/invites/{invite_id}/revoke": ["post"],
        "/internal/carlos/patients/{demographic_no}/booking-eligibility": ["get"],
        "/internal/carlos/patients/{demographic_no}/booking-prompts": ["get", "post"],
        "/internal/carlos/patients/{demographic_no}/invites": ["get", "post"],
        "/internal/carlos/patients/{demographic_no}/invites/prepare": ["post"],
        "/internal/carlos/patients/{demographic_no}/portal-account": ["get"],
        "/internal/carlos/patients/{demographic_no}/payment-requests": ["get", "post"],
        "/internal/carlos/patients/{demographic_no}/payment-confirmations": ["post"],
        "/internal/carlos/patients/{demographic_no}/payment-settlements": ["post"],
        "/internal/carlos/patients/{demographic_no}/payment-withdrawals": ["post"],
        "/internal/carlos/patients/{demographic_no}/system-payment-requests": ["post"],
        "/internal/carlos/patients/{demographic_no}/portal-account/access": ["post"],
        "/internal/carlos/patients/{demographic_no}/unlock": ["post"],
        "/internal/carlos/patients/{demographic_no}/unlock-secrets": ["post"],
        "/internal/carlos/signup-requests/claim": ["post"],
        "/internal/carlos/signup-requests/{request_id}/invite/commit-delivery": ["post"],
        "/internal/carlos/signup-requests/{request_id}/invite/resend": ["post"],
        "/internal/carlos/signup-requests/{request_id}/invite/resend/commit-delivery": ["post"],
        "/internal/carlos/signup-requests/{request_id}/invite/prepare": ["post"],
        "/internal/carlos/signup-requests/{request_id}/result": ["post"],
        "/internal/carlos/unlock-secrets/{unlock_secret_id}/publish": ["post"],
        "/internal/carlos/unlock-secrets/{unlock_secret_id}/revoke": ["post"],
    }


def route_template(path: str) -> str:
    """The registered template of a manifest path, such as `/invites/{invite_id}/revoke`."""
    return (
        path.replace("1234", "{demographic_no}")
        .replace("/invites/1/", "/invites/{invite_id}/")
        .replace("/unlock-secrets/1/", "/unlock-secrets/{unlock_secret_id}/")
        .replace("/contact-reviews/1/", "/contact-reviews/{review_request_id}/")
        .replace("/booking-prompts/1/", "/booking-prompts/{prompt_id}/")
        .replace("/payment-requests/1/", "/payment-requests/{request_id}/")
        .replace("/signup-requests/1/", "/signup-requests/{request_id}/")
    )


def test_internal_route_permission_manifest_covers_every_route() -> None:
    """A newly added internal route must declare its authorization expectation."""
    app = internal_app()
    registered = {
        (method, route.path)
        for route in app.routes
        if getattr(route, "path", "").startswith("/internal/carlos")
        for method in sorted(getattr(route, "methods", set()) - {"HEAD", "OPTIONS"})
    }
    declared = {(method, route_template(path)) for method, path, _, _ in INTERNAL_ROUTE_PERMISSIONS}

    assert declared == registered


def caller_policies(dependant) -> list[internal_routes.InternalCallerPolicy]:
    """Every tagged authorization dependency in a route's dependency tree."""
    policies = []
    for dependency in dependant.dependencies:
        policy = getattr(dependency.call, internal_routes.CALLER_POLICY_ATTRIBUTE, None)
        if policy is not None:
            policies.append(policy)
        policies.extend(caller_policies(dependency))
    return policies


def test_every_internal_route_declares_its_callers_in_code_and_in_the_manifest() -> None:
    """Each route names exactly one caller policy, and it is the one declared above.

    Read from the dependency each route actually uses, so a route that forgot its policy, or
    opened itself to a job without a decision here, fails like the mutator-GET scan in CARLOS.
    """
    app = internal_app()
    registered = {}
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/internal/carlos"):
            continue
        policies = caller_policies(route.dependant)
        assert len(policies) == 1, f"{route.path} has {len(policies)} caller policies"
        (policy,) = policies
        caller = STAFF if policy.caller == "staff" else f"job:{policy.job}"
        for method in route.methods - {"HEAD", "OPTIONS"}:
            registered[(method, route.path)] = (caller, policy.permission)
    declared = {
        (method, route_template(path)): (caller, permission)
        for method, path, caller, permission in INTERNAL_ROUTE_PERMISSIONS
    }

    assert registered == declared


def test_a_route_cannot_be_opened_to_an_unknown_job_or_a_right_it_does_not_hold() -> None:
    deps = internal_routes.build_internal_dependencies(internal_app().state)

    with pytest.raises(ValueError, match="not a registered CARLOS job"):
        deps.job_principal_requiring("nightly-export", "portal.booking_prompt.sync")
    with pytest.raises(ValueError, match="does not hold portal.invite.manage"):
        deps.job_principal_requiring("booking-sync", "portal.invite.manage")


def job_route_audit_rows(app) -> list[PatientPortalAuditEvent]:
    with app.state.session_factory() as session:
        return list(
            session.scalars(select(PatientPortalAuditEvent).order_by(PatientPortalAuditEvent.id))
        )


@pytest.mark.parametrize(("method", "path", "caller", "permission"), STAFF_ROUTES)
def test_a_job_on_a_staff_route_is_not_found_and_recorded_with_the_route_template(
    method: str, path: str, caller: str, permission: str
) -> None:
    """A verified job is refused by every staff route with the same 404 as an unknown route.

    Whatever it claims: here the booking-sync job's own permission, which no staff route takes.
    The one audit row replaces the generic one and names the template, never the raw path.
    """
    app = internal_app()

    response = TestClient(app).request(
        method,
        path,
        headers=carlos_job_headers(
            "booking-sync",
            "portal.booking_prompt.sync",
            method=method,
            path=path,
            clinic_id="clinic-a",
        ),
    )

    assert response.status_code == 404, f"{method} {path} accepted the booking-sync job"
    assert response.json() == {"detail": "not found"}
    rows = job_route_audit_rows(app)
    assert [
        (
            row.event_type,
            row.outcome,
            row.actor_type,
            row.actor,
            row.actor_id,
            row.clinic_id,
            row.resource_type,
            row.resource_id,
            row.reason,
            row.assertion_key_id,
        )
        for row in rows
    ] == [
        (
            AUDIT_EVENT_JOB_AUTH_REFUSED,
            "failure",
            "system",
            "Clinic booking",
            "job:booking-sync",
            "clinic-a",
            "internal_api",
            route_template(path),
            "route_not_open",
            TEST_JOB_ASSERTION_KEY_IDS["booking-sync"],
        )
    ]
    assert rows[0].assertion_id is not None and len(rows[0].assertion_id) == 36
    assert rows[0].demographic_no is None and rows[0].account_id is None


@pytest.mark.parametrize(("method", "path", "caller", "permission"), INTERNAL_ROUTE_PERMISSIONS)
def test_a_staff_assertion_carrying_the_sync_permission_is_refused_on_every_route(
    method: str, path: str, caller: str, permission: str
) -> None:
    """The job's permission never rides on a login, even beside the route's own permission."""
    app = internal_app()

    response = TestClient(app).request(
        method,
        path,
        headers=carlos_headers(*sorted({"portal.booking_prompt.sync", permission})),
    )

    assert response.status_code == 403, f"{method} {path} accepted the sync permission on staff"
    assert response.json() == {"detail": "permission denied"}
    assert [(row.event_type, row.reason) for row in job_route_audit_rows(app)] == [
        (AUDIT_EVENT_STAFF_ACTION, "authorization_failed")
    ]


@pytest.mark.parametrize(("method", "path", "caller", "permission"), JOB_ROUTES)
def test_staff_cannot_call_a_job_route_whatever_else_it_holds(
    method: str, path: str, caller: str, permission: str
) -> None:
    app = internal_app()

    response = TestClient(app).request(
        method,
        path,
        headers=carlos_headers(*STAFF_PERMISSIONS),
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "permission denied"}
    assert [(row.event_type, row.actor_type, row.reason) for row in job_route_audit_rows(app)] == [
        (AUDIT_EVENT_STAFF_ACTION, "staff", "authorization_failed")
    ]


@pytest.mark.parametrize(("method", "path", "caller", "permission"), INTERNAL_ROUTE_PERMISSIONS)
def test_internal_route_rejects_a_caller_without_its_permission(
    method: str, path: str, caller: str, permission: str
) -> None:
    """Holding some other permission must never satisfy a route's own requirement.

    No body is sent deliberately: authorization must reject the caller before request-model
    validation could turn this into a 422.
    """
    app = internal_app()
    client = TestClient(app)

    response = client.request(
        method,
        path,
        headers=carlos_headers(UNRELATED_PERMISSION),
    )

    assert response.status_code == 403, f"{method} {path} accepted an unrelated permission"
    assert response.json() == {"detail": "permission denied"}
    with app.state.session_factory() as session:
        failures = [
            event.reason
            for event in session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.event_type == AUDIT_EVENT_STAFF_ACTION
                )
            )
        ]
        assert failures == ["authorization_failed"]


PATIENT_ROUTE_PERMISSIONS = tuple(
    (method, path, permission)
    for method, path, caller, permission in INTERNAL_ROUTE_PERMISSIONS
    if "/patients/1234/" in path and caller == STAFF
)


def path_errors(response) -> list[list[str]]:
    return [error["loc"] for error in response.json()["detail"]]


@pytest.mark.parametrize(("method", "path", "permission"), PATIENT_ROUTE_PERMISSIONS)
def test_internal_patient_route_refuses_a_patient_number_beyond_32_bits(
    method: str, path: str, permission: str
) -> None:
    """Every demographic_no column is a 32-bit Integer: a larger number is a 422, not a 500."""
    response = TestClient(internal_app()).request(
        method,
        path.replace("/1234/", f"/{MAX_DEMOGRAPHIC_NO + 1}/"),
        headers=carlos_headers(permission),
    )

    assert response.status_code == 422
    assert ["path", "demographic_no"] in path_errors(response)


@pytest.mark.parametrize(("method", "path", "permission"), PATIENT_ROUTE_PERMISSIONS)
def test_internal_patient_route_accepts_the_largest_32_bit_patient_number(
    method: str, path: str, permission: str
) -> None:
    response = TestClient(internal_app()).request(
        method,
        path.replace("/1234/", f"/{MAX_DEMOGRAPHIC_NO}/"),
        headers=carlos_headers(permission),
    )

    # A POST sent without its body may still be a 422, but never for the patient number.
    assert response.status_code != 500
    if response.status_code == 422:
        assert ["path", "demographic_no"] not in path_errors(response)


def test_patient_number_bound_covers_every_patient_route() -> None:
    assert PATIENT_ROUTE_PERMISSIONS, "no /patients/{demographic_no}/ route found"


def test_internal_id_beyond_32_bits_is_a_422() -> None:
    """Ids are 32-bit too: one past the largest is refused before PostgreSQL could fail on it."""
    response = TestClient(internal_app()).post(
        f"/internal/carlos/invites/{2**31}/revoke",
        headers=carlos_headers("portal.invite.manage"),
    )

    assert response.status_code == 422
    assert ["path", "invite_id"] in path_errors(response)


def test_invite_body_and_domain_check_use_the_same_patient_number_bound() -> None:
    fields = {
        "email": "patient@example.com",
        "date_of_birth": "1980-01-01",
        "health_card_number": "9876543217",
    }
    assert InviteCreateRequest(demographic_no=MAX_DEMOGRAPHIC_NO, **fields).demographic_no == (
        MAX_DEMOGRAPHIC_NO
    )
    with pytest.raises(ValidationError):
        InviteCreateRequest(demographic_no=MAX_DEMOGRAPHIC_NO + 1, **fields)
    validate_demographic_no(MAX_DEMOGRAPHIC_NO)
    for value in (0, MAX_DEMOGRAPHIC_NO + 1):
        with pytest.raises(ValueError, match="demographic_no must be between 1 and 2147483647"):
            validate_demographic_no(value)


def test_staff_disable_immediately_revokes_an_already_authenticated_session() -> None:
    """Disabling access is the emergency cut-off; an issued session must die with it."""
    app = internal_app()
    client = TestClient(app)
    invite = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    client.post(
        "/auth/activate",
        json={
            "invite_code": invite.json()["invite_token"],
            "email": "example.patient@example.com",
            "date_of_birth": "1980-05-20",
            "health_card_number": "ABCD 1234-5678",
            "username": "patient.user",
            "password": PASSWORD,
        },
    )
    login = client.post("/auth/login", json={"username": "patient.user", "password": PASSWORD})
    verified = client.post(
        "/auth/mfa/verify",
        json={
            "mfa_challenge_token": login.json()["mfa_challenge_token"],
            "code": sent_mfa_code(app),
        },
    )
    token = verified.json()["session_token"]
    assert client.get("/auth/session", headers={"Authorization": f"Bearer {token}"}).status_code

    disabled = client.post(
        "/internal/carlos/patients/1234/portal-account/access",
        headers=carlos_headers("portal.account.manage"),
        json={"enabled": False, "reason": "patient_requested"},
    )
    after = client.get("/auth/session", headers={"Authorization": f"Bearer {token}"})

    assert disabled.status_code == 200
    assert after.status_code == 401
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        assert account is not None
        assert account.status == "disabled"
        assert account.disabled_at is not None
        assert account.disabled_reason == "patient_requested"
        sessions = list(session.scalars(select(PatientPortalSession)))
        assert sessions
        # The reason distinguishes eager revocation from the lazy kill that would otherwise
        # satisfy this test even with disable-time revocation deleted.
        assert all(row.revoked_at is not None for row in sessions)
        assert all(row.revoked_reason == "account_disabled" for row in sessions)


def test_revoked_unlock_secret_cannot_be_republished() -> None:
    """Revocation must be terminal, including against an idempotent CARLOS retry."""
    app = internal_app()
    client = TestClient(app)
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json={"source_reference": "revoked-message", "secret_type": "email"},
    )
    secret_id = created.json()["id"]
    client.post(
        f"/internal/carlos/unlock-secrets/{secret_id}/publish",
        headers=carlos_headers("portal.secret.manage"),
    )
    revoked = client.post(
        f"/internal/carlos/unlock-secrets/{secret_id}/revoke",
        headers=carlos_headers("portal.secret.manage"),
        json={"reason": "leaked"},
    )
    republish = client.post(
        f"/internal/carlos/unlock-secrets/{secret_id}/publish",
        headers=carlos_headers("portal.secret.manage"),
    )

    assert revoked.status_code == 200
    assert republish.status_code == 409
    with app.state.session_factory() as session:
        secret = session.get(PatientPortalUnlockSecret, secret_id)
        assert secret is not None
        assert secret.status == "revoked"
        assert secret.revoked_at is not None


def test_repeated_publish_is_distinguishable_from_the_first_publication() -> None:
    """An idempotent CARLOS retry must not look like a second real publication."""
    app = internal_app()
    client = TestClient(app)
    created = client.post(
        "/internal/carlos/patients/1234/unlock-secrets",
        headers=carlos_headers("portal.secret.manage"),
        json={"source_reference": "retry-message", "secret_type": "email"},
    )
    secret_id = created.json()["id"]
    for _ in range(3):
        client.post(
            f"/internal/carlos/unlock-secrets/{secret_id}/publish",
            headers=carlos_headers("portal.secret.manage"),
        )

    with app.state.session_factory() as session:
        reasons = [
            event.reason
            for event in session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == AUDIT_EVENT_UNLOCK_SECRET_PUBLISH)
                .order_by(PatientPortalAuditEvent.id)
            )
        ]
        assert reasons == ["published", "already_published", "already_published"]


def test_internal_api_rejects_in_order_authentication_then_authorization_then_validation() -> None:
    """CARLOS checks privileges before touching request data; the portal boundary must match.

    Authorization running after body validation would leak the endpoint's schema to a caller who
    is not allowed to use it, via 422 field errors.
    """
    client = TestClient(internal_app())
    path = "/internal/carlos/patients/1234/portal-account/access"
    invalid_body = {"enabled": False, "unexpected_field": 1}
    valid_body = {"enabled": False, "reason": "staff_action"}

    bad_token = client.post(
        path,
        headers=carlos_headers("portal.account.manage", token="x" * 32),
        json=invalid_body,
    )
    wrong_permission = client.post(
        path, headers=carlos_headers(UNRELATED_PERMISSION), json=invalid_body
    )
    authorized_invalid_body = client.post(
        path, headers=carlos_headers("portal.account.manage"), json=invalid_body
    )
    authorized_valid_body = client.post(
        path, headers=carlos_headers("portal.account.manage"), json=valid_body
    )

    # Authentication wins over everything, then authorization, and only then the request model.
    assert bad_token.status_code == 404
    assert wrong_permission.status_code == 403
    assert authorized_invalid_body.status_code == 422
    # A permitted caller with a valid body reaches the service, which reports no such account.
    assert authorized_valid_body.status_code == 404


PREVIOUS_INTERNAL_API_TOKEN = "r" * MIN_PRODUCTION_SECRET_LENGTH


def test_previous_internal_api_token_is_accepted_during_rotation() -> None:
    """Both tokens work while _PREVIOUS is set, so CARLOS can be cut over independently."""
    client = TestClient(internal_app(internal_api_token_previous=PREVIOUS_INTERNAL_API_TOKEN))

    with_active = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers("portal.invite.manage"),
        json=invite_request(),
    )
    with_previous = client.post(
        "/internal/carlos/patients/1235/invites",
        headers=carlos_headers(
            "portal.invite.manage",
            token=PREVIOUS_INTERNAL_API_TOKEN,
        ),
        json=invite_request(1235),
    )

    assert with_active.status_code == 201
    assert with_previous.status_code == 201


def test_retired_internal_api_token_stops_working_once_previous_is_cleared() -> None:
    client = TestClient(internal_app())

    retired = client.post(
        "/internal/carlos/patients/1234/invites",
        headers=carlos_headers(
            "portal.invite.manage",
            token=PREVIOUS_INTERNAL_API_TOKEN,
        ),
        json=invite_request(),
    )

    # Same generic 404 as any other unauthenticated internal request: the route family must not
    # confirm its own existence to a caller without a currently valid service token.
    assert retired.status_code == 404


def test_previous_internal_api_token_must_be_configured_alongside_an_active_token() -> None:
    with pytest.raises(ValueError, match="INTERNAL_API_TOKEN must be set"):
        Settings(
            environment="development",
            database_url="sqlite+pysqlite:///:memory:",
            internal_api_token_previous=PREVIOUS_INTERNAL_API_TOKEN,
        )


def test_previous_internal_api_token_must_differ_from_the_active_token() -> None:
    with pytest.raises(ValueError, match="must differ from"):
        Settings(
            environment="development",
            database_url="sqlite+pysqlite:///:memory:",
            internal_api_token=INTERNAL_API_TOKEN,
            internal_api_token_previous=INTERNAL_API_TOKEN,
            internal_staff_assertion_public_key=TEST_STAFF_ASSERTION_PUBLIC_KEY,
        )


def internal_failure_rows(app) -> int:
    with app.state.session_factory() as session:
        return len(
            session.scalars(
                select(PatientPortalAuditEvent).where(
                    PatientPortalAuditEvent.resource_type == "internal_api"
                )
            ).all()
        )


def test_an_internal_request_answered_by_the_rate_limiter_is_not_audited() -> None:
    """A 429 never reaches the route, so it must not write a permanent audit row (#192)."""
    app = internal_app(global_rate_limit_max_requests=1)
    client = TestClient(app, raise_server_exceptions=False)

    reached_the_route = client.get("/internal/carlos/contact-reviews")
    # Control: a request that does reach the route and fails is audited.
    assert reached_the_route.status_code == 404
    assert internal_failure_rows(app) == 1

    throttled = [client.get("/internal/carlos/contact-reviews") for _ in range(3)]

    assert [response.status_code for response in throttled] == [429, 429, 429]
    assert internal_failure_rows(app) == 1


def test_an_internal_request_answered_by_maintenance_mode_is_not_audited() -> None:
    request = {"url": "/internal/carlos/contact-reviews"}
    # Control: with maintenance mode off, the same unauthenticated request reaches the route,
    # fails there and is audited.
    serving = internal_app()
    assert TestClient(serving, raise_server_exceptions=False).get(**request).status_code == 404
    assert internal_failure_rows(serving) == 1

    app = internal_app(maintenance_mode=True)
    answered = TestClient(app, raise_server_exceptions=False).get(**request)

    assert answered.status_code == 503
    assert internal_failure_rows(app) == 0


def test_an_oversized_internal_request_is_refused_without_an_audit_row() -> None:
    app = internal_app()
    client = TestClient(app, raise_server_exceptions=False)

    # Control: a small, unauthenticated request reaches the route and is audited.
    assert client.post("/internal/carlos/patients/1234/invites", content=b"{}").status_code == 404
    assert internal_failure_rows(app) == 1

    oversized = client.post(
        "/internal/carlos/patients/1234/invites",
        content=b"x" * (INTERNAL_BODY_LIMIT + 1),
    )

    assert oversized.status_code == 413
    assert internal_failure_rows(app) == 1
