"""Settings validation: which configurations the portal refuses to start with.

Most of these assert a *refusal*. The portal defaults to production and fails closed, so each
missing or weak secret has to be pinned individually or a regression silently ships a deployment
that starts without it.
"""

import json
import os
import re

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.engine import make_url

from carlos_patient_portal import credentials, main, web_support
from carlos_patient_portal.config import (
    DEFAULT_AUDIT_RETENTION_DAYS,
    DEFAULT_DATABASE_URL,
    DEFAULT_SOURCE_CODE_URL,
    MigrationDatabaseSettings,
    OutboxSettings,
    Settings,
    get_migration_database_url,
)
from carlos_patient_portal.database import (
    Base,
)
from carlos_patient_portal.identity import normalize_email, normalize_health_card_number
from carlos_patient_portal.models import (
    AUDIT_EVENT_ACCOUNT_MFA_UPDATE,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalSession,
)
from tests.support import (
    AUDIT_HASH_SECRET,
    CSRF_TOKEN_PATTERN,
    DEV_ADMIN_TOKEN,
    IDENTITY_PROOF_SECRET,
    INTERNAL_HEALTH_TOKEN,
    NON_DEVELOPMENT_SESSION_SECRET,
    SEEDED_INVITE_EMAIL,
    STRONG_PASSWORD,
    TEST_JOB_ASSERTION_KEY_IDS,
    TEST_JOB_ASSERTION_NEXT_PUBLIC_KEY,
    TEST_JOB_ASSERTION_PUBLIC_KEYRING,
    TEST_JOB_ASSERTION_PUBLIC_KEYS,
    TEST_STAFF_ASSERTION_KEY_ID,
    TEST_STAFF_ASSERTION_PUBLIC_KEY,
    TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    RecordingPortalSmsSender,
    browser_sign_in_seeded_patient,
    csrf_token_from_response,
    development_settings,
    migrated_development_app,
    production_settings,
    staging_settings,
)


def test_production_responses_include_hsts() -> None:
    app = main.create_app(production_settings())
    response = TestClient(app, base_url="https://portal.example.test").get("/")

    assert response.headers["strict-transport-security"] == ("max-age=31536000; includeSubDomains")


def test_internal_database_health_uses_app_database_settings() -> None:
    app = main.create_app(development_settings(database_url="sqlite+pysqlite:///:memory:"))
    response = TestClient(app).get("/internal/health/db")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_account_settings_step_up_failures_lock_and_revoke_session() -> None:
    app = migrated_development_app(auth_max_failed_password_attempts=2)
    client = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, client)
    account_response = client.get("/portal/account")

    first_failure = client.post(
        "/portal/account/contact",
        data={
            "csrf_token": csrf_token_from_response(account_response),
            "email": "attacker@example.test",
            "phone_number": "",
            "current_password": "Wrong1!password",
        },
    )
    second_failure = client.post(
        "/portal/account/contact",
        data={
            "csrf_token": csrf_token_from_response(first_failure),
            "email": "attacker@example.test",
            "phone_number": "",
            "current_password": "Wrong1!password",
        },
        follow_redirects=False,
    )
    portal_response = client.get("/portal", follow_redirects=False)

    assert first_failure.status_code == 403
    assert second_failure.status_code == 303
    assert portal_response.status_code == 303
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        portal_session = session.scalar(
            select(PatientPortalSession).where(PatientPortalSession.account_id == account_id)
        )
        assert account is not None
        assert account.locked_at is not None
        assert account.email == SEEDED_INVITE_EMAIL
        assert portal_session is not None
        assert portal_session.revoked_at is not None
        # Pin the reason, not just non-null: the lazy kill on next use also sets revoked_at, so
        # this assertion held even with lock-time revocation deleted.
        assert portal_session.revoked_reason == "password_failures"


def sms_method_radio(page: str) -> str:
    """The opening tag of the text message choice on the Account page; it must be there."""
    tags = re.findall(
        r'<input\s+type="radio"\s+name="preferred_mfa_method"\s+value="sms"[^>]*>', page
    )
    assert len(tags) == 1, tags
    return tags[0]


def test_account_mfa_settings_require_phone_then_allow_sms() -> None:
    sms_sender = RecordingPortalSmsSender()
    app = migrated_development_app(sms_sender=sms_sender)
    client = TestClient(app)
    account_id = browser_sign_in_seeded_patient(app, client)
    account_response = client.get("/portal/account")
    csrf_token_match = CSRF_TOKEN_PATTERN.search(account_response.text)
    assert csrf_token_match is not None
    # The method is a pair of radio cards (issue 252): without a phone, the text message one is
    # disabled and names its reason.
    no_phone_radio = sms_method_radio(account_response.text)
    assert re.search(r"\sdisabled[\s>]", no_phone_radio)
    assert 'aria-describedby="mfa-sms-unavailable"' in no_phone_radio

    unavailable_response = client.post(
        "/portal/account/mfa",
        data={
            "csrf_token": csrf_token_match.group(1),
            "preferred_mfa_method": "sms",
            "current_password": STRONG_PASSWORD,
        },
    )
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        assert account is not None
        account.phone_number = "+1 555 010 5555"
        session.commit()
    fresh_account_response = client.get("/portal/account")
    fresh_csrf_token_match = CSRF_TOKEN_PATTERN.search(fresh_account_response.text)
    assert fresh_csrf_token_match is not None
    with_phone_radio = sms_method_radio(fresh_account_response.text)
    assert not re.search(r"\sdisabled[\s>]", with_phone_radio)
    assert "aria-describedby" not in with_phone_radio
    assert "mfa-sms-unavailable" not in fresh_account_response.text
    updated_response = client.post(
        "/portal/account/mfa",
        data={
            "csrf_token": fresh_csrf_token_match.group(1),
            "preferred_mfa_method": "sms",
            "current_password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )
    login_response = client.post(
        "/auth/login",
        json={"username": "patient.user", "password": STRONG_PASSWORD},
    )

    assert unavailable_response.status_code == 400
    assert "Account change could not be completed." in unavailable_response.text
    assert updated_response.status_code == 303
    assert login_response.status_code == 200
    assert login_response.json()["mfa_delivery_method"] == "sms"
    assert sms_sender.messages[-1]["recipient"] == "+15550105555"
    with app.state.session_factory() as session:
        account = session.get(PatientPortalAccount, account_id)
        audit_events = list(
            session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == AUDIT_EVENT_ACCOUNT_MFA_UPDATE)
                .order_by(PatientPortalAuditEvent.id)
            )
        )

        assert account is not None
        assert account.preferred_mfa_method == "sms"
        assert [(event.outcome, event.reason) for event in audit_events] == [
            (AUDIT_OUTCOME_FAILURE, "delivery_unavailable"),
            (AUDIT_OUTCOME_SUCCESS, "sms"),
        ]


def test_login_route_rejects_missing_csrf_token() -> None:
    app = main.create_app(development_settings())
    response = TestClient(app).post(
        "/auth/login",
        data={"username": "patient.username", "password": "unused"},
    )

    # A browser form post is answered with the portal's page, not a raw JSON body.
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("text/html")
    assert "Request could not be completed" in response.text


def test_database_identifiers_fit_postgresql_limit() -> None:
    identifiers = []
    for table in Base.metadata.tables.values():
        identifiers.extend(
            constraint.name for constraint in table.constraints if constraint.name is not None
        )
        identifiers.extend(index.name for index in table.indexes if index.name is not None)

    assert sorted(name for name in identifiers if len(name) > 63) == []


def test_environment_aliases_are_normalized() -> None:
    settings = production_settings(
        environment=" prod ",
    )

    assert settings.environment == "production"
    assert settings.is_production


def test_default_database_url_does_not_embed_credentials() -> None:
    database_url = make_url(DEFAULT_DATABASE_URL)

    assert database_url.username is None
    assert database_url.password is None


def test_development_defaults_do_not_embed_session_secret() -> None:
    assert development_settings().session_secret is None


def test_development_dev_admin_is_disabled_by_default() -> None:
    assert not development_settings().is_dev_admin_enabled
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_DEV_ADMIN_TOKEN"):
        development_settings(enable_dev_admin=True)
    assert development_settings(
        enable_dev_admin=True,
        dev_admin_token=DEV_ADMIN_TOKEN,
    ).is_dev_admin_enabled


def test_clinic_id_is_normalized() -> None:
    settings = development_settings(clinic_id=" clinic-a ")

    assert settings.clinic_id == "clinic-a"


def test_clinic_id_must_not_be_blank() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_CLINIC_ID"):
        development_settings(clinic_id=" ")


@pytest.mark.parametrize("clinic_id", ["clinic id", "clinic/one", "a" * 21])
def test_clinic_id_must_fit_hl7_identifier_policy(clinic_id: str) -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_CLINIC_ID"):
        development_settings(clinic_id=clinic_id)


def test_trusted_client_ip_header_is_normalized() -> None:
    settings = development_settings(
        trusted_client_ip_header=" X-Forwarded-For ",
        trusted_proxy_cidrs="10.0.0.0/8",
    )

    assert settings.trusted_client_ip_header == "x-forwarded-for"


def test_trusted_proxy_chain_uses_rightmost_untrusted_client() -> None:
    client_address = web_support.parse_trusted_client_ip_header(
        "x-forwarded-for",
        "198.51.100.200, 203.0.113.7, 10.0.0.10",
        peer_address="10.0.0.20",
        trusted_proxy_cidrs="10.0.0.0/8",
    )
    spoofed_header = web_support.parse_trusted_client_ip_header(
        "x-forwarded-for",
        "203.0.113.99",
        peer_address="192.0.2.10",
        trusted_proxy_cidrs="10.0.0.0/8",
    )

    assert client_address == "203.0.113.7"
    assert spoofed_header is None


def test_trusted_proxy_header_and_cidrs_must_be_configured_together() -> None:
    with pytest.raises(ValidationError, match="TRUSTED_PROXY_CIDRS"):
        development_settings(trusted_client_ip_header="x-forwarded-for")
    with pytest.raises(ValidationError, match="TRUSTED_CLIENT_IP_HEADER"):
        development_settings(trusted_proxy_cidrs="10.0.0.0/8")


def test_mistyped_prefixed_environment_variables_abort_startup() -> None:
    """A PATIENT_PORTAL_* typo must fail loudly, not be silently ignored.

    Mistyping both proxy variables is the one combination that does not fail safe:
    validate_proxy_policy is satisfied by two Nones, so the portal starts with proxy-aware
    client identification silently off while the operator believes it is on.
    """
    with pytest.raises(ValidationError, match="trusted_client_ip_headr"):
        development_settings(trusted_client_ip_headr="x-forwarded-for")


def test_migrations_resolve_their_target_without_the_production_secret_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`alembic upgrade head` must need the database URL and nothing else.

    Reaching the URL through Settings ran reject_unsafe_runtime_policy, so a migration Job
    provisioned with only the URL crashed - and the workaround operators reach for is copying
    the whole secret bundle, including the unlock keyring, into the Job.
    """
    for name in list(os.environ):
        if name.startswith("PATIENT_PORTAL_"):
            monkeypatch.delenv(name, raising=False)
    # The default environment is production, which is where the policy suite bites.
    monkeypatch.setenv("PATIENT_PORTAL_DATABASE_URL", DEFAULT_DATABASE_URL)

    assert get_migration_database_url() == DEFAULT_DATABASE_URL

    # Settings, given the identical environment, still demands the whole secret set.
    with pytest.raises(ValidationError, match="SESSION_SECRET"):
        Settings()


def test_migration_settings_still_enforce_the_production_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dropping the policy suite must not drop the transport check on the URL itself."""
    for name in list(os.environ):
        if name.startswith("PATIENT_PORTAL_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PATIENT_PORTAL_ENVIRONMENT", "production")
    monkeypatch.setenv("PATIENT_PORTAL_DATABASE_URL", "sqlite:///./not-postgres.db")

    with pytest.raises(ValidationError, match="postgresql\\+psycopg"):
        get_migration_database_url()


def test_migration_settings_reject_malformed_url_without_echoing_credentials() -> None:
    sentinel_password = "SENTINEL-DATABASE-PASSWORD"

    with pytest.raises(ValidationError, match="valid SQLAlchemy database URL") as exc_info:
        MigrationDatabaseSettings(
            database_url=(
                f"postgresql+psycopg://portal:{sentinel_password}@localhost:not-a-port/portal"
            )
        )

    assert sentinel_password not in str(exc_info.value)


def test_malformed_production_database_url_is_a_validation_error() -> None:
    with pytest.raises(ValidationError, match="valid SQLAlchemy database URL"):
        production_settings(database_url="postgresql+psycopg:malformed")


def test_settings_validation_errors_hide_rejected_database_credentials() -> None:
    sentinel_password = "SENTINEL-DATABASE-PASSWORD"

    with pytest.raises(ValidationError) as exc_info:
        production_settings(database_url=f"invalid://portal:{sentinel_password}")

    assert sentinel_password not in str(exc_info.value)


@pytest.mark.parametrize("environment", ("production", "staging"))
@pytest.mark.parametrize(
    ("overrides", "named"),
    (
        ({"enable_dev_admin": True}, "PATIENT_PORTAL_ENABLE_DEV_ADMIN"),
        (
            {"enable_dev_admin": True, "dev_admin_token": DEV_ADMIN_TOKEN},
            "PATIENT_PORTAL_ENABLE_DEV_ADMIN, PATIENT_PORTAL_DEV_ADMIN_TOKEN",
        ),
        ({"dev_admin_token": DEV_ADMIN_TOKEN}, "PATIENT_PORTAL_DEV_ADMIN_TOKEN"),
    ),
)
def test_development_admin_settings_are_refused_outside_development(
    environment: str, overrides: dict[str, object], named: str
) -> None:
    """A development switch in a real environment used to be inert; it now stops the start."""
    factory = production_settings if environment == "production" else staging_settings

    with pytest.raises(
        ValidationError, match="development-only settings must not be set outside development"
    ) as refused:
        factory(**overrides)

    assert named in str(refused.value)
    # The value of a token is never part of the message.
    assert DEV_ADMIN_TOKEN not in str(refused.value)


@pytest.mark.parametrize("environment", ("production", "staging"))
def test_an_explicit_false_dev_admin_switch_stays_valid_outside_development(
    environment: str,
) -> None:
    factory = production_settings if environment == "production" else staging_settings

    settings = factory(enable_dev_admin=False)

    assert not settings.is_dev_admin_enabled
    assert settings.dev_admin_token is None


@pytest.mark.skipif(
    "development_mail_outbox" not in Settings.model_fields,
    reason="the development mail outbox setting arrives with the development-code removal (#140)",
)
def test_an_explicit_development_mail_outbox_is_refused_outside_development() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX"):
        production_settings(development_mail_outbox=True)
    # Left unset (its default is true) or switched off, it is harmless and valid.
    assert production_settings().is_development is False
    assert production_settings(development_mail_outbox=False).is_development is False


def test_development_admin_settings_stay_available_in_development() -> None:
    settings = development_settings(enable_dev_admin=True, dev_admin_token=DEV_ADMIN_TOKEN)

    assert settings.is_dev_admin_enabled


@pytest.mark.parametrize(
    ("overrides", "named"),
    (
        ({"enable_dev_admin": True}, "PATIENT_PORTAL_ENABLE_DEV_ADMIN"),
        ({"dev_admin_token": "d" * 32}, "PATIENT_PORTAL_DEV_ADMIN_TOKEN"),
    ),
)
def test_outbox_settings_refuse_development_admin_settings(
    overrides: dict[str, object], named: str
) -> None:
    with pytest.raises(ValidationError, match=named):
        OutboxSettings(
            environment="production",
            clinic_id="clinic-a",
            clinic_name="Clinic A",
            public_base_url="https://portal.example.test",
            database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
            session_secret="s" * 32,
            outbox_encryption_secret="o" * 32,
            smtp_host="mail.internal",
            smtp_from_address="portal@example.test",
            smtp_starttls=True,
            **overrides,
        )


def test_outbox_settings_need_no_web_only_secrets() -> None:
    settings = OutboxSettings(
        environment="production",
        clinic_id="clinic-a",
        clinic_name="Clinic A",
        public_base_url="https://portal.example.test",
        database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
        session_secret="s" * 32,
        outbox_encryption_secret="o" * 32,
        smtp_host="mail.internal",
        smtp_from_address="portal@example.test",
        smtp_starttls=True,
        email_footer_url="https://carlos.example.test/ws/portal/email-footer",
        email_footer_read_token="d" * 64,
        email_footer_audit_directory="/FAKE/footer-audit",
        internal_staff_assertion_public_keyring=TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
    )

    assert settings.identity_proof_secret is None
    assert settings.audit_hash_secret is None
    assert settings.internal_api_token is None
    assert settings.sms_webhook_token is None
    assert settings.unlock_secret_encryption_secret is None


@pytest.mark.parametrize(
    ("field_name", "value", "environment_name"),
    (
        (
            "maintenance_database_url",
            "postgresql+psycopg://portal_audit_maintenance@localhost/carlos_portal",
            "PATIENT_PORTAL_MAINTENANCE_DATABASE_URL",
        ),
        ("identity_proof_secret", "i" * 32, "PATIENT_PORTAL_IDENTITY_PROOF_SECRET"),
        ("audit_hash_secret", "a" * 32, "PATIENT_PORTAL_AUDIT_HASH_SECRET"),
        (
            "unlock_secret_encryption_secret",
            "u" * 32,
            "PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET",
        ),
        (
            "unlock_secret_encryption_keyring",
            json.dumps({"old": "u" * 32}),
            "PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING",
        ),
        ("internal_health_token", "h" * 32, "PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN"),
        ("internal_api_token", "a" * 32, "PATIENT_PORTAL_INTERNAL_API_TOKEN"),
        (
            "internal_api_token_previous",
            "p" * 32,
            "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS",
        ),
        ("dev_admin_token", "d" * 32, "PATIENT_PORTAL_DEV_ADMIN_TOKEN"),
        ("sms_webhook_url", "https://sms.example.test/send", "PATIENT_PORTAL_SMS_WEBHOOK_URL"),
        ("sms_webhook_token", "m" * 32, "PATIENT_PORTAL_SMS_WEBHOOK_TOKEN"),
    ),
)
def test_outbox_settings_reject_web_only_credentials(
    field_name: str,
    value: str,
    environment_name: str,
) -> None:
    with pytest.raises(ValidationError, match=environment_name):
        OutboxSettings(
            environment="production",
            clinic_id="clinic-a",
            clinic_name="Clinic A",
            public_base_url="https://portal.example.test",
            database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
            session_secret="s" * 32,
            outbox_encryption_secret="o" * 32,
            smtp_host="mail.internal",
            smtp_from_address="portal@example.test",
            smtp_starttls=True,
            **{field_name: value},
        )


def test_outbox_settings_reject_reused_session_and_encryption_secrets() -> None:
    shared_secret = "x" * 32

    with pytest.raises(ValidationError, match="must not reuse"):
        OutboxSettings(
            environment="production",
            clinic_id="clinic-a",
            clinic_name="Clinic A",
            public_base_url="https://portal.example.test",
            database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
            session_secret=shared_secret,
            outbox_encryption_secret=shared_secret,
            smtp_host="mail.internal",
            smtp_from_address="portal@example.test",
            smtp_starttls=True,
        )


@pytest.mark.parametrize(
    ("field_name", "environment_name"),
    [
        ("session_secret", "PATIENT_PORTAL_SESSION_SECRET"),
        # The outbox secret is checked as its resolved keyring entry.
        ("outbox_encryption_secret", "PATIENT_PORTAL_OUTBOX_ENCRYPTION"),
    ],
)
def test_outbox_settings_reject_a_footer_read_token_reused_as_another_secret(
    field_name: str, environment_name: str
) -> None:
    shared_secret = "d" * 64
    values = {
        "session_secret": "s" * 32,
        "outbox_encryption_secret": "o" * 32,
        field_name: shared_secret,
    }

    with pytest.raises(ValidationError, match="must not reuse") as refused:
        OutboxSettings(
            environment="production",
            clinic_id="clinic-a",
            clinic_name="Clinic A",
            public_base_url="https://portal.example.test",
            database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
            smtp_host="mail.internal",
            smtp_from_address="portal@example.test",
            smtp_starttls=True,
            email_footer_url="https://carlos.example.test/ws/portal/email-footer",
            email_footer_read_token=shared_secret,
            email_footer_audit_directory="/FAKE/footer-audit",
            internal_staff_assertion_public_keyring=TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
            **values,
        )
    message = str(refused.value)
    assert "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN" in message
    assert environment_name in message


def test_outbox_settings_reject_a_blank_session_secret_at_startup() -> None:
    with pytest.raises(ValidationError, match="SESSION_SECRET must not be blank"):
        OutboxSettings(
            environment="production",
            clinic_id="clinic-a",
            clinic_name="Clinic A",
            public_base_url="https://portal.example.test",
            database_url="postgresql+psycopg://portal_runtime@localhost/carlos_portal",
            session_secret=" " * 32,
            outbox_encryption_secret="o" * 32,
            smtp_host="mail.internal",
            smtp_from_address="portal@example.test",
            smtp_starttls=True,
        )


def test_migration_settings_accept_the_documented_environment_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in list(os.environ):
        if name.startswith("PATIENT_PORTAL_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PATIENT_PORTAL_ENVIRONMENT", " prod ")
    monkeypatch.setenv("PATIENT_PORTAL_DATABASE_URL", DEFAULT_DATABASE_URL)

    assert get_migration_database_url() == DEFAULT_DATABASE_URL


def test_short_audit_retention_requires_an_explicit_opt_in() -> None:
    """Retention below the regulatory default must be deliberate, not a typo."""
    with pytest.raises(ValidationError, match="ALLOW_SHORT_AUDIT_RETENTION"):
        development_settings(audit_retention_days=365)

    settings = development_settings(
        audit_retention_days=365,
        allow_short_audit_retention=True,
    )

    assert settings.audit_retention_days == 365
    assert settings.audit_retention_is_shortened is True
    # The opt-out does not remove the floor entirely: a trail too short to investigate a live
    # incident is not a supported configuration either.
    with pytest.raises(ValidationError):
        development_settings(audit_retention_days=1, allow_short_audit_retention=True)


def test_short_audit_retention_is_recorded_in_the_audit_trail() -> None:
    """Narrowing the security trail must itself be visible in the trail.

    Asserted through a started app, not Settings, because the point is that the row exists by the
    time the portal serves traffic — an operator asking later why an event is missing needs to find
    this without access to the deployment's environment.
    """
    app = migrated_development_app(
        audit_retention_days=365,
        allow_short_audit_retention=True,
    )
    # Queried inside the client context: leaving it runs the lifespan teardown, which disposes
    # the engine and takes the in-memory database with it.
    with TestClient(app):
        with app.state.session_factory() as session:
            events = list(
                session.scalars(
                    select(PatientPortalAuditEvent).where(
                        PatientPortalAuditEvent.event_type == "retention.policy_override"
                    )
                )
            )

    assert len(events) == 1
    assert events[0].actor_type == "system"
    assert events[0].outcome == AUDIT_OUTCOME_SUCCESS
    assert events[0].reason == "retention_days=365"


def test_default_audit_retention_records_no_override_event() -> None:
    app = migrated_development_app()
    with TestClient(app):
        with app.state.session_factory() as session:
            events = list(
                session.scalars(
                    select(PatientPortalAuditEvent).where(
                        PatientPortalAuditEvent.event_type == "retention.policy_override"
                    )
                )
            )

    assert events == []


def test_password_hash_cost_is_configurable_and_reaches_the_hasher() -> None:
    """Peak hashing memory is max_concurrency * memory_kib, so a deployment must be able to size it.

    Asserted through create_app rather than on Settings alone, because the value only matters if it
    actually reaches the process-wide hasher before any request is served.
    """
    original_concurrency = credentials.PASSWORD_HASH_MAX_CONCURRENCY
    original_hasher = credentials.password_hasher
    try:
        migrated_development_app(
            password_hash_max_concurrency=2,
            password_hash_memory_kib=16384,
            password_hash_parallelism=1,
            password_hash_time_cost=2,
        )

        assert credentials.PASSWORD_HASH_MAX_CONCURRENCY == 2
        assert credentials.password_hasher.memory_cost == 16384
        assert credentials.password_hasher.parallelism == 1
        assert credentials.password_hasher.time_cost == 2
        # Argon2 encodes its parameters in the hash, so a hash made under the old cost still
        # verifies after a reconfiguration.
        legacy_hash = original_hasher.hash("Stronger1!word")
        assert credentials.verify_password(legacy_hash, "Stronger1!word")
    finally:
        credentials.configure_password_hashing(
            max_concurrency=original_concurrency,
            time_cost=original_hasher.time_cost,
            memory_kib=original_hasher.memory_cost,
            parallelism=original_hasher.parallelism,
        )


def test_subpath_hosting_is_wired_through_to_url_generation() -> None:
    """A base URL with a path must reach FastAPI, not just the link builders.

    The link builders already prepend `public_base_url`, so emailed reset links were correct even
    before this. What was missing is that the app itself did not know it was mounted under a
    prefix, so `url_for` produced root-relative asset and route URLs that a subpath deployment
    would 404 on. Contract: the proxy strips the prefix, so the app routes on `/auth/login` and
    generates `/patient/auth/login` back out.
    """
    settings = development_settings(public_base_url="https://portal.example.test/patient")
    app = main.create_app(settings)

    assert settings.root_path == "/patient"
    assert app.root_path == "/patient"

    response = TestClient(app, base_url="https://portal.example.test").get("/")

    assert response.status_code == 200
    # Static assets and form actions carry the prefix, which is what a subpath deployment needs.
    assert "/patient/static/styles.css" in response.text
    assert 'action="https://portal.example.test/patient/auth/login"' in response.text
    assert 'href="/patient/locale/fr?next=/patient/"' in response.text
    assert "Path=/patient/auth" in response.headers["set-cookie"]


def test_root_mounted_deployment_keeps_unprefixed_urls() -> None:
    settings = development_settings(public_base_url="https://portal.example.test")
    app = main.create_app(settings)

    response = TestClient(app, base_url="https://portal.example.test").get("/")

    assert settings.root_path == ""
    assert app.root_path == ""
    assert "/static/styles.css" in response.text
    assert "/patient/static" not in response.text


@pytest.mark.parametrize(
    "url",
    ["https://portal.example.test/patient;blue", "http://localhost/nested/patient;blue"],
)
def test_public_base_url_rejects_literal_semicolons_in_deployment_paths(url) -> None:
    # Cookie Path treats ';' as an attribute delimiter. An escaped prefix remains supported.
    with pytest.raises(ValidationError, match="semicolons; use %3B"):
        development_settings(public_base_url=url)


@pytest.mark.parametrize("codepoint", [0, 11, 31, 127])
def test_public_base_url_rejects_retained_literal_path_controls(codepoint) -> None:
    with pytest.raises(ValidationError, match="control characters; use percent-encoded"):
        development_settings(
            public_base_url="https://portal.example.test/patient" + chr(codepoint) + "blue"
        )


@pytest.mark.parametrize("codepoint", [9, 10, 13])
def test_public_base_url_preserves_existing_urlsplit_control_filtering(codepoint) -> None:
    settings = development_settings(
        public_base_url="https://portal.example.test/patient" + chr(codepoint) + "blue"
    )
    assert settings.public_base_url == "https://portal.example.test/patientblue"
    assert settings.root_path == "/patientblue"


@pytest.mark.parametrize(
    "email",
    [".patient@example.com", "patient.@example.com", "pa..tient@example.com"],
)
def test_email_local_part_rejects_invalid_dot_placement(email: str) -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email(email)


@pytest.mark.parametrize(
    "password",
    [
        "Password123!",
        "P@ssw0rd2026!",
        "Welcome2026!",
        "Carlos2026!!",
        "aaaaaaaaaaaa",
        "123456789012",
        "1q2w3e4r5t6y",
        "zaq12wsx34edc",
        "correcthorsebatterystaple",
        "asdfghjkl;12",
    ],
)
def test_password_rejects_common_compromised_and_service_specific_choices(
    password: str,
) -> None:
    with pytest.raises(ValueError, match="common|guessed"):
        credentials.validate_password(password)


def test_password_does_not_require_character_classes() -> None:
    assert credentials.validate_password("four random words together") == (
        "four random words together"
    )


def test_password_strength_screen_accepts_long_passphrases_without_unbounded_analysis() -> None:
    words = (
        "amber telescope orchard glacier velvet mosaic cedar lantern harbour quantum meadow "
        "compass silver canyon winter falcon library sunrise pebble violin maple island copper "
        "prairie comet walnut river tulip marble forest"
    )
    password = words.ljust(256, "x")

    assert len(password) == credentials.MAX_PASSWORD_LENGTH
    assert credentials.validate_password(password) == password


def test_password_rejects_account_context_even_when_not_on_common_list() -> None:
    with pytest.raises(ValueError, match="account or clinic"):
        credentials.validate_password(
            "northwind.patient.8842",
            context_values=("northwind.patient",),
        )


def test_non_ascii_csrf_input_fails_closed_without_compare_digest_type_error() -> None:
    assert not web_support.is_valid_csrf_submission("é", "é", "csrf-secret")


def test_url_ports_and_unlock_key_ids_fail_during_settings_validation() -> None:
    with pytest.raises(ValidationError, match="valid port"):
        development_settings(public_base_url="http://portal.example.test:not-a-port")
    with pytest.raises(ValidationError, match="PUBLIC_BASE_URL"):
        development_settings(public_base_url="https://:443/patient")
    with pytest.raises(ValidationError, match="valid port"):
        development_settings(
            sms_webhook_url="http://sms.example.test:99999/messages",
            sms_webhook_token="test-token",
        )
    with pytest.raises(ValidationError, match="must be primary"):
        development_settings(unlock_secret_active_key_id="secondary")
    with pytest.raises(ValidationError, match="unique after trimming"):
        development_settings(
            unlock_secret_encryption_keyring=(
                '{" secondary ": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '
                '"secondary": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}'
            ),
            unlock_secret_active_key_id="secondary",
        )
    with pytest.raises(ValidationError, match="duplicate JSON member"):
        development_settings(
            unlock_secret_encryption_keyring=(
                '{"secondary": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '
                '"secondary": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}'
            ),
            unlock_secret_active_key_id="secondary",
        )


def test_source_code_url_defaults_to_the_upstream_repository() -> None:
    assert DEFAULT_SOURCE_CODE_URL == "https://github.com/carlos-emr/carlos-portal"
    assert development_settings().source_code_url == DEFAULT_SOURCE_CODE_URL
    assert production_settings().source_code_url == DEFAULT_SOURCE_CODE_URL


def test_source_code_url_is_read_from_its_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The name the README tells operators of a modified portal to set must be the one read."""
    monkeypatch.setenv("PATIENT_PORTAL_SOURCE_CODE_URL", " https://git.example.test/clinic/portal ")

    assert development_settings().source_code_url == "https://git.example.test/clinic/portal"


@pytest.mark.parametrize(
    ("source_code_url", "message"),
    [
        ("", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("   ", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("javascript:alert(1)", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("JavaScript://github.com/%0aalert(1)", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("data:text/html,<script>alert(1)</script>", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("//github.com/carlos-emr/carlos-portal", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("github.com/carlos-emr/carlos-portal", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("https://reader:secret@git.example.test/portal", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("https://access-token@git.example.test/portal", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("https://git.example.test/portal?ref=main", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("https://git.example.test/portal#readme", "PATIENT_PORTAL_SOURCE_CODE_URL"),
        ("https://git.example.test:not-a-port/portal", "valid port"),
        ("https://git.example.test/por\ntal", "control characters"),
        ("https://git.example.test/por\ttal", "control characters"),
        ("https://git.example.test/\x00portal", "control characters"),
        ("https://git.example.test/portal\x7f", "control characters"),
    ],
)
def test_source_code_url_rejects_unsafe_values(source_code_url: str, message: str) -> None:
    """Only a plain HTTP(S) link may reach the footer every patient sees.

    Autoescaping keeps a value inside its attribute but does nothing about the scheme, so a
    `javascript:` link would still run when clicked. Blank is refused because the AGPL offer must
    be on every page, and credentials must not be published in a link.
    """
    with pytest.raises(ValidationError, match=message) as exc_info:
        development_settings(source_code_url=source_code_url)

    assert "secret" not in str(exc_info.value)
    assert "access-token" not in str(exc_info.value)


@pytest.mark.parametrize("settings_factory", [production_settings, staging_settings])
def test_source_code_url_must_use_https_outside_development(settings_factory) -> None:
    with pytest.raises(ValidationError, match="SOURCE_CODE_URL must use HTTPS outside development"):
        settings_factory(source_code_url="http://git.example.test/clinic/portal")

    for accepted_url in (
        "https://git.example.test/clinic/portal",
        "HTTPS://git.example.test/clinic/portal",
    ):
        assert settings_factory(source_code_url=accepted_url).source_code_url == accepted_url


def test_development_source_code_url_may_use_plain_http() -> None:
    settings = development_settings(source_code_url="http://127.0.0.1:3000/clinic/portal")

    assert settings.source_code_url == "http://127.0.0.1:3000/clinic/portal"


def test_health_card_number_rejects_non_ascii_alphanumeric_characters() -> None:
    with pytest.raises(ValueError, match="letters or numbers"):
        normalize_health_card_number("ABCD１２３４")


def test_probe_allowed_hosts_rejects_wildcards() -> None:
    """A wildcard here silently disables canonical-Host enforcement in production.

    Starlette's TrustedHostMiddleware treats any `*` entry as allow_any, so a single environment
    variable would turn off the Host check entirely with no startup error — and an operator
    debugging a failing probe is exactly the person likely to try it.
    """
    for value in ("*", "portal.internal,*", "*.example.test", " * "):
        with pytest.raises(ValidationError, match="PATIENT_PORTAL_PROBE_ALLOWED_HOSTS"):
            development_settings(probe_allowed_hosts=value)


def test_probe_allowed_hosts_extends_the_loopback_defaults() -> None:
    """Adding a pod IP must not silently drop 127.0.0.1 and break the local probe."""
    settings = development_settings(
        public_base_url="https://portal.example.test",
        probe_allowed_hosts="portal.internal, 10.0.0.7",
    )

    # "[::1]" is deliberately absent: TrustedHostMiddleware matches on
    # `headers["host"].split(":")[0]`, so no IPv6 literal can ever match and listing one only
    # implied support that never existed. See test_review_blocker_regressions.
    assert settings.allowed_hosts == (
        "portal.example.test",
        "portal.internal",
        "10.0.0.7",
        "127.0.0.1",
        "localhost",
    )


def test_probe_allowed_hosts_can_exclude_the_loopback_defaults() -> None:
    """The opt-out stays available for deployments that must not answer to loopback."""
    settings = development_settings(
        public_base_url="https://portal.example.test",
        probe_allowed_hosts="portal.internal",
        probe_allowed_hosts_exclusive=True,
    )

    assert settings.allowed_hosts == ("portal.example.test", "portal.internal")


def test_exclusive_probe_hosts_without_aliases_do_not_restore_loopback_defaults() -> None:
    with_public_host = development_settings(
        public_base_url="https://portal.example.test",
        probe_allowed_hosts_exclusive=True,
    )
    without_public_host = development_settings(probe_allowed_hosts_exclusive=True)

    assert with_public_host.allowed_hosts == ("portal.example.test",)
    assert without_public_host.allowed_hosts == ("testserver",)


def test_default_settings_reject_missing_production_secrets() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SESSION_SECRET"):
        Settings()


def test_invalid_environment_is_rejected() -> None:
    with pytest.raises(ValidationError, match="environment"):
        Settings(environment="sandbox")


def test_session_secret_must_not_be_blank() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SESSION_SECRET"):
        development_settings(session_secret=" ")


def test_production_rejects_missing_session_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SESSION_SECRET"):
        Settings(environment="production", internal_health_token=INTERNAL_HEALTH_TOKEN)


def test_non_development_rejects_missing_session_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SESSION_SECRET"):
        Settings(environment="staging", internal_health_token=INTERNAL_HEALTH_TOKEN)


def test_production_rejects_short_session_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SESSION_SECRET"):
        Settings(
            environment="production",
            session_secret="short-value",
            internal_health_token=INTERNAL_HEALTH_TOKEN,
        )


def test_production_rejects_missing_internal_health_token() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN"):
        Settings(environment="production", session_secret=NON_DEVELOPMENT_SESSION_SECRET)


def test_non_development_rejects_missing_internal_health_token() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN"):
        Settings(environment="staging", session_secret=NON_DEVELOPMENT_SESSION_SECRET)


def test_non_development_rejects_missing_identity_proof_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_IDENTITY_PROOF_SECRET"):
        Settings(
            environment="staging",
            session_secret=NON_DEVELOPMENT_SESSION_SECRET,
            internal_health_token=INTERNAL_HEALTH_TOKEN,
        )


def test_non_development_rejects_missing_audit_hash_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_AUDIT_HASH_SECRET"):
        Settings(
            environment="staging",
            session_secret=NON_DEVELOPMENT_SESSION_SECRET,
            identity_proof_secret=IDENTITY_PROOF_SECRET,
            internal_health_token=INTERNAL_HEALTH_TOKEN,
        )


def test_non_development_rejects_missing_unlock_secret_encryption_secret() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET"):
        Settings(
            environment="staging",
            session_secret=NON_DEVELOPMENT_SESSION_SECRET,
            identity_proof_secret=IDENTITY_PROOF_SECRET,
            audit_hash_secret=AUDIT_HASH_SECRET,
            internal_health_token=INTERNAL_HEALTH_TOKEN,
        )


def test_production_requires_configured_mfa_email_delivery() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SMTP_HOST"):
        production_settings(
            smtp_host=None,
            smtp_from_address=None,
        )


def test_production_requires_configured_mfa_sms_delivery() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SMS_WEBHOOK_URL"):
        production_settings(sms_webhook_url=None, sms_webhook_token=None)


def test_staging_fails_closed_without_delivery_services_or_internal_api_token() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SMTP_HOST"):
        staging_settings(smtp_host=None, smtp_from_address=None)
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_SMS_WEBHOOK_URL"):
        staging_settings(sms_webhook_url=None, sms_webhook_token=None)
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_INTERNAL_API_TOKEN"):
        staging_settings(internal_api_token=None)
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET"):
        staging_settings(outbox_encryption_secret=None)


def test_internal_api_requires_a_canonical_ed25519_staff_assertion_key() -> None:
    with pytest.raises(ValidationError, match="INTERNAL_STAFF_ASSERTION_PUBLIC_KEY.*must be set"):
        development_settings(internal_api_token="c" * 32)
    with pytest.raises(ValidationError, match="must encode one 32-byte Ed25519 public key"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_key="not-a-public-key",
        )


def test_non_development_requires_a_staff_assertion_keyring_for_rotation() -> None:
    with pytest.raises(ValidationError, match="PUBLIC_KEYRING must be set outside development"):
        production_settings(
            internal_staff_assertion_public_key=TEST_STAFF_ASSERTION_PUBLIC_KEY,
            internal_staff_assertion_public_keyring=None,
        )


def test_staff_assertion_keyring_rejects_invalid_or_ambiguous_members() -> None:
    with pytest.raises(ValidationError, match="configure either"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_key=TEST_STAFF_ASSERTION_PUBLIC_KEY,
            internal_staff_assertion_public_keyring=json.dumps(
                {"new": TEST_STAFF_ASSERTION_PUBLIC_KEY}
            ),
        )
    with pytest.raises(ValidationError, match="key IDs"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring=json.dumps(
                {"bad key": TEST_STAFF_ASSERTION_PUBLIC_KEY}
            ),
        )
    with pytest.raises(ValidationError, match="32-byte Ed25519 public key"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring=json.dumps({"new": "invalid"}),
        )
    with pytest.raises(ValidationError, match="must be a JSON object"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring="{",
        )
    with pytest.raises(ValidationError, match="must be a non-empty JSON object"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring="[]",
        )
    with pytest.raises(ValidationError, match="duplicate JSON member"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring=(
                '{"same":"'
                + TEST_STAFF_ASSERTION_PUBLIC_KEY
                + '","same":"'
                + TEST_STAFF_ASSERTION_PUBLIC_KEY
                + '"}'
            ),
        )
    with pytest.raises(ValidationError, match="value must be a string"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring=json.dumps({"new": 123}),
        )
    with pytest.raises(ValidationError, match="must be base64url"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_keyring=json.dumps({"new": "A"}),
        )


BOOKING_SYNC_KEY = TEST_JOB_ASSERTION_PUBLIC_KEYS["booking-sync"]
SIGNUP_POLL_KEY = TEST_JOB_ASSERTION_PUBLIC_KEYS["signup-poll"]


def job_keyring_settings(keyring: object, **overrides: object) -> Settings:
    encoded = keyring if isinstance(keyring, str) else json.dumps(keyring)
    return production_settings(internal_job_assertion_public_keyring=encoded, **overrides)


def test_job_assertion_keyring_accepts_each_registered_job_with_its_own_keys() -> None:
    settings = production_settings(
        internal_job_assertion_public_keyring=TEST_JOB_ASSERTION_PUBLIC_KEYRING
    )

    assert settings.resolved_internal_job_assertion_public_keys == {
        job: {TEST_JOB_ASSERTION_KEY_IDS[job]: public_key}
        for job, public_key in TEST_JOB_ASSERTION_PUBLIC_KEYS.items()
    }


@pytest.mark.parametrize("value", [None, "", "   "])
def test_an_unset_job_assertion_keyring_turns_every_job_off(value) -> None:
    settings = production_settings(internal_job_assertion_public_keyring=value)

    assert settings.internal_job_assertion_public_keyring is None
    assert settings.resolved_internal_job_assertion_public_keys == {}


@pytest.mark.parametrize(
    ("keyring", "message"),
    [
        ("{", "must be a JSON object"),
        ("[]", "must be a non-empty JSON object of jobs"),
        ("{}", "must be a non-empty JSON object of jobs"),
        (
            {"nightly-export": {"export-1": BOOKING_SYNC_KEY}},
            "names an unknown job nightly-export; "
            "known jobs: booking-sync, delivery-sync, device-approval-sync, "
            "key-publish, payment-settlement, signup-poll",
        ),
        # Text that is not shaped like a job name is not echoed back.
        ({"Booking Sync!": {"k-1": BOOKING_SYNC_KEY}}, r"names an unknown job; known jobs"),
        ({"booking-sync": {}}, r"\[booking-sync\] must be a non-empty JSON object of key IDs"),
        ({"booking-sync": [BOOKING_SYNC_KEY]}, "must be a non-empty JSON object of key IDs"),
        ({"booking-sync": BOOKING_SYNC_KEY}, "must be a non-empty JSON object of key IDs"),
        ({"booking-sync": {"bad key": BOOKING_SYNC_KEY}}, "job assertion key IDs must contain"),
        ({"booking-sync": {"k" * 65: BOOKING_SYNC_KEY}}, "job assertion key IDs must contain"),
        ({"booking-sync": {"k-1": 123}}, "key must be a string"),
        ({"booking-sync": {"k-1": "A"}}, "must be base64url"),
        ({"booking-sync": {"k-1": "invalid"}}, "must encode one 32-byte Ed25519 public key"),
        (
            {
                "booking-sync": {"shared": BOOKING_SYNC_KEY},
                "signup-poll": {"shared": SIGNUP_POLL_KEY},
            },
            "lists key ID shared under both booking-sync and signup-poll",
        ),
        (
            {"booking-sync": {"k-1": BOOKING_SYNC_KEY}, "signup-poll": {"k-2": BOOKING_SYNC_KEY}},
            "same public key under booking-sync and signup-poll",
        ),
        (
            '{"booking-sync":{"k-1":"'
            + BOOKING_SYNC_KEY
            + '"},"booking-sync":{"k-2":"'
            + BOOKING_SYNC_KEY
            + '"}}',
            "duplicate JSON member",
        ),
        (
            '{"booking-sync":{"k-1":"' + BOOKING_SYNC_KEY + '","k-1":"' + BOOKING_SYNC_KEY + '"}}',
            "duplicate JSON member",
        ),
        (
            {"booking-sync": {TEST_STAFF_ASSERTION_KEY_ID: BOOKING_SYNC_KEY}},
            "is also a staff assertion key ID",
        ),
        (
            {"booking-sync": {"k-1": TEST_STAFF_ASSERTION_PUBLIC_KEY}},
            "is a staff assertion public key; every job needs its own key pair",
        ),
    ],
)
def test_job_assertion_keyring_refuses_to_start_with_an_unsafe_entry(keyring, message) -> None:
    with pytest.raises(ValidationError, match=message):
        job_keyring_settings(keyring)


def test_job_assertion_keyring_is_checked_against_the_singular_development_staff_key() -> None:
    # The singular development key is served under the id "legacy", so a job may not reuse either.
    with pytest.raises(ValidationError, match="is also a staff assertion key ID"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_key=TEST_STAFF_ASSERTION_PUBLIC_KEY,
            internal_job_assertion_public_keyring=json.dumps(
                {"booking-sync": {"legacy": BOOKING_SYNC_KEY}}
            ),
        )
    with pytest.raises(ValidationError, match="is a staff assertion public key"):
        development_settings(
            internal_api_token="c" * 32,
            internal_staff_assertion_public_key=TEST_STAFF_ASSERTION_PUBLIC_KEY,
            internal_job_assertion_public_keyring=json.dumps(
                {"booking-sync": {"k-1": TEST_STAFF_ASSERTION_PUBLIC_KEY}}
            ),
        )


def test_job_assertion_keyring_allows_overlapping_rotation_keys_for_one_job() -> None:
    settings = production_settings(
        internal_staff_assertion_public_keyring=TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
        internal_job_assertion_public_keyring=json.dumps(
            {
                "booking-sync": {
                    "booking-sync-old": BOOKING_SYNC_KEY,
                    "booking-sync-new": TEST_JOB_ASSERTION_NEXT_PUBLIC_KEY,
                }
            }
        ),
    )

    assert set(settings.resolved_internal_job_assertion_public_keys["booking-sync"]) == {
        "booking-sync-old",
        "booking-sync-new",
    }


def test_job_assertion_keyring_has_a_bounded_length() -> None:
    with pytest.raises(ValidationError, match="at most 8192 characters"):
        production_settings(internal_job_assertion_public_keyring="x" * 8193)


@pytest.mark.parametrize("settings_factory", [staging_settings, production_settings])
def test_non_development_accepts_an_outbox_keyring_without_the_legacy_secret(
    settings_factory,
) -> None:
    keyring = {
        "2026-07": "v" * 32,
        "2026-08": "n" * 32,
    }

    settings = settings_factory(
        outbox_encryption_secret=None,
        outbox_encryption_keyring=json.dumps(keyring),
        outbox_active_key_id="2026-08",
    )

    assert settings.resolved_outbox_keyring == keyring


def test_outbox_keyring_rejects_a_legacy_secret_or_missing_active_key() -> None:
    keyring = json.dumps({"2026-08": "n" * 32})
    with pytest.raises(ValidationError, match="configure either"):
        production_settings(outbox_encryption_keyring=keyring)
    with pytest.raises(ValidationError, match="ACTIVE_KEY_ID"):
        production_settings(
            outbox_encryption_secret=None,
            outbox_encryption_keyring=keyring,
            outbox_active_key_id="missing",
        )


def test_production_rejects_remote_postgresql_without_verified_tls() -> None:
    with pytest.raises(ValidationError, match="sslmode=verify-full"):
        production_settings(database_url="postgresql+psycopg://portal@database.example.test/portal")


def test_production_accepts_remote_postgresql_with_verified_tls() -> None:
    settings = production_settings(
        database_url=(
            "postgresql+psycopg://portal@database.example.test/portal"
            "?sslmode=verify-full&sslrootcert=/run/secrets/database-ca.pem"
        )
    )

    assert "sslmode=verify-full" in settings.database_url


@pytest.mark.parametrize(
    "routing_parameter",
    (
        "dbname=other_clinic",
        "host=other.example.test",
        "hostaddr=192.0.2.10",
        "options=-c%20search_path%3Dunsafe",
        "port=6543",
        "service=other",
    ),
)
def test_production_rejects_database_routing_query_overrides(
    routing_parameter: str,
) -> None:
    database_url = (
        "postgresql+psycopg://portal@database.example.test:5432/portal"
        f"?sslmode=verify-full&{routing_parameter}"
    )

    with pytest.raises(ValidationError, match="must not set restricted libpq"):
        production_settings(database_url=database_url)

    with pytest.raises(ValidationError, match="must not set restricted libpq"):
        MigrationDatabaseSettings(environment="production", database_url=database_url)


def test_production_rejects_local_authority_that_redirects_to_plaintext_remote_database() -> None:
    with pytest.raises(ValidationError, match="must not set restricted libpq"):
        MigrationDatabaseSettings(
            environment="production",
            database_url=(
                "postgresql+psycopg://owner@localhost:5432/declared"
                "?host=remote.example.test&dbname=actual"
            ),
        )


def test_production_database_roles_must_be_distinct() -> None:
    with pytest.raises(ValidationError, match="database runtime, schema-owner, and maintenance"):
        production_settings(
            database_url=(
                "postgresql+psycopg://portal_schema_owner@database.example.test/portal"
                "?sslmode=verify-full"
            )
        )


def test_production_maintenance_url_must_use_the_declared_role() -> None:
    with pytest.raises(ValidationError, match="DATABASE_MAINTENANCE_ROLE"):
        production_settings(
            database_url=(
                "postgresql+psycopg://portal_runtime@database.example.test/portal"
                "?sslmode=verify-full"
            ),
            maintenance_database_url=(
                "postgresql+psycopg://wrong_role@database.example.test/portal?sslmode=verify-full"
            ),
        )


def test_default_password_lockout_threshold_is_ten() -> None:
    assert development_settings().auth_max_failed_password_attempts == 10


def test_internal_health_token_must_be_long_when_configured() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN"):
        development_settings(internal_health_token="short")


def test_identity_proof_secret_must_be_long_when_configured() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_IDENTITY_PROOF_SECRET"):
        development_settings(identity_proof_secret="short")


def test_audit_hash_secret_must_be_long_when_configured() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_AUDIT_HASH_SECRET"):
        development_settings(audit_hash_secret="short")


def test_unlock_secret_encryption_secret_must_be_long_when_configured() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET"):
        development_settings(unlock_secret_encryption_secret="short")


def test_dev_admin_token_must_be_long_when_configured() -> None:
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_DEV_ADMIN_TOKEN"):
        development_settings(dev_admin_token="short")


def test_activation_rate_limit_settings_are_bounded() -> None:
    with pytest.raises(ValidationError, match="activation_failure_window_seconds"):
        development_settings(activation_failure_window_seconds=59)
    with pytest.raises(ValidationError, match="activation_max_failures_per_invite"):
        development_settings(activation_max_failures_per_invite=0)
    with pytest.raises(ValidationError, match="activation_max_failures_per_client"):
        development_settings(activation_max_failures_per_client=0)


def test_auth_policy_settings_are_bounded() -> None:
    with pytest.raises(ValidationError, match="auth_max_failed_password_attempts"):
        development_settings(auth_max_failed_password_attempts=0)
    with pytest.raises(ValidationError, match="mfa_max_failed_attempts"):
        development_settings(mfa_max_failed_attempts=0)
    with pytest.raises(ValidationError, match="session_ttl_seconds"):
        development_settings(session_ttl_seconds=299)
    with pytest.raises(ValidationError, match="mfa_code_ttl_seconds"):
        development_settings(mfa_code_ttl_seconds=59)
    with pytest.raises(ValidationError, match="mfa_email_resend_cooldown_seconds"):
        development_settings(mfa_email_resend_cooldown_seconds=29)
    with pytest.raises(ValidationError, match="mfa_sms_resend_cooldown_seconds"):
        development_settings(mfa_sms_resend_cooldown_seconds=59)
    with pytest.raises(ValidationError, match="password_reset_token_ttl_seconds"):
        development_settings(password_reset_token_ttl_seconds=299)
    with pytest.raises(ValidationError, match="password_reset_request_cooldown_seconds"):
        development_settings(password_reset_request_cooldown_seconds=29)
    with pytest.raises(ValidationError, match="PATIENT_PORTAL_REQUIRE_MFA"):
        production_settings(require_mfa=False)


def test_hardening_settings_are_bounded() -> None:
    settings = development_settings()

    assert settings.audit_retention_days == DEFAULT_AUDIT_RETENTION_DAYS
    assert settings.global_rate_limit_window_seconds == 60
    assert settings.global_rate_limit_max_requests == 300
    assert settings.maintenance_mode is False
    assert settings.maintenance_retry_after_seconds == 300
    with pytest.raises(ValidationError, match="global_rate_limit_window_seconds"):
        development_settings(global_rate_limit_window_seconds=0)
    with pytest.raises(ValidationError, match="global_rate_limit_max_requests"):
        development_settings(global_rate_limit_max_requests=0)
    # 25 * 365 under-retains by the six leap days in a 25-year span, so it is still refused —
    # now by the opt-in check rather than a bare field bound. See the retention tests above.
    with pytest.raises(ValidationError, match="ALLOW_SHORT_AUDIT_RETENTION"):
        development_settings(audit_retention_days=25 * 365)
    with pytest.raises(ValidationError, match="maintenance_retry_after_seconds"):
        development_settings(maintenance_retry_after_seconds=59)


def test_module_does_not_create_global_app_on_import() -> None:
    assert not hasattr(main, "app")
