"""Shared fixtures, builders, and recording test doubles for the portal test modules.

Split out of the former single `test_app.py` so each area's tests can be read without scrolling
past the others. Nothing here asserts; it only builds apps, seeds accounts, drives the sign-in
flow, and records what the outbound senders were asked to deliver.
"""

import json
import re
from base64 import urlsafe_b64encode
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote
from uuid import uuid4

from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from jinja2 import meta
from sqlalchemy import Engine, inspect, select
from sqlalchemy.orm import Session

from carlos_patient_portal import main, web_support
from carlos_patient_portal.auth import MfaChallengeDelivery
from carlos_patient_portal.config import (
    MIN_PRODUCTION_SECRET_LENGTH,
    Settings,
)
from carlos_patient_portal.email_delivery import PortalEmailDeliveryError, PortalEmailSender
from carlos_patient_portal.identity import IdentityProof
from carlos_patient_portal.invites import (
    create_invite,
)
from carlos_patient_portal.models import (
    PatientPortalAccount,
    PatientPortalInvite,
    PatientPortalMfaChallenge,
    utc_now,
)
from carlos_patient_portal.outbound_messages import DEFAULT_OUTBOUND_LOCALE
from carlos_patient_portal.sms_delivery import PortalSmsDeliveryError, PortalSmsSender
from carlos_patient_portal.staff_identity import staff_request_hash
from carlos_patient_portal.system_jobs import (
    JOB_BOOKING_SYNC,
    JOB_PAYMENT_SETTLEMENT,
    JOB_SIGNUP_POLL,
    PERMISSION_BOOKING_PROMPT_SYNC,
)

NON_DEVELOPMENT_SESSION_SECRET = "s" * MIN_PRODUCTION_SECRET_LENGTH


IDENTITY_PROOF_SECRET = "i" * MIN_PRODUCTION_SECRET_LENGTH


AUDIT_HASH_SECRET = "a" * MIN_PRODUCTION_SECRET_LENGTH

OUTBOX_ENCRYPTION_SECRET = "o" * MIN_PRODUCTION_SECRET_LENGTH


UNLOCK_SECRET_ENCRYPTION_SECRET = "u" * MIN_PRODUCTION_SECRET_LENGTH


INTERNAL_HEALTH_TOKEN = "h" * MIN_PRODUCTION_SECRET_LENGTH


INTERNAL_API_TOKEN = "c" * MIN_PRODUCTION_SECRET_LENGTH


TEST_STAFF_ASSERTION_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
TEST_STAFF_ASSERTION_PUBLIC_KEY = (
    urlsafe_b64encode(
        TEST_STAFF_ASSERTION_PRIVATE_KEY.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    .rstrip(b"=")
    .decode("ascii")
)
TEST_STAFF_ASSERTION_KEY_ID = "test-2026"
TEST_STAFF_ASSERTION_PUBLIC_KEYRING = json.dumps(
    {TEST_STAFF_ASSERTION_KEY_ID: TEST_STAFF_ASSERTION_PUBLIC_KEY},
    separators=(",", ":"),
)


def _raw_public_key(private_key: Ed25519PrivateKey) -> str:
    return (
        urlsafe_b64encode(
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        .rstrip(b"=")
        .decode("ascii")
    )


# One fixed key per job, each different from the staff test key (bytes 1-32) and from the
# rotation key test_internal_api.py derives from bytes 33-64.
TEST_JOB_ASSERTION_PRIVATE_KEYS = {
    JOB_PAYMENT_SETTLEMENT: Ed25519PrivateKey.from_private_bytes(bytes(range(193, 225))),
    JOB_BOOKING_SYNC: Ed25519PrivateKey.from_private_bytes(bytes(range(65, 97))),
    JOB_SIGNUP_POLL: Ed25519PrivateKey.from_private_bytes(bytes(range(97, 129))),
}
TEST_JOB_ASSERTION_KEY_IDS = {
    JOB_PAYMENT_SETTLEMENT: "payment-settlement-test-2026",
    JOB_BOOKING_SYNC: "booking-sync-test-2026",
    JOB_SIGNUP_POLL: "signup-poll-test-2026",
}
TEST_JOB_ASSERTION_PUBLIC_KEYS = {
    job: _raw_public_key(private_key)
    for job, private_key in TEST_JOB_ASSERTION_PRIVATE_KEYS.items()
}
# A second booking-sync key, for rotation tests.
TEST_JOB_ASSERTION_NEXT_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(129, 161)))
TEST_JOB_ASSERTION_NEXT_PUBLIC_KEY = _raw_public_key(TEST_JOB_ASSERTION_NEXT_PRIVATE_KEY)
TEST_JOB_ASSERTION_PUBLIC_KEYRING = json.dumps(
    {
        job: {TEST_JOB_ASSERTION_KEY_IDS[job]: public_key}
        for job, public_key in TEST_JOB_ASSERTION_PUBLIC_KEYS.items()
    },
    separators=(",", ":"),
    sort_keys=True,
)


WRONG_INTERNAL_HEALTH_TOKEN = "w" * MIN_PRODUCTION_SECRET_LENGTH


DEV_ADMIN_TOKEN = "d" * MIN_PRODUCTION_SECRET_LENGTH


WRONG_DEV_ADMIN_TOKEN = "x" * MIN_PRODUCTION_SECRET_LENGTH


CSRF_TOKEN_PATTERN = re.compile(r'name="csrf_token" value="([^"]+)"')


MFA_CHALLENGE_TOKEN_PATTERN = re.compile(r'name="mfa_challenge_token" value="([^"]+)"')


SEEDED_INVITE_EMAIL = "example.patient@example.com"


SEEDED_INVITE_DOB = "1980-05-20"


SEEDED_INVITE_HCN = "ABCD 1234-5678"


STRONG_PASSWORD = "Stronger1!word"


STRONG_RESET_PASSWORD = "Changed1!word"


CONCURRENT_WRONG_PASSWORD = "".join(("Wrong", "2026", "!!"))


TEST_CLINIC_ID = "test-clinic"


TEST_CLINIC_NAME = "Test Clinic"


def _base64url(value: bytes) -> str:
    return urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def sign_staff_assertion(
    *permissions: str,
    clinic_id: str = TEST_CLINIC_ID,
    provider_id: str = "provider-42",
    provider_name: str = "CarlosDoc",
    issued_at: int | None = None,
    expires_at: int | None = None,
    audience: str = "carlos-patient-portal-internal-api",
    issuer: str = "carlos",
    key_id: str | None = None,
    request_hash: str | None = None,
    signing_key: Ed25519PrivateKey = TEST_STAFF_ASSERTION_PRIVATE_KEY,
    claim_overrides: dict[str, object] | None = None,
) -> str:
    now = int(datetime.now(UTC).timestamp())
    issued_at = now if issued_at is None else issued_at
    expires_at = issued_at + 60 if expires_at is None else expires_at
    claims: dict[str, object] = {
        "aud": audience,
        "clinic_id": clinic_id,
        "exp": expires_at,
        "iat": issued_at,
        "iss": issuer,
        "jti": str(uuid4()),
        "permissions": list(permissions),
        "provider_id": provider_id,
        "provider_name": provider_name,
    }
    if key_id is not None or request_hash is not None:
        if key_id is None or request_hash is None:
            raise ValueError("key_id and request_hash must be supplied together")
        claims["kid"] = key_id
        claims["request_hash"] = request_hash
    claims.update(claim_overrides or {})
    payload = json.dumps(
        claims,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    signature = signing_key.sign(payload)
    return f"{_base64url(payload)}.{_base64url(signature)}"


def carlos_staff_headers(
    *permissions: str,
    clinic_id: str = TEST_CLINIC_ID,
    provider_id: str = "provider-42",
    provider_name: str = "CarlosDoc",
    token: str = INTERNAL_API_TOKEN,
    request_hash: str | None = None,
    key_id: str = TEST_STAFF_ASSERTION_KEY_ID,
) -> dict[str, str]:
    assertion_options = (
        {"key_id": key_id, "request_hash": request_hash} if request_hash is not None else {}
    )
    return {
        "Authorization": f"Bearer {token}",
        "X-CARLOS-Staff-Assertion": sign_staff_assertion(
            *permissions,
            clinic_id=clinic_id,
            provider_id=provider_id,
            provider_name=provider_name,
            **assertion_options,
        ),
    }


def encode_assertion(payload: bytes, signing_key: Ed25519PrivateKey) -> str:
    """Sign raw payload bytes, for tests that need a payload json.dumps cannot produce."""
    return f"{_base64url(payload)}.{_base64url(signing_key.sign(payload))}"


def sign_job_assertion(
    job: str = JOB_BOOKING_SYNC,
    permission: object = PERMISSION_BOOKING_PROMPT_SYNC,
    *,
    request_hash: str,
    clinic_id: str = TEST_CLINIC_ID,
    issued_at: int | None = None,
    expires_at: int | None = None,
    audience: str = "carlos-patient-portal-job-api",
    issuer: str = "carlos",
    key_id: str | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    claim_overrides: dict[str, object] | None = None,
    removed_claims: tuple[str, ...] = (),
) -> str:
    """Sign a job assertion the way CARLOS does: compact, sorted JSON, one fresh UUID per call.

    The key defaults to the claimed job's own test key; pass `key_id`/`signing_key` to sign with
    another one. `claim_overrides` replaces or adds claims, `removed_claims` drops them.
    """
    now = int(datetime.now(UTC).timestamp())
    issued_at = now if issued_at is None else issued_at
    expires_at = issued_at + 60 if expires_at is None else expires_at
    key_owner = job if job in TEST_JOB_ASSERTION_PRIVATE_KEYS else JOB_BOOKING_SYNC
    claims: dict[str, object] = {
        "aud": audience,
        "clinic_id": clinic_id,
        "exp": expires_at,
        "iat": issued_at,
        "iss": issuer,
        "jti": str(uuid4()),
        "job": job,
        "kid": TEST_JOB_ASSERTION_KEY_IDS[key_owner] if key_id is None else key_id,
        "permission": permission,
        "request_hash": request_hash,
    }
    claims.update(claim_overrides or {})
    for name in removed_claims:
        claims.pop(name)
    payload = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
    return encode_assertion(
        payload,
        TEST_JOB_ASSERTION_PRIVATE_KEYS[key_owner] if signing_key is None else signing_key,
    )


def job_request_hash(method: str, path: str, *, query: bytes = b"", body: bytes = b"") -> str:
    """The request hash of `path`, which may carry its own `?query` instead of `query`."""
    raw_path, separator, path_query = path.partition("?")
    if separator and query:
        raise ValueError("give the query in the path or as query, not both")
    return staff_request_hash(
        method,
        raw_path.encode(),
        path_query.encode() if separator else query,
        body,
    )


def carlos_job_headers(
    job: str = JOB_BOOKING_SYNC,
    permission: object = PERMISSION_BOOKING_PROMPT_SYNC,
    *,
    method: str,
    path: str,
    query: bytes = b"",
    body: bytes = b"",
    clinic_id: str = TEST_CLINIC_ID,
    token: str = INTERNAL_API_TOKEN,
    **assertion_options: object,
) -> dict[str, str]:
    """Headers for one job call. The assertion is bound to this exact method, path, query and body,
    so send a POST body with `content=` (the same bytes), not `json=`."""
    return {
        "Authorization": f"Bearer {token}",
        "X-CARLOS-Job-Assertion": sign_job_assertion(
            job,
            permission,
            request_hash=job_request_hash(method, path, query=query, body=body),
            clinic_id=clinic_id,
            **assertion_options,
        ),
    }


def development_settings(**overrides: object) -> Settings:
    # The development mail outbox (#135) is off here: a test brings its own recording sender, and
    # none should write to the temp directory. The tests of the outbox itself turn it on.
    values = {"environment": "development", "development_mail_outbox": False, **overrides}
    return Settings(**values)


def production_settings(**overrides: object) -> Settings:
    values = {
        **non_development_settings_values("production"),
        **overrides,
    }
    return Settings(**values)


def staging_settings(**overrides: object) -> Settings:
    values = {
        **non_development_settings_values("staging"),
        **overrides,
    }
    return Settings(**values)


def non_development_settings_values(environment: str) -> dict[str, object]:
    return {
        "environment": environment,
        "clinic_id": TEST_CLINIC_ID,
        "clinic_name": TEST_CLINIC_NAME,
        "session_secret": NON_DEVELOPMENT_SESSION_SECRET,
        "identity_proof_secret": IDENTITY_PROOF_SECRET,
        "audit_hash_secret": AUDIT_HASH_SECRET,
        "outbox_encryption_secret": OUTBOX_ENCRYPTION_SECRET,
        "unlock_secret_encryption_secret": UNLOCK_SECRET_ENCRYPTION_SECRET,
        "internal_health_token": INTERNAL_HEALTH_TOKEN,
        "internal_api_token": INTERNAL_API_TOKEN,
        "internal_staff_assertion_public_keyring": TEST_STAFF_ASSERTION_PUBLIC_KEYRING,
        "smtp_host": "mail.internal",
        "smtp_from_address": "portal@example.test",
        "smtp_starttls": True,
        "email_footer_url": "https://carlos.example.test/ws/portal/email-footer",
        "email_footer_read_token": "d" * 64,
        "email_footer_audit_directory": "/FAKE/footer-audit",
        "public_base_url": "https://portal.example.test",
        "sms_webhook_url": "https://sms.example.test/messages",
        "sms_webhook_token": "sms-webhook-token-value-32-characters",
    }


def migrated_development_app(
    *,
    email_sender: PortalEmailSender | None = None,
    sms_sender: PortalSmsSender | None = None,
    no_email_sender: bool = False,
    **overrides: object,
) -> main.FastAPI:
    settings_values = {
        "database_url": "sqlite+pysqlite:///:memory:",
        "enable_dev_admin": True,
        "dev_admin_token": DEV_ADMIN_TOKEN,
        "identity_proof_secret": IDENTITY_PROOF_SECRET,
        "audit_hash_secret": AUDIT_HASH_SECRET,
        "unlock_secret_encryption_secret": UNLOCK_SECRET_ENCRYPTION_SECRET,
        "internal_staff_assertion_public_key": TEST_STAFF_ASSERTION_PUBLIC_KEY,
        **overrides,
    }
    # A development portal prints no code and returns none (#135): a test reads what was sent,
    # from the recording sender it gets here unless it brings its own (`sent_mfa_code`,
    # `sent_reset_token`).
    settings = development_settings(**settings_values)
    sender = email_sender
    if sender is None and not no_email_sender:
        # A builder a test patched in (`run_with_email_sender`) wins; the real one answers None
        # in development without SMTP, which is where the recording sender stands in.
        sender = main.build_portal_email_sender(settings) or RecordingPortalEmailSender()
    app = main.create_app(settings, email_sender=sender, sms_sender=sms_sender)
    app.state.test_email_sender = sender
    upgrade_to_head(app.state.database_engine)
    return app


@contextmanager
def lent_last_locale(engine: Engine) -> Iterator[None]:
    """Lend an older revision the accounts' `last_locale` column while a test seeds accounts.

    Today's account model writes the sign-in language (0041), so an insert through it fails on a
    database migrated only to an earlier revision. The column is added for the seeding and dropped
    again on the way out, so what is migrated afterwards is that revision's own schema. On a
    database that already has the column nothing is changed.
    """
    table, column = "patient_portal_accounts", "last_locale"
    if column in {existing["name"] for existing in inspect(engine).get_columns(table)}:
        yield
        return
    with engine.begin() as connection:
        connection.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} VARCHAR(16)")
    try:
        yield
    finally:
        with engine.begin() as connection:
            connection.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {column}")


def _sent_messages(sender: object) -> list[dict[str, object]]:
    messages = getattr(sender, "messages", None)
    assert messages is not None, "this test's email sender does not record what it sends"
    return messages


def sent_mfa_codes(sender: object) -> list[str]:
    """Every sign-in code `sender` was asked to email, oldest first."""
    return [str(m["code"]) for m in _sent_messages(sender) if "code" in m]


def sent_mfa_code(app_or_sender: object) -> str:
    """The sign-in code most recently emailed, to an app's recording sender or to a sender."""
    sender = getattr(getattr(app_or_sender, "state", None), "test_email_sender", app_or_sender)
    codes = sent_mfa_codes(sender)
    assert codes, "no sign-in code was emailed"
    return codes[-1]


def sent_reset_urls(sender: object) -> list[str]:
    """Every password-reset link `sender` was asked to email, oldest first."""
    return [str(m["reset_url"]) for m in _sent_messages(sender) if "reset_url" in m]


def reset_token_of(reset_url: str) -> str:
    """The token in a password-reset link (it is the URL fragment, never sent to a server)."""
    marker = "#token="
    assert marker in reset_url
    return unquote(reset_url.split(marker, 1)[1])


def sent_reset_token(app_or_sender: object) -> str:
    """The reset token of the password-reset link most recently emailed."""
    sender = getattr(getattr(app_or_sender, "state", None), "test_email_sender", app_or_sender)
    urls = sent_reset_urls(sender)
    assert urls, "no password-reset link was emailed"
    return reset_token_of(urls[-1])


def migrated_staging_app(
    *,
    email_sender: PortalEmailSender | None = None,
    sms_sender: PortalSmsSender | None = None,
    **overrides: object,
) -> main.FastAPI:
    """An app on non-development settings, so the durable-outbox branches are reachable.

    The password-reset and contact-change routes send inline only when `is_development`; the
    durable enqueue path - the one the outbox exists for - is the `else`. Every other helper
    builds a development app, so no route-level test ever entered it. Staging is used rather
    than production because only production requires a postgresql+psycopg URL.
    """
    settings_values = {
        **non_development_settings_values("staging"),
        "database_url": "sqlite+pysqlite:///:memory:",
        **overrides,
    }
    app = main.create_app(
        Settings(**settings_values),
        email_sender=email_sender,
        sms_sender=sms_sender,
    )
    upgrade_to_head(app.state.database_engine)
    return app


def alembic_config_for_tests() -> Config:
    alembic_config = Config()
    alembic_config.set_main_option("script_location", str(web_support.PACKAGE_DIR / "migrations"))
    return alembic_config


def upgrade_to_head(engine: Engine) -> None:
    """Build the schema by running the real migrations, not by create_all + stamp.

    The previous approach created tables from models.py and then stamped the Alembic head, so no
    test in the suite ever executed migrations 0003-0008 or their preflights, and the stamp made the
    readiness version check pass regardless. A migration that drifted from the models would have
    gone unnoticed here.

    The live connection is passed through Config.attributes because these tests run against
    in-memory SQLite, where letting Alembic build its own engine would migrate a different database.
    """
    with engine.begin() as connection:
        alembic_config = alembic_config_for_tests()
        alembic_config.attributes["connection"] = connection
        command.upgrade(alembic_config, "head")


class RecordingPortalEmailSender:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.app: main.FastAPI | None = None
        self.challenge_was_committed = False
        self.messages: list[dict[str, object]] = []

    def send_code(
        self,
        *,
        recipient: str,
        code: str,
        expires_in_seconds: int,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        # Same signature as PortalEmailSender: a sign-in in another language passes `locale`.
        if self.app is not None:
            with self.app.state.session_factory() as session:
                self.challenge_was_committed = (
                    session.scalar(select(PatientPortalMfaChallenge.id)) is not None
                )
        message: dict[str, object] = {
            "recipient": recipient,
            "code": code,
            "expires_in_seconds": expires_in_seconds,
        }
        # Recorded only when it is not the default: English sign-ins record what they did before.
        if locale != DEFAULT_OUTBOUND_LOCALE:
            message["locale"] = locale
        self.messages.append(message)
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_password_reset(
        self,
        *,
        recipient: str,
        reset_url: str,
        expires_in_seconds: int,
        message_id: str | None = None,
    ) -> None:
        message: dict[str, object] = {
            "recipient": recipient,
            "reset_url": reset_url,
            "expires_in_seconds": expires_in_seconds,
        }
        if message_id is not None:
            message["message_id"] = message_id
        self.messages.append(message)
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_contact_change_notice(self, *, recipient: str, message_id: str | None = None) -> None:
        message: dict[str, object] = {
            "recipient": recipient,
            "type": "contact_change_notice",
        }
        if message_id is not None:
            message["message_id"] = message_id
        self.messages.append(message)
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_booking_prompt_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        message: dict[str, object] = {
            "recipient": recipient,
            "sign_in_url": sign_in_url,
            "type": "booking_prompt_notice",
        }
        if message_id is not None:
            message["message_id"] = message_id
        if locale != DEFAULT_OUTBOUND_LOCALE:
            message["locale"] = locale
        self.messages.append(message)
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_booking_prompt_update_notice(
        self,
        *,
        recipient: str,
        sign_in_url: str,
        message_id: str | None = None,
        locale: str = DEFAULT_OUTBOUND_LOCALE,
    ) -> None:
        message: dict[str, object] = {
            "recipient": recipient,
            "sign_in_url": sign_in_url,
            "type": "booking_prompt_update_notice",
        }
        if message_id is not None:
            message["message_id"] = message_id
        if locale != DEFAULT_OUTBOUND_LOCALE:
            message["locale"] = locale
        self.messages.append(message)
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_email_change_confirmation(
        self,
        *,
        recipient: str,
        confirmation_url: str,
        expires_in_seconds: int,
    ) -> None:
        self.messages.append(
            {
                "recipient": recipient,
                "type": "email_change_confirmation",
                "confirmation_url": confirmation_url,
                "expires_in_seconds": expires_in_seconds,
            }
        )
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")

    def send_email_change_requested_notice(self, *, recipient: str) -> None:
        self.messages.append({"recipient": recipient, "type": "email_change_requested_notice"})
        if self.fail:
            raise PortalEmailDeliveryError("simulated delivery failure")


class RecordingPortalSmsSender:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.messages: list[dict[str, object]] = []

    def send_code(
        self,
        *,
        recipient: str,
        code: str,
        expires_in_seconds: int,
    ) -> None:
        self.messages.append(
            {
                "recipient": recipient,
                "code": code,
                "expires_in_seconds": expires_in_seconds,
            }
        )
        if self.fail:
            raise PortalSmsDeliveryError("simulated delivery failure")


def dev_admin_headers(
    token: str = DEV_ADMIN_TOKEN,
    *,
    actor: str = "CarlosDoc",
) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        web_support.DEV_ADMIN_ACTOR_HEADER: actor,
    }


def get_csrf_token(client: TestClient) -> str:
    response = client.get("/")
    match = CSRF_TOKEN_PATTERN.search(response.text)

    assert response.status_code == 200
    assert match is not None
    csrf_token = match.group(1)
    assert response.cookies.get(web_support.CSRF_COOKIE_NAME) == csrf_token
    return csrf_token


def csrf_token_from_response(response: object) -> str:
    match = CSRF_TOKEN_PATTERN.search(str(getattr(response, "text", "")))
    assert match is not None
    return match.group(1)


def parse_response_datetime(value: str) -> datetime:
    parsed_datetime = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed_datetime.tzinfo is None:
        return parsed_datetime.replace(tzinfo=UTC)
    return parsed_datetime


def seeded_invite_request(**overrides: object) -> dict[str, object]:
    request_payload: dict[str, object] = {
        "demographic_no": 1234,
        "email": SEEDED_INVITE_EMAIL,
        "date_of_birth": SEEDED_INVITE_DOB,
        "health_card_number": SEEDED_INVITE_HCN,
    }
    request_payload.update(overrides)
    return request_payload


def seeded_identity_proof(**overrides: object) -> IdentityProof:
    proof_values: dict[str, object] = {
        "email": SEEDED_INVITE_EMAIL,
        "date_of_birth": datetime.fromisoformat(SEEDED_INVITE_DOB).date(),
        "health_card_number": SEEDED_INVITE_HCN,
    }
    proof_values.update(overrides)
    return IdentityProof(**proof_values)


def create_service_invite(
    session: Session,
    demographic_no: int = 1234,
    actor: str = "CarlosDoc",
    *,
    clinic_id: str = "default",
    identity_proof: IdentityProof | None = None,
) -> tuple[PatientPortalInvite, str]:
    return create_invite(
        session,
        demographic_no,
        actor,
        identity_proof=identity_proof or seeded_identity_proof(),
        proof_secret=IDENTITY_PROOF_SECRET,
        clinic_id=clinic_id,
    )


def activation_request(invite_code: str, **overrides: object) -> dict[str, object]:
    request_payload: dict[str, object] = {
        "invite_code": invite_code,
        "email": f" {SEEDED_INVITE_EMAIL.upper()} ",
        "date_of_birth": SEEDED_INVITE_DOB,
        "health_card_number": "ABCD-1234 5678",
        "username": "Patient.User",
        "password": STRONG_PASSWORD,
    }
    request_payload.update(overrides)
    return request_payload


def activate_seeded_patient_account(
    app: main.FastAPI,
    client: TestClient,
    *,
    username: str = "patient.user",
    password: str = STRONG_PASSWORD,
    demographic_no: int = 1234,
    email: str = SEEDED_INVITE_EMAIL,
    health_card_number: str = SEEDED_INVITE_HCN,
) -> int:
    create_response = client.post(
        "/dev/admin/invites",
        headers=dev_admin_headers(),
        json=seeded_invite_request(
            demographic_no=demographic_no,
            email=email,
            health_card_number=health_card_number,
        ),
    )
    assert create_response.status_code == 201
    activate_response = client.post(
        "/auth/activate",
        json=activation_request(
            create_response.json()["invite_token"],
            username=username,
            password=password,
            email=email,
            health_card_number=health_card_number,
        ),
    )
    assert activate_response.status_code == 201
    with app.state.session_factory() as session:
        account_id = session.scalar(
            select(PatientPortalAccount.id).where(PatientPortalAccount.username == username)
        )
    assert account_id is not None
    return account_id


def browser_sign_in_seeded_patient(app: main.FastAPI, client: TestClient) -> int:
    account_id = activate_seeded_patient_account(app, client)
    csrf_token = get_csrf_token(client)
    login_response = client.post(
        "/auth/login",
        data={
            "csrf_token": csrf_token,
            "username": "patient.user",
            "password": STRONG_PASSWORD,
        },
    )

    assert login_response.status_code == 200
    assert "Sign-in code" in login_response.text
    assert web_support.PORTAL_SESSION_COOKIE_NAME not in login_response.cookies
    mfa_challenge_token_match = MFA_CHALLENGE_TOKEN_PATTERN.search(login_response.text)
    csrf_token_match = CSRF_TOKEN_PATTERN.search(login_response.text)
    assert mfa_challenge_token_match is not None
    assert csrf_token_match is not None

    verify_response = client.post(
        "/auth/mfa/verify",
        data={
            "csrf_token": csrf_token_match.group(1),
            "mfa_challenge_token": mfa_challenge_token_match.group(1),
            "code": sent_mfa_code(app),
        },
        follow_redirects=False,
    )

    assert verify_response.status_code == 303
    assert verify_response.headers["location"] == "/portal"
    set_cookie_header = verify_response.headers.get("set-cookie", "")
    assert web_support.PORTAL_SESSION_COOKIE_NAME in verify_response.cookies
    assert f"{web_support.PORTAL_SESSION_COOKIE_NAME}=" in set_cookie_header
    assert "HttpOnly" in set_cookie_header
    assert "Path=/portal" in set_cookie_header
    assert "SameSite=strict" in set_cookie_header
    return account_id


def sign_in_patient_api_session(
    client: TestClient,
    *,
    username: str = "patient.user",
    password: str = STRONG_PASSWORD,
) -> str:
    login_response = client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert login_response.status_code == 200
    login_payload = login_response.json()
    verify_response = client.post(
        "/auth/mfa/verify",
        json={
            "mfa_challenge_token": login_payload["mfa_challenge_token"],
            "code": sent_mfa_code(client.app),
        },
    )

    assert verify_response.status_code == 200
    return str(verify_response.json()["session_token"])


def bearer_headers(session_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {session_token}"}


def expire_email_mfa_cooldown(app) -> None:
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
        assert account is not None
        assert account.last_mfa_email_sent_at is not None
        account.last_mfa_email_sent_at -= timedelta(seconds=61)
        session.commit()


class FailingNoticeSender:
    """A sender whose advisory notices fail, used to pin what a failed alarm must do."""

    def __init__(self, *, fail_confirmation: bool = False) -> None:
        self.fail_confirmation = fail_confirmation
        # Only the codes are kept, so a test can sign in with what was emailed (#135).
        self.messages: list[dict[str, object]] = []

    def send_code(self, **kwargs: object) -> None:
        self.messages.append(dict(kwargs))

    def send_password_reset(self, **kwargs: object) -> None:
        return None

    def send_contact_change_notice(self, **kwargs: object) -> None:
        raise PortalEmailDeliveryError("portal email delivery failed")

    def send_email_change_requested_notice(self, **kwargs: object) -> None:
        raise PortalEmailDeliveryError("portal email delivery failed")

    def send_email_change_confirmation(self, **kwargs: object) -> None:
        if self.fail_confirmation:
            raise PortalEmailDeliveryError("portal email delivery failed")
        return None


def run_with_email_sender(sender: object, action):
    original_builder = main.build_portal_email_sender
    main.build_portal_email_sender = lambda settings: sender
    try:
        return action()
    finally:
        main.build_portal_email_sender = original_builder


def submit_contact_change(app, client, **overrides: str):
    csrf_token = CSRF_TOKEN_PATTERN.search(client.get("/portal/account").text)
    assert csrf_token is not None
    return client.post(
        "/portal/account/contact",
        data={
            "csrf_token": csrf_token.group(1),
            "current_password": STRONG_PASSWORD,
            "email": "replacement.patient@example.com",
            "phone_number": "",
            **overrides,
        },
        follow_redirects=False,
    )


def _sample_mfa_delivery() -> MfaChallengeDelivery:
    return MfaChallengeDelivery(
        challenge_id=1,
        challenge_token="challenge-token",
        code="123456",
        delivery_method="email",
        destination="patient@example.com",
        available_delivery_methods=("email",),
        expires_at=utc_now(),
        expected_code_hash="c" * 64,
    )


def _template_variable_names(template_name: str) -> set[str]:
    """Top-level names a template (and its includes) reads, per Jinja's own parser."""
    environment = web_support.templates.env
    source, _, _ = environment.loader.get_source(environment, template_name)
    names = meta.find_undeclared_variables(environment.parse(source))
    for included in meta.find_referenced_templates(environment.parse(source)):
        if included is not None:
            names |= _template_variable_names(included)
    return names


def request_seeded_email_change(
    app,
    client: TestClient,
    sender: RecordingPortalEmailSender,
    *,
    email: str = "replacement.patient@example.com",
) -> str:
    """Submit a contact change and return the confirmation token from the delivered link."""
    account_response = client.get("/portal/account")
    response = client.post(
        "/portal/account/contact",
        data={
            "csrf_token": csrf_token_from_response(account_response),
            "email": email,
            "phone_number": "",
            "current_password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    confirmation = next(
        message
        for message in reversed(sender.messages)
        if message.get("type") == "email_change_confirmation"
    )
    return str(confirmation["confirmation_url"]).partition("#token=")[2]


def confirm_seeded_email_change(client: TestClient, confirmation_token: str):
    confirmation_page = client.get("/auth/email-change/confirm")
    return client.post(
        "/auth/email-change/confirm",
        data={
            "csrf_token": csrf_token_from_response(confirmation_page),
            "reset_token": confirmation_token,
        },
    )
