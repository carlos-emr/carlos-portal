import os
import re
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import date, timedelta
from threading import Barrier, Event, Lock
from uuid import uuid4

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, func, inspect, select, text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from carlos_patient_portal import booking_choices
from carlos_patient_portal.account_settings import (
    CONTACT_UPDATE_OUTCOME_CONFIRMATION_REQUIRED,
    AccountSettingsStepUpError,
    EmailChangeTokenInvalidError,
    confirm_email_change,
    confirm_phone_change,
    update_account_contact,
    update_account_mfa_method,
)
from carlos_patient_portal.auth import (
    create_patient_session,
    hash_auth_token,
    set_patient_account_access,
)
from carlos_patient_portal.booking_choices import (
    BookingChoiceUnavailableError,
    BookingSlotUnavailableError,
    cancel_pending_choices_for_account,
    choose_offered_slot,
    decline_offered_slots,
    record_choice_result,
)
from carlos_patient_portal.booking_offers import OfferedSlotSpec
from carlos_patient_portal.booking_prompts import (
    BookingPromptAccountUnavailableError,
    BookingPromptNotFoundError,
    BookingPromptNotice,
    create_booking_prompt,
)
from carlos_patient_portal.config import Settings
from carlos_patient_portal.credentials import hash_password
from carlos_patient_portal.database import create_portal_engine
from carlos_patient_portal.delivery_outbox import (
    enqueue_contact_change_delivery,
    process_one_delivery,
)
from carlos_patient_portal.identity import IdentityProof
from carlos_patient_portal.invites import (
    InviteNotFoundError,
    InvitePreparationConflictError,
    PendingInviteExistsError,
    activate_prepared_invite,
    create_invite,
    get_invite,
    prepare_create_invite,
    prepare_resend_invite,
)
from carlos_patient_portal.job_identity import CarlosJobRefusal, JobPrincipal, consume_job_assertion
from carlos_patient_portal.main import auth_policy_from_settings, create_app
from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_ACTIVE,
    CONTACT_REVIEW_STATUS_PENDING,
    EMAIL_CHANGE_STATUS_PENDING,
    OUTBOX_STATUS_DELIVERED,
    OUTBOX_STATUS_PENDING,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalBookingChoice,
    PatientPortalBookingOfferedSlot,
    PatientPortalBookingPrompt,
    PatientPortalContactReviewRequest,
    PatientPortalEmailChangeRequest,
    PatientPortalInvite,
    PatientPortalOutboundDelivery,
    PatientPortalSession,
    PatientPortalSignupCardAttempt,
    PatientPortalSignupRequest,
    PatientPortalStaffAssertionUse,
    utc_now,
)
from carlos_patient_portal.preflight import (
    query_declared_database_roles,
    query_runtime_database_allowlist,
    query_runtime_role_policy,
)
from carlos_patient_portal.self_signup import (
    SelfSignupPolicy,
    SignupQueueFullError,
    SignupRequestDetails,
    hash_signup_client,
    hash_signup_health_card,
    submit_signup_request,
)
from carlos_patient_portal.signup_claims import (
    SignupResultConflictError,
    claim_signup_requests,
    record_signup_result,
)
from carlos_patient_portal.staff_identity import (
    CarlosServiceAuthenticationError,
    StaffPrincipal,
    consume_staff_assertion,
)
from carlos_patient_portal.token_keys import PortalTokenKeys
from tests.support import (
    TEST_STAFF_ASSERTION_PUBLIC_KEY,
    RecordingPortalEmailSender,
    alembic_config_for_tests,
    carlos_staff_headers,
    sent_reset_token,
)

POSTGRES_URL = os.getenv("PORTAL_TEST_POSTGRES_URL")
INTERNAL_TOKEN = "i" * 32
POSTGRES_PATIENT_PASSWORD = "".join(("Postgres", "2026", "!!"))
POSTGRES_RESET_PASSWORD = "".join(("ResetPostgres", "2026", "!!"))
WRONG_PASSWORD = "".join(("Wrong", "2026", "!!"))

pytestmark = pytest.mark.skipif(
    POSTGRES_URL is None,
    reason="PORTAL_TEST_POSTGRES_URL is required for PostgreSQL integration tests",
)


def request_with_fresh_client(app, method: str, path: str, **kwargs):
    client = TestClient(app)
    try:
        return client.request(method, path, **kwargs)
    finally:
        client.close()


def test_postgresql_runtime_role_cannot_rewrite_or_delete_audit_events() -> None:
    """Exercise the deployment grant model against the real audit table."""
    assert POSTGRES_URL is not None
    engine = create_portal_engine(POSTGRES_URL)
    owner_role = "portal_test_audit_owner"
    runtime_role = "portal_test_runtime"
    incoming_role = "portal_test_runtime_member"
    runtime_password = "portal-test-runtime-password"
    runtime_engine = None
    original_owner = ""
    database_name = ""
    public_schema_usage = False
    public_schema_create = False
    public_database_temporary = False
    try:
        with engine.begin() as connection:
            database_name = str(connection.scalar(text("select current_database()")))
            original_owner = str(
                connection.scalar(
                    text(
                        "select pg_get_userbyid(relowner) from pg_class "
                        "where oid = 'public.patient_portal_audit_events'::regclass"
                    )
                )
            )
            public_schema_privileges = set(
                connection.scalars(
                    text(
                        "select acl.privilege_type "
                        "from pg_namespace n "
                        "cross join lateral aclexplode(n.nspacl) acl "
                        "where n.nspname = 'public' and acl.grantee = 0"
                    )
                )
            )
            public_schema_usage = "USAGE" in public_schema_privileges
            public_schema_create = "CREATE" in public_schema_privileges
            public_database_temporary = bool(
                connection.scalar(
                    text(
                        "select exists ("
                        "select 1 from pg_database d "
                        "cross join lateral aclexplode("
                        "coalesce(d.datacl, acldefault('d', d.datdba))"
                        ") acl "
                        "where d.datname = current_database() "
                        "and acl.grantee = 0 "
                        "and acl.privilege_type = 'TEMPORARY'"
                        ")"
                    )
                )
            )
            quoted_database = engine.dialect.identifier_preparer.quote(database_name)
            connection.execute(text(f"REVOKE TEMPORARY ON DATABASE {quoted_database} FROM PUBLIC"))
            connection.execute(text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
            connection.execute(text(f'DROP ROLE IF EXISTS "{incoming_role}"'))
            connection.execute(text(f'DROP ROLE IF EXISTS "{runtime_role}"'))
            connection.execute(text(f'DROP ROLE IF EXISTS "{owner_role}"'))
            connection.execute(text(f'CREATE ROLE "{owner_role}" NOLOGIN'))
            connection.execute(
                text(f"CREATE ROLE \"{runtime_role}\" LOGIN PASSWORD '{runtime_password}'")
            )
            connection.execute(
                text(f'GRANT CONNECT ON DATABASE {quoted_database} TO "{runtime_role}"')
            )
            connection.execute(text(f'GRANT USAGE ON SCHEMA public TO "{runtime_role}"'))
            connection.execute(text(f'GRANT SELECT ON public.alembic_version TO "{runtime_role}"'))
            connection.execute(
                text(f'ALTER TABLE public.patient_portal_audit_events OWNER TO "{owner_role}"')
            )
            connection.execute(
                text(
                    f"GRANT SELECT, INSERT ON public.patient_portal_audit_events "
                    f'TO "{runtime_role}"'
                )
            )
            connection.execute(
                text(
                    f"GRANT USAGE, SELECT ON SEQUENCE patient_portal_audit_events_id_seq "
                    f'TO "{runtime_role}"'
                )
            )

        runtime_url = make_url(POSTGRES_URL).set(
            username=runtime_role,
            password=runtime_password,
        )
        runtime_engine = create_portal_engine(runtime_url.render_as_string(hide_password=False))
        with Session(runtime_engine) as session:
            assert query_runtime_role_policy(
                session,
                schema_owner_role=owner_role,
            ).passed

        with engine.connect() as connection:
            connection.execute(text(f'SET LOCAL ROLE "{runtime_role}"'))
            with Session(bind=connection) as session:
                changed_session_role_check = query_runtime_role_policy(
                    session,
                    schema_owner_role=owner_role,
                )
                assert not changed_session_role_check.passed
                assert "session_role_changed" in changed_session_role_check.detail

        with engine.begin() as connection:
            connection.execute(text(f'GRANT "{owner_role}" TO "{runtime_role}"'))
        with Session(runtime_engine) as session:
            inherited_role_check = query_runtime_role_policy(
                session,
                schema_owner_role=owner_role,
            )
            assert not inherited_role_check.passed
            assert "role_membership" in inherited_role_check.detail
        with engine.begin() as connection:
            connection.execute(text(f'REVOKE "{owner_role}" FROM "{runtime_role}"'))

        with engine.begin() as connection:
            connection.execute(text(f'CREATE ROLE "{incoming_role}" NOLOGIN'))
            connection.execute(text(f'GRANT "{runtime_role}" TO "{incoming_role}"'))
        with Session(runtime_engine) as session:
            inherited_runtime_check = query_runtime_role_policy(
                session,
                schema_owner_role=owner_role,
            )
            assert not inherited_runtime_check.passed
            assert "role_membership" in inherited_runtime_check.detail
        with engine.begin() as connection:
            connection.execute(text(f'DROP ROLE "{incoming_role}"'))

        with runtime_engine.begin() as connection:
            event_id = connection.scalar(
                text(
                    "insert into patient_portal_audit_events "
                    "(event_type, outcome, actor_type, created_at) "
                    "values ('login', 'success', 'system', now()) returning id"
                )
            )
        for statement in (
            "update patient_portal_audit_events set outcome = 'failure' where id = :event_id",
            "delete from patient_portal_audit_events where id = :event_id",
            "update alembic_version set version_num = version_num",
            "delete from alembic_version",
        ):
            with runtime_engine.connect() as connection, pytest.raises(DBAPIError):
                connection.execute(text(statement), {"event_id": event_id})
    finally:
        if runtime_engine is not None:
            runtime_engine.dispose()
        if original_owner:
            quoted_owner = engine.dialect.identifier_preparer.quote(original_owner)
            with engine.begin() as connection:
                connection.execute(
                    text(f"ALTER TABLE public.patient_portal_audit_events OWNER TO {quoted_owner}")
                )
                connection.execute(text(f'DROP ROLE IF EXISTS "{incoming_role}"'))
                connection.execute(text(f'DROP OWNED BY "{runtime_role}"'))
                connection.execute(text(f'DROP ROLE IF EXISTS "{runtime_role}"'))
                connection.execute(text(f'DROP OWNED BY "{owner_role}"'))
                connection.execute(text(f'DROP ROLE IF EXISTS "{owner_role}"'))
                if public_schema_usage:
                    connection.execute(text("GRANT USAGE ON SCHEMA public TO PUBLIC"))
                if public_schema_create:
                    connection.execute(text("GRANT CREATE ON SCHEMA public TO PUBLIC"))
                if public_database_temporary and database_name:
                    quoted_database = engine.dialect.identifier_preparer.quote(database_name)
                    connection.execute(
                        text(f"GRANT TEMPORARY ON DATABASE {quoted_database} TO PUBLIC")
                    )
        engine.dispose()


def clean_postgresql_database() -> None:
    assert POSTGRES_URL is not None
    engine = create_portal_engine(POSTGRES_URL)
    try:
        table_names = [
            name for name in inspect(engine).get_table_names() if name.startswith("patient_portal_")
        ]
        if table_names:
            quoted_names = ", ".join(f'"{name}"' for name in table_names)
            with engine.begin() as connection:
                connection.execute(text(f"TRUNCATE TABLE {quoted_names} CASCADE"))
    finally:
        engine.dispose()


def test_postgresql_database_preflight_catalog_queries_run_and_name_their_checks() -> None:
    """The allowlist and declared-role preflight SQL runs on a real PostgreSQL catalog.

    Their evaluators are unit-tested on made-up rows; nothing else sends their SQL to PostgreSQL,
    so a catalog function or column that a PostgreSQL version does not have would only show on a
    deployment. The connecting test account is not the runtime role, so what these report is not
    asserted beyond what the roles named here cannot be: declared roles that do not exist.
    """
    assert POSTGRES_URL is not None
    engine = create_portal_engine(POSTGRES_URL)
    try:
        with Session(engine) as session:
            allowlist = query_runtime_database_allowlist(session)
            declared = query_declared_database_roles(
                session,
                schema_owner_role="portal_test_no_such_owner",
                maintenance_role="portal_test_no_such_maintenance",
            )
    finally:
        engine.dispose()
    assert allowlist.name == "runtime_database_allowlist"
    assert isinstance(allowlist.passed, bool)
    # Two declared roles are not there, so the roles cannot all be declared valid (the control:
    # the query read the catalog and the evaluator saw a false value, not a missing one).
    assert declared.name == "declared_database_roles"
    assert not declared.passed
    assert "declared_roles_valid" in declared.detail


def test_postgresql_consumes_one_staff_assertion_once_across_workers() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    assertion_id = str(uuid4())
    principal = StaffPrincipal(
        provider_id="postgres-provider",
        display_name="PostgreSQL Test",
        clinic_id="postgres-clinic",
        permissions=frozenset({"portal.contact.review"}),
        assertion_id=assertion_id,
        assertion_expires_at=int((utc_now() + timedelta(minutes=1)).timestamp()),
        request_bound=True,
    )
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def consume_from_worker() -> str:
        barrier.wait(timeout=10)
        try:
            consume_staff_assertion(session_factory, principal)
            return "accepted"
        except CarlosServiceAuthenticationError:
            return "replayed"

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = sorted(executor.map(lambda _: consume_from_worker(), range(2)))
        with Session(engine) as session:
            stored_ids = list(session.scalars(select(PatientPortalStaffAssertionUse.assertion_id)))

        assert results == ["accepted", "replayed"]
        assert stored_ids == [assertion_id]
    finally:
        engine.dispose()


def test_postgresql_consumes_one_job_assertion_once_across_workers() -> None:
    """Two portal workers receiving the same job call at once: one runs it, one is a replay."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    principal = JobPrincipal(
        job="booking-sync",
        display_name="Clinic booking",
        clinic_id="postgres-clinic",
        permission="portal.booking_prompt.sync",
        key_id="booking-sync-postgres",
        assertion_id=str(uuid4()),
        assertion_expires_at=int((utc_now() + timedelta(minutes=1)).timestamp()),
    )
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def consume_from_worker() -> str:
        barrier.wait(timeout=10)
        try:
            consume_job_assertion(session_factory, principal)
            return "accepted"
        except CarlosJobRefusal as refusal:
            return refusal.code

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = sorted(executor.map(lambda _: consume_from_worker(), range(2)))
        with Session(engine) as session:
            stored_ids = list(session.scalars(select(PatientPortalStaffAssertionUse.assertion_id)))

        assert results == ["accepted", "replay"]
        assert stored_ids == [principal.assertion_id]
    finally:
        engine.dispose()


def staff_headers(*permissions: str) -> dict[str, str]:
    return carlos_staff_headers(
        *(permissions or ("portal.invite.manage",)),
        token=INTERNAL_TOKEN,
        clinic_id="postgres-clinic",
        provider_id="postgres-provider",
        provider_name="PostgreSQL Test",
    )


def postgres_settings(**overrides: object) -> Settings:
    assert POSTGRES_URL is not None
    values = {
        "environment": "development",
        "clinic_id": "postgres-clinic",
        "clinic_name": "PostgreSQL Clinic",
        "database_url": POSTGRES_URL,
        "session_secret": "s" * 32,
        "internal_api_token": INTERNAL_TOKEN,
        "internal_staff_assertion_public_key": TEST_STAFF_ASSERTION_PUBLIC_KEY,
        "identity_proof_secret": "p" * 32,
        "audit_hash_secret": "a" * 32,
        "unlock_secret_encryption_secret": "u" * 32,
        **overrides,
    }
    return Settings(**values)


def postgres_session_token_secret(settings: Settings) -> str:
    """The session-token key the app derives, for tests that mint a session out of band.

    Sessions created here are then read back through the running app, so the key has to be the
    derived one rather than the raw configured secret.
    """
    assert settings.session_secret is not None
    return PortalTokenKeys.derive(settings.session_secret.get_secret_value()).session


def postgres_email_change_token_secret(settings: Settings) -> str:
    """The email-change key the app derives, for tests calling the service directly.

    These tests drive `update_account_contact`/`confirm_email_change` on their own sessions rather
    than through a route, so they have to derive the same key the route would pass.
    """
    assert settings.session_secret is not None
    return PortalTokenKeys.derive(settings.session_secret.get_secret_value()).email_change


def insert_postgres_account(*, username: str, demographic_no: int) -> int:
    assert POSTGRES_URL is not None
    engine = create_portal_engine(POSTGRES_URL)
    try:
        now = utc_now()
        with Session(engine) as session:
            account = PatientPortalAccount(
                clinic_id="postgres-clinic",
                demographic_no=demographic_no,
                username=username,
                email=f"{username}@example.com",
                preferred_mfa_method="email",
                password_hash=hash_password(POSTGRES_PATIENT_PASSWORD),
                status=ACCOUNT_STATUS_ACTIVE,
                created_at=now,
                updated_at=now,
                password_updated_at=now,
            )
            session.add(account)
            session.commit()
            return account.id
    finally:
        engine.dispose()


def test_postgresql_password_reset_and_contact_update_serialize_without_deadlock() -> None:
    """Two writers contending for one account row must serialize, not deadlock.

    The contact change here is phone-only on purpose. That is the branch that still applies
    immediately and still revokes pending reset tokens, so exactly one of the two operations can
    win — which is the mutual exclusion this test exists to pin. An email change now defers all of
    that to confirmation and would let both succeed; that path is covered separately below.
    """
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(
        username="reset.patient",
        demographic_no=5234,
    )
    settings = postgres_settings()
    sender = RecordingPortalEmailSender()
    app = create_app(settings, email_sender=sender)
    client = TestClient(app)
    reset_request = client.post(
        "/auth/password-reset/request",
        json={
            "username": "reset.patient",
            "email": "reset.patient@example.com",
        },
    )
    assert reset_request.status_code == 202
    reset_token = sent_reset_token(sender)
    assert reset_token

    engine = create_portal_engine(POSTGRES_URL)
    barrier = Barrier(2)

    def update_contact() -> str:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            barrier.wait(timeout=10)
            try:
                contact_update = update_account_contact(
                    session,
                    account,
                    current_password=POSTGRES_PATIENT_PASSWORD,
                    email="reset.patient@example.com",
                    phone_number="+15550001234",
                    max_failed_password_attempts=10,
                    email_change_token_secret=postgres_email_change_token_secret(settings),
                    email_change_token_ttl=timedelta(days=1),
                    phone_change_code_ttl=timedelta(minutes=10),
                )
                assert contact_update.phone_confirmation_code is not None
                confirm_phone_change(
                    session,
                    account,
                    code=contact_update.phone_confirmation_code,
                    token_secret=postgres_email_change_token_secret(settings),
                    max_failed_attempts=10,
                    code_ttl=timedelta(minutes=10),
                )
            except AccountSettingsStepUpError:
                session.rollback()
                return "step_up_failed"
            session.commit()
            return "updated"

    def complete_reset() -> int:
        barrier.wait(timeout=10)
        response = client.post(
            "/auth/password-reset/complete",
            json={
                "reset_token": reset_token,
                "new_password": POSTGRES_RESET_PASSWORD,
            },
        )
        return response.status_code

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            contact_future = executor.submit(update_contact)
            reset_future = executor.submit(complete_reset)
            contact_result = contact_future.result(timeout=15)
            reset_status = reset_future.result(timeout=15)
        assert (contact_result, reset_status) in {
            ("updated", 400),
            ("step_up_failed", 200),
        }
    finally:
        engine.dispose()


def test_postgresql_serializes_invite_and_login_security_updates() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    app = create_app(postgres_settings(auth_max_failed_password_attempts=5))
    client = TestClient(app)
    invite_payload = {
        "demographic_no": 1234,
        "email": "postgres.patient@example.com",
        "date_of_birth": "1980-05-20",
        "health_card_number": "ABCD 1234-5678",
    }

    with ThreadPoolExecutor(max_workers=2) as executor:
        invite_responses = list(
            executor.map(
                lambda _: request_with_fresh_client(
                    app,
                    "POST",
                    "/internal/carlos/patients/1234/invites",
                    headers=staff_headers(),
                    json=invite_payload,
                ),
                range(2),
            )
        )
    assert sorted(response.status_code for response in invite_responses) == [201, 409]
    invite_token = next(
        response.json()["invite_token"]
        for response in invite_responses
        if response.status_code == 201
    )
    activation = client.post(
        "/auth/activate",
        json={
            "invite_code": invite_token,
            "email": invite_payload["email"],
            "date_of_birth": invite_payload["date_of_birth"],
            "health_card_number": invite_payload["health_card_number"],
            "username": "postgres.patient",
            "password": POSTGRES_PATIENT_PASSWORD,
        },
    )
    assert activation.status_code == 201

    with ThreadPoolExecutor(max_workers=6) as executor:
        login_responses = list(
            executor.map(
                lambda _: request_with_fresh_client(
                    app,
                    "POST",
                    "/auth/login",
                    json={"username": "postgres.patient", "password": WRONG_PASSWORD},
                ),
                range(6),
            )
        )
    assert all(response.status_code == 401 for response in login_responses)

    engine = create_portal_engine(POSTGRES_URL)
    try:
        with Session(engine) as session:
            account = session.scalar(
                select(PatientPortalAccount).where(
                    PatientPortalAccount.username == "postgres.patient"
                )
            )
            assert account is not None
            assert account.failed_login_count >= 5
            assert account.locked_at is not None
    finally:
        engine.dispose()

    locked_login = client.post(
        "/auth/login",
        json={
            "username": "postgres.patient",
            "password": POSTGRES_PATIENT_PASSWORD,
        },
    )
    assert locked_login.status_code == 423


def test_postgresql_serializes_account_settings_failures_and_session_reads() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(
        username="settings.patient",
        demographic_no=2234,
    )
    engine = create_portal_engine(POSTGRES_URL)
    barrier = Barrier(6)

    def fail_step_up() -> None:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            barrier.wait(timeout=10)
            try:
                update_account_mfa_method(
                    session,
                    account,
                    current_password=WRONG_PASSWORD,
                    preferred_mfa_method="email",
                    max_failed_password_attempts=5,
                )
            except AccountSettingsStepUpError:
                session.commit()

    try:
        with Session(engine) as session:
            now = utc_now()
            session.add(
                PatientPortalSession(
                    account_id=account_id,
                    token_hash="f" * 64,
                    created_at=now,
                    last_seen_at=now,
                    expires_at=now.replace(year=now.year + 1),
                )
            )
            session.commit()
        with ThreadPoolExecutor(max_workers=6) as executor:
            list(executor.map(lambda _: fail_step_up(), range(6)))
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            portal_session = session.scalar(
                select(PatientPortalSession).where(PatientPortalSession.account_id == account_id)
            )
            assert account is not None
            assert account.failed_login_count >= 5
            assert account.locked_at is not None
            assert portal_session is not None
            assert portal_session.revoked_at is not None
    finally:
        engine.dispose()


def test_postgresql_allows_concurrent_reads_for_one_patient_session() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(
        username="session.patient",
        demographic_no=2734,
    )
    settings = postgres_settings()
    app = create_app(settings)
    engine = create_portal_engine(POSTGRES_URL)
    try:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            session_token = create_patient_session(
                session,
                account,
                policy=auth_policy_from_settings(settings),
                session_token_secret=postgres_session_token_secret(settings),
                now=utc_now(),
            )
            session.commit()

        def read_session() -> int:
            response = request_with_fresh_client(
                app,
                "GET",
                "/auth/session",
                headers={"Authorization": f"Bearer {session_token}"},
            )
            return response.status_code

        with ThreadPoolExecutor(max_workers=8) as executor:
            statuses = list(executor.map(lambda _: read_session(), range(16)))

        assert statuses == [200] * 16
    finally:
        engine.dispose()


def test_postgresql_activation_limit_and_mfa_delivery_reservation_are_atomic() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    release_delivery = Event()
    delivery_started = Event()

    class BlockingEmailSender:
        def send_code(self, **_: object) -> None:
            delivery_started.set()
            assert release_delivery.wait(timeout=15)

        def send_password_reset(self, **_: object) -> None:
            return None

        def send_contact_change_notice(self, **_: object) -> None:
            return None

    app = create_app(
        postgres_settings(
            activation_max_failures_per_invite=2,
            activation_max_failures_per_client=50,
        ),
        email_sender=BlockingEmailSender(),
    )
    client = TestClient(app)
    invite_payload = {
        "demographic_no": 3234,
        "email": "activation.patient@example.com",
        "date_of_birth": "1980-05-20",
        "health_card_number": "ABCD 1234-5678",
    }
    invite = client.post(
        "/internal/carlos/patients/3234/invites",
        headers=staff_headers(),
        json=invite_payload,
    )
    invite_token = invite.json()["invite_token"]
    invalid_activation = {
        "invite_code": invite_token,
        "email": invite_payload["email"],
        "date_of_birth": invite_payload["date_of_birth"],
        "health_card_number": "WRONG 1234",
        "username": "activation.patient",
        "password": POSTGRES_PATIENT_PASSWORD,
    }

    with ThreadPoolExecutor(max_workers=6) as executor:
        responses = list(
            executor.map(
                lambda _: request_with_fresh_client(
                    app,
                    "POST",
                    "/auth/activate",
                    json=invalid_activation,
                ),
                range(6),
            )
        )
    assert sorted(response.status_code for response in responses) == [
        400,
        400,
        429,
        429,
        429,
        429,
    ]

    valid_activation = {
        **invalid_activation,
        "health_card_number": invite_payload["health_card_number"],
    }
    # Use a new invite because the failed-attempt budget is intentionally exhausted.
    second_invite_payload = {**invite_payload, "demographic_no": 3235}
    second_invite = client.post(
        "/internal/carlos/patients/3235/invites",
        headers=staff_headers(),
        json=second_invite_payload,
    )
    valid_activation.update(
        invite_code=second_invite.json()["invite_token"],
        username="mfa.patient",
    )
    assert client.post("/auth/activate", json=valid_activation).status_code == 201

    first_client = TestClient(app)
    second_client = TestClient(app)
    with ThreadPoolExecutor(max_workers=1) as executor:
        first_login = executor.submit(
            first_client.post,
            "/auth/login",
            json={
                "username": "mfa.patient",
                "password": POSTGRES_PATIENT_PASSWORD,
            },
        )
        assert delivery_started.wait(timeout=15)
        concurrent_login = second_client.post(
            "/auth/login",
            json={
                "username": "mfa.patient",
                "password": POSTGRES_PATIENT_PASSWORD,
            },
        )
        release_delivery.set()
        first_response = first_login.result(timeout=15)

    assert first_response.status_code == 200
    assert concurrent_login.status_code == 429


def test_postgresql_unlock_idempotency_and_contact_review_replacement() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(
        username="contact.patient",
        demographic_no=4234,
    )
    settings = postgres_settings()
    app = create_app(settings)
    secret_headers = staff_headers("portal.secret.manage")
    payload = {
        "source_reference": "concurrent-message",
        "secret_type": "email",
    }
    with ThreadPoolExecutor(max_workers=2) as executor:
        secret_responses = list(
            executor.map(
                lambda _: request_with_fresh_client(
                    app,
                    "POST",
                    "/internal/carlos/patients/4234/unlock-secrets",
                    headers=secret_headers,
                    json=payload,
                ),
                range(2),
            )
        )
    assert all(response.status_code == 201 for response in secret_responses)
    assert len({response.json()["id"] for response in secret_responses}) == 1
    assert len({response.json()["secret"] for response in secret_responses}) == 1

    engine = create_portal_engine(POSTGRES_URL)
    barrier = Barrier(2)

    def update_contact(index: int) -> None:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            barrier.wait(timeout=10)
            contact_update = update_account_contact(
                session,
                account,
                current_password=POSTGRES_PATIENT_PASSWORD,
                email="contact.patient@example.com",
                phone_number=f"+1555000{index:04d}",
                max_failed_password_attempts=10,
                email_change_token_secret=postgres_email_change_token_secret(settings),
                email_change_token_ttl=timedelta(days=1),
                phone_change_code_ttl=timedelta(minutes=10),
            )
            assert contact_update.phone_confirmation_code is not None
            confirm_phone_change(
                session,
                account,
                code=contact_update.phone_confirmation_code,
                token_secret=postgres_email_change_token_secret(settings),
                max_failed_attempts=10,
                code_ttl=timedelta(minutes=10),
            )
            session.commit()

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            list(executor.map(update_contact, range(2)))
        with Session(engine) as session:
            pending_count = session.scalar(
                select(func.count(PatientPortalContactReviewRequest.id)).where(
                    PatientPortalContactReviewRequest.account_id == account_id,
                    PatientPortalContactReviewRequest.status == CONTACT_REVIEW_STATUS_PENDING,
                )
            )
            assert pending_count == 1
    finally:
        engine.dispose()


def test_postgresql_concurrent_email_changes_leave_one_pending_confirmation() -> None:
    """Racing email-change requests must collapse to exactly one live confirmation link.

    `test_superseding_an_email_change_invalidates_the_link_already_sent` already pins the
    sequential case. What only PostgreSQL can pin is that it still holds when two writers arrive
    together: `request_email_change` serializes on `SELECT ... FOR UPDATE` over the pending row,
    and SQLite has no row locks to serialize with. Without it the two inserts race the
    `ux_pp_email_change_pending_account` partial unique index, and a patient who submitted twice
    ends up either holding two working links to two different addresses or seeing a 500.
    """
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(
        username="confirm.patient",
        demographic_no=4235,
    )
    settings = postgres_settings()
    token_secret = postgres_email_change_token_secret(settings)
    engine = create_portal_engine(POSTGRES_URL)
    barrier = Barrier(2)

    def request_change(index: int) -> str | None:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            barrier.wait(timeout=10)
            result = update_account_contact(
                session,
                account,
                current_password=POSTGRES_PATIENT_PASSWORD,
                email=f"confirm.patient.{index}@example.com",
                phone_number=None,
                max_failed_password_attempts=10,
                email_change_token_secret=token_secret,
                email_change_token_ttl=timedelta(days=1),
                phone_change_code_ttl=timedelta(minutes=10),
            )
            assert result.outcome == CONTACT_UPDATE_OUTCOME_CONFIRMATION_REQUIRED
            session.commit()
            return result.confirmation_token

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            tokens = list(executor.map(request_change, range(2)))

        with Session(engine) as session:
            pending_requests = list(
                session.scalars(
                    select(PatientPortalEmailChangeRequest).where(
                        PatientPortalEmailChangeRequest.account_id == account_id,
                        PatientPortalEmailChangeRequest.status == EMAIL_CHANGE_STATUS_PENDING,
                    )
                )
            )
            assert len(pending_requests) == 1
            # Neither address has touched the account: both MFA and password reset still deliver
            # to the address the patient proved at activation.
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            assert account.email == "confirm.patient@example.com"

        live_email = pending_requests[0].new_email
        # Which thread committed last is not deterministic, so identify the surviving link by its
        # stored hash rather than by thread index.
        live_token = next(
            token
            for token in tokens
            if token is not None
            and hash_auth_token(token_secret, "email_change", token)
            == pending_requests[0].token_hash
        )
        superseded_token = next(token for token in tokens if token != live_token)

        # The loser's link is dead even though the patient legitimately requested it.
        with Session(engine) as session:
            with pytest.raises(EmailChangeTokenInvalidError):
                confirm_email_change(
                    session,
                    confirmation_token=superseded_token,
                    token_secret=token_secret,
                    clinic_id="postgres-clinic",
                    token_ttl=timedelta(days=1),
                )
            session.rollback()

        with Session(engine) as session:
            confirmation = confirm_email_change(
                session,
                confirmation_token=live_token,
                token_secret=token_secret,
                clinic_id="postgres-clinic",
                token_ttl=timedelta(days=1),
            )
            assert confirmation.review_request is not None
            session.commit()

        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            assert account.email == live_email
            review_count = session.scalar(
                select(func.count(PatientPortalContactReviewRequest.id)).where(
                    PatientPortalContactReviewRequest.account_id == account_id,
                    PatientPortalContactReviewRequest.status == CONTACT_REVIEW_STATUS_PENDING,
                )
            )
            assert review_count == 1
    finally:
        engine.dispose()


def test_postgresql_staff_revocation_races_in_flight_patient_requests() -> None:
    """Staff disabling an account must win against concurrent authenticated reads.

    Session authentication is deliberately lock-free for throughput, so revocation and an
    in-flight request can interleave. What must hold is that once the disable commits, no
    later request is served, and every session row is revoked.
    """
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="revoked.patient", demographic_no=7101)
    settings = postgres_settings()
    app = create_app(settings)
    client = TestClient(app)
    engine = create_portal_engine(POSTGRES_URL)
    tokens: list[str] = []
    try:
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            for _ in range(8):
                tokens.append(
                    create_patient_session(
                        session,
                        account,
                        policy=auth_policy_from_settings(settings),
                        session_token_secret=postgres_session_token_secret(settings),
                        now=utc_now(),
                    )
                )
            session.commit()

        barrier = Barrier(len(tokens) + 1)
        statuses: list[int] = []

        def read_session(token: str) -> None:
            barrier.wait(timeout=10)
            statuses.append(
                request_with_fresh_client(
                    app,
                    "GET",
                    "/auth/session",
                    headers={"Authorization": f"Bearer {token}"},
                ).status_code
            )

        def revoke_access() -> None:
            barrier.wait(timeout=10)
            request_with_fresh_client(
                app,
                "POST",
                "/internal/carlos/patients/7101/portal-account/access",
                headers=staff_headers("portal.account.manage"),
                json={"enabled": False, "reason": "staff_action"},
            )

        with ThreadPoolExecutor(max_workers=len(tokens) + 1) as executor:
            futures = [executor.submit(read_session, token) for token in tokens]
            futures.append(executor.submit(revoke_access))
            for future in futures:
                future.result(timeout=30)

        # Interleaving decides how many in-flight reads land before the commit; the invariant
        # is that afterwards nothing is authenticated and no session row survives unrevoked.
        assert all(status in {200, 401} for status in statuses)
        after = [
            client.get("/auth/session", headers={"Authorization": f"Bearer {token}"}).status_code
            for token in tokens
        ]
        assert set(after) == {401}
        with Session(engine) as session:
            account = session.get(PatientPortalAccount, account_id)
            assert account is not None
            assert account.status == "disabled"
            unrevoked = session.scalar(
                select(func.count(PatientPortalSession.id)).where(
                    PatientPortalSession.account_id == account_id,
                    PatientPortalSession.revoked_at.is_(None),
                )
            )
            assert unrevoked == 0
    finally:
        engine.dispose()


def test_postgresql_concurrent_fresh_logins_leave_one_usable_mfa_challenge() -> None:
    """Concurrent fresh logins must not leave several independently valid MFA challenges.

    A superseded challenge is what carries the failure budget across logins, so two live
    challenges would also reset an attacker's per-challenge attempt allowance.
    """
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    insert_postgres_account(username="mfa.race.patient", demographic_no=7102)
    app = create_app(postgres_settings())
    engine = create_portal_engine(POSTGRES_URL)
    barrier = Barrier(4)
    responses: list[tuple[int, dict]] = []

    def login(_: int) -> None:
        barrier.wait(timeout=10)
        response = request_with_fresh_client(
            app,
            "POST",
            "/auth/login",
            json={"username": "mfa.race.patient", "password": POSTGRES_PATIENT_PASSWORD},
        )
        responses.append((response.status_code, response.json()))

    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            list(executor.map(login, range(4)))

        accepted = [body for status, body in responses if status == 200]
        with Session(engine) as session:
            pending = list(
                session.execute(
                    text(
                        "select id, status from patient_portal_mfa_challenges "
                        "where status = 'pending' order by id"
                    )
                )
            )
        # The account-level send cooldown should admit exactly one delivery per window, and
        # at most one challenge may remain pending regardless of how the logins interleaved.
        assert len(pending) <= 1
        assert len(accepted) <= 1
        verifiable = [body for body in accepted if body.get("mfa_challenge_token")]
        assert len(verifiable) == len(accepted)
    finally:
        engine.dispose()


def test_postgresql_outbox_claim_is_exclusive_under_concurrent_workers() -> None:
    """Row locking must actually exclude a second worker.

    Every outbox test runs on SQLite, where SQLAlchemy compiles
    `select(...).with_for_update(skip_locked=True)` to a plain SELECT - so `skip_locked` could be
    deleted with a green suite. The single two-worker SQLite test passes via the lease predicate
    rather than the lock, because the claim transaction commits before the sender is called.
    PatientPortalOutboundDelivery appeared zero times in this file.

    The failure mode this leaves uncovered is duplicate delivery of PHI-bearing patient email.
    """
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="outbox.patient", demographic_no=8821)
    engine = create_portal_engine(POSTGRES_URL)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with Session(engine) as session:
            with session.begin():
                enqueue_contact_change_delivery(
                    session,
                    account_id=account_id,
                    recipient="outbox.patient@example.com",
                    encryption_secret="o" * 32,
                )

        started = Barrier(2)
        senders: list[str] = []
        sender_lock = Lock()

        class CountingSender:
            def send_contact_change_notice(self, **kwargs: object) -> None:
                with sender_lock:
                    senders.append(str(kwargs.get("message_id")))

        def claim_one() -> object:
            started.wait(timeout=10)
            return process_one_delivery(
                session_factory,
                email_sender=CountingSender(),
                encryption_secret="o" * 32,
                max_attempts=3,
                lease_seconds=60,
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = [
                future.result(timeout=30)
                for future in [executor.submit(claim_one), executor.submit(claim_one)]
            ]

        claimed = [result for result in results if result is not None]
        assert len(claimed) == 1, "both workers claimed the same row"
        assert len(senders) == 1, "the message was delivered twice"
        with Session(engine) as session:
            total = session.scalar(select(func.count(PatientPortalOutboundDelivery.id)))
            assert total == 1
            assert session.scalar(select(PatientPortalOutboundDelivery)).status == (
                OUTBOX_STATUS_DELIVERED
            )
    finally:
        engine.dispose()


def test_postgresql_outbox_claim_compiles_to_for_update_skip_locked() -> None:
    """Pin the dialect behaviour the test above depends on.

    On SQLite the same statement compiles without any locking clause, which is exactly why the
    concurrency guarantee cannot be demonstrated there.
    """
    statement = (
        select(PatientPortalOutboundDelivery)
        .where(PatientPortalOutboundDelivery.status == OUTBOX_STATUS_PENDING)
        .with_for_update(skip_locked=True)
    )
    compiled = str(statement.compile(dialect=postgresql.dialect()))

    assert "FOR UPDATE SKIP LOCKED" in compiled
    assert "FOR UPDATE SKIP LOCKED" not in str(statement.compile(dialect=sqlite.dialect()))


def test_postgresql_first_preparation_racing_legacy_create_cannot_strand_delivery() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    insert_barrier = Barrier(2)
    proof = IdentityProof(
        email="invite.race@example.com",
        date_of_birth=date(1980, 5, 20),
        health_card_number="ABCD 1234-5678",
    )

    def synchronize_invite_inserts(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("INSERT INTO patient_portal_invites "):
            # Both requests have finished their application checks before either can insert.
            # The database must reject one, even though neither could see a conflicting row.
            insert_barrier.wait(timeout=10)

    def create_from_worker(prepared):
        try:
            with Session(engine) as session, session.begin():
                session.execute(text("SET LOCAL statement_timeout = '15s'"))
                arguments = {
                    "clinic_id": "postgres-clinic",
                    "actor_id": "preparing-provider",
                    "identity_proof": proof,
                    "proof_secret": "p" * 32,
                }
                if prepared:
                    invite, _ = prepare_create_invite(
                        session,
                        1234,
                        "Preparing Staff",
                        delivery_operation_id="concurrent-first-delivery",
                        encryption_secret="e" * 32,
                        encryption_key_id="test-key",
                        encryption_keys={"test-key": "e" * 32},
                        **arguments,
                    )
                else:
                    invite, _ = create_invite(session, 1234, "Preparing Staff", **arguments)
                result = (invite.status, invite.id)
            return result
        except (InvitePreparationConflictError, PendingInviteExistsError) as exc:
            # The loser names what beat it: a preparation, or a pending invite.
            return ("conflict", type(exc).__name__)

    event.listen(engine, "before_cursor_execute", synchronize_invite_inserts)
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(create_from_worker, [True, False]))
        assert sum(status == "conflict" for status, _ in results) == 1
        with Session(engine) as session, session.begin():
            invites = list(session.scalars(select(PatientPortalInvite)))
            assert len(invites) == 1
            winner = invites[0]
            loser_error = next(detail for status, detail in results if status == "conflict")
            assert loser_error == (
                "InvitePreparationInProgressError"
                if winner.status == "prepared"
                else "PendingInviteExistsError"
            )
            if winner.status == "prepared":
                activate_prepared_invite(
                    session,
                    winner.id,
                    delivery_operation_id="concurrent-first-delivery",
                    delivery_reference="email:concurrent-first-delivery",
                    clinic_id="postgres-clinic",
                    actor="Committing Staff",
                    actor_id="committing-provider",
                )
            assert winner.status == "pending"
    finally:
        event.remove(engine, "before_cursor_execute", synchronize_invite_inserts)
        engine.dispose()


@pytest.fixture
def expired_postgres_invite():
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    try:
        with Session(engine) as session, session.begin():
            original, _ = create_invite(
                session,
                1234,
                "Preparing Staff",
                clinic_id="postgres-clinic",
                identity_proof=IdentityProof(
                    email="cleanup.race@example.com",
                    date_of_birth=date(1980, 5, 20),
                    health_card_number="ABCD 1234-5678",
                ),
                proof_secret="p" * 32,
            )
            original.created_at = utc_now() - timedelta(days=70)
            original.expires_at = utc_now() - timedelta(days=60)
            original_id = original.id
        yield engine, original_id, utc_now() - timedelta(days=30)
    finally:
        engine.dispose()


def test_scoped_invite_lookup_locks_only_the_owning_clinics_row(expired_postgres_invite) -> None:
    engine, invite_id, _ = expired_postgres_invite
    available = (
        select(PatientPortalInvite.id)
        .where(PatientPortalInvite.id == invite_id)
        .with_for_update(skip_locked=True)
    )
    with Session(engine) as lookup, lookup.begin():
        with pytest.raises(InviteNotFoundError):
            get_invite(lookup, invite_id, clinic_id="other-clinic", lock=True)
        # The owner can still acquire the row lock while the refused lookup is open.
        with Session(engine) as observer:
            assert observer.scalar(available) == invite_id

        assert get_invite(lookup, invite_id, clinic_id="postgres-clinic", lock=True).id == invite_id
        with Session(engine) as observer:
            assert observer.scalar(available) is None

    with Session(engine) as observer:
        assert observer.scalar(available) == invite_id


def prepare_cleanup_race_resend(session, original_id):
    return prepare_resend_invite(
        session,
        original_id,
        "Preparing Staff",
        clinic_id="postgres-clinic",
        delivery_operation_id="cleanup-race-resend",
        encryption_secret="e" * 32,
        encryption_key_id="test-key",
        encryption_keys={"test-key": "e" * 32},
    )


def test_postgresql_cleanup_skips_original_locked_by_uncommitted_preparation(
    expired_postgres_invite,
) -> None:
    engine, original_id, cutoff = expired_postgres_invite
    with Session(engine) as preparing, preparing.begin():
        replacement, _ = prepare_cleanup_race_resend(preparing, original_id)
        replacement_id = replacement.id
        # The child is invisible to this other transaction, but its parent is locked.
        with Session(engine) as cleaning, cleaning.begin():
            cleaning.execute(text("SET LOCAL statement_timeout = '3s'"))
            assert cleanup_transient_auth_rows(cleaning, before=cutoff).invites == 0
    with Session(engine) as session, session.begin():
        assert cleanup_transient_auth_rows(session, before=cutoff).invites == 0
        assert session.get(PatientPortalInvite, original_id) is not None
        assert session.get(PatientPortalInvite, replacement_id).supersedes_invite_id == original_id


def test_postgresql_cleanup_locks_original_before_a_new_preparation(
    expired_postgres_invite,
) -> None:
    engine, original_id, cutoff = expired_postgres_invite
    cleanup_selected = Event()
    preparation_started = Event()
    allow_delete = Event()

    def pause_after_candidate_lock(connection, cursor, statement, parameters, context, executemany):
        if (
            connection.info.get("invite_review_worker") == "cleanup"
            and "FOR UPDATE SKIP LOCKED" in statement
        ):
            cleanup_selected.set()
            assert allow_delete.wait(timeout=10)

    def observe_preparation(connection, cursor, statement, parameters, context, executemany):
        if connection.info.get("invite_review_worker") == "prepare" and "FOR UPDATE" in statement:
            preparation_started.set()

    def clean_from_worker():
        with Session(engine) as session, session.begin():
            session.connection().info["invite_review_worker"] = "cleanup"
            session.execute(text("SET LOCAL statement_timeout = '10s'"))
            return cleanup_transient_auth_rows(session, before=cutoff).invites

    def prepare_from_worker():
        try:
            with Session(engine) as session, session.begin():
                session.connection().info["invite_review_worker"] = "prepare"
                session.execute(text("SET LOCAL statement_timeout = '10s'"))
                prepare_cleanup_race_resend(session, original_id)
            return "prepared"
        except InviteNotFoundError:
            return "missing"

    event.listen(engine, "after_cursor_execute", pause_after_candidate_lock)
    event.listen(engine, "before_cursor_execute", observe_preparation)
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            cleanup = executor.submit(clean_from_worker)
            try:
                assert cleanup_selected.wait(timeout=10)
                preparation = executor.submit(prepare_from_worker)
                assert preparation_started.wait(timeout=10)
            finally:
                allow_delete.set()
            assert cleanup.result(timeout=15) == 1
            assert preparation.result(timeout=15) == "missing"
        with Session(engine) as session:
            assert list(session.scalars(select(PatientPortalInvite))) == []
    finally:
        allow_delete.set()
        event.remove(engine, "after_cursor_execute", pause_after_candidate_lock)
        event.remove(engine, "before_cursor_execute", observe_preparation)


def test_postgresql_same_operation_first_preparations_racing_return_one_token() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    insert_barrier = Barrier(2)

    def synchronize_invite_inserts(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("INSERT INTO patient_portal_invites "):
            # Neither request found the operation: the retry arrived while the first request
            # was still in flight. Only the database can reject the second insert.
            insert_barrier.wait(timeout=10)

    def prepare_from_worker(_):
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            invite, invite_token = prepare_create_invite(
                session,
                1234,
                "Preparing Staff",
                clinic_id="postgres-clinic",
                actor_id="preparing-provider",
                delivery_operation_id="in-flight-first-retry",
                identity_proof=IdentityProof(
                    email="retry.race@example.com",
                    date_of_birth=date(1980, 5, 20),
                    health_card_number="ABCD 1234-5678",
                ),
                proof_secret="p" * 32,
                encryption_secret="e" * 32,
                encryption_key_id="test-key",
                encryption_keys={"test-key": "e" * 32},
            )
            return invite.id, invite_token

    event.listen(engine, "before_cursor_execute", synchronize_invite_inserts)
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first, retry = executor.map(prepare_from_worker, range(2))
        assert first == retry
        with Session(engine) as session:
            assert list(session.scalars(select(PatientPortalInvite.status))) == ["prepared"]
    finally:
        event.remove(engine, "before_cursor_execute", synchronize_invite_inserts)
        engine.dispose()


def test_postgresql_same_operation_resend_preparations_racing_return_one_token() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    first_at_insert = Event()
    retry_waiting_for_original = Event()

    def hold_first_insert(connection, cursor, statement, parameters, context, executemany):
        worker = connection.info.get("invite_retry_worker")
        if worker == "first" and statement.startswith("INSERT INTO patient_portal_invites "):
            # Hold the uncommitted insert until the retry has looked the operation up, found
            # nothing, and queued behind this request's lock on the original invite.
            first_at_insert.set()
            assert retry_waiting_for_original.wait(timeout=10)
        elif worker == "retry" and "FOR UPDATE" in statement:
            where = statement.split("WHERE")[-1]
            if "patient_portal_invites.id = " in where and "demographic_no" not in where:
                retry_waiting_for_original.set()

    def prepare_from_worker(worker):
        with Session(engine) as session, session.begin():
            session.connection().info["invite_retry_worker"] = worker
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            invite, invite_token = prepare_resend_invite(
                session,
                original_id,
                "Preparing Staff",
                clinic_id="postgres-clinic",
                actor_id="preparing-provider",
                delivery_operation_id="in-flight-resend-retry",
                encryption_secret="e" * 32,
                encryption_key_id="test-key",
                encryption_keys={"test-key": "e" * 32},
            )
            return invite.id, invite_token

    try:
        with Session(engine) as session, session.begin():
            original, _ = create_invite(
                session,
                1234,
                "Preparing Staff",
                clinic_id="postgres-clinic",
                actor_id="preparing-provider",
                identity_proof=IdentityProof(
                    email="retry.race@example.com",
                    date_of_birth=date(1980, 5, 20),
                    health_card_number="ABCD 1234-5678",
                ),
                proof_secret="p" * 32,
            )
            original_id = original.id
        event.listen(engine, "before_cursor_execute", hold_first_insert)
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                first = executor.submit(prepare_from_worker, "first")
                try:
                    assert first_at_insert.wait(timeout=10)
                    retry = executor.submit(prepare_from_worker, "retry")
                    assert retry_waiting_for_original.wait(timeout=10)
                finally:
                    retry_waiting_for_original.set()
                assert first.result(timeout=15) == retry.result(timeout=15)
            with Session(engine) as session:
                statuses = session.scalars(
                    select(PatientPortalInvite.status).order_by(PatientPortalInvite.id)
                )
                assert list(statuses) == ["pending", "prepared"]
        finally:
            retry_waiting_for_original.set()
            event.remove(engine, "before_cursor_execute", hold_first_insert)
    finally:
        engine.dispose()


def test_postgresql_racing_booking_prompt_retries_create_one_prompt_and_notice() -> None:
    """A CARLOS retry that overlaps the original must not send the patient two emails."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="prompt.race", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    insert_barrier = Barrier(2)

    def synchronize_prompt_inserts(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("INSERT INTO patient_portal_booking_prompts "):
            # Neither request found the operation; only the unique index can reject one.
            insert_barrier.wait(timeout=10)

    def create_from_worker(_):
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            result = create_booking_prompt(
                session,
                clinic_id="postgres-clinic",
                demographic_no=1234,
                operation_id="overlapping-retry",
                urgency="soon",
                appointment_type="follow_up",
                suggested_by="Dr. Singh",
                created_by="Front Desk",
                created_by_id="front-desk",
                ttl=timedelta(days=90),
                notice=BookingPromptNotice(
                    sign_in_url="https://portal.example.test/",
                    encryption_secret="o" * 32,
                    encryption_key_id="primary",
                ),
            )
            return result.prompt.id, result.created

    event.listen(engine, "before_cursor_execute", synchronize_prompt_inserts)
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(create_from_worker, range(2)))
        assert len({prompt_id for prompt_id, _ in results}) == 1
        assert sorted(created for _, created in results) == [False, True]
        with Session(engine) as session:
            prompts = list(session.scalars(select(PatientPortalBookingPrompt)))
            notices = list(
                session.scalars(
                    select(PatientPortalOutboundDelivery).where(
                        PatientPortalOutboundDelivery.kind == "booking_prompt"
                    )
                )
            )
            assert [prompt.account_id for prompt in prompts] == [account_id]
            assert [notice.booking_prompt_id for notice in notices] == [prompts[0].id]
    finally:
        event.remove(engine, "before_cursor_execute", synchronize_prompt_inserts)
        engine.dispose()


POSTGRES_BOOKING_NOTICE = BookingPromptNotice(
    sign_in_url="https://portal.example.test/",
    encryption_secret="o" * 32,
    encryption_key_id="primary",
)


def create_postgres_offer(engine, *, operation_id: str) -> tuple[int, list[int]]:
    """A prompt offering two times, and the portal row ids of those times."""
    starts_at = utc_now() + timedelta(days=7)
    with Session(engine) as session, session.begin():
        created = create_booking_prompt(
            session,
            clinic_id="postgres-clinic",
            demographic_no=1234,
            operation_id=operation_id,
            urgency="soon",
            appointment_type="follow_up",
            suggested_by=None,
            created_by="Front Desk",
            created_by_id="front-desk",
            ttl=timedelta(days=90),
            notice=POSTGRES_BOOKING_NOTICE,
            offered_slots=[
                OfferedSlotSpec("slot-a", starts_at, 30, "in_person"),
                OfferedSlotSpec("slot-b", starts_at + timedelta(hours=1), 30, "phone"),
            ],
            offer_digest_secret="a" * 32,
        )
        prompt_id = created.prompt.id
        slot_ids = list(
            session.scalars(
                select(PatientPortalBookingOfferedSlot.id)
                .where(PatientPortalBookingOfferedSlot.prompt_id == prompt_id)
                .order_by(PatientPortalBookingOfferedSlot.position)
            )
        )
    return prompt_id, slot_ids


def test_postgresql_prompt_creation_waits_for_account_off_and_then_refuses() -> None:
    """A prompt CARLOS creates while staff turn the account off is refused, not sent."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="prompt.account.off", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    account_off_locked = Event()
    create_backend_known = Event()
    create_finished = Event()
    create_backend: list[int] = []

    def turn_account_off() -> bool:
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            account_off_backend = session.scalar(text("SELECT pg_backend_pid()"))
            set_patient_account_access(
                session,
                account_id,
                "Synthetic Staff",
                enabled=False,
                clinic_id="postgres-clinic",
            )
            cancel_pending_choices_for_account(
                session, account_id, actor="Synthetic Staff", actor_id=None
            )
            account_off_locked.set()
            assert create_backend_known.wait(timeout=10)
            # Commit only once creation waits on this transaction, or has finished without
            # waiting, so a creation that skipped the lock is caught every time. The lock
            # manager is read live; pg_stat_activity would be frozen for the transaction.
            with engine.connect() as observer:
                observer.execution_options(isolation_level="AUTOCOMMIT")
                deadline = time.monotonic() + 10
                while not create_finished.is_set() and time.monotonic() < deadline:
                    if observer.scalar(
                        text(
                            "SELECT CAST(:holder AS integer) "
                            "= ANY(pg_blocking_pids(CAST(:waiter AS integer)))"
                        ),
                        {"holder": account_off_backend, "waiter": create_backend[0]},
                    ):
                        return True
                    time.sleep(0.05)
        return False

    def create_while_turning_off() -> str:
        try:
            assert account_off_locked.wait(timeout=10)
            with Session(engine) as session, session.begin():
                session.execute(text("SET LOCAL statement_timeout = '15s'"))
                create_backend.append(session.scalar(text("SELECT pg_backend_pid()")))
                create_backend_known.set()
                create_booking_prompt(
                    session,
                    clinic_id="postgres-clinic",
                    demographic_no=1234,
                    operation_id="while-account-off",
                    urgency="soon",
                    appointment_type="follow_up",
                    suggested_by="Dr. Singh",
                    created_by="Front Desk",
                    created_by_id="front-desk",
                    ttl=timedelta(days=90),
                    notice=POSTGRES_BOOKING_NOTICE,
                )
        except BookingPromptAccountUnavailableError:
            return "refused"
        finally:
            create_finished.set()
        return "created"

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            account_off = executor.submit(turn_account_off)
            creation = executor.submit(create_while_turning_off)
            creation_waited = account_off.result(timeout=30)
            outcome = creation.result(timeout=30)
        assert outcome == "refused"
        assert creation_waited, "creation never waited on the account lock"
        with Session(engine) as session:
            assert session.get(PatientPortalAccount, account_id).status == "disabled"
            assert list(session.scalars(select(PatientPortalBookingPrompt))) == []
            assert (
                list(
                    session.scalars(
                        select(PatientPortalOutboundDelivery).where(
                            PatientPortalOutboundDelivery.kind == "booking_prompt"
                        )
                    )
                )
                == []
            )
    finally:
        engine.dispose()


def test_postgresql_two_simultaneous_choices_leave_one_waiting() -> None:
    """Two picks for one prompt submitted together: one waits for CARLOS, the other is refused."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="choice.race", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    lock_barrier = Barrier(2)

    def synchronize_prompt_locks(connection, cursor, statement, parameters, context, executemany):
        if (
            "FROM patient_portal_booking_prompts" in statement
            and "FOR UPDATE" in statement
            and connection.info.get("choice_race_worker")
        ):
            # Both requests reach the prompt lock together; only the lock can order them.
            lock_barrier.wait(timeout=10)

    def choose_from_worker(slot_row_id: int) -> str:
        with Session(engine) as session, session.begin():
            session.connection().info["choice_race_worker"] = True
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            account = session.get(PatientPortalAccount, account_id)
            try:
                choose_offered_slot(session, prompt_id, slot_row_id, account=account)
            except BookingChoiceUnavailableError:
                return "refused"
            return "chosen"

    try:
        prompt_id, slot_ids = create_postgres_offer(engine, operation_id="choice-race")
        event.listen(engine, "before_cursor_execute", synchronize_prompt_locks)
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                outcomes = list(executor.map(choose_from_worker, slot_ids))
        finally:
            event.remove(engine, "before_cursor_execute", synchronize_prompt_locks)
        assert sorted(outcomes) == ["chosen", "refused"]
        with Session(engine) as session:
            choices = list(session.scalars(select(PatientPortalBookingChoice)))
            assert [choice.state for choice in choices] == ["pending"]
            assert session.get(PatientPortalBookingPrompt, prompt_id).status == "choice_pending"
    finally:
        engine.dispose()


def test_postgresql_simultaneous_identical_results_record_once_and_notify_once() -> None:
    """A repeated CARLOS poll cycle racing the first must not book twice or email twice."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="result.race", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    lock_barrier = Barrier(2)

    def synchronize_prompt_locks(connection, cursor, statement, parameters, context, executemany):
        if (
            "FROM patient_portal_booking_prompts" in statement
            and "FOR UPDATE" in statement
            and connection.info.get("result_race_worker")
        ):
            lock_barrier.wait(timeout=10)

    def report_from_worker(_: int) -> bool:
        with Session(engine) as session, session.begin():
            session.connection().info["result_race_worker"] = True
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            outcome = record_choice_result(
                session,
                prompt_id,
                clinic_id="postgres-clinic",
                choice_id=choice_id,
                result="booked",
                actor="Clinic booking",
                actor_id="job:booking-sync",
                notice=POSTGRES_BOOKING_NOTICE,
            )
            return outcome.recorded

    try:
        prompt_id, slot_ids = create_postgres_offer(engine, operation_id="result-race")
        with Session(engine) as session, session.begin():
            account = session.get(PatientPortalAccount, account_id)
            choice_id = choose_offered_slot(session, prompt_id, slot_ids[0], account=account).id
        event.listen(engine, "before_cursor_execute", synchronize_prompt_locks)
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                recorded = list(executor.map(report_from_worker, range(2)))
        finally:
            event.remove(engine, "before_cursor_execute", synchronize_prompt_locks)
        assert sorted(recorded) == [False, True]
        with Session(engine) as session:
            notices = session.scalar(
                select(func.count(PatientPortalOutboundDelivery.id)).where(
                    PatientPortalOutboundDelivery.kind == "booking_prompt_update"
                )
            )
            assert notices == 1
            assert session.get(PatientPortalBookingPrompt, prompt_id).status == "booked"
            assert session.scalar(select(func.count(PatientPortalBookingOfferedSlot.id))) == 0
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "order", ["disable_before_pick", "disable_before_decline", "pick_before_disable"]
)
def test_postgresql_booking_decision_and_account_disable_serialize(order) -> None:
    """Observe the actual prompt lock wait and verify the final offer in both lock orders."""
    from tests.test_mycarlos_mailbox_postgresql import observe_block

    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="booking.decision", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    worker_pid: Future[int] = Future()
    patient_first = order == "pick_before_disable"

    def disable(session):
        set_patient_account_access(
            session, account_id, "Synthetic Staff", enabled=False, clinic_id="postgres-clinic"
        )
        cancel_pending_choices_for_account(
            session, account_id, actor="Synthetic Staff", actor_id=None
        )

    def waiting_writer():
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '15s'"))
            worker_pid.set_result(session.scalar(text("SELECT pg_backend_pid()")))
            if patient_first:
                disable(session)
                return
            # The disable has not committed, so this is the active account the patient
            # authenticated with. The decision must read current status after its lock wait.
            account = session.get(PatientPortalAccount, account_id)
            assert account.status == ACCOUNT_STATUS_ACTIVE
            with pytest.raises(booking_choices.BookingAccountInactiveError):
                if order == "disable_before_decline":
                    decline_offered_slots(session, prompt_id, account=account)
                else:
                    choose_offered_slot(session, prompt_id, slot_ids[0], account=account)

    try:
        prompt_id, slot_ids = create_postgres_offer(engine, operation_id="decision-disable")
        with ThreadPoolExecutor(max_workers=1) as pool:
            with Session(engine) as holder, holder.begin():
                holder.execute(text("SET LOCAL statement_timeout = '15s'"))
                holder_pid = holder.scalar(text("SELECT pg_backend_pid()"))
                if patient_first:
                    # Hold the same prompt row as the patient decision. Staff must have
                    # reached this prompt holding the account before the patient continues.
                    holder.scalar(
                        select(PatientPortalBookingPrompt.id)
                        .where(PatientPortalBookingPrompt.id == prompt_id)
                        .with_for_update()
                    )
                else:
                    disable(holder)
                worker = pool.submit(waiting_writer)
                observe_block(engine, holder_pid, worker_pid.result(timeout=5), worker)
                if patient_first:
                    account = holder.get(PatientPortalAccount, account_id)
                    choose_offered_slot(holder, prompt_id, slot_ids[0], account=account)
            worker.result(timeout=15)

        with Session(engine) as session:
            assert session.get(PatientPortalAccount, account_id).status == "disabled"
            prompt = session.get(PatientPortalBookingPrompt, prompt_id)
            assert (
                list(
                    session.scalars(
                        select(PatientPortalBookingOfferedSlot.id)
                        .where(PatientPortalBookingOfferedSlot.prompt_id == prompt_id)
                        .order_by(PatientPortalBookingOfferedSlot.position)
                    )
                )
                == slot_ids
            )
            choices = list(
                session.scalars(
                    select(PatientPortalBookingChoice).where(
                        PatientPortalBookingChoice.prompt_id == prompt_id
                    )
                )
            )
            if patient_first:
                assert prompt.status == "read"
                (choice,) = choices
                assert choice.state == "withdrawn"
                assert all(
                    value is None
                    for value in (
                        choice.slot_id,
                        choice.starts_at,
                        choice.duration_minutes,
                        choice.visit_mode,
                        choice.location_code,
                    )
                )
            else:
                assert prompt.status == "sent"
                assert not choices
    finally:
        engine.dispose()


@pytest.mark.parametrize("action", ["choose_expired_prompt", "choose_started_slot", "decline"])
def test_postgresql_choice_rechecks_time_after_waiting_for_prompt_lock(monkeypatch, action) -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="clock.race", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    lock_attempted = Event()
    now = utc_now()
    clock = [now]
    monkeypatch.setattr(booking_choices, "utc_now", lambda: clock[0])

    def observe_lock(connection, cursor, statement, parameters, context, executemany):
        if connection.info.get("booking_clock_worker") and "FOR UPDATE" in statement:
            lock_attempted.set()

    def submit_choice():
        with Session(engine) as session, session.begin():
            session.connection().info["booking_clock_worker"] = True
            session.execute(text("SET LOCAL statement_timeout = '10s'"))
            account = session.get(PatientPortalAccount, account_id)
            expected = (
                BookingSlotUnavailableError
                if action == "choose_started_slot"
                else BookingPromptNotFoundError
            )
            with pytest.raises(expected):
                if action == "decline":
                    decline_offered_slots(session, prompt_id, account=account)
                else:
                    choose_offered_slot(session, prompt_id, slot_ids[0], account=account)

    try:
        prompt_id, slot_ids = create_postgres_offer(engine, operation_id="clock-race")
        with Session(engine) as session, session.begin():
            if action == "choose_started_slot":
                session.get(PatientPortalBookingOfferedSlot, slot_ids[0]).starts_at = (
                    now + timedelta(seconds=1)
                )
            else:
                session.get(PatientPortalBookingPrompt, prompt_id).expires_at = now + timedelta(
                    seconds=1
                )
        event.listen(engine, "before_cursor_execute", observe_lock)
        with ThreadPoolExecutor(max_workers=1) as executor:
            with Session(engine) as holding, holding.begin():
                holding.scalar(
                    select(PatientPortalBookingPrompt)
                    .where(PatientPortalBookingPrompt.id == prompt_id)
                    .with_for_update()
                )
                worker = executor.submit(submit_choice)
                assert lock_attempted.wait(timeout=5)
                clock[0] = now + timedelta(seconds=2)
            worker.result(timeout=15)
        with Session(engine) as session:
            assert session.scalar(select(func.count(PatientPortalBookingChoice.id))) == 0
            assert session.get(PatientPortalBookingPrompt, prompt_id).status == "sent"
    finally:
        event.remove(engine, "before_cursor_execute", observe_lock)
        engine.dispose()


@pytest.mark.parametrize("state", ["pending", "booked"])
def test_postgresql_cleanup_skips_prompt_while_result_holds_parent_lock(state) -> None:
    """An in-flight result must not lose its choice, or deadlock against cleanup's child lock."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    account_id = insert_postgres_account(username="cleanup.booking", demographic_no=1234)
    engine = create_portal_engine(POSTGRES_URL)
    parent_locked = Event()
    allow_result = Event()
    long_ago = utc_now() - timedelta(days=200)

    def pause_result_after_parent_lock(connection, cursor, statement, parameters, context, many):
        if (
            connection.info.get("booking_cleanup_worker") == "result"
            and "FROM patient_portal_booking_prompts" in statement
            and "FOR UPDATE" in statement
        ):
            parent_locked.set()
            assert allow_result.wait(timeout=10)

    def report_result():
        with Session(engine) as session, session.begin():
            session.connection().info["booking_cleanup_worker"] = "result"
            session.execute(text("SET LOCAL statement_timeout = '10s'"))
            return record_choice_result(
                session,
                prompt_id,
                clinic_id="postgres-clinic",
                choice_id=choice_id,
                result="booked",
                actor="Sync",
                actor_id="sync",
                notice=POSTGRES_BOOKING_NOTICE,
            ).recorded

    try:
        prompt_id, slot_ids = create_postgres_offer(engine, operation_id="cleanup-result-race")
        with Session(engine) as session, session.begin():
            account = session.get(PatientPortalAccount, account_id)
            choice_id = choose_offered_slot(session, prompt_id, slot_ids[0], account=account).id
            if state == "booked":
                record_choice_result(
                    session,
                    prompt_id,
                    clinic_id="postgres-clinic",
                    choice_id=choice_id,
                    result="booked",
                    actor="Sync",
                    actor_id="sync",
                    notice=POSTGRES_BOOKING_NOTICE,
                )
                session.get(PatientPortalBookingChoice, choice_id).starts_at = (
                    utc_now() - timedelta(days=2)
                )
            prompt = session.get(PatientPortalBookingPrompt, prompt_id)
            prompt.created_at = long_ago - timedelta(days=1)
            prompt.expires_at = long_ago
            for notice in session.scalars(select(PatientPortalOutboundDelivery)):
                notice.status = OUTBOX_STATUS_DELIVERED
                notice.delivered_at = long_ago
                notice.created_at = long_ago
        event.listen(engine, "after_cursor_execute", pause_result_after_parent_lock)
        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(report_result)
            try:
                assert parent_locked.wait(timeout=5)
                with Session(engine) as session, session.begin():
                    session.execute(text("SET LOCAL statement_timeout = '3s'"))
                    cleaned = cleanup_transient_auth_rows(
                        session, before=utc_now() - timedelta(days=30)
                    )
                    assert cleaned.booking_prompts == 0
                    assert cleaned.booking_choice_times == 0
                    assert cleaned.offered_slots == 0
            finally:
                allow_result.set()
            assert result.result(timeout=15) is (state == "pending")
        with Session(engine) as session, session.begin():
            assert session.get(PatientPortalBookingChoice, choice_id).state == "booked"
            cleaned = cleanup_transient_auth_rows(session, before=utc_now() - timedelta(days=30))
            assert cleaned.booking_prompts == (1 if state == "booked" else 0)
    finally:
        allow_result.set()
        event.remove(engine, "after_cursor_execute", pause_result_after_parent_lock)
        engine.dispose()


def _postgres_signup_policy(**overrides: object) -> SelfSignupPolicy:
    values: dict[str, object] = {
        "request_ttl": timedelta(hours=24),
        "client_window": timedelta(hours=1),
        "max_requests_per_client": 5,
        "health_card_window": timedelta(hours=24),
        "max_requests_per_health_card": 3,
        "max_pending": 1_000,
        **overrides,
    }
    return SelfSignupPolicy(**values)


def test_postgresql_self_signup_limits_hold_across_workers() -> None:
    """Simultaneous requests from separate connections never pass a limit together."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    audit_secret = "a" * 32

    def run_together(count: int, submit) -> list[str]:
        barrier = Barrier(count)

        def worker(index: int) -> str:
            barrier.wait(timeout=10)
            try:
                with session_factory.begin() as session:
                    return submit(session, index)
            except SignupQueueFullError:
                return "queue_full"

        with ThreadPoolExecutor(max_workers=count) as executor:
            return sorted(executor.map(worker, range(count)))

    def submit(session, *, card: str, client: str, policy: SelfSignupPolicy) -> str:
        return submit_signup_request(
            session,
            details=SignupRequestDetails(
                health_card_number=card,
                date_of_birth=date(1975, 3, 14),
                email="fake.patient@example.test",
            ),
            clinic_id="postgres-clinic",
            client_reference_hash=hash_signup_client(audit_secret, client),
            health_card_hash=hash_signup_health_card(audit_secret, card),
            encryption_secret="o" * 32,
            encryption_key_id="primary",
            policy=policy,
        )

    try:
        one_card = run_together(
            6,
            lambda session, index: submit(
                session,
                card="9876543210",
                client=f"203.0.113.{index}",
                policy=_postgres_signup_policy(),
            ),
        )
        one_client = run_together(
            8,
            lambda session, index: submit(
                session,
                card=f"710000000{index}",
                client="198.51.100.9",
                policy=_postgres_signup_policy(),
            ),
        )
        with Session(engine) as session:
            stored = session.scalar(select(func.count(PatientPortalSignupRequest.id)))
        backlog = run_together(
            12,
            lambda session, index: submit(
                session,
                card=f"72000000{index:02d}",
                client=f"192.0.2.{index}",
                policy=_postgres_signup_policy(max_pending=stored + 10),
            ),
        )

        assert one_card == ["rate_limited"] * 3 + ["stored"] * 3
        assert one_client == ["rate_limited"] * 3 + ["stored"] * 5
        assert stored == 8
        assert backlog == ["queue_full"] * 2 + ["stored"] * 10
        one_card_hash = hash_signup_health_card(audit_secret, "9876543210")
        with Session(engine) as session:
            assert session.scalar(select(func.count(PatientPortalSignupRequest.id))) == 18
            # The per-card counter took exactly the three stored requests of the raced card, and
            # one row per stored request in all.
            assert (
                session.scalar(
                    select(func.count(PatientPortalSignupCardAttempt.id)).where(
                        PatientPortalSignupCardAttempt.health_card_hash == one_card_hash
                    )
                )
                == 3
            )
            assert session.scalar(select(func.count(PatientPortalSignupCardAttempt.id))) == 18
            # No audit row carries a card's hash.
            assert (
                session.scalar(
                    select(func.count(PatientPortalAuditEvent.id)).where(
                        PatientPortalAuditEvent.resource_id == one_card_hash
                    )
                )
                == 0
            )
    finally:
        engine.dispose()


def test_postgresql_self_signup_page_answers_alike_when_workers_race_one_card() -> None:
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    app = create_app(
        postgres_settings(
            self_signup_enabled=True,
            self_signup_response_floor_ms=0,
            outbox_encryption_secret="o" * 32,
        )
    )
    barrier = Barrier(6)

    def request_from(index: int):
        client = TestClient(app, client=(f"203.0.113.{index + 50}", 50000))
        try:
            page = client.get("/auth/sign-up")
            token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
            barrier.wait(timeout=10)
            return client.post(
                "/auth/sign-up",
                data={
                    "csrf_token": token,
                    "health_card_number": "5550 001 234 AB",
                    "date_of_birth_day": "14",
                    "date_of_birth_month": "3",
                    "date_of_birth_year": "1975",
                    "email": "fake.patient@example.test",
                },
            )
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=6) as executor:
        responses = list(executor.map(request_from, range(6)))

    assert [response.status_code for response in responses] == [202] * 6
    assert len({response.content for response in responses}) == 1
    with Session(app.state.database_engine) as session:
        assert session.scalar(select(func.count(PatientPortalSignupRequest.id))) == 3
    app.state.database_engine.dispose()


def test_postgresql_signup_claims_never_hand_one_request_to_two_pollers() -> None:
    """Pollers claiming at the same moment lease disjoint requests (carlos-portal#16)."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    audit_secret = "a" * 32
    keys = {"primary": "o" * 32}
    request_count = 12
    try:
        with session_factory.begin() as session:
            for index in range(request_count):
                card = f"73000000{index:02d}"
                outcome = submit_signup_request(
                    session,
                    details=SignupRequestDetails(
                        health_card_number=card,
                        date_of_birth=date(1975, 3, 14),
                        email="fake.patient@example.test",
                    ),
                    clinic_id="postgres-clinic",
                    client_reference_hash=hash_signup_client(audit_secret, f"192.0.2.{index}"),
                    health_card_hash=hash_signup_health_card(audit_secret, card),
                    encryption_secret=keys["primary"],
                    encryption_key_id="primary",
                    policy=_postgres_signup_policy(),
                )
                assert outcome == "stored"
        barrier = Barrier(6)

        def poller(_index: int) -> list[int]:
            barrier.wait(timeout=10)
            with session_factory.begin() as session:
                claim = claim_signup_requests(
                    session,
                    clinic_id="postgres-clinic",
                    limit=3,
                    lease_seconds=300,
                    encryption_keys=keys,
                    actor="Patient self sign-up",
                    actor_id="job:signup-poll",
                    assertion_key_id=None,
                    assertion_id=None,
                )
                return [claimed.request_id for claimed in claim.requests]

        with ThreadPoolExecutor(max_workers=6) as executor:
            batches = list(executor.map(poller, range(6)))

        handed_out = [request_id for batch in batches for request_id in batch]
        assert len(handed_out) == len(set(handed_out)), "a request went to two pollers"
        # SKIP LOCKED may leave a poller with fewer than three, never with more.
        assert handed_out
        assert all(len(batch) <= 3 for batch in batches)
        with Session(engine) as session:
            leased = session.scalar(
                select(func.count(PatientPortalSignupRequest.id)).where(
                    PatientPortalSignupRequest.lease_token_hash.is_not(None)
                )
            )
        assert leased == len(handed_out)
    finally:
        engine.dispose()


def test_postgresql_signup_results_race_to_one_outcome() -> None:
    """The same result twice records once; two different results leave one and a conflict."""
    assert POSTGRES_URL is not None
    clean_postgresql_database()
    engine = create_portal_engine(POSTGRES_URL)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    audit_secret = "a" * 32
    keys = {"primary": "o" * 32}
    tokens: dict[int, str] = {}
    try:
        with session_factory.begin() as session:
            for index in range(2):
                card = f"74000000{index:02d}"
                submit_signup_request(
                    session,
                    details=SignupRequestDetails(
                        health_card_number=card,
                        date_of_birth=date(1975, 3, 14),
                        email="fake.patient@example.test",
                    ),
                    clinic_id="postgres-clinic",
                    client_reference_hash=hash_signup_client(audit_secret, f"192.0.2.{index}"),
                    health_card_hash=hash_signup_health_card(audit_secret, card),
                    encryption_secret=keys["primary"],
                    encryption_key_id="primary",
                    policy=_postgres_signup_policy(),
                )
        with session_factory.begin() as session:
            for claimed in claim_signup_requests(
                session,
                clinic_id="postgres-clinic",
                limit=2,
                lease_seconds=300,
                encryption_keys=keys,
                actor="Patient self sign-up",
                actor_id="job:signup-poll",
                assertion_key_id=None,
                assertion_id=None,
            ).requests:
                tokens[claimed.request_id] = claimed.lease_token
        assert len(tokens) == 2
        barrier = Barrier(2)

        def report(request_id: int, result: str) -> object:
            barrier.wait(timeout=10)
            try:
                with session_factory.begin() as session:
                    return record_signup_result(
                        session,
                        request_id,
                        clinic_id="postgres-clinic",
                        lease_token=tokens[request_id],
                        result=result,
                        invite_id=None,
                        identity_proof_secret="i" * 32,
                        encryption_keys=keys,
                        actor="Patient self sign-up",
                        actor_id="job:signup-poll",
                        assertion_key_id=None,
                        assertion_id=None,
                    ).recorded
            except SignupResultConflictError:
                return "conflict"

        first_id, second_id = sorted(tokens)
        with ThreadPoolExecutor(max_workers=2) as executor:
            same = sorted(map(str, executor.map(lambda _: report(first_id, "no_match"), range(2))))
        barrier = Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as executor:
            different = sorted(
                map(
                    str,
                    executor.map(
                        lambda result: report(second_id, result), ["no_match", "ineligible"]
                    ),
                )
            )

        assert same == ["False", "True"]
        assert different == ["True", "conflict"]
        with Session(engine) as session:
            rows = session.scalars(
                select(PatientPortalSignupRequest).order_by(PatientPortalSignupRequest.id)
            ).all()
            assert all(row.result is not None and row.encrypted_payload is None for row in rows)
    finally:
        engine.dispose()


def test_postgresql_signup_claim_migration_alters_in_place_and_keeps_the_grants() -> None:
    """0025 must alter the signup table where it is, not copy, drop and rename it.

    A copy and rename (what Alembic's batch mode does on SQLite) would drop the table with its
    GRANTs, and the application role would lose its access on upgrade. The table keeps its oid, the
    role keeps its privileges both ways, and the CHECKs are there after the upgrade and gone after
    the downgrade.
    """
    assert POSTGRES_URL is not None
    schema = "sc25_" + uuid4().hex
    role = "portal_test_sc25_" + uuid4().hex[:10]
    bootstrap = create_engine(POSTGRES_URL)
    with bootstrap.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        connection.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
    engine = create_engine(
        POSTGRES_URL, connect_args={"options": f"-csearch_path={schema},pg_catalog"}
    )
    table = "patient_portal_signup_requests"
    new_checks = {
        "ck_pp_signup_requests_lease_token_hash_length",
        "ck_pp_signup_requests_lease_complete",
        "ck_pp_signup_requests_result_values",
        "ck_pp_signup_requests_result_shape",
    }

    def table_state(connection) -> tuple[int, set[str], dict[str, bool]]:
        oid = connection.scalar(text(f"select '{schema}.{table}'::regclass::oid"))
        checks = set(
            connection.scalars(
                text("select conname from pg_constraint where conrelid = :oid and contype = 'c'"),
                {"oid": oid},
            )
        )
        privileges = {
            privilege: bool(
                connection.scalar(
                    text("select has_table_privilege(:role, :table, :privilege)"),
                    {"role": role, "table": f"{schema}.{table}", "privilege": privilege},
                )
            )
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE")
        }
        return int(oid), checks, privileges

    try:
        with engine.begin() as connection:
            config = alembic_config_for_tests()
            config.attributes["connection"] = connection
            command.upgrade(config, "0024_avail_device_removed")
            connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{role}"'))
            connection.execute(
                text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{schema}"."{table}" TO "{role}"')
            )
            oid_before, checks_before, privileges_before = table_state(connection)
            assert all(privileges_before.values())
            assert not new_checks & checks_before

            command.upgrade(config, "0025_signup_claim")
            oid_up, checks_up, privileges_up = table_state(connection)
            assert oid_up == oid_before, "the table was recreated, not altered in place"
            assert privileges_up == privileges_before
            assert new_checks <= checks_up

            command.downgrade(config, "0024_avail_device_removed")
            oid_down, checks_down, privileges_down = table_state(connection)
            assert oid_down == oid_before, "the downgrade recreated the table"
            assert privileges_down == privileges_before
            assert not new_checks & checks_down
    finally:
        engine.dispose()
        with bootstrap.begin() as connection:
            # Schemas are kept for review, as the other PostgreSQL migration tests keep theirs.
            connection.execute(text(f'DROP OWNED BY "{role}"'))
            connection.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        bootstrap.dispose()
