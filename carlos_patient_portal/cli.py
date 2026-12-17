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

"""The packaged command-line entry points.

Each function here is a console script in `pyproject.toml`:
- `carlos-patient-portal-migrate`: Alembic upgrade;
- `-preflight`: validate the live configuration and database before accepting patient data;
- `-deployment-probe`: secret-free release-policy and database identity for orchestration;
- `-maintenance`: audit prune and export, transient-row cleanup, unlock-secret re-encryption,
  outbox status, SQLite backup and restore, and the Argon2 capacity benchmark;
- `-outbox-worker`: the durable outbound-delivery worker.

The commands do the argument handling and output; the work is in `maintenance`, `database` and
`delivery_outbox`. Output is read by operators and deployment tooling, so it never carries a
secret, a database URL or exception text that might hold one: a failure names only its error type.
The worker and its health check load `OutboxSettings`, a reduced secret set, never the web
settings. The worker survives transient database faults; it exits only for configuration faults
found before its loop starts.
"""

import json
import logging
from argparse import ArgumentParser
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import monotonic, sleep

from alembic import command
from alembic.config import Config
from argon2 import PasswordHasher
from pydantic import ValidationError
from pydantic_settings import SettingsError
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool

from carlos_patient_portal.config import (
    Settings,
    get_migration_database_url,
    get_outbox_settings,
    get_settings,
)
from carlos_patient_portal.database import (
    create_portal_engine,
    create_session_factory,
    session_scope,
)
from carlos_patient_portal.delivery_outbox import (
    PasswordResetRequestContext,
    process_one_delivery,
)
from carlos_patient_portal.email_delivery import build_portal_email_sender
from carlos_patient_portal.mailbox import expire_due_clinic_copies
from carlos_patient_portal.maintenance import (
    DEFAULT_AUDIT_PRUNE_BATCH_SIZE,
    DEFAULT_TRANSIENT_RETENTION_DAYS,
    audit_retention_cutoff,
    backup_sqlite_database,
    cleanup_transient_auth_rows,
    count_prunable_audit_events,
    export_audit_events,
    prune_audit_events,
    restore_sqlite_database,
    summarize_outbox,
)
from carlos_patient_portal.preflight import PreflightCheck, collect_production_preflight
from carlos_patient_portal.runtime import auth_policy_from_settings
from carlos_patient_portal.token_keys import PortalTokenKeys
from carlos_patient_portal.unlock_secrets import reencrypt_unlock_secrets

logger = logging.getLogger(__name__)


def build_alembic_config() -> Config:
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    config.set_main_option(
        "sqlalchemy.url",
        get_migration_database_url().replace("%", "%%"),
    )
    return config


def migrate(argv: Sequence[str] | None = None) -> None:
    parser = ArgumentParser(
        prog="carlos-patient-portal-migrate",
        description="Run packaged Alembic migrations for the CARLOS patient portal.",
    )
    parser.add_argument(
        "revision",
        nargs="?",
        default="head",
        help="Alembic revision target to upgrade to. Defaults to head.",
    )
    args = parser.parse_args(argv)

    try:
        alembic_config = build_alembic_config()
    except (SettingsError, ValidationError, SQLAlchemyError, ValueError):
        # Pydantic's default traceback can include the rejected environment input. Database URLs
        # are plain strings rather than SecretStr, so never let a malformed credential reach logs.
        parser.error("migration configuration is invalid")
    command.upgrade(alembic_config, args.revision)


def _configuration_failure_checks(
    exc: ValidationError | SettingsError,
) -> list[PreflightCheck]:
    if isinstance(exc, SettingsError):
        return [
            PreflightCheck(
                "configuration",
                "fail",
                f"production configuration could not be loaded ({type(exc).__name__})",
            )
        ]
    messages = []
    for error in exc.errors(include_input=False, include_url=False):
        location = ".".join(str(part) for part in error["loc"])
        messages.append(f"{location}: {error['msg']}")
    return [
        PreflightCheck(
            "configuration",
            "fail",
            "; ".join(messages) or "production configuration is invalid",
        )
    ]


def production_preflight(argv: Sequence[str] | None = None) -> None:
    """Validate the live runtime configuration and database before accepting patient data."""
    parser = ArgumentParser(
        prog="carlos-patient-portal-preflight",
        description="Fail-closed real-data readiness checks for the CARLOS patient portal.",
    )
    parser.parse_args(argv)
    try:
        settings = get_settings()
    except (SettingsError, ValidationError) as exc:
        checks = _configuration_failure_checks(exc)
    else:
        try:
            checks = collect_production_preflight(settings)
        # Deployment tooling reads one JSON verdict and the exit code. A failure no check expected
        # still fails closed that way, naming only the error type: exception text can carry the
        # database URL or other configuration values, so it is never printed (no traceback either).
        except Exception as exc:
            checks = [
                PreflightCheck(
                    "preflight",
                    "fail",
                    f"preflight could not complete ({type(exc).__name__})",
                )
            ]
    passed = all(check.passed for check in checks)
    print(
        json.dumps(
            {
                "status": "ok" if passed else "failed",
                "checks": [check.as_dict() for check in checks],
            },
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    if not passed:
        raise SystemExit(1)


def _postgresql_connection_identity(
    engine: Engine,
    *,
    configured_username: str | None,
    expected_search_path: str,
) -> tuple[str, str, str, str, bool, bool]:
    with engine.connect() as connection:
        values = (
            connection.execute(
                text(
                    """
                SELECT
                  control_record.system_identifier::text AS system_identifier,
                  database_record.oid::text AS database_oid,
                  current_database() AS database_name,
                  session_user AS session_role,
                  current_user AS current_role,
                  regexp_replace(current_setting('search_path'), '\\s', '', 'g')
                    AS search_path,
                  (
                    SELECT setting::bigint > 0
                    FROM pg_settings
                    WHERE name = 'lock_timeout'
                  ) AS lock_timeout_bounded,
                  (
                    SELECT setting::bigint > 0
                    FROM pg_settings
                    WHERE name = 'statement_timeout'
                  ) AS statement_timeout_bounded
                FROM pg_control_system() control_record
                JOIN pg_database database_record
                  ON database_record.datname = current_database()
                """
                )
            )
            .mappings()
            .one()
        )
        driver_connection = connection.connection.driver_connection
        postgres_connection = getattr(driver_connection, "pgconn", None)
        tls_enabled = bool(getattr(postgres_connection, "ssl_in_use", False))
    if (
        configured_username is None
        or values["session_role"] != configured_username
        or values["current_role"] != configured_username
    ):
        raise SystemExit("database probe requires a direct session using the URL's login role")
    return (
        str(values["system_identifier"]),
        str(values["database_oid"]),
        str(values["database_name"]),
        str(values["current_role"]),
        tls_enabled,
        (
            values["search_path"] == expected_search_path
            and values["lock_timeout_bounded"] is True
            and values["statement_timeout_bounded"] is True
        ),
    )


def _database_deployment_identity(
    engine: Engine,
    *,
    configured_username: str | None,
    expected_search_path: str,
) -> str:
    values = _postgresql_connection_identity(
        engine,
        configured_username=configured_username,
        expected_search_path=expected_search_path,
    )
    fields = (
        values[0],
        values[1],
        values[2],
        sha256(values[3].encode()).hexdigest(),
        "tls" if values[4] else "plaintext",
        "safe" if values[5] else "unsafe",
    )
    return (
        "|".join(str(field).encode().hex() for field in fields[:3])
        + f"|{fields[3]}|{fields[4]}|{fields[5]}"
    )


def _footer_ca_bundle_digest(ca_file: str | None) -> str | None:
    """SHA-256 of the footer CA bundle's bytes; None when no bundle is configured.

    A configured bundle that cannot be read stops the probe: its digest would say nothing about
    the trust this container would use, and the footer provider could not load it either.
    """
    if ca_file is None:
        return None
    try:
        return sha256(Path(ca_file).read_bytes()).hexdigest()
    except OSError:
        raise SystemExit(
            "outbox compatibility probe cannot read PATIENT_PORTAL_EMAIL_FOOTER_CA_FILE"
        ) from None


def _outbox_configuration_digest(settings: Settings) -> str:
    session_secret = settings.secret_value("session_secret")
    if session_secret is None:
        raise SystemExit("outbox compatibility probe requires PATIENT_PORTAL_SESSION_SECRET")
    compatibility_values = {
        "clinic_id": settings.clinic_id,
        "clinic_name": settings.clinic_name,
        "public_base_url": settings.public_base_url,
        "password_reset_key": PortalTokenKeys.derive(session_secret).password_reset,
        "password_reset_request_cooldown_seconds": (
            settings.password_reset_request_cooldown_seconds
        ),
        "password_reset_token_ttl_seconds": settings.password_reset_token_ttl_seconds,
        "outbox_active_key_id": settings.outbox_active_key_id,
        "outbox_keyring": settings.resolved_outbox_keyring,
        "service_name": settings.service_name,
        # A worker pointed at a different relay can disclose portal messages even when every
        # encryption and database setting matches. Treat the complete SMTP destination and
        # credential tuple as shared deployment policy too; only its digest leaves the container.
        "smtp_host": settings.smtp_host,
        "smtp_port": settings.smtp_port,
        "smtp_from_address": settings.resolved_smtp_from_address,
        "smtp_starttls": settings.smtp_starttls,
        "smtp_username": settings.smtp_username,
        "smtp_password": settings.secret_value("smtp_password"),
        "smtp_timeout_seconds": settings.smtp_timeout_seconds,
        # Web and worker must agree on the trusted footer source, read-only
        # capability and retained evidence volume. Only this digest leaves the process.
        "email_footer_url": settings.email_footer_url,
        "email_footer_read_token": settings.secret_value("email_footer_read_token"),
        "email_footer_ca_file": settings.email_footer_ca_file,
        # The footer provider trusts the bundle's CONTENTS, so web and worker must hold the same
        # bytes at that path, not only the same path.
        "email_footer_ca_bundle_sha256": _footer_ca_bundle_digest(settings.email_footer_ca_file),
        "email_footer_timeout_seconds": settings.email_footer_timeout_seconds,
        "email_footer_audit_directory": settings.email_footer_audit_directory,
        "email_footer_public_keys": settings.resolved_internal_staff_assertion_public_keys,
    }
    encoded_values = json.dumps(
        compatibility_values,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return sha256(encoded_values).hexdigest()


def deployment_probe(argv: Sequence[str] | None = None) -> None:
    """Emit secret-free release-policy or live-database identity for deployment orchestration."""
    parser = ArgumentParser(
        prog="carlos-patient-portal-deployment-probe",
        description="Compare immutable deployment artifacts and PostgreSQL targets.",
    )
    parser.add_argument(
        "probe",
        choices=(
            "migration",
            "runtime",
            "outbox",
            "maintenance",
            "database-artifacts-sha256",
            "outbox-configuration-sha256",
            "runtime-outbox-configuration-sha256",
        ),
    )
    args = parser.parse_args(argv)
    if args.probe == "database-artifacts-sha256":
        deploy_path = Path(__file__).resolve().parent / "deploy"
        print(
            "|".join(
                sha256((deploy_path / artifact).read_bytes()).hexdigest()
                for artifact in (
                    "postgresql-audit-roles.sql",
                    "postgresql-database-identity.sql",
                )
            )
        )
        return
    if args.probe in {
        "outbox-configuration-sha256",
        "runtime-outbox-configuration-sha256",
    }:
        try:
            outbox_settings = (
                get_outbox_settings()
                if args.probe == "outbox-configuration-sha256"
                else get_settings()
            )
        except (SettingsError, ValidationError):
            parser.error("deployment probe configuration is invalid")
        print(_outbox_configuration_digest(outbox_settings))
        return

    settings = None
    try:
        if args.probe == "migration":
            database_url = get_migration_database_url()
            # Alembic uses the URL and libpq environment directly. Do the same here so URL-level
            # options such as `role` cannot disappear during the probe and reappear for migration.
            database_engine = create_engine(database_url, poolclass=NullPool)
        else:
            settings = get_outbox_settings() if args.probe == "outbox" else get_settings()
            if args.probe == "maintenance":
                if settings.maintenance_database_url is None:
                    parser.error("PATIENT_PORTAL_MAINTENANCE_DATABASE_URL is required")
                database_url = settings.maintenance_database_url
            else:
                database_url = settings.database_url
            database_engine = create_portal_engine(
                database_url,
                pool_size=settings.database_pool_size,
                max_overflow=settings.database_max_overflow,
                pool_timeout_seconds=settings.database_pool_timeout_seconds,
                connect_timeout_seconds=settings.database_connect_timeout_seconds,
                statement_timeout_ms=settings.database_statement_timeout_ms,
                lock_timeout_ms=settings.database_lock_timeout_ms,
                sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
            )
        configured_username = make_url(database_url).username
    except (SettingsError, ValidationError, SQLAlchemyError, ValueError):
        parser.error("deployment probe configuration is invalid")
    try:
        print(
            _database_deployment_identity(
                database_engine,
                configured_username=configured_username,
                expected_search_path=(
                    "public" if args.probe == "migration" else "pg_catalog,public"
                ),
            )
        )
    except SQLAlchemyError:
        # Driver diagnostics can contain connection credentials. The probe's output is consumed
        # by deployment tooling, so report a stable failure without exposing the exception.
        parser.error("deployment probe database check failed")
    finally:
        database_engine.dispose()


def maintenance(argv: Sequence[str] | None = None) -> None:
    parser = ArgumentParser(
        prog="carlos-patient-portal-maintenance",
        description="Run CARLOS patient portal operational maintenance tasks.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    prune_parser = subparsers.add_parser(
        "prune-audit",
        help="Delete audit events older than PATIENT_PORTAL_AUDIT_RETENTION_DAYS.",
    )
    prune_parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_AUDIT_PRUNE_BATCH_SIZE,
        help="Maximum audit events to delete in this run.",
    )
    prune_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Count prunable audit events without deleting them.",
    )

    backup_parser = subparsers.add_parser(
        "backup-sqlite",
        help="Back up a file-backed SQLite portal database.",
    )
    backup_parser.add_argument("--output", required=True, help="Backup database path.")
    backup_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace an existing backup path.",
    )

    restore_parser = subparsers.add_parser(
        "restore-sqlite",
        help="Restore a file-backed SQLite portal database from a backup.",
    )
    restore_parser.add_argument("--input", required=True, help="Backup database path.")
    restore_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace the configured SQLite database path.",
    )
    rotate_parser = subparsers.add_parser(
        "rotate-unlock-secrets",
        help="Re-encrypt one batch of stored unlock secrets with the active key.",
    )
    rotate_parser.add_argument(
        "--batch-size",
        type=int,
        default=100,
        help="Maximum unlock secrets to rotate in this run.",
    )
    cleanup_parser = subparsers.add_parser(
        "cleanup-transient-auth",
        help="Delete expired authentication rows after a conservative retention period.",
    )
    cleanup_parser.add_argument(
        "--retention-days",
        type=int,
        default=DEFAULT_TRANSIENT_RETENTION_DAYS,
    )
    cleanup_parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_AUDIT_PRUNE_BATCH_SIZE,
    )
    cleanup_parser.add_argument("--dry-run", action="store_true")
    export_parser = subparsers.add_parser(
        "export-audit",
        help="Write one ordered JSONL batch for an append-only external audit sink.",
    )
    export_parser.add_argument("--after-id", type=int, default=0)
    export_parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_AUDIT_PRUNE_BATCH_SIZE,
    )
    subparsers.add_parser(
        "outbox-status",
        help="Report queued outbound deliveries by kind and status.",
    )
    benchmark_parser = subparsers.add_parser(
        "benchmark-password-hashing",
        help="Measure configured Argon2 capacity on the deployment host.",
    )
    benchmark_parser.add_argument("--operations", type=int, default=8)

    args = parser.parse_args(argv)
    # The outbox container deliberately has a reduced secret set. Its health check uses this
    # read-only subcommand, so loading the full web settings here would make a healthy worker look
    # unhealthy unless it were given credentials it must not receive.
    try:
        settings = get_outbox_settings() if args.command == "outbox-status" else get_settings()
    except (SettingsError, ValidationError):
        parser.error("maintenance configuration is invalid")

    if args.command == "backup-sqlite":
        backup_path = backup_sqlite_database(
            settings.database_url,
            Path(args.output),
            overwrite=args.overwrite,
        )
        print(f"backed up SQLite database to {backup_path}")
        return

    if args.command == "restore-sqlite":
        restored_path = restore_sqlite_database(
            settings.database_url,
            Path(args.input),
            overwrite=args.overwrite,
        )
        print(f"restored SQLite database to {restored_path}")
        return

    if args.command == "benchmark-password-hashing":
        if args.operations < 1 or args.operations > 1000:
            parser.error("--operations must be between 1 and 1000")
        hasher = PasswordHasher(
            time_cost=settings.password_hash_time_cost,
            memory_cost=settings.password_hash_memory_kib,
            parallelism=settings.password_hash_parallelism,
            hash_len=32,
            salt_len=16,
        )
        started = monotonic()
        with ThreadPoolExecutor(max_workers=settings.password_hash_max_concurrency) as executor:
            durations = list(
                executor.map(
                    lambda operation: _time_password_hash(hasher, operation),
                    range(args.operations),
                )
            )
        elapsed = monotonic() - started
        peak_memory_mib = (
            settings.password_hash_memory_kib * settings.password_hash_max_concurrency / 1024
        )
        print(
            f"operations={args.operations} concurrency={settings.password_hash_max_concurrency} "
            f"elapsed_seconds={elapsed:.3f} median_seconds={median(durations):.3f} "
            f"operations_per_second={args.operations / elapsed:.2f} "
            f"estimated_peak_memory_mib={peak_memory_mib:.0f}"
        )
        return

    database_url = settings.database_url
    if args.command == "prune-audit" and not args.dry_run:
        if settings.maintenance_database_url is None:
            parser.error("PATIENT_PORTAL_MAINTENANCE_DATABASE_URL is required for audit deletion")
        runtime_url = make_url(settings.database_url)
        maintenance_url = make_url(settings.maintenance_database_url)
        same_database = (
            runtime_url.get_backend_name() == maintenance_url.get_backend_name()
            and (runtime_url.host or "").casefold() == (maintenance_url.host or "").casefold()
            and (runtime_url.port or 5432) == (maintenance_url.port or 5432)
            and runtime_url.database == maintenance_url.database
        )
        if not same_database:
            parser.error("maintenance and runtime database URLs must target the same database")
        if runtime_url.username == maintenance_url.username:
            parser.error("maintenance and runtime database URLs must use separate roles")
        database_url = settings.maintenance_database_url
    database_engine = create_portal_engine(
        database_url,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        pool_timeout_seconds=settings.database_pool_timeout_seconds,
        connect_timeout_seconds=settings.database_connect_timeout_seconds,
        statement_timeout_ms=settings.database_statement_timeout_ms,
        lock_timeout_ms=settings.database_lock_timeout_ms,
        sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
    )
    runtime_database_engine = None
    if (
        args.command == "prune-audit"
        and not args.dry_run
        and database_engine.dialect.name == "postgresql"
    ):
        runtime_database_engine = create_portal_engine(
            settings.database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout_seconds=settings.database_pool_timeout_seconds,
            connect_timeout_seconds=settings.database_connect_timeout_seconds,
            statement_timeout_ms=settings.database_statement_timeout_ms,
            lock_timeout_ms=settings.database_lock_timeout_ms,
            sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
        )
    session_factory = create_session_factory(database_engine)
    try:
        if runtime_database_engine is not None:
            runtime_identity = _postgresql_connection_identity(
                runtime_database_engine,
                configured_username=make_url(settings.database_url).username,
                expected_search_path="pg_catalog,public",
            )
            maintenance_identity = _postgresql_connection_identity(
                database_engine,
                configured_username=make_url(database_url).username,
                expected_search_path="pg_catalog,public",
            )
            if runtime_identity[:3] != maintenance_identity[:3]:
                parser.error("maintenance and runtime URLs connect to different databases")
            if settings.is_production and (not runtime_identity[4] or not maintenance_identity[4]):
                parser.error("production audit pruning requires TLS for both database connections")
        with session_scope(session_factory) as session:
            if args.command == "rotate-unlock-secrets":
                rotated_count = reencrypt_unlock_secrets(
                    session,
                    encryption_keys=settings.resolved_unlock_secret_keyring,
                    active_key_id=settings.unlock_secret_active_key_id,
                    limit=args.batch_size,
                )
                session.commit()
                print(f"rotated {rotated_count} unlock secrets")
                return
            if args.command == "outbox-status":
                summary = summarize_outbox(session)
                if not summary:
                    print("outbox is empty")
                    return
                for row in summary:
                    print(json.dumps(row, separators=(",", ":"), sort_keys=True))
                return
            if args.command == "cleanup-transient-auth":
                cutoff = audit_retention_cutoff(args.retention_days)
                cleanup_result = cleanup_transient_auth_rows(
                    session,
                    before=cutoff,
                    clinic_id=settings.clinic_id,
                    batch_size=args.batch_size,
                    dry_run=args.dry_run,
                    payment_request_retention_years=settings.payment_request_retention_years,
                )
                session.commit()
                # A clinic can turn off pickup with sealed copies still under hold. The
                # web expiry worker then stops. Use the same per-copy transaction at cleanup.
                mailbox_count = 0
                if not (settings.mycarlos_delivery_enabled and settings.mycarlos_mailbox_enabled):
                    mailbox_count = expire_due_clinic_copies(
                        session_factory,
                        clinic_id=settings.clinic_id,
                        limit=min(args.batch_size, 100),
                        dry_run=args.dry_run,
                    )
                mailbox_label = "mailbox_due" if args.dry_run else "mailbox_expired"
                action = "dry run completed" if args.dry_run else "cleanup completed"
                # Every interpolated value is an aggregate row count, never a token or hash;
                # `reset_records` is what draws the detector, and it is a COUNT of deleted rows.
                print(
                    # The suppression must be a trailing comment on the line CodeQL reports as
                    # the start of the flagged expression; on its own line it does not attach.
                    "transient authentication "  # codeql[py/clear-text-logging-sensitive-data]
                    f"{action}: sessions={cleanup_result.sessions} "
                    f"mfa_challenges={cleanup_result.mfa_challenges} "
                    f"reset_records={cleanup_result.reset_records} "
                    f"approval_codes={cleanup_result.approval_codes} "
                    f"email_change_requests={cleanup_result.email_change_requests} "
                    f"invites={cleanup_result.invites} "
                    f"outbound_deliveries={cleanup_result.outbound_deliveries} "
                    f"booking_prompts={cleanup_result.booking_prompts} "
                    f"offered_slots={cleanup_result.offered_slots} "
                    f"booking_choice_times={cleanup_result.booking_choice_times} "
                    f"lapsed_booking_choices={cleanup_result.lapsed_booking_choices} "
                    f"signup_requests={cleanup_result.signup_requests} "
                    f"signup_card_attempts={cleanup_result.signup_card_attempts} "
                    f"invite_proofs={cleanup_result.invite_proofs} "
                    f"payment_requests={cleanup_result.payment_requests} "
                    f"mycarlos_sends_expired={cleanup_result.mycarlos_sends_expired} "
                    f"mycarlos_sends_emptied={cleanup_result.mycarlos_sends_emptied} "
                    f"{mailbox_label}={mailbox_count} total={cleanup_result.total + mailbox_count}"
                )
                return

            if args.command == "export-audit":
                for event in export_audit_events(
                    session,
                    after_id=args.after_id,
                    batch_size=args.batch_size,
                ):
                    print(json.dumps(event, sort_keys=True, separators=(",", ":")))
                return

            cutoff = audit_retention_cutoff(settings.audit_retention_days)
            if args.dry_run:
                prunable_count = count_prunable_audit_events(session, before=cutoff)
                print(f"{prunable_count} audit events older than retention")
                return

            deleted_count = prune_audit_events(
                session,
                before=cutoff,
                batch_size=args.batch_size,
            )
            session.commit()
            print(f"deleted {deleted_count} audit events older than retention")
    finally:
        if runtime_database_engine is not None:
            runtime_database_engine.dispose()
        database_engine.dispose()


def _time_password_hash(hasher: PasswordHasher, operation: int) -> float:
    started = monotonic()
    hasher.hash(f"Capacity-test-password-{operation}-A!")
    return monotonic() - started


def outbox_worker(argv: Sequence[str] | None = None) -> None:
    """Run the durable outbound-delivery worker."""
    parser = ArgumentParser(
        prog="carlos-patient-portal-outbox-worker",
        description="Deliver queued CARLOS patient portal email with retry-safe leases.",
    )
    parser.add_argument("--once", action="store_true", help="Drain available work and exit.")
    parser.add_argument(
        "--max-deliveries",
        type=int,
        default=0,
        help="Exit after this many deliveries; zero means no limit.",
    )
    args = parser.parse_args(argv)
    if args.max_deliveries < 0:
        parser.error("--max-deliveries must not be negative")

    try:
        settings = get_outbox_settings()
    except (SettingsError, ValidationError):
        parser.error("outbox configuration is invalid")
    outbox_encryption_keys = settings.resolved_outbox_keyring
    if not outbox_encryption_keys:
        parser.error(
            "PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET or "
            "PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING must be configured"
        )
    outbox_encryption_secret = outbox_encryption_keys[settings.outbox_active_key_id]
    reset_request_context = None
    if settings.session_secret is not None and settings.public_base_url is not None:
        reset_request_context = PasswordResetRequestContext(
            policy=auth_policy_from_settings(settings),
            reset_token_secret=PortalTokenKeys.derive(
                settings.session_secret.get_secret_value()
            ).password_reset,
            clinic_id=settings.clinic_id,
            public_base_url=settings.public_base_url,
            token_ttl_seconds=settings.password_reset_token_ttl_seconds,
            outbox_active_key_id=settings.outbox_active_key_id,
        )
    database_engine = create_portal_engine(
        settings.database_url,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        pool_timeout_seconds=settings.database_pool_timeout_seconds,
        connect_timeout_seconds=settings.database_connect_timeout_seconds,
        statement_timeout_ms=settings.database_statement_timeout_ms,
        lock_timeout_ms=settings.database_lock_timeout_ms,
        sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
    )
    session_factory = create_session_factory(database_engine)
    # Built once. Rebuilding per iteration re-read configuration and re-created the provider
    # client on every poll of an idle queue.
    email_sender = build_portal_email_sender(settings)
    delivered = 0
    try:
        while args.max_deliveries == 0 or delivered < args.max_deliveries:
            try:
                result = process_one_delivery(
                    session_factory,
                    email_sender=email_sender,
                    encryption_secret=outbox_encryption_secret,
                    encryption_keys=outbox_encryption_keys,
                    max_attempts=settings.outbox_max_attempts,
                    lease_seconds=settings.outbox_lease_seconds,
                    password_reset_request_context=reset_request_context,
                )
            except SQLAlchemyError as exc:
                # Only KeyboardInterrupt used to be handled, so a single lock-contention event
                # or connection reset - _claim_delivery takes with_for_update(skip_locked=True)
                # under a 5s lock_timeout - ended the process. Every queued password-reset link
                # and contact-change notice for the clinic then stopped being delivered, with
                # nothing to detect it: no service unit ships here, and the row the worker had
                # claimed sat in `processing` until its lease expired with no worker left to
                # reclaim it.
                #
                # A transient database fault is the condition this loop exists to survive.
                # Process exit stays reserved for unrecoverable configuration faults, which are
                # raised before the loop starts.
                # nosemgrep: python-logger-credential-disclosure -- logs only type(exc).__name__
                logger.error(  # NOSONAR - traceback details can contain database values
                    "Outbox worker iteration failed, retrying after %ss: %s",
                    settings.outbox_poll_seconds,
                    type(exc).__name__,
                )
                if args.once:
                    return
                sleep(settings.outbox_poll_seconds)
                continue
            if result is None:
                if args.once:
                    return
                sleep(settings.outbox_poll_seconds)
                continue
            delivered += 1
    except KeyboardInterrupt:
        return
    finally:
        database_engine.dispose()
