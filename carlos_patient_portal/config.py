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

"""Runtime configuration: the `PATIENT_PORTAL_*` environment and the policy it must satisfy.

`Settings` is the web process's configuration. `OutboxSettings` is the reduced set the delivery
worker may hold. `MigrationDatabaseSettings` is the database URL alone, for migrations. Parsing
lives here: the keyrings (outbox, unlock-secret, staff and job Ed25519 public keys) and the
booking locations. So does every start-up refusal. Outside development the portal requires its
own secrets (each at least the production minimum length), the internal API token, MFA, SMTP with
STARTTLS and an HTTPS public URL, an HTTPS SMS webhook if one is set, distinct runtime, schema-owner
and maintenance database roles, and an explicit opt-in before audit retention drops below the
default. A development-only setting outside development is refused by name, never by value. These
checks run at every process start and in production preflight, so a misconfigured deployment
fails before it touches patient data.
"""

import json
import re
import tempfile
from base64 import urlsafe_b64decode, urlsafe_b64encode
from binascii import Error as Base64DecodeError
from email.utils import parseaddr
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlsplit, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from carlos_patient_portal.credentials import (
    DEFAULT_PASSWORD_HASH_MAX_CONCURRENCY,
    DEFAULT_PASSWORD_HASH_MEMORY_KIB,
    DEFAULT_PASSWORD_HASH_PARALLELISM,
    DEFAULT_PASSWORD_HASH_TIME_COST,
)
from carlos_patient_portal.database import (
    DEFAULT_DATABASE_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_DATABASE_LOCK_TIMEOUT_MS,
    DEFAULT_DATABASE_MAX_OVERFLOW,
    DEFAULT_DATABASE_POOL_SIZE,
    DEFAULT_DATABASE_POOL_TIMEOUT_SECONDS,
    DEFAULT_DATABASE_STATEMENT_TIMEOUT_MS,
    DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
)
from carlos_patient_portal.identity import is_hidden_character
from carlos_patient_portal.models import MAX_BOOKING_LOCATION_CODE_LENGTH
from carlos_patient_portal.system_jobs import JOB_NAME_PATTERN, SYSTEM_JOBS

Environment = Literal["development", "staging", "test", "production"]
TrustedClientIpHeader = Literal["x-forwarded-for", "x-real-ip"]
DEFAULT_DATABASE_URL = "postgresql+psycopg://localhost:5432/carlos_portal"
PRODUCTION_DATABASE_RESTRICTED_QUERY_PARAMETERS = frozenset(
    {
        "dbname",
        "host",
        "hostaddr",
        "options",
        "password",
        "port",
        "service",
        "servicefile",
        "user",
    }
)
DEFAULT_DEVELOPMENT_SMTP_FROM_ADDRESS = "carlos-test@openo-dev.local"
MIN_PRODUCTION_SECRET_LENGTH = 32
MAX_CLINIC_ID_LENGTH = 64
MAX_CONFIG_CLINIC_ID_LENGTH = 20
MAX_PUBLIC_BASE_URL_LENGTH = 2048
CLINIC_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
STAFF_ASSERTION_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
JOB_ASSERTION_KEYRING_VARIABLE = "PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING"
# At least seven digits with the usual separators, an optional leading +, and an optional extension.
CLINIC_BOOKING_PHONE_PATTERN = re.compile(
    r"(?=(?:[^0-9]*[0-9]){7})\+?\(?[0-9][0-9 ().-]{2,24}(?:\s*(?:ext\.?|x)\s*[0-9]{1,6})?",
    re.IGNORECASE,
)
# One plain address: no display name, no angle brackets, no comma list; the Help page links it as
# `mailto:`. The local part leaves out `? & % # = /` on purpose: `?bcc=`, `&body=`, `%0d%0a` and a
# `#` would turn into mail-client headers or a second recipient in the link.
CLINIC_CONTACT_EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!$'*+^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
BOOKING_LOCATIONS_VARIABLE = "PATIENT_PORTAL_BOOKING_LOCATIONS"
BOOKING_LOCATION_CODE_PATTERN = re.compile(rf"[a-z0-9_-]{{1,{MAX_BOOKING_LOCATION_CODE_LENGTH}}}")
MAX_BOOKING_LOCATION_LABEL_LENGTH = 64
DEFAULT_BOOKING_CHOICE_WAIT_MINUTES = 15
# A conservative day count guarantees at least 25 complete calendar years,
# including every leap-day distribution, before an event becomes eligible.
DEFAULT_AUDIT_RETENTION_DAYS = 25 * 366
# The floor a deployment may reach only by setting PATIENT_PORTAL_ALLOW_SHORT_AUDIT_RETENTION.
# Not zero: a clinic acting on a deletion obligation still needs enough trail to investigate a
# live incident, and a value under a month makes the security log useless for that.
MIN_AUDIT_RETENTION_DAYS = 30
# How long a paid, withdrawn or expired payment request is kept before the cleanup job deletes it.
# CRA requires business records for 6 years after the end of the tax year they relate to, so a
# request made on 1 January is needed until the end of that year plus 6; seven calendar years from
# the date the request ended covers that with a year's margin. The floor is the default: a shorter
# window could delete a record the clinic still has to produce, so it is not offered. Open
# requests are never deleted, whatever their age.
DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS = 7
MAX_PAYMENT_REQUEST_RETENTION_YEARS = 50
# Loopback only: a Host header an attacker could poison into a patient-visible link is useless if
# it points back at the patient's own machine. Real deployments add pod IPs/service names here.
# "[::1]" was listed here and could never match. Starlette's TrustedHostMiddleware derives the host
# as `headers["host"].split(":")[0]`, yielding "[" for `Host: [::1]:8000` and "" for `::1`, so no
# allowlist entry can match an IPv6 literal in either form. The only pattern that would match is the
# literal "[", which would accept every IPv6 host and is therefore not an option. Keeping the entry
# implied IPv6 probes were supported when they always received 400. An IPv6-only probe must target a
# hostname (or the canonical public host) rather than an address literal; see docs/configuration.md.
DEFAULT_PROBE_ALLOWED_HOSTS = ("127.0.0.1", "localhost")
DEFAULT_CLINIC_ID = "default"
DEFAULT_CLINIC_NAME = "Your clinic"
# The product name a deployment shows unless it sets its own. Pages show it translated
# (`service_name_default`); a configured name is the clinic's and is shown as written.
DEFAULT_SERVICE_NAME = "CARLOS Patient Portal"
# The upstream repository. Correct only for an unmodified portal: AGPL-3.0 section 13 requires a
# modified portal to offer its users the modified source, so such a deployment must point
# PATIENT_PORTAL_SOURCE_CODE_URL at that source instead.
DEFAULT_SOURCE_CODE_URL = "https://github.com/carlos-emr/carlos-portal"
ENVIRONMENT_ALIASES = {
    "dev": "development",
    "prod": "production",
}


def normalize_environment_value(value: object) -> object:
    """Normalize the environment contract shared by every packaged entrypoint."""
    if isinstance(value, str):
        normalized_value = value.strip().lower()
        return ENVIRONMENT_ALIASES.get(normalized_value, normalized_value)
    return value


def _reject_duplicate_keyring_members(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    parsed: dict[str, object] = {}
    for key, value in pairs:
        if key in parsed:
            raise ValueError("keyring contains a duplicate JSON member")
        parsed[key] = value
    return parsed


def _validate_distinct_secret_values(configured_secrets: dict[str, str | None]) -> None:
    secret_domains: dict[str, str] = {}
    for field_name, secret_value in configured_secrets.items():
        if secret_value is None:
            continue
        reused_by = secret_domains.get(secret_value)
        if reused_by is not None:
            raise ValueError(f"{field_name} must not reuse the value configured for {reused_by}")
        secret_domains[secret_value] = field_name


def parse_booking_locations(encoded_locations: str) -> dict[str, str]:
    """Parse ``code=Label`` pairs separated by commas, keeping their order.

    CARLOS sends only the code with an offered time; the patient sees the label. Labels are shown
    to patients, so they must be plain text a person can read back as configured.
    """
    locations: dict[str, str] = {}
    for entry in encoded_locations.split(","):
        code, separator, label = entry.partition("=")
        normalized_code = code.strip()
        normalized_label = label.strip()
        if not separator or BOOKING_LOCATION_CODE_PATTERN.fullmatch(normalized_code) is None:
            raise ValueError(
                f"{BOOKING_LOCATIONS_VARIABLE} must list code=Label pairs separated by commas; "
                f"codes are 1 to {MAX_BOOKING_LOCATION_CODE_LENGTH} lowercase letters, digits, "
                "underscores, or hyphens"
            )
        if (
            not normalized_label
            or len(normalized_label) > MAX_BOOKING_LOCATION_LABEL_LENGTH
            or any(is_hidden_character(character) for character in normalized_label)
        ):
            raise ValueError(
                f"{BOOKING_LOCATIONS_VARIABLE} labels must be 1 to "
                f"{MAX_BOOKING_LOCATION_LABEL_LENGTH} characters of plain text"
            )
        if normalized_code in locations:
            raise ValueError(f"{BOOKING_LOCATIONS_VARIABLE} lists a location code twice")
        locations[normalized_code] = normalized_label
    return locations


def parse_unlock_secret_keyring(encoded_keyring: str) -> dict[str, str]:
    return parse_encryption_keyring(
        encoded_keyring,
        variable_name="PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING",
        label="unlock-secret",
    )


def parse_encryption_keyring(
    encoded_keyring: str,
    *,
    variable_name: str,
    label: str,
) -> dict[str, str]:
    """Parse a ``{"key-id": "secret"}`` keyring, rejecting duplicate or unusable members."""
    try:
        parsed_keyring = json.loads(
            encoded_keyring,
            object_pairs_hook=_reject_duplicate_keyring_members,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{variable_name} must be a JSON object") from exc
    if not isinstance(parsed_keyring, dict) or not parsed_keyring:
        raise ValueError(f"{variable_name} must be a non-empty JSON object")

    normalized_keyring: dict[str, str] = {}
    for key_id, secret in parsed_keyring.items():
        if not isinstance(key_id, str) or not key_id.strip() or len(key_id.strip()) > 64:
            raise ValueError(f"{label} key IDs must contain 1 to 64 characters")
        if not isinstance(secret, str) or len(secret.strip()) < MIN_PRODUCTION_SECRET_LENGTH:
            raise ValueError(
                f"each {label} encryption key must be at least "
                f"{MIN_PRODUCTION_SECRET_LENGTH} characters"
            )
        normalized_key_id = key_id.strip()
        if normalized_key_id in normalized_keyring:
            raise ValueError(f"{label} key IDs must be unique after trimming whitespace")
        normalized_keyring[normalized_key_id] = secret.strip()
    return normalized_keyring


def validate_ed25519_public_key(value: str, *, variable_name: str) -> str:
    try:
        padding = "=" * (-len(value) % 4)
        decoded = urlsafe_b64decode(value + padding)
    except (Base64DecodeError, ValueError) as exc:
        raise ValueError(f"{variable_name} must be base64url") from exc
    if len(decoded) != 32 or urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise ValueError(f"{variable_name} must encode one 32-byte Ed25519 public key")
    return value


def parse_staff_assertion_public_keyring(encoded_keyring: str) -> dict[str, str]:
    variable_name = "PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING"
    try:
        parsed_keyring = json.loads(
            encoded_keyring,
            object_pairs_hook=_reject_duplicate_keyring_members,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{variable_name} must be a JSON object") from exc
    if not isinstance(parsed_keyring, dict) or not parsed_keyring:
        raise ValueError(f"{variable_name} must be a non-empty JSON object")

    normalized_keyring: dict[str, str] = {}
    for key_id, public_key in parsed_keyring.items():
        if not isinstance(key_id, str) or not STAFF_ASSERTION_KEY_ID_PATTERN.fullmatch(key_id):
            raise ValueError(
                "staff assertion key IDs must contain 1 to 64 ASCII letters, numbers, dots, "
                "underscores, or hyphens"
            )
        if not isinstance(public_key, str):
            raise ValueError(f"each {variable_name} value must be a string")
        normalized_keyring[key_id] = validate_ed25519_public_key(
            public_key,
            variable_name=f"{variable_name}[{key_id}]",
        )
    return normalized_keyring


def parse_job_assertion_public_keyring(encoded_keyring: str) -> dict[str, dict[str, str]]:
    """Parse ``{"<job>": {"<kid>": "<public key>"}}`` for the jobs listed in `system_jobs`.

    Key ids are unique across every job, and no public key serves two jobs, so the verifier can
    find a key by its id alone and one job's key can never sign for another.
    """
    variable_name = JOB_ASSERTION_KEYRING_VARIABLE
    try:
        parsed_keyring = json.loads(
            encoded_keyring,
            object_pairs_hook=_reject_duplicate_keyring_members,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{variable_name} must be a JSON object") from exc
    if not isinstance(parsed_keyring, dict) or not parsed_keyring:
        raise ValueError(
            f"{variable_name} must be a non-empty JSON object of jobs; leave it unset to turn "
            "every job off"
        )

    known_jobs = ", ".join(sorted(SYSTEM_JOBS))
    normalized_keyring: dict[str, dict[str, str]] = {}
    job_by_key_id: dict[str, str] = {}
    job_by_public_key: dict[str, str] = {}
    for job, job_keys in parsed_keyring.items():
        if job not in SYSTEM_JOBS:
            # Named only when it is shaped like a job name, so stray text is never echoed.
            shown = f" {job}" if JOB_NAME_PATTERN.fullmatch(job) else ""
            raise ValueError(
                f"{variable_name} names an unknown job{shown}; known jobs: {known_jobs}"
            )
        if not isinstance(job_keys, dict) or not job_keys:
            raise ValueError(
                f"{variable_name}[{job}] must be a non-empty JSON object of key IDs; remove the "
                "job to turn it off"
            )
        normalized_job_keys: dict[str, str] = {}
        for key_id, public_key in job_keys.items():
            if not STAFF_ASSERTION_KEY_ID_PATTERN.fullmatch(key_id):
                raise ValueError(
                    "job assertion key IDs must contain 1 to 64 ASCII letters, numbers, dots, "
                    "underscores, or hyphens"
                )
            if key_id in job_by_key_id:
                raise ValueError(
                    f"{variable_name} lists key ID {key_id} under both {job_by_key_id[key_id]} "
                    f"and {job}; every job key needs its own key ID"
                )
            if not isinstance(public_key, str):
                raise ValueError(f"each {variable_name} key must be a string")
            validated_key = validate_ed25519_public_key(
                public_key,
                variable_name=f"{variable_name}[{job}][{key_id}]",
            )
            other_job = job_by_public_key.get(validated_key)
            if other_job is not None and other_job != job:
                raise ValueError(
                    f"{variable_name} lists the same public key under {other_job} and {job}; "
                    "every job needs its own key pair"
                )
            job_by_key_id[key_id] = job
            job_by_public_key[validated_key] = job
            normalized_job_keys[key_id] = validated_key
        normalized_keyring[job] = normalized_job_keys
    return normalized_keyring


class Settings(BaseSettings):
    """Runtime configuration for the patient portal service."""

    service_name: str = DEFAULT_SERVICE_NAME
    environment: Environment = "production"
    clinic_id: str = Field(default=DEFAULT_CLINIC_ID, max_length=MAX_CLINIC_ID_LENGTH)
    clinic_name: str = DEFAULT_CLINIC_NAME
    clinic_timezone: str = Field(default="America/Toronto", min_length=1, max_length=64)
    # Shown with a booking prompt so the patient knows how to book. Without it the prompt says to
    # contact the clinic.
    clinic_booking_phone: str | None = Field(default=None, max_length=32)
    # Optional contact details for the Help page. All blank by default, and Help then only says
    # "Contact the clinic". Any that are set are shown in place of that line, in every language
    # (the clinic writes the hours itself); the labels are translated.
    clinic_contact_phone: str | None = Field(default=None, max_length=32)
    clinic_contact_email: str | None = Field(default=None, max_length=254)
    clinic_contact_hours: str | None = Field(default=None, max_length=200)
    clinic_contact_url: str | None = Field(default=None, max_length=2048)
    # A booking prompt disappears from the patient's messages after this long.
    booking_prompt_ttl_days: int = Field(default=90, ge=1, le=366)
    # A payment request disappears from the patient's messages after this long unpaid; a paid one
    # stays as a record of payment.
    payment_request_ttl_days: int = Field(default=90, ge=1, le=366)
    # How long a request CARLOS asked to confirm waits, unseen by the patient, for CARLOS's confirm
    # that it saved the request. Never confirmed, it expires silently. The default covers two of
    # CARLOS's hourly reconciliation runs after a failed immediate confirm.
    payment_request_confirm_window_minutes: int = Field(default=180, ge=60, le=1440)
    # How the clinic wants to be paid (for example an Interac e-Transfer address, or "at the front
    # desk"), shown with every payment request as plain text. The clinic's own words: no markup,
    # escaped where shown. Unset, a request tells the patient to contact the clinic.
    payment_instructions: str | None = Field(default=None, max_length=500)
    # Where an offered appointment time can be, as comma-separated `code=Label` pairs such as
    # "main=Main Street Office,east=East Office". CARLOS sends a code with a time; the patient sees
    # the label. Unset, CARLOS cannot send a location with an offered time.
    booking_locations: str | None = Field(default=None, max_length=4096)
    # After this long without an answer from CARLOS, a patient waiting on a chosen time is told the
    # clinic will confirm it, and to call if it is urgent, rather than left on "confirming".
    booking_choice_wait_minutes: int = Field(
        default=DEFAULT_BOOKING_CHOICE_WAIT_MINUTES,
        ge=1,
        le=24 * 60,
    )
    # Send to myCarlos (carlos-portal#41). Off by default; while off, none of its pages or routes
    # exist. The schema is there either way, so turning it on needs no migration.
    mycarlos_delivery_enabled: bool = False
    # The device mailbox (M4) and device approval (M3) have their own switches, also off by
    # default. Their tables come from migration 0018 either way; approval also needs delivery and
    # the mailbox on (checked in reject_unsafe_runtime_policy).
    mycarlos_mailbox_enabled: bool = False
    mycarlos_approval_enabled: bool = False
    # Device approval contract v2 (myCarlos #144): staff requests may wait 24 hours. Off, the
    # portal lists and takes only v1. Turn it on only once this clinic's CARLOS takes v2: an app
    # signs v2 when the portal lists it, and an older CARLOS can't approve a v2 request.
    mycarlos_approval_contract_v2_enabled: bool = False
    # Patients send to the clinic from myCarlos (mycarlos-send/1, carlos-portal#282): the
    # deployment's ceiling. Off by default, and while off none of its routes is registered, so
    # the send capabilities answer 404 and the app offers no Send. It stays off until the whole
    # flow works end to end. Needs delivery on (devices sign their requests the same way).
    mycarlos_send_enabled: bool = False
    # myCarlos document-availability notifications (carlos-portal#78, myCarlos#192). Off by
    # default. With PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED it registers the device enrollment
    # and revocation routes (P1, P4); with _MAILBOX_ENABLED too, each new mailbox copy queues a
    # "documents ready" intent (P2). Nothing sends unless the runtime also carries provider
    # credentials and notice keys (mycarlos_availability_dispatch.AvailabilityDispatch), which no
    # setting provides yet.
    mycarlos_availability_enabled: bool = False
    # iPhone push (carlos-portal, piece 7). The portal signs Apple's provider token with the
    # team's `.p8` key, which it holds on its own disk (0600, outside the repository; see
    # docs/apns-key-operations.md). Off by default. Needs a delivery, mailbox and availability
    # switch on, a real encryption keyring (the device tokens are encrypted at rest) and the
    # notice-token key below. A bad key file stops the portal at start-up.
    mycarlos_apns_enabled: bool = False
    mycarlos_apns_team_id: str | None = None
    mycarlos_apns_key_id: str | None = None
    mycarlos_apns_key_path: Path | None = None
    mycarlos_apns_bundle_id: str | None = None
    # The portal's own HMAC key for the opaque notice token a push carries (URL-safe base64 of at
    # least 32 random bytes). Never leaves the portal.
    mycarlos_notice_token_key: SecretStr | None = None
    mycarlos_mailbox_device_bytes: int = Field(default=268435456, ge=20971520)
    mycarlos_mailbox_account_bytes: int = Field(default=1073741824, ge=20971520)
    mycarlos_mailbox_clinic_bytes: int = Field(default=21474836480, ge=20971520)
    mycarlos_mailbox_device_copies: int = Field(default=100, ge=1)
    mycarlos_mailbox_account_copies: int = Field(default=500, ge=1)
    mycarlos_mailbox_clinic_copies: int = Field(default=20000, ge=1)
    mycarlos_mailbox_ordinary_event_bytes: int = Field(default=536870912, ge=16384)
    mycarlos_mailbox_clinic_uploads_per_minute: int = Field(default=60, ge=1)
    mycarlos_mailbox_clinic_upload_bytes_per_minute: int = Field(default=268435456, ge=20971520)
    mycarlos_mailbox_device_lists_per_minute: int = Field(default=60, ge=1)
    mycarlos_mailbox_device_downloads_per_minute: int = Field(default=60, ge=1)
    mycarlos_mailbox_device_receipts_per_minute: int = Field(default=120, ge=1)
    mycarlos_mailbox_clinic_sync_pages_per_minute: int = Field(default=120, ge=1)
    # The clinic's hold (the hold-length design, stage 2): how long a sealed copy may wait for a
    # device that says it takes that long. A device that says less, or nothing (7 days), is held
    # to its own. Until the module settings are stored, this env setting is the clinic's.
    # The floor is 7 days until stage 3 ships: today's CARLOS seals every copy for 7 days, so a
    # shorter hold would refuse them all. Stage 3 (CARLOS writes the hold per device) lowers it.
    mycarlos_mailbox_hold_days: int = Field(default=30, ge=7, le=90)
    public_base_url: str | None = Field(default=None, max_length=MAX_PUBLIC_BASE_URL_LENGTH)
    # Linked from every page footer as the "Source code" offer AGPL-3.0 section 13 requires. Never
    # optional: the offer must be present on every page, so a blank value fails startup.
    source_code_url: str = Field(default=DEFAULT_SOURCE_CODE_URL, max_length=2048)
    # Container/Kubernetes/load-balancer probes reach the service by pod IP or service name, not by
    # the canonical public host. Without these aliases a correctly configured instance answers
    # 400 "Invalid host header" to its own liveness/readiness probes and is marked dead.
    probe_allowed_hosts: str | None = Field(default=None, max_length=1024)
    # Setting the aliases above adds to the loopback defaults rather than replacing them, so an
    # operator adding a pod IP does not silently lose 127.0.0.1. This is the opt-out for a
    # deployment that must not answer to loopback at all.
    probe_allowed_hosts_exclusive: bool = False
    database_url: str = DEFAULT_DATABASE_URL
    # Used only by the offline pruning command. Keeping DELETE credentials out of the web and
    # outbox processes lets the runtime role remain append-only for audit events.
    maintenance_database_url: str | None = None
    database_schema_owner_role: str = "portal_schema_owner"
    database_maintenance_role: str = "portal_audit_maintenance"
    database_pool_size: int = Field(default=DEFAULT_DATABASE_POOL_SIZE, ge=1, le=100)
    database_max_overflow: int = Field(default=DEFAULT_DATABASE_MAX_OVERFLOW, ge=0, le=100)
    database_pool_timeout_seconds: int = Field(
        default=DEFAULT_DATABASE_POOL_TIMEOUT_SECONDS,
        ge=1,
        le=60,
    )
    database_connect_timeout_seconds: int = Field(
        default=DEFAULT_DATABASE_CONNECT_TIMEOUT_SECONDS,
        ge=1,
        le=60,
    )
    database_statement_timeout_ms: int = Field(
        default=DEFAULT_DATABASE_STATEMENT_TIMEOUT_MS,
        ge=100,
        le=120_000,
    )
    database_lock_timeout_ms: int = Field(
        default=DEFAULT_DATABASE_LOCK_TIMEOUT_MS,
        ge=100,
        le=60_000,
    )
    sqlite_busy_timeout_ms: int = Field(
        default=DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
        ge=100,
        le=60_000,
    )
    enable_dev_admin: bool = False
    dev_admin_token: SecretStr | None = None
    session_secret: SecretStr | None = None
    identity_proof_secret: SecretStr | None = None
    audit_hash_secret: SecretStr | None = None
    outbox_encryption_secret: SecretStr | None = None
    # unlock_secrets.py already solves rotation with a keyring plus a rotation CLI; the outbox
    # shipped with a single secret and a hard key-id check, so rotating
    # PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET made every already-queued row permanently
    # undecryptable. The asymmetry between the two modules was itself the trap.
    outbox_encryption_keyring: SecretStr | None = None
    outbox_active_key_id: str = Field(default="primary", min_length=1, max_length=64)
    unlock_secret_encryption_secret: SecretStr | None = None
    unlock_secret_encryption_keyring: SecretStr | None = None
    unlock_secret_active_key_id: str = Field(default="primary", min_length=1, max_length=64)
    internal_health_token: SecretStr | None = None
    internal_api_token: SecretStr | None = None
    # Accepted alongside the active token so CARLOS and the portal can be cut over one at a time.
    # Without it, rotating the shared service token means restarting both systems in lockstep,
    # which in practice means the token never gets rotated.
    internal_api_token_previous: SecretStr | None = None
    # The singular key keeps local development fixtures compatible. Staging/production require
    # the keyed JSON ring so callers can rotate signing keys without a lockstep restart.
    internal_staff_assertion_public_key: str | None = Field(default=None, max_length=64)
    internal_staff_assertion_public_keyring: str | None = Field(default=None, max_length=8192)
    # Public keys for CARLOS jobs, the internal callers with no person behind them (see
    # system_jobs.py). Unset, or a job left out, means that job's calls are refused.
    internal_job_assertion_public_keyring: str | None = Field(default=None, max_length=8192)
    smtp_host: str | None = Field(default=None, max_length=253)
    smtp_port: int = Field(default=25, ge=1, le=65535)
    smtp_from_address: str | None = Field(default=None, max_length=254)
    smtp_starttls: bool = False
    smtp_username: str | None = Field(default=None, max_length=254)
    smtp_password: SecretStr | None = None
    smtp_timeout_seconds: int = Field(default=10, ge=1, le=60)
    email_footer_url: str | None = Field(default=None, max_length=2048)
    email_footer_read_token: SecretStr | None = None
    email_footer_ca_file: str | None = None
    email_footer_timeout_seconds: int = Field(default=5, ge=1, le=10)
    email_footer_audit_directory: str | None = None
    # Development only (#135). A development portal prints no sign-in code and returns none; with
    # no SMTP host it writes each outgoing email to this private file instead (default: a file in
    # the system temp directory), so a developer and the browser checks can read it. Set the
    # first to false to turn that off; the path is refused outside development.
    development_mail_outbox: bool = True
    development_mail_outbox_path: Path | None = None
    sms_webhook_url: str | None = Field(default=None, max_length=2048)
    sms_webhook_token: SecretStr | None = None
    sms_sender_id: str = Field(default="CARLOS", min_length=1, max_length=32)
    sms_timeout_seconds: int = Field(default=10, ge=1, le=60)
    trusted_client_ip_header: TrustedClientIpHeader | None = None
    trusted_proxy_cidrs: str | None = Field(default=None, max_length=2048)
    activation_failure_window_seconds: int = Field(default=3600, ge=60, le=86400)
    activation_max_failures_per_invite: int = Field(default=10, ge=1, le=100)
    activation_max_failures_per_client: int = Field(default=50, ge=1, le=1000)
    require_mfa: bool = True
    # Argon2id cost and how many hashes may run at once. Peak hashing memory is roughly
    # max_concurrency * memory_kib (4 * 64 MiB = 256 MiB by default), which a small clinic VM and a
    # larger deployment should not both be stuck with. Raising concurrency also raises how many
    # Starlette threadpool workers can be parked on the semaphore holding a database session, so
    # keep it well under database_pool_size + database_max_overflow.
    password_hash_max_concurrency: int = Field(
        default=DEFAULT_PASSWORD_HASH_MAX_CONCURRENCY,
        ge=1,
        le=64,
    )
    password_hash_time_cost: int = Field(default=DEFAULT_PASSWORD_HASH_TIME_COST, ge=2, le=16)
    password_hash_memory_kib: int = Field(
        default=DEFAULT_PASSWORD_HASH_MEMORY_KIB,
        ge=16384,
        le=1024 * 1024,
    )
    password_hash_parallelism: int = Field(default=DEFAULT_PASSWORD_HASH_PARALLELISM, ge=1, le=16)
    auth_max_failed_password_attempts: int = Field(default=10, ge=1, le=1000)
    mfa_max_failed_attempts: int = Field(default=10, ge=1, le=100)
    # An automated lockout is time-boxed. Before this existed, reaching the failure budget set
    # locked_at with nothing in the system able to clear it except clinic staff, so anyone who knew
    # a username could permanently deny a patient access to their own chart with ten wrong
    # passwords, and repeat it after every manual unlock. Staff-initiated locks are never
    # time-boxed regardless of this value -- see auth.automation_lock_has_expired. 0 restores the
    # previous indefinite behaviour for deployments that would rather gate recovery on staff.
    auth_lockout_duration_seconds: int = Field(default=900, ge=0, le=86_400)
    session_ttl_seconds: int = Field(default=60 * 60, ge=300, le=30 * 24 * 60 * 60)
    session_idle_timeout_seconds: int = Field(default=10 * 60, ge=60, le=24 * 60 * 60)
    mfa_code_ttl_seconds: int = Field(default=10 * 60, ge=60, le=60 * 60)
    mfa_email_resend_cooldown_seconds: int = Field(default=60, ge=30, le=60 * 60)
    mfa_sms_resend_cooldown_seconds: int = Field(default=5 * 60, ge=60, le=60 * 60)
    password_reset_token_ttl_seconds: int = Field(default=60 * 60, ge=300, le=24 * 60 * 60)
    # Longer than a reset link: the patient has to reach a mailbox they may only check daily, and
    # nothing is granted by the link beyond confirming the address can receive mail.
    email_change_token_ttl_seconds: int = Field(
        default=24 * 60 * 60,
        ge=300,
        le=7 * 24 * 60 * 60,
    )
    phone_change_code_ttl_seconds: int = Field(default=10 * 60, ge=60, le=60 * 60)
    phone_change_resend_cooldown_seconds: int = Field(default=60, ge=30, le=60 * 60)
    phone_change_max_failed_attempts: int = Field(default=10, ge=1, le=100)
    password_reset_request_cooldown_seconds: int = Field(
        default=60,
        ge=30,
        le=60 * 60,
    )
    # 8 attempts is 2+4+8+16+32+64+128+256 = 510 seconds, so the 15-minute backoff cap in
    # _finish_delivery was unreachable and a commonplace ~10-minute SMTP outage terminally
    # failed everything queued - revoking the reset token each patient was waiting on. 14
    # attempts reach the cap at attempt 10 and spend up to ~92 minutes (~69 expected under
    # full jitter), which outlasts an ordinary relay outage and lets the cap do the job it was
    # written for.
    outbox_max_attempts: int = Field(default=14, ge=1, le=100)
    outbox_lease_seconds: int = Field(default=5 * 60, ge=30, le=60 * 60)
    outbox_poll_seconds: int = Field(default=5, ge=1, le=60)
    # A public reset request becomes durable work before its identity is resolved. Bound that work
    # across every web worker so a botnet cannot grow the live queue until PostgreSQL or the worker
    # is exhausted. The endpoint returns one account-neutral 503 when this limit is reached.
    password_reset_queue_max_pending: int = Field(default=1_000, ge=10, le=1_000_000)
    password_reset_queue_retry_after_seconds: int = Field(default=60, ge=1, le=60 * 60)
    # Self sign-up (carlos-portal#15): a public page where a patient asks for an account with their
    # health card number, date of birth and email address. Off by default; while off the page is
    # not registered at all, so it answers 404 like any unknown path and stores nothing.
    self_signup_enabled: bool = False
    # A stored request waits this long for CARLOS to collect it, and is then deleted unread.
    self_signup_request_ttl_seconds: int = Field(
        default=24 * 60 * 60,
        ge=60 * 60,
        le=7 * 24 * 60 * 60,
    )
    # Database limits, shared by every web worker: the per-client one counts sign-up audit events,
    # the per-card one the counter table patient_portal_signup_card_attempts (no audit row holds a
    # card's hash). A request over either limit is answered with the same page as any other and
    # nothing is stored. Every web worker must run with the same values.
    self_signup_max_requests_per_client: int = Field(default=5, ge=1, le=1000)
    self_signup_client_window_seconds: int = Field(default=60 * 60, ge=60, le=24 * 60 * 60)
    self_signup_max_requests_per_health_card: int = Field(default=3, ge=1, le=100)
    # The per-card counter keeps its rows this long plus a margin (SIGNUP_CARD_PURGE_MARGIN); the
    # cleanup job keeps them for the upper bound plus the margin, whatever this is set to. After the
    # window is lengthened, rows already deleted under the shorter one cannot count, so the new
    # window fills in gradually.
    # The upper bound is MAX_SIGNUP_HEALTH_CARD_WINDOW (self_signup.py); keep the two equal.
    self_signup_health_card_window_seconds: int = Field(
        default=24 * 60 * 60,
        ge=60 * 60,
        le=30 * 24 * 60 * 60,
    )
    # Unexpired requests waiting for CARLOS. A full backlog answers one global 503 for everyone, as
    # a full password-reset queue does, so a stopped CARLOS poller cannot grow it without limit.
    self_signup_queue_max_pending: int = Field(default=1_000, ge=10, le=1_000_000)
    self_signup_queue_retry_after_seconds: int = Field(default=5 * 60, ge=1, le=60 * 60)
    # CARLOS's claim (carlos-portal#16) leases a request for this long. A poller that stops before
    # reporting its result releases the request to the next claim once the lease has run out.
    self_signup_claim_lease_seconds: int = Field(default=5 * 60, ge=30, le=60 * 60)
    # How long after an invite was last sent the sign-up job may ask for a new code for it (the
    # portal's clock). The CARLOS design suggests 30 minutes.
    self_signup_invite_resend_cooldown_seconds: int = Field(default=30 * 60, ge=60, le=24 * 60 * 60)
    # Every answered request takes at least this long, so a stored request and one refused by a
    # rate limit cannot be told apart by timing. 0 turns the floor off (tests only).
    self_signup_response_floor_ms: int = Field(default=250, ge=0, le=5_000)
    global_rate_limit_window_seconds: int = Field(default=60, ge=1, le=60 * 60)
    global_rate_limit_max_requests: int = Field(default=300, ge=1, le=10000)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=1, le=60 * 60)
    auth_rate_limit_max_requests: int = Field(default=10, ge=1, le=100)
    rate_limit_max_buckets: int = Field(default=10_000, ge=100, le=1_000_000)
    # A second, coarser tier of the request limiter: every IPv6 client address shares one bucket
    # per network of this prefix length, at CLIENT_NETWORK_BUDGET_FACTOR times the per-address
    # budget (#208). A client is usually handed a whole /64, so a per-address limit alone is spent
    # by choosing another address. 128 turns the tier off. Never below /48: a shorter prefix would
    # pool unrelated clinics' patients into one bucket.
    client_ipv6_prefix: int = Field(default=64, ge=48, le=128)
    # Retention law cuts both ways: PHIPA/PIPEDA set a *minimum*, but privacy law and clinic policy
    # can create deletion obligations the portal must not make unimplementable. The default is the
    # safe one and shortening it requires an explicit, audited opt-in rather than direct SQL.
    audit_retention_days: int = Field(
        default=DEFAULT_AUDIT_RETENTION_DAYS,
        ge=MIN_AUDIT_RETENTION_DAYS,
        le=100 * 366,
    )
    allow_short_audit_retention: bool = False
    # Whole calendar years, counted from the day a request was paid, withdrawn or expired. See
    # DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS for why seven is both the default and the floor.
    payment_request_retention_years: int = Field(
        default=DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS,
        ge=DEFAULT_PAYMENT_REQUEST_RETENTION_YEARS,
        le=MAX_PAYMENT_REQUEST_RETENTION_YEARS,
    )
    maintenance_mode: bool = False
    maintenance_retry_after_seconds: int = Field(default=5 * 60, ge=60, le=24 * 60 * 60)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="PATIENT_PORTAL_",
        # Validation failures can be rendered by an ASGI server before application logging is
        # configured. Do not let Pydantic include rejected raw inputs such as database URLs (and
        # their embedded passwords) in that startup traceback.
        hide_input_in_errors=True,
        # Most PATIENT_PORTAL_* typos fail safe, because a missing required secret aborts
        # startup. Mistyping *both* TRUSTED_CLIENT_IP_HEADER and TRUSTED_PROXY_CIDRS does not:
        # validate_proxy_policy is satisfied by two Nones, so the portal starts believing
        # proxy-aware client identification is off while the operator believes it is on. Behind
        # a reverse proxy every patient then resolves to the proxy's socket address, collapsing
        # the activation budget and the auth limiter into one clinic-wide bucket. Forbidding
        # unknown prefixed variables turns that into a startup error instead.
        extra="forbid",
    )

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_development(self) -> bool:
        return self.environment == "development"

    @property
    def is_dev_admin_enabled(self) -> bool:
        return self.is_development and self.enable_dev_admin

    @property
    def is_internal_api_enabled(self) -> bool:
        return self.internal_api_token is not None

    @property
    def accepted_internal_api_tokens(self) -> tuple[str, ...]:
        """Service tokens the internal API accepts, active first.

        Holding two lets an operator publish the new token to the portal, cut CARLOS over, and
        then retire the old one, instead of restarting both systems at the same instant.
        """
        return tuple(
            token
            for token in (
                self.secret_value("internal_api_token"),
                self.secret_value("internal_api_token_previous"),
            )
            if token is not None
        )

    @property
    def probe_host_aliases(self) -> tuple[str, ...]:
        """Hostnames that health/readiness probes may use, beyond the canonical public host.

        Configured aliases extend the loopback defaults unless the deployment opts out. Adding a
        pod IP is the common case and should not cost the operator the local probe they already
        had working.
        """
        if self.probe_allowed_hosts is None:
            return () if self.probe_allowed_hosts_exclusive else DEFAULT_PROBE_ALLOWED_HOSTS
        aliases = tuple(
            alias.strip() for alias in self.probe_allowed_hosts.split(",") if alias.strip()
        )
        if not aliases:
            return () if self.probe_allowed_hosts_exclusive else DEFAULT_PROBE_ALLOWED_HOSTS
        if self.probe_allowed_hosts_exclusive:
            return aliases
        return aliases + tuple(
            default for default in DEFAULT_PROBE_ALLOWED_HOSTS if default not in aliases
        )

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        if self.public_base_url is None:
            return tuple(dict.fromkeys((*self.probe_host_aliases, "testserver")))
        hostname = urlsplit(self.public_base_url).hostname
        if hostname is None:
            raise ValueError("PATIENT_PORTAL_PUBLIC_BASE_URL must contain a hostname")
        # The canonical public host stays authoritative for patient/FHIR links; the probe aliases
        # only widen which Host headers are accepted, never which URLs are generated.
        allowed = [hostname]
        allowed.extend(alias for alias in self.probe_host_aliases if alias != hostname)
        return tuple(allowed)

    @property
    def root_path(self) -> str:
        """The path prefix this deployment is served under, or "" when mounted at the root.

        `PATIENT_PORTAL_PUBLIC_BASE_URL` may carry a path (`https://portal.example/patient`), and
        the link builders already prepend it, so emailed reset links and FHIR canonical URLs come
        out right. What that alone does not do is tell the ASGI app it is mounted under a prefix,
        which is what `url_for` needs to generate correct asset and route URLs. Handing this to
        FastAPI as `root_path` closes that gap.

        Contract for the proxy: strip the prefix before forwarding, the standard ASGI arrangement.
        The app routes on `/auth/login`, not `/patient/auth/login`, and generates
        `/patient/auth/login` back out.
        """
        if self.public_base_url is None:
            return ""
        return urlsplit(self.public_base_url).path.rstrip("/")

    @property
    def resolved_smtp_from_address(self) -> str | None:
        if self.smtp_from_address is not None:
            return self.smtp_from_address
        if self.is_development and self.smtp_host is not None:
            return DEFAULT_DEVELOPMENT_SMTP_FROM_ADDRESS
        return None

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: object) -> object:
        return normalize_environment_value(value)

    @field_validator("trusted_client_ip_header", mode="before")
    @classmethod
    def normalize_trusted_client_ip_header(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator(
        "public_base_url",
        "smtp_host",
        "smtp_from_address",
        "smtp_username",
        "sms_webhook_url",
        "sms_sender_id",
        "trusted_proxy_cidrs",
        "internal_staff_assertion_public_key",
        "internal_staff_assertion_public_keyring",
        "internal_job_assertion_public_keyring",
        "unlock_secret_active_key_id",
        "service_name",
        "clinic_name",
        "clinic_booking_phone",
        "clinic_contact_phone",
        "clinic_contact_email",
        "clinic_contact_hours",
        "clinic_contact_url",
        "booking_locations",
        "maintenance_database_url",
        mode="before",
    )
    @classmethod
    def normalize_optional_smtp_value(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value

    @field_validator("database_schema_owner_role", "database_maintenance_role")
    @classmethod
    def validate_database_role_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or len(normalized.encode()) > 63:
            raise ValueError("database role names must contain between 1 and 63 UTF-8 bytes")
        return normalized

    @field_validator("clinic_booking_phone")
    @classmethod
    def validate_clinic_booking_phone(cls, value: str | None) -> str | None:
        if value is not None and CLINIC_BOOKING_PHONE_PATTERN.fullmatch(value) is None:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_BOOKING_PHONE must be a phone number, optionally with an "
                "extension, such as 555-123-4567 ext. 2"
            )
        return value

    @field_validator("clinic_contact_phone")
    @classmethod
    def validate_clinic_contact_phone(cls, value: str | None) -> str | None:
        if value is not None and CLINIC_BOOKING_PHONE_PATTERN.fullmatch(value) is None:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_CONTACT_PHONE must be a phone number, optionally with an "
                "extension, such as 555-123-4567 ext. 2"
            )
        return value

    @field_validator("clinic_contact_email")
    @classmethod
    def validate_clinic_contact_email(cls, value: str | None) -> str | None:
        if value is not None and CLINIC_CONTACT_EMAIL_PATTERN.fullmatch(value) is None:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_CONTACT_EMAIL must be one email address, such as "
                "frontdesk@clinic.example"
            )
        return value

    @field_validator("clinic_contact_hours")
    @classmethod
    def validate_clinic_contact_hours(cls, value: str | None) -> str | None:
        if value is not None and any(
            ord(character) < 32 or ord(character) == 127 for character in value
        ):
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_CONTACT_HOURS must be one line of text without control "
                "characters"
            )
        return value

    @field_validator("clinic_contact_url")
    @classmethod
    def validate_clinic_contact_url(cls, value: str | None) -> str | None:
        """An https link only: the value becomes an `href` every patient sees on the Help page."""
        if value is None:
            return value
        if any(ord(character) < 33 or ord(character) == 127 for character in value):
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_CONTACT_URL must not contain spaces or control characters"
            )
        parsed_url = urlsplit(value)
        try:
            _ = parsed_url.port
        except ValueError as exc:
            raise ValueError("PATIENT_PORTAL_CLINIC_CONTACT_URL must contain a valid port") from exc
        if (
            parsed_url.scheme != "https"
            or parsed_url.hostname is None
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_CONTACT_URL must be an https:// address without a user "
                "name or password"
            )
        return value

    @field_validator("booking_locations")
    @classmethod
    def validate_booking_locations(cls, value: str | None) -> str | None:
        if value is not None:
            parse_booking_locations(value)
        return value

    @field_validator(
        "service_name",
        "clinic_name",
        "smtp_host",
        "sms_sender_id",
        "source_code_url",
    )
    @classmethod
    def reject_header_control_characters(cls, value: str | None) -> str | None:
        if value is not None and any(
            ord(character) < 32 or ord(character) == 127 for character in value
        ):
            raise ValueError("configuration text must not contain control characters")
        return value

    @field_validator("internal_staff_assertion_public_key")
    @classmethod
    def validate_internal_staff_assertion_public_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_ed25519_public_key(
            value,
            variable_name="PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEY",
        )

    @field_validator("smtp_from_address")
    @classmethod
    def validate_smtp_from_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        display_name, parsed_address = parseaddr(value)
        if display_name or parsed_address != value or "@" not in parsed_address:
            raise ValueError(
                "PATIENT_PORTAL_SMTP_FROM_ADDRESS must be one mailbox address "
                "without a display name"
            )
        local_part, _, domain = parsed_address.rpartition("@")
        if (
            not local_part
            or not domain
            or domain.startswith(".")
            or domain.endswith(".")
            or "." not in domain
        ):
            raise ValueError("PATIENT_PORTAL_SMTP_FROM_ADDRESS must be a valid mailbox address")
        return parsed_address

    @field_validator("probe_allowed_hosts")
    @classmethod
    def validate_probe_allowed_hosts(cls, value: str | None) -> str | None:
        """Refuse any wildcard entry.

        Starlette's TrustedHostMiddleware treats a `*` entry as allow_any, so accepting one here
        would disable canonical-Host enforcement for the whole service — in production, silently,
        from one environment variable. Probes address the service by a name or IP that is always
        writable literally, so there is no legitimate use for a pattern in this list.
        """
        if value is None:
            return None
        for alias in value.split(","):
            normalized_alias = alias.strip()
            if "*" in normalized_alias:
                raise ValueError(
                    "PATIENT_PORTAL_PROBE_ALLOWED_HOSTS must list literal hostnames; "
                    "a wildcard entry disables Host validation entirely"
                )
        return value

    @field_validator("public_base_url", mode="before")
    @classmethod
    def validate_raw_approval_public_base(cls, value: object, info: ValidationInfo) -> object:
        if info.data.get("mycarlos_approval_enabled"):
            from carlos_patient_portal.public_portal_base import normalize_portal

            normalize_portal(value)
        return value

    @field_validator("public_base_url")
    @classmethod
    def validate_public_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed_url = urlsplit(value)
        try:
            _ = parsed_url.port
        except ValueError as exc:
            raise ValueError("PATIENT_PORTAL_PUBLIC_BASE_URL must contain a valid port") from exc
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.netloc
            or parsed_url.hostname is None
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError(
                "PATIENT_PORTAL_PUBLIC_BASE_URL must be an HTTP(S) origin without "
                "credentials, query, or fragment"
            )
        normalized_path = parsed_url.path.rstrip("/")
        if ";" in normalized_path:
            raise ValueError(
                "PATIENT_PORTAL_PUBLIC_BASE_URL deployment path must not contain literal "
                "semicolons; use %3B instead"
            )
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in normalized_path):
            raise ValueError(
                "PATIENT_PORTAL_PUBLIC_BASE_URL deployment path must not contain literal "
                "control characters; use percent-encoded bytes instead"
            )
        return urlunsplit(
            (
                parsed_url.scheme,
                parsed_url.netloc,
                normalized_path,
                "",
                "",
            )
        )

    @field_validator("sms_webhook_url")
    @classmethod
    def validate_sms_webhook_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed_url = urlsplit(value)
        try:
            _ = parsed_url.port
        except ValueError as exc:
            raise ValueError("PATIENT_PORTAL_SMS_WEBHOOK_URL must contain a valid port") from exc
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.netloc
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError(
                "PATIENT_PORTAL_SMS_WEBHOOK_URL must be an HTTP(S) URL without "
                "credentials, query, or fragment"
            )
        return value

    @field_validator("source_code_url")
    @classmethod
    def validate_source_code_url(cls, value: str) -> str:
        """Hold the footer's source link to the same shape as the other configured URLs.

        The scheme allowlist is what keeps a `javascript:` or `data:` value out of an `href` that
        every patient sees; autoescaping alone would not stop either. Blank is refused rather than
        read as "no link", because the AGPL offer has to be on every page.
        """
        normalized_url = value.strip()
        parsed_url = urlsplit(normalized_url)
        try:
            _ = parsed_url.port
        except ValueError as exc:
            raise ValueError("PATIENT_PORTAL_SOURCE_CODE_URL must contain a valid port") from exc
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.netloc
            or parsed_url.hostname is None
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError(
                "PATIENT_PORTAL_SOURCE_CODE_URL must be an HTTP(S) URL without "
                "credentials, query, or fragment"
            )
        return normalized_url

    @field_validator("clinic_id")
    @classmethod
    def normalize_clinic_id(cls, value: str) -> str:
        clinic_id = value.strip()
        if not 1 <= len(clinic_id) <= MAX_CONFIG_CLINIC_ID_LENGTH:
            raise ValueError("PATIENT_PORTAL_CLINIC_ID must contain 1 to 20 characters")
        if CLINIC_ID_PATTERN.fullmatch(clinic_id) is None:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_ID may contain only letters, numbers, dots, "
                "underscores, or hyphens"
            )
        return clinic_id

    @field_validator("clinic_timezone")
    @classmethod
    def validate_clinic_timezone(cls, value: str) -> str:
        timezone_name = value.strip()
        try:
            ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError as exc:
            raise ValueError("PATIENT_PORTAL_CLINIC_TIMEZONE must be an IANA timezone") from exc
        return timezone_name

    @field_validator(
        "session_secret",
        "identity_proof_secret",
        "audit_hash_secret",
        "outbox_encryption_secret",
        "unlock_secret_encryption_secret",
        "unlock_secret_encryption_keyring",
        "internal_health_token",
        "internal_api_token",
        "internal_api_token_previous",
        "dev_admin_token",
        "smtp_password",
        "sms_webhook_token",
        "mycarlos_notice_token_key",
        mode="before",
    )
    @classmethod
    def strip_secret_value(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    def secret_value(self, field_name: str) -> str | None:
        value = getattr(self, field_name)
        if value is None:
            return None
        return value.get_secret_value().strip()

    @property
    def resolved_booking_locations(self) -> dict[str, str]:
        """Configured location codes and their patient-facing labels, in configured order."""
        if self.booking_locations is None:
            return {}
        return parse_booking_locations(self.booking_locations)

    @property
    def resolved_unlock_secret_keyring(self) -> dict[str, str]:
        encoded_keyring = self.secret_value("unlock_secret_encryption_keyring")
        if encoded_keyring is None:
            legacy_secret = self.secret_value("unlock_secret_encryption_secret")
            if self.unlock_secret_active_key_id != "primary":
                raise ValueError(
                    "PATIENT_PORTAL_UNLOCK_SECRET_ACTIVE_KEY_ID must be primary when "
                    "no keyring is configured"
                )
            return {"primary": legacy_secret} if legacy_secret is not None else {}
        if self.secret_value("unlock_secret_encryption_secret") is not None:
            raise ValueError(
                "configure either PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET or "
                "PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING, not both"
            )
        normalized_keyring = parse_unlock_secret_keyring(encoded_keyring)
        if self.unlock_secret_active_key_id not in normalized_keyring:
            raise ValueError("PATIENT_PORTAL_UNLOCK_SECRET_ACTIVE_KEY_ID must exist in the keyring")
        return normalized_keyring

    @property
    def resolved_outbox_keyring(self) -> dict[str, str]:
        """Every key the outbox may decrypt with, mirroring resolved_unlock_secret_keyring."""
        encoded_keyring = self.secret_value("outbox_encryption_keyring")
        if encoded_keyring is None:
            legacy_secret = self.secret_value("outbox_encryption_secret")
            if self.outbox_active_key_id != "primary":
                raise ValueError(
                    "PATIENT_PORTAL_OUTBOX_ACTIVE_KEY_ID must be primary when "
                    "no keyring is configured"
                )
            return {"primary": legacy_secret} if legacy_secret is not None else {}
        if self.secret_value("outbox_encryption_secret") is not None:
            raise ValueError(
                "configure either PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET or "
                "PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING, not both"
            )
        normalized_keyring = parse_encryption_keyring(
            encoded_keyring,
            variable_name="PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING",
            label="outbox",
        )
        if self.outbox_active_key_id not in normalized_keyring:
            raise ValueError("PATIENT_PORTAL_OUTBOX_ACTIVE_KEY_ID must exist in the keyring")
        return normalized_keyring

    @property
    def resolved_internal_staff_assertion_public_keys(self) -> dict[str, str]:
        if self.internal_staff_assertion_public_keyring is None:
            return (
                {"legacy": self.internal_staff_assertion_public_key}
                if self.internal_staff_assertion_public_key is not None
                else {}
            )
        if self.internal_staff_assertion_public_key is not None:
            raise ValueError(
                "configure either PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEY or "
                "PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING, not both"
            )
        return parse_staff_assertion_public_keyring(self.internal_staff_assertion_public_keyring)

    @property
    def resolved_internal_job_assertion_public_keys(self) -> dict[str, dict[str, str]]:
        """Each configured job's `{kid: public key}`; a job that is not listed is off."""
        if self.internal_job_assertion_public_keyring is None:
            return {}
        return parse_job_assertion_public_keyring(self.internal_job_assertion_public_keyring)

    def validate_secret_policy(self) -> None:
        secret_fields = {
            "identity_proof_secret": "PATIENT_PORTAL_IDENTITY_PROOF_SECRET",
            "audit_hash_secret": "PATIENT_PORTAL_AUDIT_HASH_SECRET",
            "outbox_encryption_secret": "PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET",
            "unlock_secret_encryption_secret": ("PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET"),
            "internal_health_token": "PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN",
            "internal_api_token": "PATIENT_PORTAL_INTERNAL_API_TOKEN",
            "internal_api_token_previous": "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS",
            "email_footer_read_token": "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN",
            "dev_admin_token": "PATIENT_PORTAL_DEV_ADMIN_TOKEN",
            "sms_webhook_token": "PATIENT_PORTAL_SMS_WEBHOOK_TOKEN",
        }
        for field_name, environment_name in secret_fields.items():
            secret_value = self.secret_value(field_name)
            if secret_value is not None and len(secret_value) < MIN_PRODUCTION_SECRET_LENGTH:
                raise ValueError(
                    f"{environment_name} must be at least "
                    f"{MIN_PRODUCTION_SECRET_LENGTH} characters when set"
                )
        resolved_unlock_secret_keyring = self.resolved_unlock_secret_keyring
        resolved_outbox_keyring = self.resolved_outbox_keyring

        session_secret_value = self.secret_value("session_secret")
        if self.session_secret is not None and not session_secret_value:
            raise ValueError("PATIENT_PORTAL_SESSION_SECRET must not be blank")
        if not self.is_development and session_secret_value is None:
            raise ValueError("PATIENT_PORTAL_SESSION_SECRET must be set outside development")
        if (
            not self.is_development
            and session_secret_value is not None
            and len(session_secret_value) < MIN_PRODUCTION_SECRET_LENGTH
        ):
            raise ValueError(
                "PATIENT_PORTAL_SESSION_SECRET must be a value with at least "
                f"{MIN_PRODUCTION_SECRET_LENGTH} characters outside development"
            )
        if not self.is_development:
            configured_secrets = {
                "PATIENT_PORTAL_SESSION_SECRET": session_secret_value,
                "PATIENT_PORTAL_IDENTITY_PROOF_SECRET": self.secret_value("identity_proof_secret"),
                "PATIENT_PORTAL_AUDIT_HASH_SECRET": self.secret_value("audit_hash_secret"),
                "PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN": self.secret_value("internal_health_token"),
                "PATIENT_PORTAL_INTERNAL_API_TOKEN": self.secret_value("internal_api_token"),
                "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS": self.secret_value(
                    "internal_api_token_previous"
                ),
                "PATIENT_PORTAL_SMS_WEBHOOK_TOKEN": self.secret_value("sms_webhook_token"),
                # The footer read credential is derived per clinic, so it never equals another
                # secret unless one was configured with its value; refuse that like any reuse.
                "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN": self.secret_value(
                    "email_footer_read_token"
                ),
            }
            configured_secrets.update(
                {
                    f"PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING[{key_id}]": value
                    for key_id, value in resolved_unlock_secret_keyring.items()
                }
            )
            configured_secrets.update(
                {
                    f"PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING[{key_id}]": value
                    for key_id, value in resolved_outbox_keyring.items()
                }
            )
            _validate_distinct_secret_values(configured_secrets)

    def validate_internal_api_rotation_policy(self) -> None:
        public_keys = self.resolved_internal_staff_assertion_public_keys
        if self.internal_api_token is not None and not public_keys:
            raise ValueError(
                "PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEY or "
                "PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING must be set when "
                "PATIENT_PORTAL_INTERNAL_API_TOKEN is configured"
            )
        if (
            not self.is_development
            and self.internal_api_token is not None
            and self.internal_staff_assertion_public_keyring is None
        ):
            raise ValueError(
                "PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING must be set outside "
                "development so request binding and overlap-safe key rotation are enforced"
            )
        if self.internal_api_token_previous is None:
            return
        if self.internal_api_token is None:
            raise ValueError(
                "PATIENT_PORTAL_INTERNAL_API_TOKEN must be set when "
                "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS is set"
            )
        if self.secret_value("internal_api_token_previous") == self.secret_value(
            "internal_api_token"
        ):
            raise ValueError(
                "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS must differ from "
                "PATIENT_PORTAL_INTERNAL_API_TOKEN"
            )

    def validate_job_assertion_keyring_policy(self) -> None:
        """Keep job keys apart from staff keys, so the staff key can never sign as a job."""
        job_keys = self.resolved_internal_job_assertion_public_keys
        if not job_keys:
            return
        staff_keys = self.resolved_internal_staff_assertion_public_keys
        staff_public_keys = set(staff_keys.values())
        for job, keys in job_keys.items():
            for key_id, public_key in keys.items():
                if key_id in staff_keys:
                    raise ValueError(
                        f"{JOB_ASSERTION_KEYRING_VARIABLE}[{job}] key ID {key_id} is also a "
                        "staff assertion key ID; job and staff keys need different key IDs"
                    )
                if public_key in staff_public_keys:
                    raise ValueError(
                        f"{JOB_ASSERTION_KEYRING_VARIABLE}[{job}][{key_id}] is a staff "
                        "assertion public key; every job needs its own key pair"
                    )

    def validate_no_development_settings_outside_development(self) -> None:
        """Refuse a development-only setting outside development, so a mistake fails loudly.

        Outside development these switches are inert (the development gates all hang on
        `is_development`), which is why a production file that carried one used to start normally
        with no sign of the mistake. Production preflight and every process start now refuse it,
        naming the variable (never its value):

        * `PATIENT_PORTAL_ENABLE_DEV_ADMIN=true` and any `PATIENT_PORTAL_DEV_ADMIN_TOKEN`
          (the development admin API);
        * `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX=true` written explicitly, where that setting
          exists (the development mail outbox; its default of true is harmless and not refused,
          and `false` is the documented way to turn it off, so only an explicit true is).

        `PATIENT_PORTAL_ENABLE_DEV_ADMIN=false`, as the production example file has it, stays valid.
        """
        if self.is_development:
            return
        present = []
        if self.enable_dev_admin:
            present.append("PATIENT_PORTAL_ENABLE_DEV_ADMIN")
        if self.dev_admin_token is not None:
            present.append("PATIENT_PORTAL_DEV_ADMIN_TOKEN")
        mail_outbox = "development_mail_outbox"
        if (
            mail_outbox in type(self).model_fields
            and mail_outbox in self.model_fields_set
            and getattr(self, mail_outbox)
        ):
            present.append("PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX")
        if present:
            raise ValueError(
                "development-only settings must not be set outside development: "
                + ", ".join(present)
            )

    def validate_admin_and_mfa_policy(self) -> None:
        if self.is_dev_admin_enabled and self.dev_admin_token is None:
            raise ValueError(
                "PATIENT_PORTAL_DEV_ADMIN_TOKEN must be set when development admin API is enabled"
            )
        if self.is_production and not self.require_mfa:
            raise ValueError("PATIENT_PORTAL_REQUIRE_MFA must stay enabled in production")

    def validate_smtp_policy(self) -> None:
        self.validate_smtp_credentials()
        self.validate_smtp_sender()
        self.validate_smtp_transport()
        self.validate_email_footer_policy()

    def validate_email_footer_policy(self) -> None:
        if self.email_footer_url is not None:
            try:
                parsed = urlsplit(self.email_footer_url)
                invalid = (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.query
                    or parsed.fragment
                    or not parsed.path.endswith("/ws/portal/email-footer")
                    or any(is_hidden_character(c) or c.isspace() for c in self.email_footer_url)
                    or parsed.port == 0
                )
            except ValueError:
                invalid = True
            if invalid:
                raise ValueError(
                    "PATIENT_PORTAL_EMAIL_FOOTER_URL must be an exact HTTPS footer endpoint "
                    "without credentials, query or fragment"
                )
        token = self.secret_value("email_footer_read_token")
        if token is not None:
            if re.fullmatch(r"[0-9a-f]{64}", token) is None:
                raise ValueError(
                    "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN must be the clinic-scoped "
                    "derived lowercase-hex read credential"
                )
            if token in {
                self.secret_value("internal_api_token"),
                self.secret_value("internal_api_token_previous"),
            }:
                raise ValueError(
                    "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN must not be "
                    "a full internal API credential"
                )
        if (
            self.email_footer_audit_directory is not None
            and not Path(self.email_footer_audit_directory).is_absolute()
        ):
            raise ValueError("PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY must be absolute")
        if (
            self.email_footer_ca_file is not None
            and not Path(self.email_footer_ca_file).is_absolute()
        ):
            raise ValueError("PATIENT_PORTAL_EMAIL_FOOTER_CA_FILE must be absolute")
        # Development may construct a sender before configuring it, but the actual
        # provider refuses every send until all mandatory trust/storage is available.
        if self.smtp_host is not None and not self.is_development:
            if (
                self.email_footer_url is None
                or token is None
                or self.email_footer_audit_directory is None
            ):
                raise ValueError(
                    "SMTP requires PATIENT_PORTAL_EMAIL_FOOTER_URL, "
                    "PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN and "
                    "PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY"
                )
            if self.internal_staff_assertion_public_keyring is None:
                raise ValueError(
                    "SMTP requires PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING "
                    "for signed clinic footer verification"
                )
            if not self.resolved_internal_staff_assertion_public_keys:
                raise ValueError("SMTP requires a nonempty CARLOS public keyring")

    def validate_smtp_credentials(self) -> None:
        smtp_password_value = self.secret_value("smtp_password")
        if (self.smtp_username is None) != (smtp_password_value is None):
            raise ValueError(
                "PATIENT_PORTAL_SMTP_USERNAME and PATIENT_PORTAL_SMTP_PASSWORD "
                "must be configured together"
            )

    def validate_smtp_sender(self) -> None:
        if self.smtp_host is None:
            if self.smtp_from_address is not None:
                raise ValueError(
                    "PATIENT_PORTAL_SMTP_HOST is required when "
                    "PATIENT_PORTAL_SMTP_FROM_ADDRESS is set"
                )
            if self.smtp_username is not None:
                raise ValueError(
                    "PATIENT_PORTAL_SMTP_HOST is required when SMTP credentials are set"
                )
        elif self.resolved_smtp_from_address is None:
            raise ValueError(
                "PATIENT_PORTAL_SMTP_FROM_ADDRESS is required when PATIENT_PORTAL_SMTP_HOST is set"
            )

    @property
    def resolved_development_mail_outbox_path(self) -> Path:
        return self.development_mail_outbox_path or (
            Path(tempfile.gettempdir()) / "patient-portal-development-mail.jsonl"
        )

    @property
    def resolved_email_footer_audit_directory(self) -> str | None:
        """Where the clinic footer audit is kept: the configured directory, if any.

        Unconfigured, only a development portal whose mail goes to the development outbox (no SMTP
        host) has a default, `patient-portal-development-footer-audit-<clinic id>` in the system
        temp directory, so its sign-in codes still reach the outbox with their audit record. Mail
        that leaves the machine never uses it: a development SMTP sender, like production, needs
        the configured directory.

        The default is one folder per clinic id. The audit store claims a folder for the first
        clinic that writes to it and refuses any other, so one shared folder would stop every
        email, sign-in codes included, of a second development portal run under another clinic id
        (#257). A clinic id is letters, digits, dots, underscores and hyphens, so it is one path
        segment as it stands.
        """
        if self.email_footer_audit_directory is not None:
            return self.email_footer_audit_directory
        if self.is_development and self.smtp_host is None and self.development_mail_outbox:
            # Resolved, because the audit store refuses a directory reached through a link.
            return str(
                Path(tempfile.gettempdir()).resolve()
                / f"patient-portal-development-footer-audit-{self.clinic_id}"
            )
        return None

    def validate_smtp_transport(self) -> None:
        if not self.is_development and self.development_mail_outbox_path is not None:
            raise ValueError("PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH is only for development")
        if not self.is_development and self.smtp_host is not None:
            if not self.smtp_starttls:
                raise ValueError("PATIENT_PORTAL_SMTP_STARTTLS must be enabled outside development")
            if self.public_base_url is None:
                raise ValueError(
                    "PATIENT_PORTAL_PUBLIC_BASE_URL is required when SMTP is configured "
                    "outside development"
                )
            if not self.public_base_url.startswith("https://"):
                raise ValueError(
                    "PATIENT_PORTAL_PUBLIC_BASE_URL must use HTTPS outside development"
                )
        if not self.is_development and self.smtp_host is None:
            raise ValueError("PATIENT_PORTAL_SMTP_HOST must be set outside development")

    def validate_sms_policy(self) -> None:
        if (self.sms_webhook_url is None) != (self.sms_webhook_token is None):
            raise ValueError(
                "PATIENT_PORTAL_SMS_WEBHOOK_URL and PATIENT_PORTAL_SMS_WEBHOOK_TOKEN "
                "must be configured together"
            )
        if (
            not self.is_development
            and self.sms_webhook_url is not None
            and not self.sms_webhook_url.startswith("https://")
        ):
            raise ValueError("PATIENT_PORTAL_SMS_WEBHOOK_URL must use HTTPS outside development")
        if not self.is_development and self.sms_webhook_url is None:
            raise ValueError("PATIENT_PORTAL_SMS_WEBHOOK_URL must be set outside development")

    def validate_source_code_policy(self) -> None:
        # The parsed scheme rather than a prefix test: urlsplit lowercases it, so a value written
        # as HTTPS:// is not refused for want of HTTPS.
        if not self.is_development and urlsplit(self.source_code_url).scheme != "https":
            raise ValueError("PATIENT_PORTAL_SOURCE_CODE_URL must use HTTPS outside development")

    def validate_proxy_policy(self) -> None:
        if (self.trusted_client_ip_header is None) != (self.trusted_proxy_cidrs is None):
            raise ValueError(
                "PATIENT_PORTAL_TRUSTED_CLIENT_IP_HEADER and "
                "PATIENT_PORTAL_TRUSTED_PROXY_CIDRS must be configured together"
            )
        if self.trusted_proxy_cidrs is None:
            return
        try:
            parsed_networks = tuple(
                ip_network(value.strip(), strict=False)
                for value in self.trusted_proxy_cidrs.split(",")
                if value.strip()
            )
        except ValueError as exc:
            raise ValueError(
                "PATIENT_PORTAL_TRUSTED_PROXY_CIDRS must contain valid comma-separated CIDRs"
            ) from exc
        if not parsed_networks:
            raise ValueError("PATIENT_PORTAL_TRUSTED_PROXY_CIDRS must contain at least one CIDR")

    def validate_database_transport_policy(self) -> None:
        if not self.is_production:
            return
        self.validate_database_transport_url(
            self.database_url,
            environment_name="PATIENT_PORTAL_DATABASE_URL",
        )
        runtime_role = self.database_url_username(
            self.database_url,
            environment_name="PATIENT_PORTAL_DATABASE_URL",
        )
        if (
            runtime_role
            in {
                self.database_schema_owner_role,
                self.database_maintenance_role,
            }
            or self.database_schema_owner_role == self.database_maintenance_role
        ):
            raise ValueError(
                "production database runtime, schema-owner, and maintenance roles must differ"
            )
        if self.maintenance_database_url is not None:
            self.validate_database_transport_url(
                self.maintenance_database_url,
                environment_name="PATIENT_PORTAL_MAINTENANCE_DATABASE_URL",
            )
            if (
                self.database_url_username(
                    self.maintenance_database_url,
                    environment_name="PATIENT_PORTAL_MAINTENANCE_DATABASE_URL",
                )
                != self.database_maintenance_role
            ):
                raise ValueError(
                    "PATIENT_PORTAL_MAINTENANCE_DATABASE_URL must use "
                    "PATIENT_PORTAL_DATABASE_MAINTENANCE_ROLE"
                )

    @staticmethod
    def database_url_username(database_url: str, *, environment_name: str) -> str | None:
        try:
            return make_url(database_url).username
        except (ArgumentError, ValueError) as exc:
            raise ValueError(f"{environment_name} must be a valid SQLAlchemy database URL") from exc

    @staticmethod
    def validate_database_transport_url(database_url: str, *, environment_name: str) -> None:
        parsed_url = urlsplit(database_url)
        if parsed_url.scheme != "postgresql+psycopg":
            raise ValueError(f"production {environment_name} must use postgresql+psycopg")
        query_parameters = {
            parameter.casefold() for parameter in parse_qs(parsed_url.query, keep_blank_values=True)
        }
        restricted_overrides = sorted(
            query_parameters & PRODUCTION_DATABASE_RESTRICTED_QUERY_PARAMETERS
        )
        if restricted_overrides:
            raise ValueError(
                f"production {environment_name} must not set restricted libpq connection "
                f"parameters in the URL query ({','.join(restricted_overrides)})"
            )
        database_host = parsed_url.hostname
        if database_host is None or database_host.casefold() == "localhost":
            return
        try:
            database_address = ip_address(database_host)
        except ValueError:
            database_address = None
        if database_address is not None and database_address.is_loopback:
            return
        ssl_mode = parse_qs(parsed_url.query).get("sslmode", [None])[-1]
        if ssl_mode != "verify-full":
            raise ValueError(
                "remote production PostgreSQL connections must set sslmode=verify-full "
                f"in {environment_name}"
            )

    def validate_clinic_policy(self) -> None:
        if self.is_development:
            return
        if self.clinic_id == DEFAULT_CLINIC_ID:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_ID must be explicitly configured outside development"
            )
        if self.clinic_name == DEFAULT_CLINIC_NAME:
            raise ValueError(
                "PATIENT_PORTAL_CLINIC_NAME must be explicitly configured outside development"
            )

    def validate_payment_request_policy(self) -> None:
        # The confirm extends an unconfirmed request from the window to the full life, so the
        # window must be shorter; otherwise every request CARLOS asks to confirm is refused.
        if self.payment_request_confirm_window_minutes >= self.payment_request_ttl_days * 1440:
            raise ValueError(
                "PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES must be shorter than "
                "PATIENT_PORTAL_PAYMENT_REQUEST_TTL_DAYS"
            )

    def validate_session_policy(self) -> None:
        if self.session_idle_timeout_seconds > self.session_ttl_seconds:
            raise ValueError(
                "PATIENT_PORTAL_SESSION_IDLE_TIMEOUT_SECONDS must not exceed "
                "PATIENT_PORTAL_SESSION_TTL_SECONDS"
            )

    def validate_required_production_services(self) -> None:
        if self.is_development:
            return
        required_secrets = {
            "internal_health_token": "PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN",
            "identity_proof_secret": "PATIENT_PORTAL_IDENTITY_PROOF_SECRET",
            "audit_hash_secret": "PATIENT_PORTAL_AUDIT_HASH_SECRET",
        }
        for field_name, environment_name in required_secrets.items():
            if getattr(self, field_name) is None:
                raise ValueError(f"{environment_name} must be set outside development")
        if not self.resolved_unlock_secret_keyring:
            raise ValueError(
                "PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET or "
                "PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING must be set "
                "outside development"
            )
        if self.internal_api_token is None:
            raise ValueError("PATIENT_PORTAL_INTERNAL_API_TOKEN must be set outside development")
        if not self.resolved_outbox_keyring:
            raise ValueError(
                "PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET or "
                "PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING must be set outside development"
            )

    def validate_audit_retention_policy(self) -> None:
        """Require an explicit opt-in before retention drops below the regulatory default.

        A clinic acting on a deletion obligation has a legitimate reason to shorten this, so it
        must be reachable through configuration rather than direct SQL. It must not be reachable
        by accident, which is what a bare `ge=` bound could not express: with only a floor, a typo
        was rejected and a deliberate policy change was impossible. With the opt-in, both are
        distinguishable and the deliberate case is recorded (see `audit_retention_is_shortened`).
        """
        if (
            self.audit_retention_days < DEFAULT_AUDIT_RETENTION_DAYS
            and not self.allow_short_audit_retention
        ):
            raise ValueError(
                "PATIENT_PORTAL_AUDIT_RETENTION_DAYS below "
                f"{DEFAULT_AUDIT_RETENTION_DAYS} requires "
                "PATIENT_PORTAL_ALLOW_SHORT_AUDIT_RETENTION=true"
            )

    @property
    def audit_retention_is_shortened(self) -> bool:
        """Whether this deployment runs below the regulatory-default retention."""
        return self.audit_retention_days < DEFAULT_AUDIT_RETENTION_DAYS

    def validate_apns_policy(self) -> None:
        """The iPhone push settings: all present and well formed when it is on, nothing read from
        disk here (the key file is checked when the runtime is built)."""
        if not self.mycarlos_apns_enabled:
            return
        if not (
            self.mycarlos_delivery_enabled
            and self.mycarlos_mailbox_enabled
            and self.mycarlos_availability_enabled
        ):
            raise ValueError(
                "PATIENT_PORTAL_MYCARLOS_APNS_ENABLED requires the myCarlos delivery, mailbox and "
                "availability switches"
            )
        for name, value in (
            ("TEAM_ID", self.mycarlos_apns_team_id),
            ("KEY_ID", self.mycarlos_apns_key_id),
            ("BUNDLE_ID", self.mycarlos_apns_bundle_id),
        ):
            if not value:
                raise ValueError(f"PATIENT_PORTAL_MYCARLOS_APNS_{name} is required for push")
        if self.mycarlos_apns_key_path is None or not self.mycarlos_apns_key_path.is_absolute():
            raise ValueError("PATIENT_PORTAL_MYCARLOS_APNS_KEY_PATH must be an absolute path")
        if not self.resolved_outbox_keyring:
            raise ValueError(
                "PATIENT_PORTAL_MYCARLOS_APNS_ENABLED requires an outbox encryption secret or "
                "keyring: device tokens are encrypted at rest"
            )
        encoded = self.secret_value("mycarlos_notice_token_key")
        try:
            key = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)) if encoded else b""
        except (Base64DecodeError, ValueError):
            key = b""
        if len(key) < 32:
            raise ValueError(
                "PATIENT_PORTAL_MYCARLOS_NOTICE_TOKEN_KEY must be URL-safe base64 of at "
                "least 32 bytes"
            )

    @model_validator(mode="after")
    def reject_unsafe_runtime_policy(self) -> "Settings":
        if self.mycarlos_approval_enabled:
            if not self.mycarlos_delivery_enabled or not self.mycarlos_mailbox_enabled:
                raise ValueError("myCarlos approval requires delivery and mailbox to be enabled")
            from carlos_patient_portal.public_portal_base import normalize_portal

            normalize_portal(self.public_base_url)
        if self.mycarlos_send_enabled and not self.mycarlos_delivery_enabled:
            raise ValueError("myCarlos sending requires myCarlos delivery to be enabled")
        self.validate_audit_retention_policy()
        self.validate_secret_policy()
        self.validate_required_production_services()
        self.validate_internal_api_rotation_policy()
        self.validate_job_assertion_keyring_policy()
        self.validate_no_development_settings_outside_development()
        self.validate_admin_and_mfa_policy()
        self.validate_smtp_policy()
        self.validate_sms_policy()
        self.validate_source_code_policy()
        self.validate_proxy_policy()
        self.validate_database_transport_policy()
        self.validate_clinic_policy()
        self.validate_session_policy()
        self.validate_payment_request_policy()
        self.validate_apns_policy()
        return self


class OutboxSettings(Settings):
    """Production settings limited to what the outbound-delivery worker needs.

    The worker shares application code and a database role with the web process, but it must not
    receive identity-proof, audit-hash, internal-API, SMS, or unlock-secret credentials. A dedicated
    model lets its environment file omit those values instead of copying the complete web secret
    bundle into a second long-lived process.
    """

    @model_validator(mode="after")
    def reject_unsafe_runtime_policy(self) -> "OutboxSettings":
        forbidden_credentials = {
            "maintenance_database_url": "PATIENT_PORTAL_MAINTENANCE_DATABASE_URL",
            "identity_proof_secret": "PATIENT_PORTAL_IDENTITY_PROOF_SECRET",
            "audit_hash_secret": "PATIENT_PORTAL_AUDIT_HASH_SECRET",
            "unlock_secret_encryption_secret": ("PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET"),
            "unlock_secret_encryption_keyring": ("PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING"),
            "internal_health_token": "PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN",
            "internal_api_token": "PATIENT_PORTAL_INTERNAL_API_TOKEN",
            "internal_api_token_previous": "PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS",
            "dev_admin_token": "PATIENT_PORTAL_DEV_ADMIN_TOKEN",
            "sms_webhook_url": "PATIENT_PORTAL_SMS_WEBHOOK_URL",
            "sms_webhook_token": "PATIENT_PORTAL_SMS_WEBHOOK_TOKEN",
        }
        present_credentials = sorted(
            environment_name
            for field_name, environment_name in forbidden_credentials.items()
            if not self.is_development and getattr(self, field_name) is not None
        )
        if present_credentials:
            raise ValueError(
                "outbox settings must not include web-only credentials: "
                + ",".join(present_credentials)
            )
        # Reuse the common parser, length, blank-value, active-key, and secret-reuse checks without
        # requiring the unrelated services enforced by validate_required_production_services().
        self.validate_secret_policy()
        if not self.is_development and not self.resolved_outbox_keyring:
            raise ValueError(
                "PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET or "
                "PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING must be set outside development"
            )
        self.validate_no_development_settings_outside_development()
        self.validate_smtp_policy()
        self.validate_database_transport_policy()
        self.validate_clinic_policy()
        self.validate_session_policy()
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


@lru_cache
def get_outbox_settings() -> OutboxSettings:
    return OutboxSettings()


class MigrationDatabaseSettings(BaseSettings):
    """The database URL alone, for callers that must not require the full secret set.

    `alembic upgrade head` needs one value: where the database is. Reaching it through
    `Settings` instead ran the whole `reject_unsafe_runtime_policy` suite, so a migration
    with only PATIENT_PORTAL_DATABASE_URL set aborted on SESSION_SECRET and then demanded
    SMTP_HOST, the SMS webhook pair, both internal tokens, IDENTITY_PROOF_SECRET,
    AUDIT_HASH_SECRET, the unlock keyring and a non-default clinic identity.

    That is a security problem rather than an ergonomic one: a migration Job provisioned
    with just the database URL crashes, and the workaround an operator reaches for is
    copying the entire secret bundle into the Job - including the keyring protecting
    patient passphrases - widening exposure of the most sensitive material in the
    deployment for no functional reason.

    The production transport check is kept, because it is a property of the connection
    being opened rather than of the runtime policy.
    """

    environment: Environment = "production"
    database_url: str = DEFAULT_DATABASE_URL

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="PATIENT_PORTAL_",
        extra="ignore",
        hide_input_in_errors=True,
    )

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: object) -> object:
        return normalize_environment_value(value)

    @model_validator(mode="after")
    def validate_transport(self) -> "MigrationDatabaseSettings":
        if self.environment == "production":
            Settings.validate_database_transport_url(
                self.database_url,
                environment_name="PATIENT_PORTAL_DATABASE_URL",
            )
            # Transport parsing alone does not reject every malformed SQLAlchemy URL (for example,
            # a nonnumeric port on localhost). Reject it before Alembic can render the raw URL in a
            # startup traceback.
            Settings.database_url_username(
                self.database_url,
                environment_name="PATIENT_PORTAL_DATABASE_URL",
            )
        return self


def get_migration_database_url() -> str:
    """Resolve the migration target without instantiating the policy-validated Settings."""
    return MigrationDatabaseSettings().database_url
