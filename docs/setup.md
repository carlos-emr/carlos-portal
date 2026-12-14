# Local setup

- **Covers:** installing the portal locally, migrating its database, running it, and why each
  pinned dependency is chosen.
- **For:** contributors.
- **Source of truth:** `pyproject.toml`, `requirements.lock`, `requirements-runtime.lock`,
  `Dockerfile`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

```bash
python3 -m venv /tmp/carlos-patient-portal-venv
. /tmp/carlos-patient-portal-venv/bin/activate
pip install --require-hashes -r requirements.lock
pip install --no-build-isolation --no-deps -e .
```

The local lock file includes runtime, development, and build dependencies with package hashes.
Production deployments should install a prebuilt portal wheel with the runtime-only lock file:

```bash
pip install --require-hashes -r requirements-runtime.lock
pip install --no-deps dist/carlos_patient_portal-0.1.0-py3-none-any.whl
carlos-patient-portal-migrate
```

The repository also ships a digest-pinned production container, separate web/migration/outbox
services, least-privilege database-policy job, and deploy/rollback automation. See
[`deploy/README.md`](../deploy/README.md) for the production deployment path.
Real patient information additionally requires the per-clinic evidence gates in
[`deploy/REAL_DATA_READINESS.md`](../deploy/REAL_DATA_READINESS.md).

Refresh the lock files after dependency changes with:

```bash
pip-compile --generate-hashes --strip-extras \
  --output-file requirements-runtime.lock pyproject.toml
pip-compile --extra dev --all-build-deps --generate-hashes --allow-unsafe --strip-extras \
  --output-file requirements.lock pyproject.toml
```

CI installs both lock files with hash verification and audits their exact versions against the
Python Packaging Advisory Database. Keep both generated locks in the same dependency-change commit.

### Dependency decisions

- `fhir.resources` remains pinned to 5.1.1 because it models FHIR R4 4.0.1. Newer major versions
  provide R5 and R4B rather than exact R4. Portal FHIR routes are output-only, and CI validates
  generated resources with the official FHIR validator rather than treating this library as the
  conformance authority. Reassess the model library before accepting inbound FHIR resources.
- The runtime installs base `uvicorn` only. Development installs `uvicorn[standard]` for reload and
  optional local performance support without shipping WebSocket and file-watcher dependencies in
  production.
- The portal and its release image (`Dockerfile`) use `psycopg[binary]`. Its bundled client
  libraries are patched by updating the locked Psycopg package and rebuilding the image. Moving to
  `psycopg[c]` linked to the image's own `libpq` and `libssl` is still to be evaluated.
- `cryptography` tracks the current major line rather than a pinned one. 48.x carries
  PYSEC-2026-3552, 3553, and 3554; only 50.0.0 fixes all three, so the floor is 50.0.0. The portal
  uses it for AES-256-GCM and HKDF in `unlock_secrets`, so treat advisories against it as
  release-blocking rather than routine.
- The CI PostgreSQL service uses a digest-pinned `postgres:16.15-bookworm` image. Update the tag and
  digest together after reviewing upstream PostgreSQL image changes.

## Run

```bash
export PATIENT_PORTAL_ENVIRONMENT=development
uvicorn carlos_patient_portal.main:create_app --factory --reload --host 127.0.0.1 --port 8090
```

Open `http://127.0.0.1:8090/`.

Production launchers must disable Uvicorn's raw request-target access log; the application emits
its own route-template log:

```bash
uvicorn carlos_patient_portal.main:create_app --factory --no-access-log \
  --proxy-headers --forwarded-allow-ips=127.0.0.1
```

## Migrations

```bash
alembic -c alembic.ini upgrade head
```

Installed wheel deployments can run packaged migrations without a source checkout:

```bash
carlos-patient-portal-migrate
```

The first migrations created the portal foundation: the staff invite, patient account and audit
event tables, and the portal-owned session, MFA challenge, password reset token and encrypted
unlock-secret tables. Later migrations, some of which guard their downgrades, follow.

Migration `0005_pending_email_confirmation` refuses to downgrade while pending email-change
requests or email-change audit events exist, so a rollback cannot silently discard evidence that a
patient asked to move the address their verification codes are delivered to.
Migration `0007_durable_outbound_delivery` refuses to downgrade while a delivery is queued or
leased, and `0008_phone_contact_confirmation` refuses to discard a pending phone-ownership proof.
Migration `0003_portal_lifecycle_hardening` refuses to downgrade while v3-only encrypted records,
pending secrets, disabled accounts, superseded reviews, or v3 audit events exist. This prevents a
rollback from dropping encryption context or lifecycle evidence. Preserve or transform those rows
under an approved retention and key-management procedure before retrying a downgrade.
Migration `0002_staff_identity_audit` preflights FHIR audit events before changing schema, and
`0004_invite_issuance_history` similarly refuses to discard superseded invite history.
Migration `0012_atomic_invite_delivery` refuses to downgrade while an invite is prepared, because
downgrading would discard the only encrypted copy of a token CARLOS may still be retrying into its
durable email queue.

### Rolling out 0018 (myCarlos mailbox and device approval)

Every deploy that brings in `0018_mycarlos_mailbox_approval` needs two steps, even with all the
myCarlos switches off:

1. **Migrate:** `alembic -c alembic.ini upgrade head` (or `carlos-patient-portal-migrate`). This
   creates the mailbox and approval tables. They stay empty while the switches are off.
2. **Grant:** run [`deploy/postgresql-audit-roles.sql`](../carlos_patient_portal/deploy/postgresql-audit-roles.sql)
   again after migrating. It gives the runtime role its rights on the new tables and sequences.
   Without it, preflight fails closed and the deploy stops.

**Going back:** 0018 can be downgraded only while all its tables are empty. Once a device has
used the mailbox or asked for approval (even one counter row), the downgrade refuses. Take a
backup before turning the switches on if you might need to roll back.

**0020 (clinic code v1):** the same two steps apply. Migrate, then run
`deploy/postgresql-audit-roles.sql` again: it grants the runtime role the new
`patient_portal_mycarlos_approval_codes` table, and without it preflight fails closed. 0020's
downgrade also refuses once any code attempt row exists.

Keep every revision id to 32 characters or fewer. Alembic creates `alembic_version.version_num` as
`VARCHAR(32)`; SQLite ignores the declared width but PostgreSQL enforces it, so a longer id passes
the test suite and the SQLite round trip while leaving every PostgreSQL database unable to reach
head. `tests/test_review_blocker_regressions.py` fails the build on an over-long id.
