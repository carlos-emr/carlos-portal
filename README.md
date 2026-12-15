# CARLOS Patient Portal

- **Covers:** what the portal is, what it does today, and a five-minute standalone demo.
- **For:** anyone new to the repository.
- **Source of truth:** `carlos_patient_portal/` and the [product spec](docs/product-spec.md).
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

The full documentation starts at [docs/index.md](docs/index.md); agents start at
[AGENTS.md](AGENTS.md).

This repository contains the Python/FastAPI implementation of the CARLOS patient credential
portal.

The MVP foundation currently includes:

- FastAPI application factory.
- Pydantic settings with `PATIENT_PORTAL_` environment variables.
- SQLAlchemy session configuration.
- Alembic migration scaffold with the initial invite and account tables.
- Minimal public `/health` liveness endpoint.
- Internal `/internal/health/db` database readiness endpoint.
- Server-rendered responsive sign-in, activation, password-reset, lockout, and MFA screens.
- Authenticated CARLOS internal API for invites, unlock, contact review, and unlock-secret
  create/revoke operations, plus a development-only staff API for local testing.
- Seven-day invite expiry metadata; resend supersedes the old issuance and creates a linked record.
- Patient invite activation using invite code, email, date of birth, and HCN/HIN proof.
- An optional self sign-up request page, off by default: a patient asks for an account, the request
  is stored encrypted for CARLOS to collect, and every request gets the same answer.
- Activation attempt throttling backed by portal audit events and PostgreSQL transaction locks.
- Patient login with Argon2id password verification, MFA challenge/verify, opaque bearer sessions,
  logout, password reset, lockout, staff unlock, and forced reset after unlock.
- Authenticated dashboard landing page with Account, Email passwords, Messages (booking prompts from
  the clinic, optionally with times the patient can pick), and Help modules, plus a disabled
  placeholder for a future Documents module.
- Encrypted unlock-secret storage service for generated passphrases used by CARLOS encrypted email
  attachments.
- Pilot hardening hooks for readiness checks, maintenance mode, coarse request throttling, audit
  retention pruning, and local SQLite backup/restore drills.
- Patient-scoped FHIR R4 metadata/read/search endpoints with bounded paging and access auditing,
  plus an HL7 v2.5.1 patient-registration conformance artifact.
- Tests for app wiring, template rendering, database readiness, invite lifecycle,
  activation/auth/unlock-secret behavior, scoped patient APIs, FHIR/HL7 artifacts, PostgreSQL
  behavior, desktop/mobile Playwright workflows, and pilot hardening hooks.

## Current MVP Status

| Slice | Portal status | Remaining integration |
| --- | --- | --- |
| Foundation and activation | Portal implementation and tests present | CARLOS invite delivery and activation-link UI are not wired |
| Authentication and MFA | Portal implementation, durable reset outbox, and account-scoped controls present | Deploy and tune the shared edge throttling policy |
| Dashboard and email passwords | Portal implementation and responsive tests present | CARLOS must confirm successful message delivery before publishing each password |
| Account settings | Changed email and phone destinations require independent ownership proof; immutable sync reviews are queued | CARLOS must update eChart then idempotently confirm the reviewed revision |
| FHIR R4 and HL7 v2.5.1 | Scoped resources and conformance artifacts are validator-tested | This is a narrow portal profile, not a general-purpose exchange server |
| Pilot hardening | Reference edge/role policies and operator commands are present | External monitoring, protected audit sink, managed backups, and restore drills remain required |

Why this is a separate Python service with its own PostgreSQL database, what was traded away, and
the conditions under which the decision should be revisited are recorded in
[`docs/architecture/patient-portal-runtime.md`](docs/architecture/patient-portal-runtime.md).
The product spec (what the MVP does and does not do, and its open decisions) is
[`docs/product-spec.md`](docs/product-spec.md).

The current MVP deliberately uses one isolated portal deployment, database, origin, and configured
clinic identity per clinic. It is not a shared multi-clinic identity service. The portal-side API
contract is deployable only after the CARLOS Java application is wired to it.
Green portal CI does not by itself prove that staff can reach these actions from CARLOS.

## Five-minute standalone demo

This starts only the patient portal with disposable SQLite data. It does not require CARLOS,
PostgreSQL, SMTP, or an SMS provider. SQLite and the development mail file are development
conveniences; do not use this configuration for patient data or a pilot deployment.

From the repository root, run the following block in one shell with Python 3.11 or 3.12:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-build-isolation --no-deps -e .

export PORTAL_DEMO_DIRECTORY="$(mktemp -d)"
export PATIENT_PORTAL_ENVIRONMENT=development
export PATIENT_PORTAL_DATABASE_URL="sqlite+pysqlite:///${PORTAL_DEMO_DIRECTORY}/portal.db"
export PATIENT_PORTAL_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PATIENT_PORTAL_IDENTITY_PROOF_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PATIENT_PORTAL_AUDIT_HASH_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

python -m alembic upgrade head
python tests/seed_browser.py
python -m uvicorn carlos_patient_portal.main:create_app \
  --factory --host 127.0.0.1 --port 8090
```

Open <http://127.0.0.1:8090/> and sign in with:

- Username: `CarlosPatient`
- Password: `Nectar` + `-Sparrow` + `-Quartz` + `-87!` (concatenate without spaces)
- MFA: the portal prints no code (#135). With no SMTP host a development portal writes the email to
  a private file, `patient-portal-development-mail.jsonl` in the system temp directory (set
  `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH` to move it): read the newest `"kind":"mfa_code"` line.
  With `PATIENT_PORTAL_SMTP_HOST` set, read the message at your test inbox instead.
  Each outbox email also gets a footer audit record in
  `patient-portal-development-footer-audit-<clinic id>` in the system temp directory: one folder
  per `PATIENT_PORTAL_CLINIC_ID`, so a second development portal with another clinic id keeps its
  own. Remove a folder when its demo data is no longer needed; an older portal left one shared
  `patient-portal-development-footer-audit` folder there, which is no longer used.

The seeded account has twelve sample email-password records. Stop the server with `Ctrl+C`. The
database is stored under the temporary directory printed by `echo "$PORTAL_DEMO_DIRECTORY"`; remove
that directory when the demo data is no longer needed. Keep the same shell environment if you
restart this demo, because the generated secrets are required to read its existing data. To start
over cleanly, open a new shell and repeat the block, which creates a new temporary directory.

## Documentation

Start at [docs/index.md](docs/index.md). The reference material that used to be here:

- [Local setup](docs/setup.md)
- [Configuration](docs/configuration.md)
- [Pilot operations](docs/operations.md)
- [The CARLOS internal API](docs/carlos-internal-api.md)
- [Sending to myCarlos](docs/mycarlos-sending.md)
- [Invites, activation, sign-up and the patient API](docs/patient-api.md)
- [Security and privacy](docs/security-privacy.md)
- [Interoperability](docs/interoperability.md)
- [Testing](docs/testing.md)

## License

The CARLOS Patient Portal is licensed under the GNU Affero General Public License, version 3 or (at
your option) any later version (`AGPL-3.0-or-later`); see [`COPYING.md`](COPYING.md). Two files keep
their own licenses: the CARLOS Birdman logo (`GPL-2.0-or-later`, from CARLOS EMR) and the EFF
words in the passphrase wordlist (`CC BY 3.0 US`). [`NOTICE.md`](NOTICE.md) has the details.

If you modify the portal and let patients or other users interact with it over a network, section 13
of the AGPL requires your modified version to prominently offer those users its complete source code
at no charge. The portal makes that offer with the "Source code" link in every page footer. Set
`PATIENT_PORTAL_SOURCE_CODE_URL` to the location of your modified source (see
[Configuration](docs/configuration.md)); the default points at the upstream repository, which is correct
only for an unmodified portal.

CARLOS EMR is a separate program under its own license (`GPL-2.0-or-later`). The portal does not
include or link CARLOS program code; the two communicate only over the portal's network API.
