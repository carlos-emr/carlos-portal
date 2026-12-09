# CARLOS Patient Portal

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

The seeded account has twelve sample email-password records. Stop the server with `Ctrl+C`. The
database is stored under the temporary directory printed by `echo "$PORTAL_DEMO_DIRECTORY"`; remove
that directory when the demo data is no longer needed. Keep the same shell environment if you
restart this demo, because the generated secrets are required to read its existing data. To start
over cleanly, open a new shell and repeat the block, which creates a new temporary directory.

## Local Setup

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
[`deploy/README.md`](deploy/README.md) for the production deployment path.
Real patient information additionally requires the per-clinic evidence gates in
[`deploy/REAL_DATA_READINESS.md`](deploy/REAL_DATA_READINESS.md).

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
- The MVP uses `psycopg[binary]` because there is not yet a managed production portal image. Its
  bundled client libraries are patched by updating the locked Psycopg package and rebuilding the
  deployment. When a production image is defined, evaluate `psycopg[c]` linked to image-managed
  `libpq` and `libssl`.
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

## Configuration

Settings use the `PATIENT_PORTAL_` environment prefix.

Common development variables:

```bash
export PATIENT_PORTAL_ENVIRONMENT=development
export PATIENT_PORTAL_ENABLE_DEV_ADMIN=true
export PATIENT_PORTAL_CLINIC_NAME="Example Clinic"
export PATIENT_PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8090"
export PATIENT_PORTAL_DATABASE_URL="postgresql+psycopg://localhost:5432/carlos_portal"
# The development Postfix capture service listens locally without TLS or authentication.
export PATIENT_PORTAL_SMTP_HOST=127.0.0.1
export PATIENT_PORTAL_SMTP_PORT=25
# Set PATIENT_PORTAL_DEV_ADMIN_TOKEN to a 32+ character random value before using
# the development invite API.
# Set PATIENT_PORTAL_IDENTITY_PROOF_SECRET to a 32+ character random value when
# seeded invites must survive app restarts.
# Set PATIENT_PORTAL_AUDIT_HASH_SECRET to a separate 32+ character random value
# when activation throttling/audit hashes must survive app restarts.
# Set PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET to a separate 32+ character
# random value when encrypted unlock secrets must survive app restarts.
```

The default database URL targets local PostgreSQL because PostgreSQL is the intended MVP database.
Most unit tests use SQLite; CI also runs security-critical concurrency and transaction behavior
against PostgreSQL 16. File-backed SQLite is supported for local development, not a shared pilot.
Production startup rejects SQLite and every database driver except `postgresql+psycopg`.
Database pool, connect, checkout, statement, and lock timeouts have explicit configuration fields.
Remote production PostgreSQL URLs must use `sslmode=verify-full`; deliver database credentials and
CA material through the deployment secret manager rather than committed URLs.

The portal defaults to `production`, so deployments fail closed unless required secrets are set.
Local development should explicitly set `PATIENT_PORTAL_ENVIRONMENT=development`.

`PATIENT_PORTAL_SOURCE_CODE_URL` is the target of the "Source code" link in every page footer. The
default, the upstream repository `https://github.com/carlos-emr/carlos-portal`, is correct only for
an unmodified portal. **Anyone running a modified portal must set it to the location of their own
modified source**, because section 13 of the AGPL requires a modified version to offer its users
that source (see [License](#license)). The value must be an HTTP(S) URL without credentials, query,
or fragment, must use HTTPS outside development, and cannot be blank.

Development SMTP defaults to `carlos-test@openo-dev.local`; override it with
`PATIENT_PORTAL_SMTP_FROM_ADDRESS` when needed. A sender address is always required outside
development. SMTP is required in production, and every non-development SMTP connection must enable
`PATIENT_PORTAL_SMTP_STARTTLS`. Relays can set
`PATIENT_PORTAL_SMTP_USERNAME` and `PATIENT_PORTAL_SMTP_PASSWORD`; the username and password must be
configured together. `PATIENT_PORTAL_SMTP_TIMEOUT_SECONDS` defaults to 10 seconds. MFA email bodies
contain only the verification code, expiry, service name, and clinic contact direction. They do not
include patient names or clinical information.
Outbound email and SMS wording is isolated in `outbound_messages.py`; English is the only enabled
outbound locale until account locale persistence and reviewed translations are added.

### Browser locales

The browser UI resolves a locale per request: an explicit choice in the `portal_locale` cookie
first, then the best supported match from `Accept-Language`, then English. `GET /locale/{code}`
records the choice and redirects back to a validated local path; it takes no CSRF token because the
cookie selects strings and a date format only, and carries no identity or authorization.

`SUPPORTED_LOCALES` advertises EN, FR, ES, PL, PT-BR, 简体中文 (zh-CN), and 繁體中文 (zh-TW), each
named in its own language, and every one of them is selectable and persists. Chinese tags resolve
by script, then region: `Hant`, `TW`, `HK`, and `MO` mean zh-TW; `Hans`, `CN`, `SG`, and a bare `zh`
mean zh-CN. Mandarin (`cmn`) defaults to zh-CN and Cantonese (`yue`) to zh-TW.

**Translations are partial.** The strings live one file per locale in
`carlos_patient_portal/locales/` (`en.py` is the source), and `portal_text()` merges the selected
locale over English key by key, so an untranslated key renders English rather than failing.
Translating is therefore only a matter of adding keys to that locale's file; a partially translated
catalog renders correctly for the keys it does define. A counted message is one key per plural form
(`<key>_one`/`<key>_other`; Polish `_one`/`_few`/`_many`; Chinese `_other` only), read through
`plural_text()`. Each language's date-and-time stamp is one line in `DATETIME_FORMATS`; appointment
times are catalog strings (`booking_slot_date`, `booking_slot_time`) that a translator sets.
`tests/test_i18n_catalog.py` checks every locale's placeholders against English, and every key for
the locales listed in its `COMPLETE_LOCALES`; a translation that completes a language adds it there.

The MFA page is only ever rendered in answer to a POST, so its language buttons post the challenge
to `POST /auth/mfa/language` (CSRF-checked), which renders the same page in the chosen language
without sending a code. Other pages link back to a page that serves GET: their own path when it
does, else the signed-in module's page or the front page. A 404 or 405 page links to the front
page, and so does a page answering the form of an emailed-link page (password reset, email change),
whose token only that link carries. On the emailed-link pages themselves, a click on a language
link makes `portal.js` add the token as a fragment, which the browser keeps across the redirect and
never sends; the links themselves never hold it.

Errors are answered in the medium the caller uses. A browser gets a page in its language for a
failed request, a throttled or unavailable portal, or an unexpected fault. A caller gets the JSON
`{"detail": ...}` body (FHIR: an OperationOutcome) when it is on `/api/`, `/fhir/`, `/internal/`
or `/dev/admin/`, sent a JSON body, asked only for JSON in `Accept`, or authenticated with a bearer
token.

`PATIENT_PORTAL_PUBLIC_BASE_URL` is used to build password-reset email links and is required when
SMTP is configured outside development. It must use HTTPS outside development.

**Subpath hosting.** The value may carry a path — `https://portal.example.test/patient` — and the
prefix is applied consistently: emailed reset and email-change links, FHIR canonical and pagination
URLs, static assets, and form actions all include it, because the path is passed to FastAPI as
`root_path`. The proxy contract is the standard ASGI one: **strip the prefix before forwarding**.
The portal routes on `/auth/login` and generates `/patient/auth/login` back out. A proxy that
forwards the prefix unstripped will 404, because the app is not mounted under it.
The packaged Nginx reference includes a `/patient/` example location with a trailing-slash
`proxy_pass`; rename that location when choosing a different prefix. It also forwards
`X-Forwarded-Proto`, so the Uvicorn process must trust proxy headers only from the local Nginx
address as shown in the production launch command.

Setting it also makes that hostname the only `Host` header accepted for patient and FHIR traffic.
Health and readiness probes normally arrive under a different name (loopback, a pod IP, or a
Kubernetes service name), so `127.0.0.1` and `localhost` are accepted as probe aliases by
default.

**IPv6 address literals cannot be allowlisted.** Starlette's `TrustedHostMiddleware` derives the
host as `headers["host"].split(":")[0]`, which produces `[` for `Host: [::1]:8000` and an empty
string for `::1` — so no entry matches an IPv6 literal in either form, and the only pattern that
would match (`[`) would accept every IPv6 host. A probe that targets `http://[::1]:8080/health`
therefore receives `400 Invalid host header`, and on a dual-stack or IPv6-only cluster that reads as
an unhealthy pod. Point IPv6 probes at a hostname (a Kubernetes service name, or the canonical
public host) rather than an address literal, or keep the probe on IPv4 loopback. Add to that list with `PATIENT_PORTAL_PROBE_ALLOWED_HOSTS` (comma-separated) when probes
reach the service under another name — for example
`PATIENT_PORTAL_PROBE_ALLOWED_HOSTS="portal.svc.cluster.local,10.0.0.7"`. Configured aliases extend
the loopback defaults rather than replacing them; set
`PATIENT_PORTAL_PROBE_ALLOWED_HOSTS_EXCLUSIVE=true` if the deployment must not answer to loopback at
all. Entries must be literal hostnames — a wildcard is refused at startup, because Starlette's
`TrustedHostMiddleware` treats any `*` entry as "accept every host" and would disable canonical-Host
enforcement for the whole service. These aliases
only widen which `Host` headers are accepted; every generated patient-visible link continues to use
the canonical `PATIENT_PORTAL_PUBLIC_BASE_URL` origin. Reset tokens are put
in the link fragment so they are not sent in the initial HTTP request or written to access logs.
Matched password-reset requests are limited to one email per account per minute by default; tune
this with `PATIENT_PORTAL_PASSWORD_RESET_REQUEST_COOLDOWN_SECONDS`.
Production delivery runs after the uniform HTTP response so SMTP latency does not disclose whether
the submitted identity matched an account. Every non-development reset submission first writes the
same encrypted, account-neutral outbox command; only the worker resolves that identity and, on a
match, mints the token and queues its email. The public request therefore never performs the extra
token/outbox writes that would otherwise create a timing oracle. Reset links and post-change
security notices remain encrypted at rest. Start at least one worker alongside the web service;
leases recover work after process loss, retries retain a stable SMTP `Message-ID`, and terminal
reset-delivery failure revokes the undelivered token.

The active reset-request queue is capped by
`PATIENT_PORTAL_PASSWORD_RESET_QUEUE_MAX_PENDING` (1,000 by default). Admission is serialized with
a PostgreSQL transaction advisory lock across web workers. A full queue returns the same global
`503` for every submitted identity and a `Retry-After` controlled by
`PATIENT_PORTAL_PASSWORD_RESET_QUEUE_RETRY_AFTER_SECONDS`; alert on the
`password_reset_queue_full` operational failure counter.

Start the worker with:

```bash
export PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET="a separate 32+ character secret"
carlos-patient-portal-outbox-worker
```

The single secret is the compatibility format for a new deployment. To rotate it without making
already-queued messages unreadable, configure a JSON keyring instead and select the key used for
new deliveries:

```bash
export PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING='{"2026-07":"replace-with-old-32+-character-secret","2026-08":"replace-with-new-32+-character-secret"}'
export PATIENT_PORTAL_OUTBOX_ACTIVE_KEY_ID="2026-08"
carlos-patient-portal-outbox-worker
```

Restart the web and worker processes with the same keyring. Retain the old member until no pending
or processing outbox row and no prepared invite carries its key ID; removing it sooner makes those
deliveries or prepare retries fail with `encryption_key_unavailable`. A prepared invite stops
disclosing its token when it expires, so seven days after the rotation no prepare retry can still
need the old member. Self sign-up requests are encrypted with the same keyring and live at most
`PATIENT_PORTAL_SELF_SIGNUP_REQUEST_TTL_SECONDS` (one day by default), so keep the old member at
least that long too. Once the old rows have drained,
remove the old member and restart both processes again.

Production SMS uses an authenticated HTTPS JSON webhook configured with
`PATIENT_PORTAL_SMS_WEBHOOK_URL` and `PATIENT_PORTAL_SMS_WEBHOOK_TOKEN`. The provider adapter receives
only the normalized destination, code, expiry, sender ID, and message purpose. Production startup
fails closed when SMS delivery is not configured.

The development container's capture-only Postfix setup stores messages locally instead of relaying
them externally. Use `/scripts/mail list` and `/scripts/mail read latest` to inspect captured MFA
and password-reset messages during testing.

Run the repeatable live browser smoke test from the repository root after seeding the development
account and starting the portal:

```bash
npm run test:patient-portal-playwright
```

The test clears the local capture inbox, exercises account activation and password recovery, signs
in as the configurable development patient, verifies the dashboard on desktop and mobile viewports,
and logs out. It reads MFA codes through `/scripts/mail` (the test inbox the portal's SMTP settings
point at) when that command exists or `PORTAL_MAIL_COMMAND` is set, and otherwise from the
development mail outbox file a development portal with no SMTP host writes (`PORTAL_DEVELOPMENT_MAIL_OUTBOX`
names it when the portal's `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH` is not the default in the
temp directory). A portal prints no code on its pages (#135). Override `PORTAL_BASE_URL`, `PORTAL_TEST_USER`, `PORTAL_TEST_PASSWORD`, `PORTAL_EXPECTED_USER`,
`PORTAL_EXPECTED_EMAIL`, `PORTAL_MAIL_COMMAND`, `PORTAL_BROWSER_FIXTURE_FILE`, or
`PORTAL_SCREENSHOT_DIR` when the local setup differs from the defaults. Set `PORTAL_CHROME_PATH` to
use a particular Chrome or Chromium executable. The test refuses public hosts unless
`PORTAL_ALLOW_NON_LOCAL_BASE_URL=true` is deliberately set.

A second live browser check covers the account flows the smoke test does not drive: confirming an
email change from the emailed link, creating Link myCarlos codes (with the MFA-proof step-up),
listing and removing linked devices, a wrong current password on the account forms and the locked
page, and declining offered appointment times. Its fixtures are single-use, so it needs a fresh
database, its own seed and a handful of settings (myCarlos delivery on, an https public address,
a raised sign-in rate limit); the full recipe is at the top of
`scripts/patient-portal-account-playwright-checks.js`:

```bash
python tests/seed_browser_account.py
npm run test:patient-portal-account-playwright
```

A third live check covers the sign-in and session flows the smoke test does not drive: a code sent
by SMS (captured by `scripts/patient-portal-sms-capture.js`, a loopback webhook the portal posts to,
so no SMS provider is needed), Resend after the cooldown, a phone change confirmed by SMS, the
signed-in pages in every locale, the notice pages a browser gets for an unknown route, a stale form
token and the sign-in throttle, and idle session expiry. It needs its own fresh database, seed and
short cooldown/idle settings; the full recipe is at the top of
`scripts/patient-portal-session-playwright-checks.js`:

```bash
python tests/seed_browser_session.py
npm run test:patient-portal-session-playwright
```

`PATIENT_PORTAL_CLINIC_ID` and `PATIENT_PORTAL_CLINIC_NAME` have development placeholders.
Non-development startup rejects those placeholders. The configured clinic is enforced on login
and on every CARLOS internal request; a request asserting another clinic is rejected.
`PATIENT_PORTAL_CLINIC_TIMEZONE` defaults to `America/Toronto`. Set the clinic's IANA timezone so
dashboard timestamps and date filters use the clinic's local calendar day; FHIR instants and
database storage remain UTC.
If the same value is used in HL7 v2 messages, keep it to letters, numbers, dots, underscores, or
hyphens, and 20 characters or fewer.

Non-development deployments must set `PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN`,
`PATIENT_PORTAL_SESSION_SECRET`, `PATIENT_PORTAL_IDENTITY_PROOF_SECRET`,
`PATIENT_PORTAL_AUDIT_HASH_SECRET`, `PATIENT_PORTAL_INTERNAL_API_TOKEN`,
`PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING`, SMTP, SMS, either
`PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET` or `PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING`, and either
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET` or
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING`.
The internal readiness endpoint expects the health token as a Bearer token:

```bash
curl -H "Authorization: Bearer $PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN" \
  http://127.0.0.1:8090/internal/health/db

curl -H "Authorization: Bearer $PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN" \
  http://127.0.0.1:8090/internal/readiness

curl -H "Authorization: Bearer $PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN" \
  http://127.0.0.1:8090/internal/metrics
```

Before a deployment may receive real patient information, run the installed preflight after
migrations and `postgresql-audit-roles.sql`:

```bash
carlos-patient-portal-preflight
```

It exits unsuccessfully unless production policy is active, the live database is PostgreSQL over
TLS, the packaged schema head is applied, the runtime role has no inherited privileges, database or
schema ownership, database administration, or schema creation, the migration revision is read-only,
the PostgreSQL search path is pinned to `pg_catalog,public`, temporary-object creation is disabled,
and relation, column, sequence, function, grant-option, and `PUBLIC` ACLs across user schemas match
the explicit application allowlist. Explicit user-schema ACLs and implicit object ownership for
undeclared database roles also fail the gate. Output is secret-free JSON so the result can be
attached to the deployment change record. The gate also verifies that the declared schema-owner,
database-owner, and audit-maintenance roles have not gained elevated attributes, and that the
runtime, schema-owner, and maintenance roles retain explicit database connection access while the
maintenance role keeps only its intended audit-table read/delete access.

The production deployment wrapper additionally refuses to mutate PostgreSQL unless the migration,
runtime, audit-maintenance, and database-policy credentials resolve to the same physical cluster and
database under their declared roles. It also verifies that the host policy SQL exactly matches the
copy packaged in the immutable application image.

Expose `/internal/health/db` and `/internal/readiness` only to trusted infrastructure such as a load
balancer or orchestrator health probe.

Non-development secrets must be set explicitly, be at least 32 characters, and use distinct values
for each authentication, identity-proof, audit, health, internal API, SMS, and encryption domain.
`PATIENT_PORTAL_ENVIRONMENT` accepts `development`, `staging`, `test`, or `production`; `dev` and
`prod` are normalized aliases.

The development invite API requires `PATIENT_PORTAL_DEV_ADMIN_TOKEN` when
`PATIENT_PORTAL_ENABLE_DEV_ADMIN=true`. Keep that token local to development machines and pass it as a
Bearer token.

Activation throttling defaults to 10 failed attempts per invite code and 50 failed attempts per client
within a one-hour window. The deployment can tune this with
`PATIENT_PORTAL_ACTIVATION_FAILURE_WINDOW_SECONDS`,
`PATIENT_PORTAL_ACTIVATION_MAX_FAILURES_PER_INVITE`, and
`PATIENT_PORTAL_ACTIVATION_MAX_FAILURES_PER_CLIENT`.

Authentication defaults:

- MFA is required by default and cannot be disabled in production.
- Password login and account-setting step-up lock the account after 10 failed password attempts.
- MFA verification locks the account after 10 failed code attempts.
- MFA failures and delivery cooldowns are account-scoped across replacement challenges.
- A delivery the provider reports as failed shortens that account cooldown to a five-second retry
  grace rather than clearing it. A reported failure is not proof nothing was sent — greylisting, an
  SMTP timeout after `DATA`, and a gateway that returns 5xx after queueing all report failure having
  delivered — so clearing it would let a degraded provider flood a patient's mailbox or SMS number
  at the cost of one request each. The grace keeps the patient's retry to seconds instead of a full
  window while keeping the per-account send rate bounded.
- MFA codes expire after 10 minutes.
- Email MFA resend is limited to once per minute.
- SMS MFA is available when the account has a valid phone number and the webhook sender is
  configured; delivery failures are audited and do not silently invalidate another method.
- Patient sessions have a one-hour absolute lifetime and expire after 10 minutes of inactivity.
- Password reset tokens expire after one hour and are one-time use.
- Email-change confirmation links expire after 24 hours and are one-time use.
- Changed phone numbers receive a separate six-digit proof code; the account retains its current
  contact and recovery destinations until every changed destination has been confirmed.

The deployment can tune these with `PATIENT_PORTAL_REQUIRE_MFA`,
`PATIENT_PORTAL_AUTH_MAX_FAILED_PASSWORD_ATTEMPTS`, `PATIENT_PORTAL_MFA_MAX_FAILED_ATTEMPTS`,
`PATIENT_PORTAL_SESSION_TTL_SECONDS`, `PATIENT_PORTAL_SESSION_IDLE_TIMEOUT_SECONDS`,
`PATIENT_PORTAL_MFA_CODE_TTL_SECONDS`,
`PATIENT_PORTAL_MFA_EMAIL_RESEND_COOLDOWN_SECONDS`,
`PATIENT_PORTAL_MFA_SMS_RESEND_COOLDOWN_SECONDS`,
`PATIENT_PORTAL_PASSWORD_RESET_TOKEN_TTL_SECONDS`, and
`PATIENT_PORTAL_EMAIL_CHANGE_TOKEN_TTL_SECONDS`. Phone enrollment uses
`PATIENT_PORTAL_PHONE_CHANGE_CODE_TTL_SECONDS`,
`PATIENT_PORTAL_PHONE_CHANGE_RESEND_COOLDOWN_SECONDS`, and
`PATIENT_PORTAL_PHONE_CHANGE_MAX_FAILED_ATTEMPTS`.

By default, client throttling uses the direct peer address reported by the ASGI server. If the portal
runs behind a trusted proxy, set `PATIENT_PORTAL_TRUSTED_CLIENT_IP_HEADER` to `x-forwarded-for` or
`x-real-ip` and set `PATIENT_PORTAL_TRUSTED_PROXY_CIDRS` to the comma-separated CIDRs of proxies that
may supply that header. Forwarded values are ignored unless the direct peer is in that allowlist.
For `X-Forwarded-For`, the portal walks the chain from the right and uses the first untrusted hop.

Whichever header you choose, the proxy must **set** it rather than pass through whatever the client
sent. The peer check cannot protect you here: the peer is your own proxy, which is in
`PATIENT_PORTAL_TRUSTED_PROXY_CIDRS` by definition, so a forwarded header the proxy did not write is
accepted as genuine. If it is client-controlled, every client-keyed control — the request and login
throttles, the per-client activation budget, and the source address recorded in the audit trail —
becomes attacker-chosen.

The packaged `deploy/nginx.conf` satisfies this for both options: it overwrites `X-Real-IP` with
`$remote_addr`, and sets `X-Forwarded-For` to `$proxy_add_x_forwarded_for` so the real peer is
appended on the right, which is what the right-to-left walk expects. If you replace that config,
carry both directives over — and note that defining any `proxy_set_header` inside an nginx
`location` disables inheritance of the entire server-level set, so each such block needs its own
copy.

Pilot hardening defaults:

- Coarse per-process request throttling allows 300 patient-facing requests per client per minute,
  while login is limited to 10 attempts per client per minute before Argon2 work is scheduled.
  Tune with `PATIENT_PORTAL_GLOBAL_RATE_LIMIT_WINDOW_SECONDS`,
  `PATIENT_PORTAL_GLOBAL_RATE_LIMIT_MAX_REQUESTS`,
  `PATIENT_PORTAL_AUTH_RATE_LIMIT_WINDOW_SECONDS`, and
  `PATIENT_PORTAL_AUTH_RATE_LIMIT_MAX_REQUESTS`. The bucket cache is bounded by
  `PATIENT_PORTAL_RATE_LIMIT_MAX_BUCKETS`. Keep shared edge/load-balancer throttles in front of
  every production deployment because worker-local counters are not distributed. The packaged
  [`deploy/nginx.conf`](carlos_patient_portal/deploy/nginx.conf) provides route-specific limits,
  PHI-safe access logging, and CARLOS-header isolation. Tune it from a representative host run of
  `carlos-patient-portal-maintenance benchmark-password-hashing`; do not copy example rates into
  production without validating worker count, CPU, and memory limits.
- `PATIENT_PORTAL_MAINTENANCE_MODE=true` returns `503` and `Retry-After` on patient-facing routes
  while keeping `/health`, `/internal/health/db`, and `/internal/readiness` available. Tune the
  retry hint with `PATIENT_PORTAL_MAINTENANCE_RETRY_AFTER_SECONDS`.
- `PATIENT_PORTAL_AUDIT_RETENTION_DAYS` defaults to a conservative 9,150 days, which guarantees at
  least 25 complete calendar years including leap years. Retention obligations run both ways —
  PHIPA/PIPEDA set a minimum, while privacy law and clinic policy can require deletion — so a
  shorter value is configurable, but only with `PATIENT_PORTAL_ALLOW_SHORT_AUDIT_RETENTION=true`
  and never below 30 days. A shortened retention is logged at startup as a warning and written to
  the audit trail as a `retention.policy_override` event, so narrowing the security log is itself
  visible in the security log. Audit pruning stays explicit so clinics can align the job with
  legal-retention processes.
- Requests emit PHI-safe structured log records containing a generated/canonical request ID,
  route template, method, status, and duration. `/internal/metrics` exposes aggregate status-class
  and delivery-failure counters without patient identifiers.
- Non-development application startup disables Uvicorn's raw access logger. Production proxies must
  also avoid raw request targets and patient-bearing paths: log only a normalized route/location,
  method, status, request ID, and timing. Never log query strings. Keep Uvicorn `--no-access-log`
  in the production launch command as defense in depth.

Minimum pilot alerts:

- Page the service owner when readiness is unavailable for 5 minutes or the schema is not current.
- Page on any sustained unlock-secret decryption failure or backup/restore failure.
- Alert on a 5xx rate above 1% for 5 minutes, repeated database 503s, or MFA/reset delivery failures.
- Alert security staff on an unusual increase in account lockouts or rate-limit responses.
- With the myCarlos mailbox on, `/internal/readiness` carries a `mycarlos_mailbox` block of
  counts and ages only (never a patient, recipient, device, delivery or clinic id), totalled over
  the portal's clinics: `waiting` and `oldest_waiting_age_seconds` (documents not yet picked up),
  `expiring_within_24h` (waiting copies on their last day of seven), `overdue_unswept` (waiting
  copies already past their expiry that the expiry sweep has not ended; above zero for long
  means the sweep is not running), `expired_unpicked_24h` (documents that expired unpicked in
  the last day, so never reached the patient),
  `unacked_events` and `oldest_unacked_event_age_seconds` (pickups, expiries and removals CARLOS
  has not collected yet). Ages are `null` when there is nothing. Like `self_signup`, the block is
  informational and never makes the portal unready. If the numbers cannot be read, the block is
  `null`: treat that as unknown, never as "all clear". The thresholds and the alert mail are a
  separate step (CARLOS's sending-alerts design); the starting figures are 48 hours amber and
  6 days red for the oldest waiting copy, 1 hour amber and 6 hours red for the oldest uncollected
  event, and any unpicked expiry in the daily digest.
- Ship application logs and audit-event exports to access-controlled, append-only centralized
  storage, with request IDs preserved for correlation.

The clinic/deployment operator owns SMTP/SMS delivery, database and backup alerts, restore drills,
and incident response. CARLOS maintainers own application regression alerts and migration
compatibility. Runbooks must identify both contacts before pilot traffic is enabled.

## Migrations

```bash
alembic -c alembic.ini upgrade head
```

Installed wheel deployments can run packaged migrations without a source checkout:

```bash
carlos-patient-portal-migrate
```

This PR adds the portal foundation, initial staff invite table, initial patient account table, and
initial audit event table. It also adds portal-owned session, MFA challenge, password reset token,
and encrypted unlock-secret tables.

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
2. **Grant:** run [`deploy/postgresql-audit-roles.sql`](carlos_patient_portal/deploy/postgresql-audit-roles.sql)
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

## Pilot Operations

Run audit retention pruning from an installed wheel:

```bash
carlos-patient-portal-maintenance prune-audit --dry-run
carlos-patient-portal-maintenance prune-audit --batch-size 1000
carlos-patient-portal-maintenance cleanup-transient-auth --dry-run
carlos-patient-portal-maintenance cleanup-transient-auth --retention-days 30
carlos-patient-portal-maintenance export-audit --after-id 0 --batch-size 1000
```

Apply [`deploy/postgresql-audit-roles.sql`](carlos_patient_portal/deploy/postgresql-audit-roles.sql)
after migrations. The web/outbox runtime role can select and append audit events but cannot update,
delete, or truncate them. Configure `PATIENT_PORTAL_MAINTENANCE_DATABASE_URL` with the separate
audit-maintenance role only in the offline prune job; destructive pruning refuses the runtime URL.
For PostgreSQL, the pruning command compares the live runtime and maintenance database identities
after connection parameters are resolved, and production pruning requires TLS on both sessions.
Checkpoint each successful JSONL export by its final `id` and ship it to an access-controlled,
append-only centralized sink before advancing the checkpoint.

The built-in backup/restore helper is intentionally limited to file-backed SQLite databases for
local development and small pilot recovery drills:

```bash
carlos-patient-portal-maintenance backup-sqlite --output /secure/backups/portal.db
carlos-patient-portal-maintenance restore-sqlite --input /secure/backups/portal.db --overwrite
```

SQLite backup and restore are development-only. Stop every portal process and SQLite client before
restore. The restore command rejects an existing
destination `-wal` or `-shm` sidecar rather than risking a false-success restore over live WAL state;
checkpoint and close the database cleanly, verify the sidecars are gone, run restore, then restart
the application and readiness checks.

PostgreSQL deployments should use managed database snapshots, PITR, or `pg_dump`/`pg_restore` from
the deployment platform. Before a pilot, run and document at least one restore drill against a
non-production database.

Before pilot traffic, record evidence that the PostgreSQL data volume, every snapshot, every
backup/export, and backup transport are encrypted. Keep storage-encryption keys outside the
database account and restrict snapshot/restore permissions separately from the portal runtime
role. The application encrypts reset payloads and unlock secrets itself, but patient email, phone,
demographic number, and audit metadata intentionally remain queryable database columns and depend
on this infrastructure control.

Keep `PATIENT_PORTAL_SESSION_SECRET`, `PATIENT_PORTAL_IDENTITY_PROOF_SECRET`,
`PATIENT_PORTAL_AUDIT_HASH_SECRET`, outbox encryption keys, and unlock-secret encryption keys as
separate random values in the deployment secret manager. For unlock-secret rotation, configure
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING` as a JSON object containing the old and new keys,
set `PATIENT_PORTAL_UNLOCK_SECRET_ACTIVE_KEY_ID` to the new key, and run:

```bash
carlos-patient-portal-maintenance rotate-unlock-secrets --batch-size 100
```

Repeat until the command reports zero, verify reads and a backup, then retire the old key. New writes
always use the active key; reads select the retained key by each record's `encryption_key_id`.
The rotation command also upgrades legacy unlock-secret ciphertext to the record-bound v2
encryption context.

The remaining secrets have deliberately different rotation behavior:

- Rotating `PATIENT_PORTAL_SESSION_SECRET` invalidates all sessions, MFA challenges, reset tokens,
  and CSRF tokens. Schedule it as a patient sign-out event. The portal does not use this value as a
  key directly: `token_keys.py` derives five independent HKDF keys from it, one each for CSRF
  signatures, session tokens, MFA challenge/code hashes, password-reset tokens, and email-change
  tokens, so a value minted for one purpose cannot be valid in another. All five rotate together
  with the secret. The email-change key also protects phone-ownership proof codes, so rotating
  this secret additionally invalidates any contact change waiting on its confirmation — plan for
  patients having to restart those.
- Rotating `PATIENT_PORTAL_IDENTITY_PROOF_SECRET` invalidates pending invitations; reissue them
  after cutover.
- Rotating `PATIENT_PORTAL_AUDIT_HASH_SECRET` changes pseudonymous client/invite correlations;
  record the cutover time for investigations. It also restarts the self sign-up rate-limit counts,
  which are keyed by those hashes.
- Rotating `PATIENT_PORTAL_INTERNAL_API_TOKEN` does not require a synchronised restart. Set
  `PATIENT_PORTAL_INTERNAL_API_TOKEN` to the new value and
  `PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS` to the outgoing one, restart the portal, cut CARLOS
  over to the new token, then clear `_PREVIOUS` and restart the portal again. Both values are
  accepted while `_PREVIOUS` is set, so leaving it configured permanently defeats the rotation;
  treat clearing it as part of the same change.
- Rotate CARLOS assertion keys by adding the new public key under a new `kid` in
  `PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING`, restarting the portal, moving the
  caller to that `kid`, then removing the old member after every assertion issued under it has
  expired. Never reuse a `kid` for different key material. The portal accepts both keys during the
  overlap and selects exactly the key named by the signed assertion.

## CARLOS Internal API

Set `PATIENT_PORTAL_INTERNAL_API_TOKEN` to enable the production staff/service contract. Requests
must include its Bearer token and an `X-CARLOS-Staff-Assertion` (a provider's action), or, for the
CARLOS jobs described under *CARLOS jobs* below, an `X-CARLOS-Job-Assertion` instead. Configure
`PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING` as a JSON object mapping stable key IDs to
raw Ed25519 public keys encoded as unpadded base64url. CARLOS signs a compact
`<payload>.<signature>` assertion for the authenticated provider. The JSON payload must contain
exactly `iss`, `aud`, `iat`, `exp`, `jti`, `kid`, `request_hash`, `provider_id`, `provider_name`,
`clinic_id`, and `permissions`; use issuer `carlos`, audience
`carlos-patient-portal-internal-api`, a canonical UUID `jti`, and a lifetime no longer than 120
seconds. Assertions without `kid` and `request_hash` are accepted only in development. The portal
verifies the signature, expiry, clinic, request binding, one-time nonce, and permission before
handling a staff request. CARLOS must keep every Ed25519 private key outside the portal deployment.

`request_hash` is the lowercase SHA-256 hexadecimal digest of four length-framed byte strings:
uppercase HTTP method, raw URL path, raw query string without `?`, and exact request body. For each
component, hash its unsigned eight-byte big-endian length followed by its bytes. Empty query/body
components still contribute an eight-byte zero length. Generate a fresh assertion and UUID for
every attempt; the portal stores the consumed UUID before executing the operation, so retries must
be signed again. This binds a staff credential to one exact request and makes replay protection
effective across every portal worker through PostgreSQL.

The service token still authenticates CARLOS as a workload, while the signed assertion binds the
specific provider and permissions. Keep `/internal/carlos/` reachable only from CARLOS application
instances, terminate TLS on that path, and strip patient-supplied `X-CARLOS-*` headers at the edge.
The reference nginx policy forwards only the two signed assertion headers to the internal route.

Permissions are deliberately narrow:

- `portal.invite.manage`: prepare, commit, create, list, resend, and revoke clinic-scoped invites.
- `portal.account.unlock`: unlock a patient and require a fresh password reset.
- `portal.account.manage`: read portal status and disable/re-enable patient access.
- `portal.secret.manage`: idempotently create, publish, and revoke generated email passphrases.
- `portal.contact.review`: list and approve/reject pending patient contact changes.
- `portal.booking_prompt.manage`: check booking eligibility, create, list, and withdraw booking
  prompts.
- `portal.payment.manage`: create (idempotently, by operation id and invoice reference), list,
  withdraw and mark paid the patient's payment requests. A request carries an amount due now in
  cents with its tax portion, a category from a closed list, an opaque invoice reference, a due
  date and a status: no description, no names, no free text. The portal takes no payment; the
  patient reads the request under Messages, and CARLOS marks it paid. Settings:
  `PATIENT_PORTAL_PAYMENT_REQUEST_TTL_DAYS` (default 90) and `PATIENT_PORTAL_PAYMENT_INSTRUCTIONS`
  (the clinic's own plain-text "how to pay", at most 500 characters; without it the patient is told
  to contact the clinic). An email "message waiting" notice is not sent yet. A CARLOS that asks to
  confirm (`confirm_required`) gets a request the patient does not see until CARLOS confirms it
  saved its own record (`POST .../payment-requests/{id}/confirm`, or the settlement job's
  `payment-confirmations` route with `portal.payment.confirm`); one never confirmed within
  `PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES` (default 180) expires unseen, and that
  invoice can then be requested again. **Deploy the portal first:** an older portal refuses the
  `confirm_required` field (422 on every create), so upgrade the portal before a CARLOS that sends
  it.
- `portal.booking_prompt.sync`: list patients' pending picks of offered times and report whether
  CARLOS booked them. Only the `booking-sync` CARLOS job holds it (see *CARLOS jobs* below), and
  the two sync endpoints take that job and nobody else. The job is refused by every other internal
  route, including prompt creation, account reads, and invite management, and a staff assertion
  carrying this permission is refused (`403`) on every route.
- `portal.mycarlos.device.manage`: read a patient's linked myCarlos devices and remove one (only
  while `PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED` is on; see *Send to myCarlos* below).
- `portal.mycarlos.clinic_keys.publish`: publish the clinic's signing public keys for Send to
  myCarlos. Only the `key-publish` CARLOS job holds it; a staff assertion carrying it is refused
  (`403`) on every route.

### CARLOS jobs

A CARLOS background job with no person behind it calls as a **job**, never as a CARLOS provider.
The portal knows its jobs in code (`carlos_patient_portal/system_jobs.py`); adding one, or giving
one another permission, is a reviewed code change:

| Job | Shown as | May hold | Routes |
| --- | --- | --- | --- |
| `payment-settlement` | Clinic payment settlement | `portal.payment.report_paid` | reports a previously recorded payment for an existing request |
| `booking-sync` | Clinic booking | `portal.booking_prompt.sync` | the two booking sync endpoints |
| `signup-poll` | Patient self sign-up | `portal.signup.manage`, `portal.invite.manage` | the four sign-up request endpoints (claim, result, and the request's own invite: prepare and commit); the staff invite routes still take staff only |
| `key-publish` | Clinic signing keys | `portal.mycarlos.clinic_keys.publish` | `PUT /internal/carlos/mycarlos/clinic-keys`, only while Send to myCarlos is on |

A job call carries the same Bearer service token and, instead of the staff header, an
`X-CARLOS-Job-Assertion`: the same compact `<payload>.<signature>` Ed25519 format, signed with
that job's own key, never the staff key. The payload must contain exactly `iss` (`carlos`), `aud`
(`carlos-patient-portal-job-api`, its own audience), `iat`, `exp` (at most 120 seconds apart,
30 seconds of clock skew), `jti` (a canonical UUID, used once, in the same store as staff
assertions), `clinic_id`, `job`, `kid`, `permission` (exactly one permission string, not a list),
and `request_hash`, computed as for staff. Job assertions are always bound to the request, in
every environment. There are no provider claims: the portal names the job from its own list.

Configure the public halves in `PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING` as JSON
`{"<job>": {"<kid>": "<unpadded base64url Ed25519 public key>"}}`. A job left out (or the
variable left empty) is off: its calls are refused. Startup fails on a job the portal does not
know, an empty job entry, a key ID that is not 1 to 64 of `A-Z a-z 0-9 . _ -`, a key ID used
twice (across jobs, or equal to a staff key ID), a key that is not 32 bytes, or the same public key
under two jobs or in the staff keyring. Rotate a job key as a staff key: add the new `kid`,
restart the portal, move CARLOS to it, and remove the old `kid` after two minutes. For a leaked
key, remove its `kid` at once; the job stops until CARLOS has the new key. To make a job key by
hand (with `openssl`, until a carlos-ctl command exists), see *Making a job key by hand* in
`docs/architecture/patient-portal-runtime.md`.

Every internal route declares its callers: staff only (the default), or one named job claiming
one named permission. A request carrying both headers is refused. Refusals:

| Reason | Status | When |
| --- | --- | --- |
| (none recorded) | `404` | no or wrong service token; a malformed job assertion; an unknown `kid` (a staff key ID included); a bad signature |
| `unknown_job` | `404` | the signed `job` is not one the portal knows |
| `wrong_key` | `404` | the `kid` belongs to another job |
| `invalid_claims` | `404` | a missing, extra, or wrongly typed claim; another audience or issuer; a lifetime over 120 seconds; an `iat` in the future; a permission that is not one plain string |
| `expired` | `404` | `exp` has passed |
| `request_mismatch` | `404` | `request_hash` is not this request's |
| `clinic_mismatch` | `404` | another clinic |
| `replay` | `404` | the `jti` was already used |
| `both_headers` | `404` | the request also carries `X-CARLOS-Staff-Assertion` |
| `route_not_open` | `404` | the route is not open to this job, which includes every staff route |
| `permission_not_held` | `403` | the job does not hold the permission it claims |
| `wrong_permission` | `403` | the job holds it, but the route takes another |

The `404` is the same "not found" an unauthenticated call gets, so a job cannot use the API to find
out which routes exist. Unsigned or invalid job headers (the first row) keep the usual
`staff.action` `authentication_failed` audit row, one per request, so a flood of them is as visible
as a flood of bad staff headers. Every other refusal writes one `job.auth_refused` row instead:
actor type `system`, the display name and `job:<name>` of the job whose key verified the signature,
the portal's clinic, the route template (never the raw path or query), the reason, the key ID
(`assertion_key_id`), and the assertion UUID (`assertion_id`). Job actions that succeed keep their
usual event types with actor `Clinic booking`, actor ID `job:booking-sync`, the key ID and the
assertion UUID; a job call that fails later (a `409` or `422`) gets the usual failure row with the
same attribution.

Staff-supplied text that the portal stores and shows back (an account-access reason, an unlock-secret
revocation reason, and an unlock-secret label and source reference) is refused with `422` when it
contains control characters, line or paragraph separators, or hidden formatting characters such as
direction overrides and zero-width spaces. A line break could make one audit record read as two, and
a hidden formatting character could make the stored text display differently. The zero-width
non-joiner and joiner, which Persian, Indic scripts and emoji sequences need, and the soft hyphen
are allowed.

A contact-review decision controls only whether CARLOS should copy the verified portal contact into
the chart. Rejection deliberately does not roll back the patient's proven portal contact. If the
review indicates suspected takeover, staff must separately disable portal access with
`portal.account.manage`, which immediately revokes sessions, pending MFA, and reset artifacts.

The service token authenticates CARLOS itself; provider ID and permissions must be derived from the
authenticated CARLOS session by the CARLOS server, never accepted from a browser. Every mutation
retains the stable provider ID, display snapshot, clinic scope, and target resource in the audit
trail. A duplicate unlock-secret `source_reference` returns the original record and plaintext
through the same audited disclosure path, so a CARLOS retry after a timeout is safe; a revoked
source reference returns a conflict.
The generated OpenAPI contract includes explicit request, response, pagination, one-time plaintext,
and error models for these routes.

CARLOS invitation delivery uses a two-phase contract. The prepare endpoints are:

- `POST /internal/carlos/patients/{demographic_no}/invites/prepare` for a first invite.
- `POST /internal/carlos/invites/{id}/resend/prepare` for a replacement.

Both require a stable `delivery_operation_id`; retrying the same operation returns the same token
while it is prepared and unexpired, including a retry that overlaps the original request. Each
retry that returns the token is audited with reason `token_redisclosed`. An expired preparation
returns `409` without disclosing its token. The `expires_at` in a prepare response is the deadline
for committing delivery, not the patient's deadline, so CARLOS must not quote it in the email.
A first preparation is refused with `409` `pending invite already exists` while the patient has a
pending invite, even an expired one; replace that invite through its `resend/prepare` endpoint
instead. A resend keeps the original invite's identity proof, so correcting the patient's email, date
of birth, or health card number means revoking the pending invite and preparing a new one.
Only one invite per patient can be prepared at a time. A different operation for the same
patient returns `409` with `another invite delivery is being prepared` while the existing
preparation can still be committed; revoke that prepared invite (it is listed with status
`prepared`) to abandon it deliberately. A preparation that can no longer be committed, because it
expired or because its original invite was resent, revoked, or accepted, does not block: the next
prepare or legacy create for the patient revokes it, erases its ciphertext, and audits the
revocation with reason `preparation_abandoned`.
A prepared token is encrypted with the portal outbox keyring and cannot activate an account. For a
resend, the old pending token remains valid. After CARLOS has durably committed the email job, it
calls `POST /internal/carlos/invites/{id}/commit-delivery` with the same operation id and the unique
email `delivery_reference`. That transaction activates the new token, erases its recoverable
ciphertext, and supersedes the old token. The invite's seven-day lifetime and its recorded send
time start at this commit, not at preparation, and the commit response carries the patient-facing
`expires_at`. Its audit event identifies the staff member committing
delivery, and a committed resend also audits the invite it superseded, because invite rows are
pruned long before audit events. Exact commit retries are idempotent while the invite is still
pending; changing either identifier or reusing one delivery reference for another invite is a
conflict. A commit retry also returns `409` once the committed invite has been revoked,
superseded, or accepted: its token is no longer deliverable, so CARLOS must not release that email
job. The legacy immediate
create/resend endpoints remain available for existing development and API clients, but CARLOS must
not use them for patient email delivery. A database constraint reserves the pending-invite slot
for a first preparation, preventing concurrent legacy creation from stranding that delivery.
Prepared resends can still coexist with the pending invite they replace.
Prepare retries recheck that the original invite is still pending before returning its token.
The legacy resend endpoints reject prepared invites with `409` until delivery is committed.

Invite retention is state-specific: accepted invite records are retained with the long-term audit
record; expired prepared, pending, revoked, and superseded records are eligible for transient
cleanup only after the configured cleanup delay. An original invite is retained while a prepared
resend still references it, preserving the original's revocation and acceptance checks. Once the
prepared resend is committed, revoked, or removed by cleanup, the original becomes eligible again.
Cleanup locks invite candidates and rechecks status, expiry, and prepared replacements in the
delete statement so a concurrent preparation cannot lose its original invite.

### Booking prompts

A booking prompt asks a patient to book an appointment, for example "Dr. Singh suggested this
appointment. Please book as soon as possible." The portal books nothing itself: the prompt tells
the patient how to contact the clinic, using `PATIENT_PORTAL_CLINIC_BOOKING_PHONE` when it is set,
or offers times CARLOS sent with it for the patient to pick (see *Offered times* below).

- `GET /internal/carlos/patients/{demographic_no}/booking-eligibility` returns only the signed
  clinic/patient scope and `eligible`, which is true for an active portal account. Missing and
  inactive accounts both return false. This uses `portal.booking_prompt.manage`; it does not
  grant account-status access or expose account identifiers, lock/reset flags, dates, or reasons.
  Eligibility is a read-time check using the same rule as create, which rechecks it for a new
  prompt (a retry of an existing `operation_id` returns that prompt first): a locked account is
  still active and counts, although the notice email is skipped while staff hold a lock. It
  reflects only the patient's account, not whether the notice will be delivered. Deploy this
  endpoint before the CARLOS client that calls it: an older portal answers `404`
  `{"detail": "Not Found"}`, which CARLOS treats as a refused request (its panel shows the portal
  did not recognise the request, its log may call it a credentials problem, and the portal audits
  an `authentication_failed` event per call).
- `POST /internal/carlos/patients/{demographic_no}/booking-prompts` creates one from a stable
  `operation_id`, an `urgency` (`routine`, `soon`, `as_soon_as_possible`), an `appointment_type`
  (`follow_up`, `annual_exam`, `lab_review`), and an optional `suggested_by` provider name. A retry
  with the same operation returns the same prompt with `created: false` and sends no second email;
  the same operation with different values is a `409`. A patient without an active portal account
  gets a `404` and nothing is stored, so CARLOS can fall back to a phone call.
- `GET /internal/carlos/patients/{demographic_no}/booking-prompts` lists the patient's latest 100,
  each with its `state`: `sent`, `read` (with `read_at`), `withdrawn`, or `expired`.
- `POST /internal/carlos/booking-prompts/{id}/withdraw` withdraws one, for example once the patient
  has booked by phone. Withdrawing again returns it unchanged. Withdrawal deletes any offered times
  and closes a pick still waiting for CARLOS (see below).

Prompts are built from those fixed vocabularies, never from staff text, so they carry no clinical
detail. The patient reads them under **Messages** after signing in; opening one records the read.
Creating a prompt queues one email through the outbox saying only that a message is waiting, with a
sign-in link: no provider, appointment type, or urgency. The notice is not sent if the prompt is
withdrawn, expires, or is read first, or if staff disable or lock the account; it goes to the
account's email as it is when sent. A notice skipped this way ends as `failed` with
`last_failure_code = booking_prompt_not_needed`, not an outage, and is not sent later: re-enabling
an account shows its live prompts again, without a new email. Prompts leave the patient's messages after
`PATIENT_PORTAL_BOOKING_PROMPT_TTL_DAYS` (default 90), and `cleanup-transient-auth` removes them
once their notices are settled. Checking eligibility, creating, listing, delivering, reading, and
withdrawing are audited.
The notice is email only; SMS notices would need the outbox to deliver SMS, which it does not yet.

#### Offered times (carlos-portal#11)

CARLOS can attach up to 8 open times to a prompt; the patient picks one in the portal, CARLOS books
it, and the patient does not have to phone. The portal still never reads the CARLOS schedule and
CARLOS still never accepts calls from the portal: CARLOS pushes the times with the prompt and
collects the pick by polling.

- The create endpoint accepts an optional `offered_slots` list. Each entry has a `slot_id` issued by
  CARLOS (1 to 64 of `A-Z a-z 0-9 . _ : -`, unique within the prompt, never interpreted by the
  portal). The `slot_id` must be opaque: a random or sequence identifier that encodes no provider,
  patient, time, or anything else readable, because the portal stores it and the amendment below
  rests on it carrying nothing. Once a pick is booked the portal clears its `slot_id`. Each entry
  also has a `starts_at` in ISO 8601 with an explicit UTC offset (a time without an offset, a
  number, a time that has already started, or one more than 366 days ahead is a `422`), a
  `duration_minutes` from 5 to 480, a
  `visit_mode` of `in_person`, `phone`, or `video`, and an optional `location_code` that must be one
  of the codes in `PATIENT_PORTAL_BOOKING_LOCATIONS` (refused when none are configured). Nothing
  else is accepted: no provider, no reason for the visit, no free text. More than 8 entries is a
  `422`. The offered times are part of the operation: retrying with the same `operation_id` and the
  same times returns the prompt; the same operation with different, reordered, added, or removed
  times is the usual `409`. Retries are matched on a keyed digest of the original offer (keyed
  with `PATIENT_PORTAL_AUDIT_HASH_SECRET`), so a retry still matches after the patient has picked.
- The patient sees the times under **Messages**, in their language and in
  `PATIENT_PORTAL_CLINIC_TIMEZONE`, as a group of radio buttons with **Choose this time**, and a
  separate **None of these work**. Both are CSRF-protected form posts to
  `/portal/messages/{id}/choice` and `/portal/messages/{id}/decline`; a prompt that is not the
  patient's, or is withdrawn or expired, is a `404` exactly as opening it is. The radio values are
  the portal's own row ids; CARLOS's `slot_id` never reaches the browser. A time that has started
  is no longer offered.
- `GET /internal/carlos/booking-prompts/choices?state=pending` (optional `limit`, 1 to 100, default
  100) returns the clinic's picks waiting for CARLOS, oldest first, as `items` of `prompt_id`,
  `choice_id`, `demographic_no`, `slot_id`, and `chosen_at`, with `has_more`. A pick stays listed
  until CARLOS reports its result, staff withdraw its prompt, staff turn the patient's account off,
  or its time starts, including after the prompt's expiry. Turning the account off cancels the pick
  (`withdrawn`; turning it back on does not revive it). A pick whose time has started is closed as
  `expired` by the next poll, before listing: CARLOS must not book it, a late result for it is
  `409` `booking choice expired`, and the patient is told "That time passed before the clinic could
  confirm it." and can pick again from any times still on offer, with the update email. A poll that
  returns picks is audited as `staff.action` with reason `pending_choices_listed` and the count, with
  actor type `system`, actor `Clinic booking`, actor ID `job:booking-sync`, and the call's key ID
  and assertion UUID; an empty poll writes nothing. Both sync endpoints take only the
  `booking-sync` job (see *CARLOS jobs*); staff are refused with `403`, whatever they hold.
- `POST /internal/carlos/booking-prompts/{id}/choice-result` with `{"choice_id": ...,
  "result": "booked" | "slot_unavailable", "offered_slots": [...]}` records the answer. Replacement
  `offered_slots` are accepted only with `slot_unavailable` and are validated as on create; they
  are added after the times still on offer, and the total may not exceed 8. The response carries
  `prompt_id`, `choice_id`, `result`, the prompt `state`, `recorded`, and `offered_slot_count` (how
  many times the patient can pick now). It is idempotent per choice: the same result again returns
  `200` with `recorded: false`, changes nothing (replacements sent with a repeat are ignored), and
  sends nothing. A different result for an already answered choice is `409` `booking choice already
  has a different result`; a `choice_id` whose prompt staff withdrew, or whose account staff
  turned off, is `409` `booking choice was withdrawn`, and one whose time started before the result
  arrived is `409` `booking choice expired`: for both, CARLOS must undo any booking it made, because
  the portal will never show that pick as booked. Any other `choice_id` that is not this
  prompt's pending pick is `409` `booking choice is not pending`; an unknown prompt in the clinic is
  `404`. CARLOS should tell these apart by the `detail` text, which is part of the contract.
  On an expired prompt, `slot_unavailable` is recorded but replacements are not stored, because the
  patient can no longer pick; the patient still sees the message for 7 days, saying the time was
  taken and to contact the clinic, and gets the update email.
- States: a prompt is `sent`, `read`, `choice_pending` (a pick waits for CARLOS), `booked`,
  `declined_all` (none of the times work), `withdrawn`, or `expired`. `expired` is computed from
  `expires_at` for `sent`, `read`, and `declined_all`; a `booked` prompt stays `booked`, and a
  `choice_pending` prompt stays `choice_pending` until CARLOS answers. Only one pick can wait at a
  time: every write locks the prompt row, and a partial unique index refuses a second pending pick.
- The patient sees "We are confirming your time with the clinic." while a pick waits, and after
  `PATIENT_PORTAL_BOOKING_CHOICE_WAIT_MINUTES` (default 15, 1 to 1440) "The clinic will confirm your
  time. If it is urgent, call the clinic." (with `PATIENT_PORTAL_CLINIC_BOOKING_PHONE` when set: "...
  call the clinic at 555-123-4567."). An open page updates this advice at the threshold.
  On `booked`: "Booked for Tuesday 14 October at 10:30."
  in clinic time, until a day after the appointment. On `slot_unavailable`: "That time was just
  taken. Please pick another." with the remaining and replacement times. After **None of these
  work**, or when no time is left, the prompt tells them to contact the clinic. Cancelling or
  moving a booked time is not offered in the portal.
- The first `booked` or `slot_unavailable` result, and a pick the poll closes because its time
  started, each queue one `booking_prompt_update` email saying only that there is an update in the
  portal, with a sign-in link: no time, provider, visit type, or location. It is not sent if the
  prompt has since been withdrawn, or has expired unbooked (except a pick taken or lapsed after the
  expiry, which the patient is still shown for 7 days), or if staff disabled or locked the account.
  A pick closed by cleanup rather than the poll gets no email: the portal message is the notice. A
  booked confirmation must still be visible (until a day after the appointment starts); delayed
  notices after that point are suppressed. An update does
  not change `notified_at`.
- Offers, picks, results, and declines are audited as `booking_prompt.offer` (reason
  `initial:<count>` or `replacement:<count>`), `booking_prompt.choice`, `booking_prompt.result`
  (reason `booked` or `slot_unavailable` from CARLOS, actor type `system`; `expired` when a pick's
  time started unanswered, actor type `system`, actor `portal`; `withdrawn_account_disabled` when
  staff turned the account off, actor type `staff`), and `booking_prompt.decline` (reason
  `offered:<count>`), with keyed ids only: no slot ids, times, or other slot details. A refused
  pick or decline is audited with a fixed reason code.
- Retention: offered times are deleted when the prompt is booked, withdrawn, or declined, and by
  `cleanup-transient-auth` at its first run after they start or the prompt expires, without waiting
  for the retention window. A pick keeps a copy of its time so the confirmation survives the offer's
  deletion; the copy is cleared when CARLOS reports the time taken, the prompt is withdrawn, staff
  turn the account off, or the time starts unanswered (the pick lapses); for a booked time CARLOS's
  `slot_id` goes at booking and the rest by `cleanup-transient-auth` a day after the appointment
  starts. Schedule that
  command at least daily; it also closes picks whose time started while CARLOS was not polling.
  Unanswered choices and their prompts remain until CARLOS answers, staff withdraws the prompt or
  turns the account off, or the picked time starts, including beyond the retention window. See the amendment in
  [`docs/architecture/patient-portal-runtime.md`](docs/architecture/patient-portal-runtime.md).

`PATIENT_PORTAL_BOOKING_LOCATIONS` lists where an offered time can be, as comma-separated
`code=Label` pairs, for example `main=Main Street Office,east=East Office`. Codes are 1 to 32 of
`a-z 0-9 _ -`; labels are 1 to 64 characters of plain text, shown to patients, without commas,
control characters, or hidden formatting characters. A code removed later is simply not shown.

## Send to myCarlos (being built)

Send to myCarlos lets a clinic send a document straight to the patient's myCarlos app. CARLOS seals
it to one of the patient's devices, and the portal holds only the sealed copy until the app picks it
up (plan: carlos-portal#41; format: `docs/architecture/mycarlos-delivery.md`). The portal keeps:

- each patient's opaque recipient ID (random, never derived from the health card number);
- linked devices and their public keys, one row per link;
- pending "Link myCarlos" codes, as keyed hashes only, and the wrong codes for the limits;
- the CARLOS clinic public keys handed to myCarlos when it links.

The audit trail has five event types for it: `mycarlos.link_code_create`, `mycarlos.link` (every
device link attempt, with its answer as the reason; refusals have outcome `failure`),
`mycarlos.device_list`, `mycarlos.device_remove` and `mycarlos.clinic_keys_publish`.

Requests from a linked device carry `X-MyCarlos-Device-Assertion`: a compact Ed25519 object
signed with that link's device key and bound to the exact request, the same framing as CARLOS's
staff and job assertions. `carlos_patient_portal/device_identity.py` checks it in the spec's order
(and the link request, signed with the new device's key), and its nonce goes into the store
staff and job assertions use. `tests/test_device_identity.py` runs every shared vector through
those checks.

`POST /api/mycarlos/link` links a device with a one-time code. The patient makes the code in the
portal at `/portal/mycarlos`, and the device sends it, with its two new public keys
and name, signed with the new key:

- **The code:** a public 8-character `link_id` and a secret 10-character code (Crockford base32),
  bound to the account and the signed-in session that made it, for 10 minutes and one use. Only an
  HMAC-SHA256 of the code is stored, under its own key derived from
  `PATIENT_PORTAL_SESSION_SECRET`; rotating that secret makes pending codes stop matching (they
  expire within 10 minutes anyway, and the sessions that made them are signed out).
- **Limits:** 5 wrong codes end a link; an account has at most 3 pending links (a fourth replaces
  the oldest); 10 wrong codes within 24 hours pause linking until 24 hours after the last one. A
  wrong code for a link that has ended counts nothing.
- **Answers:** a failed assertion is the generic 404; a wrong, expired, used or paused code is 403
  `{"code": "link_code_invalid"}`, the same for every reason; a key already linked is 409
  `device_exists`; and while CARLOS has published no active clinic key, every link is 409
  `clinic_keys_missing`, checked before the code, so the code stays pending and nothing is counted
  (a first link has no earlier pins, so its trust starts with the key list it links with; see
  [the link lifecycle](docs/architecture/mycarlos-link-lifecycle-v1.md)). On success: the recipient ID (made on the first link), the device key ID, the
  clinic's ID and name, and its key list (`kid`, SubjectPublicKeyInfo, status).
- **Per caller:** the route has the login limiter's budget in its own bucket, and the reference
  nginx policy adds its own zone and a 4 KiB body limit (`/api/mycarlos/link` and its
  `/patient/...` twin). Under a path prefix, the device signs the public path; the portal adds its
  root path back before it checks the signature.

`PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED` (default `false`) turns the feature on. Leave it off:
it is still being built, and while it is off none of its pages or routes exist.

More switches, also default `false`, turn on later parts:

- `PATIENT_PORTAL_MYCARLOS_MAILBOX_ENABLED`: the device mailbox (pickup of sealed copies).
- `PATIENT_PORTAL_MYCARLOS_APPROVAL_ENABLED`: device approval (a clinic or an existing device
  approving a new one). It needs delivery and the mailbox on, and a valid
  `PATIENT_PORTAL_PUBLIC_BASE_URL`; otherwise the portal refuses to start.
- `PATIENT_PORTAL_MYCARLOS_APPROVAL_CONTRACT_V2_ENABLED` (off by default): device approval
  contract v2, where a request staff approve may wait 24 hours (myCarlos #144). Off, the portal
  lists and takes only v1. Turn it on only after this clinic's CARLOS takes v2.
- `PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED`: "documents ready" availability for linked
  devices, both the push enrollment and the waiting check a locked myCarlos asks with its waiting
  key (see *The waiting check* in `docs/architecture/mycarlos-delivery.md`). It needs delivery on.

The tables behind both exist from migration 0018 whatever the switches say (see *Rolling out
0018* under Migrations).

The patient browser controls use the same off switch:

- `GET /portal/mycarlos` shows instructions without creating a code. `POST /portal/mycarlos/code`
  requires CSRF and the current account's live session with proof of actual SMS MFA. Development
  email MFA is accepted only in development; its proof is refused outside that mode. A
  password-only session can complete the existing MFA flow through `POST /portal/mycarlos/mfa`.
- A separate HKDF-derived key authenticates the HttpOnly, SameSite-Strict MFA proof cookie, bound
  to the exact session token and factor. It is Secure outside development, respects the deployment
  path prefix, and is cleared on logout or session replacement. It never authenticates device API
  calls. No new browser cookie is issued while the feature is off.
- Codes appear once in the no-store POST response, never in URLs or plaintext database fields.
  Creating another retains the existing three-pending-code rule; it does not promise to revoke all
  preceding codes immediately.
- Account → Linked devices lists the account's active devices. Removal has a read-only confirmation
  and a CSRF-protected POST, is account-scoped and idempotent, and preserves the device audit row.
  Waiting-copy deletion belongs to the mailbox step; this browser checkpoint does not add it.

The QR/lifecycle follow-up renders the frozen link-v1 payload locally as a regular PNG QR code
with explicit UTF-8 ECI. Only the no-store code-creation response permits its local image data
URI; the typed code remains available. Generating a PNG is not proof that the native scanner
can decode it: exact ASCII, accented, CJK and decomposed-Unicode round trips remain required.
The reviewed Segno dependency is pinned and hash-locked; it requires no external QR service.
Key refresh and pending-only response recovery follow the additive
[link lifecycle v1 contract](docs/architecture/mycarlos-link-lifecycle-v1.md).
Other EMRs can implement a configured producer adapter under the
[interoperability requirements](docs/architecture/producer-interoperability.md); a generic
EMR adapter is not already implemented by this change.

This remains a partial M2 checkpoint. Actual native QR decoding/scanning and content-free device
notices remain completion gates. The QR producer adds Segno; this follow-up adds no database
migration, document verification result or mailbox.

The internal routes CARLOS calls (registered only while the switch is on):

- `PUT /internal/carlos/mycarlos/clinic-keys`, by the `key-publish` job only. The body is the
  clinic's whole key list, `{"keys": [{"kid", "spki", "status", "replaces_kid",
  "replacement_signature"}]}`, 1 to 16 keys. `spki` is a P-256 SubjectPublicKeyInfo (DER, unpadded
  base64url), `kid` must be b64url(SHA-256(spki)), and `status` is `active` or `revoked`. The same
  list again changes nothing. A published key can never disappear (`409 key_missing`: list it as
  revoked), a revoked key can never return (`409 key_revoked`), and a stored key's replacement
  details can never change (`409 key_changed`). The keys are what a device receives when it links.
- `GET /internal/carlos/patients/{demographic_no}/mycarlos/devices`, staff with
  `portal.mycarlos.device.manage`. It returns the patient's `recipient_id` (null before the first
  link) and every device, removed ones too, with its key ID, name, status, times, and the X25519
  and Ed25519 public keys CARLOS seals to and checks receipts with.
- `POST /internal/carlos/patients/{demographic_no}/mycarlos/devices/{device_key_id}/remove`, the
  same permission. It removes one device for good. Removing it again changes nothing, and a device
  of another patient is `404`. Each call is audited (`mycarlos.device_list`,
  `mycarlos.device_remove`, `mycarlos.clinic_keys_publish`).

## Development Invite API

The staff invite skeleton is available only when `PATIENT_PORTAL_ENVIRONMENT=development` and
`PATIENT_PORTAL_ENABLE_DEV_ADMIN=true`. It also requires a development-only Bearer token. It is
intentionally hidden outside development until real CARLOS staff authentication is wired in.

```bash
curl -X POST http://127.0.0.1:8090/dev/admin/invites \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $PATIENT_PORTAL_DEV_ADMIN_TOKEN" \
  -H "X-CARLOS-Staff-Actor: CarlosDoc" \
  -d '{
    "demographic_no": 1234,
    "email": "example.patient@example.com",
    "date_of_birth": "1980-05-20",
    "health_card_number": "ABCD 1234-5678"
  }'

curl -H "Authorization: Bearer $PATIENT_PORTAL_DEV_ADMIN_TOKEN" \
  -H "X-CARLOS-Staff-Actor: CarlosDoc" \
  http://127.0.0.1:8090/dev/admin/invites?demographic_no=1234

curl -X POST http://127.0.0.1:8090/dev/admin/invites/1/resend \
  -H "Authorization: Bearer $PATIENT_PORTAL_DEV_ADMIN_TOKEN" \
  -H "X-CARLOS-Staff-Actor: CarlosDoc"

curl -X POST http://127.0.0.1:8090/dev/admin/invites/1/revoke \
  -H "Authorization: Bearer $PATIENT_PORTAL_DEV_ADMIN_TOKEN" \
  -H "X-CARLOS-Staff-Actor: CarlosDoc"

curl -X POST http://127.0.0.1:8090/dev/admin/accounts/1/unlock \
  -H "Authorization: Bearer $PATIENT_PORTAL_DEV_ADMIN_TOKEN" \
  -H "X-CARLOS-Staff-Actor: CarlosDoc"
```

Invite tokens are shown only on create/resend responses. The database stores only the token hash.
The API reports `issued_count`, `last_issued_at`, and `last_issued_by`; these describe token
issuance, not successful email/SMS delivery. Resend invalidates the previous token immediately, so
CARLOS must deliver the returned replacement and record delivery outcome in its own durable
messaging workflow.
When identity proof is supplied, the database stores only per-invite salted keyed hashes of email,
date of birth, and HCN/HIN values. Invites carry a seven-day `expires_at` timestamp so the activation
endpoint has a clear server-side expiry boundary. Invite list responses default to 10 records and are
capped at 100 records per request.

The current development API requires email, date of birth, and HCN/HIN at invite creation time so it
cannot create invites that patients are unable to activate. The CARLOS-backed staff action should
populate those proof hashes from CARLOS demographics instead of staff-entered JSON fields.
The development API derives the staff actor from `X-CARLOS-Staff-Actor`; the production CARLOS
integration should derive it from authenticated CARLOS provider context instead of client JSON.
Creating a new pending invite for the same patient revokes older pending invites. Identity proof
validation happens before older invites are revoked, so invalid replacement attempts leave the
current pending invite usable. Creating an invite after the patient already has a portal account
returns a conflict. Staff create, list, resend, and revoke actions write audit events.
The development unlock endpoint clears lockout counters, revokes active sessions/MFA challenges, and
sets `force_password_reset=true`; the patient must then complete the reset flow before sign-in.

## Patient Activation API

```bash
curl -X POST http://127.0.0.1:8090/auth/activate \
  -H "Content-Type: application/json" \
  -d '{
    "invite_code": "<invite_token>",
    "email": "example.patient@example.com",
    "date_of_birth": "1980-05-20",
    "health_card_number": "ABCD-1234 5678",
    "username": "patient.username",
    "password": "Stronger1!word",
    "mfa_delivery_method": "sms",
    "phone_number": "+16135550199"
  }'
```

Activation checks the invite code, email, date of birth, and HCN/HIN together and returns a generic
failure when they do not match. Usernames are normalized to lowercase and must be unique. Passwords
are hashed with Argon2id before storage. Non-development activation requires SMS MFA with a valid
phone number and configured SMS gateway; completing the first sign-in proves receipt at that number.
Email remains the password-recovery channel and
is therefore not accepted as an independent sign-in factor outside local development. Existing
pre-pilot accounts whose preference is email must have a phone added by staff before they can next
sign in.

Activation accepts the CSRF-protected browser form or `application/json`; request bodies are capped
at 16 KiB before validation. Failed activation attempts are audited and rate-limited without storing
raw HCN/HIN, date-of-birth, invite-code, or raw client address values. Client address hashes use
`PATIENT_PORTAL_AUDIT_HASH_SECRET`.

## Patient Self Sign-up

Off by default. With `PATIENT_PORTAL_SELF_SIGNUP_ENABLED=true`, `GET /auth/sign-up` shows a form
asking for the health card number, date of birth, and the email address the clinic has on file,
and the sign-in page links to it. While it is off the route is not registered at all, so
`/auth/sign-up` answers `404` exactly as an unknown path does, nothing can be stored, and staff
invites are unaffected (carlos-portal#15, designed in #10).

Migration `0019_self_signup_requests` follows `0018_mycarlos_mailbox_approval` in
one linear history. It adds the encrypted signup request table and `signup.request`
to the existing 47-type audit policy; the earlier job, linking and approval migrations
are unchanged. Existing job, device, mailbox and approval data remain intact.
Downgrade to `0018` is allowed only when there are no stored signup requests and no
`signup.request` audit events. Retained signup data causes an explicit refusal before
schema or version writes; a downgrade never deletes requests or audit evidence.
This migration does not enable signup or myCarlos delivery.

Earlier unmerged #35 draft schemas used `0016_self_signup_requests` and
`0019_signup_history_merge`. They are not supported upgrade inputs for this chain.
Keep those development databases with their original source and evidence; do not
stamp, reset or migrate them using this revision. Publishing this source does not
authorize upgrading any existing database.

The rule: **nothing typed on this page is ever used as a destination.** The portal looks nothing
up, sends nothing, and never calls CARLOS. CARLOS collects stored requests (carlos-portal#16),
matches them against a chart, and sends a normal invite to the email already on file
(carlos-emr/carlos#3932). The typed email is kept only so CARLOS can compare it.

`POST /auth/sign-up` takes the CSRF-protected browser form only; there is no JSON variant. The
date of birth is the Day, Month and Year boxes activation uses, combined on the server by the same
code. A detail in the wrong format (an impossible date, a malformed email or health card number) is
answered `400` with the entries shown again, because a format problem says nothing about any
patient; nothing is stored or counted. A date alone gets activation's "Check the date of birth"
message. Every other request gets the same `202` page ("If your
details match our records, we have emailed you a link to finish setting up your account. If
nothing arrives, contact the clinic."), the same headers, and takes at least
`PATIENT_PORTAL_SELF_SIGNUP_RESPONSE_FLOOR_MS` (250 by default): a matching patient, an unknown
card, an existing account, a pending invite, a duplicate, and a request refused by a rate limit
are indistinguishable to the caller.

| Setting | Default | Meaning |
| --- | --- | --- |
| `PATIENT_PORTAL_SELF_SIGNUP_ENABLED` | `false` | Registers the page. |
| `PATIENT_PORTAL_SELF_SIGNUP_REQUEST_TTL_SECONDS` | `86400` | A stored request is deleted unread after this long. |
| `PATIENT_PORTAL_SELF_SIGNUP_MAX_REQUESTS_PER_CLIENT` | `5` | Stored requests per client address per window. |
| `PATIENT_PORTAL_SELF_SIGNUP_CLIENT_WINDOW_SECONDS` | `3600` | The per-client window. |
| `PATIENT_PORTAL_SELF_SIGNUP_MAX_REQUESTS_PER_HEALTH_CARD` | `3` | Stored requests per health card per window. |
| `PATIENT_PORTAL_SELF_SIGNUP_HEALTH_CARD_WINDOW_SECONDS` | `86400` | The per-card window. |
| `PATIENT_PORTAL_SELF_SIGNUP_QUEUE_MAX_PENDING` | `1000` | Unexpired requests waiting for CARLOS. |
| `PATIENT_PORTAL_SELF_SIGNUP_QUEUE_RETRY_AFTER_SECONDS` | `300` | `Retry-After` on the full-backlog `503`. |
| `PATIENT_PORTAL_SELF_SIGNUP_RESPONSE_FLOOR_MS` | `250` | Minimum time for every answered request. |
| `PATIENT_PORTAL_SELF_SIGNUP_CLAIM_LEASE_SECONDS` | `300` | How long CARLOS's claim leases a request (30 to 3600). |
| `PATIENT_PORTAL_SELF_SIGNUP_INVITE_RESEND_COOLDOWN_SECONDS` | `1800` | How long after an invite was last sent the job may ask for a new code (60 to 86400). |

- **Rate limits** live in the database, so every web worker shares them. They are counted from
  `signup.request` audit events, as activation failures are, under one PostgreSQL transaction
  advisory lock that also covers the backlog count and the insert. Only stored requests count: a
  refused one is audited but does not extend the limit. The per-card count ignores one or two
  trailing letters (an Ontario version code), so adding or dropping them does not reset it.
- **Storage.** The health card number, date of birth, and typed email are stored only inside an
  AES-256-GCM payload under the outbox keyring (its own HKDF-derived key, bound to the clinic and
  the card hash). The row's only other identifier is the keyed card hash. A request is deleted
  when CARLOS reports a result (carlos-portal#16) or at the first submission or
  `cleanup-transient-auth` run after its TTL passes, whichever comes first.
- **Audit.** Each stored or refused request writes one `signup.request` event (`success` or
  `throttled`, with `client_rate_limited` or `health_card_rate_limited`) carrying only keyed
  hashes: the client address in `client_reference_hash`, the health card in `resource_id` with
  `resource_type` `signup_health_card`. Never the number, the date of birth, or the email.
- **Backlog.** A full backlog answers one global `503` with `Retry-After` for every request, as a
  full password-reset queue does, and counts `self_signup_queue_full` in `/internal/metrics`.
  While the page is on, `/internal/readiness` reports `self_signup.pending`, `max_pending`, and
  `oldest_pending_age_seconds`, so a stopped CARLOS poller is noticed. Alert when the oldest
  request is older than a few polling intervals. The backlog never makes the service unready.
- The reference nginx configuration limits `/auth/sign-up` submissions at the edge as well. Only a
  POST counts, so opening the page again after a typo never uses the budget.

### Internal claim and result API (carlos-portal#16)

CARLOS polls; the portal never calls CARLOS. Both routes take only the `signup-poll` job claiming
`portal.signup.manage`, scoped to the portal's clinic. Staff are refused whatever they hold, as is
every other job, and `portal.signup.manage` is a job-only permission: a staff assertion carrying it
is refused on every route.

- `POST /internal/carlos/signup-requests/claim` with `{"limit": 1 to 50}` (default 10) leases up to
  that many pending requests, oldest first, and returns `items` of `request_id`, `lease_token`,
  `lease_expires_at`, `requested_at`, and the decrypted `health_card_number` (as stored: spaces and
  dashes removed, upper case), `date_of_birth` (`YYYY-MM-DD`) and `email`. This response is the only
  place those details leave the portal. A request is taken with `FOR UPDATE SKIP LOCKED`, so two
  pollers never receive the same one at once. A request past its TTL, or under a lease that is still
  running, is never returned; once a lease has run out the request is claimable again, under a new
  token. The lease token is shown once and stored only as its SHA-256. While
  `PATIENT_PORTAL_SELF_SIGNUP_ENABLED` is off the claim is `404`, as an unknown path. A request whose
  details cannot be read (its key left the keyring) is skipped and audited as a failed claim.
- `POST /internal/carlos/signup-requests/{id}/result` with `{"lease_token": ..., "result":
  "matched" | "no_match" | "ineligible", "invite_id": ...}` ends the request and deletes its stored
  details (the encrypted payload and nonce become `NULL`, which a CHECK ties to the result). The
  `invite_id` is required with `matched` and refused with the others (`422`). A match must name an
  invite of this clinic that was created after the request was stored and that carries the identity
  proof of exactly what the patient typed (same email, date of birth and health card number,
  compared as activation compares them); anything else is `422` `sign-up result is invalid`,
  whatever the reason. It is idempotent per request: the same result again returns `200` with
  `recorded: false` and changes and audits nothing; a different result (or invite) is `409`
  `sign-up request already has a different result`; a lease that ran out before the result arrived is
  `409` `sign-up request lease expired` (the details stay, and the request can be claimed again).
  An unknown id, another clinic's request, a request never leased, and a wrong lease token are one
  and the same `404` `sign-up request not found`. A result is still accepted while self sign-up is
  switched off, so details already leased can be deleted. The reported row stays, without its
  details, until its own expiry, so that a repeat can be answered as one.
- **The request's own invite.** The sign-up job (claiming `portal.invite.manage`, and nobody else:
  staff holding that right are refused on these two routes, as is every other job) makes the invite
  for a request it holds a running lease on, in the two phases the staff invite routes use:
  - `POST /internal/carlos/signup-requests/{id}/invite/prepare` with `{"lease_token", "demographic_no",
    "delivery_operation_id"}` returns `201` with the prepared invite and its one-time `invite_token`.
    **The identity proof is the request's own**: the invite carries the hashes of the email, date of
    birth and health card number the patient typed, copied from the stored details; the call cannot
    name or change them (any such field is `422`). The invite is created by `Patient self sign-up`
    (`job:signup-poll`), so staff can tell it apart in lists and revoke it like any other. Its
    audit rows (the preparation, a token handed out again on a retry, an abandoned preparation it
    retires, the delivery that releases it) name the actor as **`system`** with the actor id
    `job:signup-poll`, never `staff`: no person made it. (The invite layer takes an `actor_type` of
    `staff`, the default, or `system`; anything else is refused.) The invite's id is recorded on
    the request, and no two requests can hold the same invite (a unique index, migration 0030).
    Preparing again with the same `delivery_operation_id` returns the same invite and token
    **until the delivery is committed**; after the commit the invite is no longer prepared, so the
    same call is `409` `sign-up request invite conflicts`. Another operation for a request that has
    one is `409` `sign-up request invite conflicts` too. **`demographic_no` is not tied to the
    request**: the request holds the details the patient typed, not a patient number, so the portal
    cannot check that the number belongs to it and binds the invite to whatever number the job
    names (CARLOS's match is trusted). The invite layer's refusals are `409` and are written to the audit
    trail as failures of the job (reason `account_exists`, `pending_invite_exists`,
    `preparation_in_progress`, `preparation_conflict`, `cannot_resend`), so a job key cannot probe
    patient numbers without a trace; the answer for "a portal account exists" and "a pending invite
    exists" is the one text `an invite cannot be prepared for this patient`, and the in-progress and
    conflict answers keep their texts (`another invite delivery is being prepared`, `invite
    preparation conflicts`). `503` `invite preparation unavailable` when the stored details cannot
    be read.
  - `POST /internal/carlos/signup-requests/{id}/invite/commit-delivery` with `{"lease_token",
    "delivery_operation_id", "delivery_reference"}` releases that invite once CARLOS has durably
    queued its email. It names no invite: only the request's own can be committed (`409` `sign-up
    request invite conflicts` if none was prepared).
  - `POST /internal/carlos/signup-requests/{id}/invite/resend` with `{"lease_token", "demographic_no",
    "delivery_operation_id"}` asks for a **new code for the invite the patient already holds**, so a
    patient who deleted the email is not stranded for the invite's seven days. It needs the same
    lease and the same job, and works on the patient's one *pending* invite (the caller names the
    patient, as for a first invite) **only if that invite carries exactly the details this request
    holds** (the email, date of birth and health card number the patient typed, compared as
    activation compares them): another person's invite, a revoked or used one, and a patient with
    none are one and the same `409` `sign-up request invite conflicts`. Inside the cool-down
    (`PATIENT_PORTAL_SELF_SIGNUP_INVITE_RESEND_COOLDOWN_SECONDS`, 30 minutes by default, measured by
    the **portal's** clock from when that invite was last sent) nothing is prepared and the answer
    is `429` `invite resend too soon` with `Retry-After` in seconds. After it, a replacement is
    prepared the way a staff resend is (`201`, the one-time `invite_token`; the old code keeps
    working) and the same `delivery_operation_id` returns the same replacement and token.
  - `POST /internal/carlos/signup-requests/{id}/invite/resend/commit-delivery` with `{"lease_token",
    "delivery_operation_id", "delivery_reference"}` releases it once CARLOS has durably queued the
    email: the old invite becomes `superseded` (**its code stops working**), the replacement is the
    patient's one pending invite, and it becomes this request's own invite, so a match is still
    reported only with the invite that belongs to the request (the retired one is `422`). It names
    no invite and refuses a replacement that does not carry this request's details (`409`). Both
    resend routes audit as the `system` actor, like the first invite.
  - Both need the request's lease token, as the result does, and answer the same refusals: one `404`
    for an unknown id, another clinic's request, a request never leased or a wrong token; `409`
    `sign-up request lease expired`; `409` `sign-up request already has a result`. Refusals of the
    lease or request are audited as a `signup.result` failure with the reason.
  - **A match can only be reported with the invite prepared for the request.** The result route
    refuses any other invite (`422`), as it refuses an invite that is not live.
- **Audit.** A claim writes one `signup.claim` event per leased request, and a result one
  `signup.result` event (with the invite id and the result in `reason`); both name the job as the
  system actor (`Patient self sign-up`, `job:signup-poll`) with the call's key id and assertion id,
  and carry the keyed health-card hash in `resource_id`, as `signup.request` does. An empty claim
  and a repeated result write nothing. Failed calls are audited as for every internal route. No raw
  health card number, date of birth, email or lease token is ever audited or logged.
- **Backlog and cleanup.** Reported requests no longer count toward the backlog. The expiry purge
  keeps a request whose lease is still running past its TTL, so its result can still be recorded.
- Migration `0029_signup_prepared_invite` (the invite route, after `0028_payment_requests`) adds
  `prepared_invite_id` to the signup table; downgrade is refused while a request holds one.
  Migration `0030_signup_invite_unique` adds the unique index that lets no two requests hold the
  same invite; its downgrade drops only the index, so downgrade 0030 before 0029.
  Migration `0025_signup_claim` (earlier, after
  `0024_avail_device_removed`) adds the lease and result
  columns to the signup table and the `signup.claim` and `signup.result` audit event types; the id
  is the next free one at the time of writing and is to be renumbered at merge if another revision
  has taken it. Downgrade is refused while a reported request or an audit event of either new type
  exists.
- **Invite identity proofs are wiped once spent.** An invite's proof (three salted HMACs of the
  email, date of birth and health card number) is kept only while it can still be checked. Revoking
  or superseding an invite wipes it in the same transaction, and
  `ck_pp_invites_proof_wiped_when_retired` refuses a revoked or superseded invite that still holds
  one. Activation wipes it too, unless a sign-up request given the invite still waits for its
  result (the result is checked against the proof); recording that result wipes it then.
  `cleanup-transient-auth` wipes any left over (`invite_proofs=`), such as an accepted invite
  whose request was purged without a result. Migration `0036_wipe_spent_invite_proofs` wipes
  every existing spent proof and adds the check; its downgrade drops the check only.

## Patient Auth API

Login accepts either the server-rendered form with CSRF or JSON. Browser form submissions render the
MFA form when MFA is required, or redirect to `/portal` when sign-in is complete. JSON clients receive
the same opaque challenge/session tokens in the response body and should use the bearer token API.

```bash
curl -X POST http://127.0.0.1:8090/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "patient.username", "password": "Stronger1!word"}'
```

When MFA is required, login returns an opaque `mfa_challenge_token`. Verify the SMS code
to create a session:

```bash
curl -X POST http://127.0.0.1:8090/auth/mfa/verify \
  -H "Content-Type: application/json" \
  -d '{"mfa_challenge_token": "<challenge>", "code": "123456"}'

curl -H "Authorization: Bearer <session_token>" \
  http://127.0.0.1:8090/auth/session

curl -X POST -H "Authorization: Bearer <session_token>" \
  http://127.0.0.1:8090/auth/logout
```

Production MFA resend supports SMS. Development also supports captured email MFA for local demos:

```bash
curl -X POST http://127.0.0.1:8090/auth/mfa/resend \
  -H "Content-Type: application/json" \
  -d '{"mfa_challenge_token": "<challenge>", "mfa_delivery_method": "sms"}'
```

Password reset uses a generic request response and a one-time token:

```bash
curl -X POST http://127.0.0.1:8090/auth/password-reset/request \
  -H "Content-Type: application/json" \
  -d '{"username": "patient.username", "email": "example.patient@example.com"}'

curl -X POST http://127.0.0.1:8090/auth/password-reset/complete \
  -H "Content-Type: application/json" \
  -d '{"reset_token": "<reset_token>", "new_password": "Changed1!word"}'
```

No response, in any environment, carries a raw MFA code or reset token (#135): a development portal
does not print them on its pages or return them from the API either. Configured SMTP delivers MFA
codes and one-time password-reset links without storing their raw values; for local testing point
`PATIENT_PORTAL_SMTP_HOST` (and `PATIENT_PORTAL_SMTP_PORT`) at a test inbox and read the code or the
link there. A development portal with no SMTP host sends nothing: it appends each email (the code
or link included, one JSON line each) to a file only its owner can read (a file that already exists is
written to only if it is a regular file of the portal's user with no group or other permission),
`patient-portal-development-mail.jsonl`
in the system temp directory, or `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH`; set
`PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX=false` to turn that off. The path is refused outside
development, and the file is never part of an answer or a page. The database
stores keyed hashes of MFA codes, reset tokens, and session tokens. Sign-in, MFA, reset, lockout,
unlock, and logout write audit events.

Successful browser login/MFA form submissions set an HttpOnly portal session cookie scoped to
`/portal` so the server-rendered dashboard can be used without putting bearer tokens in page scripts.
JSON API responses do not set that cookie; API clients should use the returned bearer
`session_token`.

## Patient Dashboard

```bash
curl -H "Cookie: carlos_portal_session=<session_token>" \
  http://127.0.0.1:8090/portal
```

Dashboard routes:

- `/portal` shows the module dashboard.
- `/portal/account` shows account, contact, password, and MFA settings.
- `/portal/email-passwords` shows searchable, provider/date-filtered, paginated generated email
  password records for the authenticated patient. Passphrases are decrypted, audited, and returned
  one at a time only after the patient supplies their current password and selects Reveal. Bearer
  clients use `POST /api/patient/email-passwords/{id}/reveal` with `current_password` in the JSON
  body; the old session-only `GET` disclosure route is intentionally not exposed.
- `/portal/help` shows clinic help details.
- `POST /portal/logout` clears the portal session cookie and writes a logout audit event.

The dashboard is server-rendered and responsive. Desktop uses a left module rail; mobile uses a
horizontal module bar with logout kept in the top-right header area.
Changing the email address is a two-step flow. Submitting the contact form changes nothing on the
account: it records a pending request, emails a one-time confirmation link to the proposed address,
and notifies the current address that a change was asked for. Verification codes and password-reset
links keep going to the current address until the link is used, so a mistyped address strands
nothing and a stolen password alone cannot move the recovery channel. Opening the link applies the
new email and phone together, revokes reset/MFA factors tied to the old destination, notifies both
addresses, and creates the immutable CARLOS demographic-sync review.

The confirmation link expires after `PATIENT_PORTAL_EMAIL_CHANGE_TOKEN_TTL_SECONDS` (24 hours by
default) and is one-time. Requesting another change revokes the previous link, so a corrected typo
cannot leave the mistyped address able to take the account. A request whose confirmation email
cannot be delivered is revoked rather than left pending. A new or changed phone number must prove ownership
before it becomes an MFA destination: `account_settings` sets `phone_confirmation_required`,
stores `phone_confirmed_at = None`, sends a six-digit code, verifies it with `compare_digest`,
and fails closed unless both the email and phone confirmations are present. Migration 0008 and
four columns back this.

Removing a phone number is the one contact change that still applies immediately without
confirmation, which is deliberate: it withdraws an MFA destination rather than adding one.

CARLOS must update eChart first and then confirm the exact review `revision`; repeat
confirmations are idempotent and stale revisions return a conflict. Contact-change notices are sent
only after the database commit, and their delivery is backed by the durable outbox:
`enqueue_contact_change_delivery` queues an `OUTBOX_KIND_CONTACT_CHANGE` row from both routes,
which the worker retries with leases and terminal failure auditing.

## Unlock Secret Storage

`carlos_patient_portal.unlock_secrets` owns generated passphrase storage for encrypted CARLOS
emails.
It provides service functions to generate, create, list, read/decrypt, and revoke secrets. Stored
passphrases use AES-256-GCM with a key derived from
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET`; audit events record create/read/revoke without
storing the raw passphrase.

For production integration, `/internal/carlos/patients/{demographic_no}/unlock-secrets` generates a
clinic-scoped, permission-checked, idempotent password in `pending` state using `source_reference`.
After CARLOS successfully encrypts and sends the message it calls
`/internal/carlos/unlock-secrets/{id}/publish`; send failure calls
`/internal/carlos/unlock-secrets/{id}/revoke`. Patient and FHIR surfaces expose only published
records. The caller supplies a service Bearer token plus
authenticated CARLOS provider ID, display name, clinic ID, and permission headers. Stable provider
IDs and target secret IDs are retained in the audit trail.

The normal internal API never accepts caller-supplied plaintext. Generated values use the PR #3135
format `word-word-###-word-word-###`, selecting four words
uniformly from the reviewed 4096-word list and six independent decimal digits. This provides about
68 bits of entropy while remaining copyable and readable to patients.

The service functions require clinic scope and either account or demographic scope for reads and
revokes. Patient-facing routes should pass the authenticated account id; staff/CARLOS-side routes
can use the clinic id plus `demographic_no`.

## Interoperability Contract

The MVP interoperability scope is intentionally narrow: this package validates the patient identity
data shape this portal slice owns against concrete FHIR and HL7 targets without claiming a complete
general-purpose exchange server:

- FHIR target: R4 `CapabilityStatement`, `Patient`, `DocumentReference`, `Organization`,
  `Practitioner`, `OperationOutcome`, and search `Bundle` resources under `/fhir`. Resources are
  built with `fhir.resources==5.1.1`, and generated examples are checked in CI with the official
  HL7 FHIR validator CLI. Searches support the parameters declared in `/fhir/metadata`, including
  `_id`, `_count`, `_offset`, and `DocumentReference.subject`. Bundle totals cover all matches and
  canonical previous/next links use `PATIENT_PORTAL_PUBLIC_BASE_URL`. Authentication uses a
  patient-scoped portal Bearer session and is explicitly not SMART on FHIR.
- HL7 v2 target: v2.5.1 ADT A04 patient-registration trigger using HL7apy validation plus the
  packaged CARLOS profile artifact
  `carlos_patient_portal/interop_profiles/carlos_patient_registration_adt_a04_v251.json`. The
  message emits CARLOS demographic number and HCN/HIN as repeated `PID-3` identifiers and emits
  email using `PID-13` XTN email components.

Future CARLOS integration work should reuse this module or replace it with a stricter CARLOS profile
before exposing additional clinical exchange endpoints.

## Tests

```bash
pytest --cov=carlos_patient_portal --cov-report=term-missing --cov-report=xml:coverage.xml
ruff check .
```

The test command enforces the configured 85% minimum Python coverage and writes the report consumed
by SonarCloud.

## License

The CARLOS Patient Portal is licensed under the GNU Affero General Public License, version 3 or (at
your option) any later version (`AGPL-3.0-or-later`); see [`COPYING.md`](COPYING.md). Two files keep
their own licenses: the CARLOS Birdman logo (`GPL-2.0-or-later`, from CARLOS EMR) and the EFF
words in the passphrase wordlist (`CC BY 3.0 US`). [`NOTICE.md`](NOTICE.md) has the details.

If you modify the portal and let patients or other users interact with it over a network, section 13
of the AGPL requires your modified version to prominently offer those users its complete source code
at no charge. The portal makes that offer with the "Source code" link in every page footer. Set
`PATIENT_PORTAL_SOURCE_CODE_URL` to the location of your modified source (see
[Configuration](#configuration)); the default points at the upstream repository, which is correct
only for an unmodified portal.

CARLOS EMR is a separate program under its own license (`GPL-2.0-or-later`). The portal does not
include or link CARLOS program code; the two communicate only over the portal's network API.
