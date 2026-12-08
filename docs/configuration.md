# Configuration

Moved from the README unchanged; see [the documentation index](index.md).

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
that source (see [License](../README.md#license)). The value must be an HTTP(S) URL without credentials, query,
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
and logs out. It reads MFA codes through `/scripts/mail` by default; set
`PORTAL_USE_DEVELOPMENT_MFA_CODE=true` when the server exposes development codes in the page.
Override `PORTAL_BASE_URL`, `PORTAL_TEST_USER`, `PORTAL_TEST_PASSWORD`, `PORTAL_EXPECTED_USER`,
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
  [`deploy/nginx.conf`](../carlos_patient_portal/deploy/nginx.conf) provides route-specific limits,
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
