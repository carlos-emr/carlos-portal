# Configuration

- **Covers:** how settings are read, the rules for each environment, and every `PATIENT_PORTAL_`
  setting with its type, default and range.
- **For:** operators and contributors.
- **Source of truth:** `carlos_patient_portal/config.py`. `tests/test_docs_drift.py` fails when a
  setting is missing from [Every setting](#every-setting) or a listed one is gone; it checks the
  names only, not the type, default or range columns.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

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
# With SMTP set, configure the current clinic footer from CARLOS
# (clinic-email-footer.md); there is no development fake. During a footer
# outage only sign-in/MFA codes and password resets may omit it (D138); other
# email is refused. Every send still needs durable audit storage. Footer failures
# log "clinic footer unavailable (reason=<reason>)".
# export PATIENT_PORTAL_EMAIL_FOOTER_URL=https://<carlos-dev>/carlos/ws/portal/email-footer
# export PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN=<derived footer-read credential>
# export PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING=<CARLOS public keyring JSON>
# export PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY=<absolute private directory, mode 0700>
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

It runs in Chromium unless `PORTAL_BROWSER=firefox` or `PORTAL_BROWSER=webkit` says otherwise. With no
SMTP host the portal writes its mail to the development outbox, and the check reads its codes from
there.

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
  `PATIENT_PORTAL_RATE_LIMIT_MAX_BUCKETS`. An IPv6 client is also counted against its whole network
  (`PATIENT_PORTAL_CLIENT_IPV6_PREFIX`, a /64 by default) at 5 times these budgets, so choosing a
  new address inside a /64 does not restart the count, while devices sharing a /64 on one Wi-Fi
  still have room. Keep shared edge/load-balancer throttles in front of
  every production deployment because worker-local counters are not distributed. The packaged
  [`deploy/nginx.conf`](../carlos_patient_portal/deploy/nginx.conf) provides route-specific limits,
  PHI-safe access logging, and CARLOS-header isolation. Tune it from a representative host run of
  `carlos-patient-portal-maintenance benchmark-password-hashing`; do not copy example rates into
  production without validating worker count, CPU, and memory limits.
- Refused bearer tokens on `/auth/session`, `/api/patient/` and `/fhir/` are audited within a
  per-client budget (an IPv6 client is one client per `PATIENT_PORTAL_CLIENT_IPV6_PREFIX` network,
  so its addresses share it; the IPv4-compatible `::a.b.c.d` and NAT64 `64:ff9b::/96` forms would
  pool many IPv4 hosts, which matters only if a proxy forwards them), because every audit row is
  kept for the retention period below: the first 5
  refusals of a client in each 5-minute window are written as usual, and the rest are folded into
  one `authentication_failed_suppressed` row per client per window whose `resource_id` is
  `suppressed=<count>`, written by the next refusal the process handles. The budget is per process
  and in memory. A request with no `Authorization` header at all writes no row; it is counted in
  `/internal/metrics` (`authorization_header_missing`, `audit_failure_suppressed`) and logged once
  per client per window. The packaged nginx configuration also throttles these three routes.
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

## Every setting

This is every setting the portal reads, taken from the settings models in
`carlos_patient_portal/config.py` (pydantic, prefix `PATIENT_PORTAL_`, also read from a `.env`
file in the working directory). Names are not case-sensitive. A value that fails its type or
range stops the process at start-up, without echoing the rejected value. The settings that need
more than a line are explained at the start of this page, including
[Browser locales](#browser-locales).

Which process reads what:

- **The web process** reads all of them (`Settings`).
- **The outbox worker** (`OutboxSettings`) reads the same settings but, outside development,
  refuses to start if it is given a credential it has no use for: `MAINTENANCE_DATABASE_URL`, `IDENTITY_PROOF_SECRET`,
  `AUDIT_HASH_SECRET`, `UNLOCK_SECRET_ENCRYPTION_SECRET`, `UNLOCK_SECRET_ENCRYPTION_KEYRING`,
  `INTERNAL_HEALTH_TOKEN`, `INTERNAL_API_TOKEN`, `INTERNAL_API_TOKEN_PREVIOUS`, `DEV_ADMIN_TOKEN`,
  `SMS_WEBHOOK_URL` and `SMS_WEBHOOK_TOKEN`. Give it its own environment file
  (`deploy/outbox.env.example`).
- **Migrations** (`alembic upgrade head`, `MigrationDatabaseSettings`) read only `ENVIRONMENT` and
  `DATABASE_URL`, so a migration job never needs the secrets (`deploy/migration.env.example`).

Outside development, start-up also refuses: a missing `SESSION_SECRET`, `IDENTITY_PROOF_SECRET`,
`AUDIT_HASH_SECRET`, `INTERNAL_HEALTH_TOKEN` or `INTERNAL_API_TOKEN`; no unlock-secret or outbox key;
any secret shorter than 32 characters; two secrets with the same value; `REQUIRE_MFA=false` in
production; and the development-only `ENABLE_DEV_ADMIN=true` or any `DEV_ADMIN_TOKEN`.

"Range" is the inclusive minimum and maximum the model accepts. A default of "unset" means the
feature or credential is absent until it is given.

### Service and clinic

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_CLINIC_BOOKING_PHONE` | `str \| None` | unset |  | Shown with a booking prompt so the patient knows how to book. Without it the prompt says to contact the clinic. |
| `PATIENT_PORTAL_CLINIC_CONTACT_EMAIL` | `str \| None` | unset |  | Help page contact email (optional). |
| `PATIENT_PORTAL_CLINIC_CONTACT_HOURS` | `str \| None` | unset |  | Help page opening hours, in the clinic's own words (optional). |
| `PATIENT_PORTAL_CLINIC_CONTACT_PHONE` | `str \| None` | unset |  | Optional contact details for the Help page. All blank by default, and Help then only says "Contact the clinic". Any that are set are shown in place of that line, in every language (the clinic writes the hours itself); the labels are translated. |
| `PATIENT_PORTAL_CLINIC_CONTACT_URL` | `str \| None` | unset |  | Help page website link (optional). |
| `PATIENT_PORTAL_CLINIC_ID` | `str` | `default` |  | The clinic this portal serves; letters, digits, `.`, `_`, `-`. Development has a placeholder; set it everywhere else. |
| `PATIENT_PORTAL_CLINIC_NAME` | `str` | `Your clinic` |  | The clinic's name as patients see it. |
| `PATIENT_PORTAL_CLINIC_TIMEZONE` | `str` | `America/Toronto` |  | IANA time zone for times shown to patients (offered appointments, messages). |
| `PATIENT_PORTAL_ENVIRONMENT` | `Literal['development', 'staging', 'test', 'production']` | `production` |  | `development`, `staging`, `test` or `production`. Production is the default, so a deployment fails closed unless its secrets are set; development relaxes the secret, HTTPS and SMTP rules and allows the development-only settings. |
| `PATIENT_PORTAL_PROBE_ALLOWED_HOSTS` | `str \| None` | unset |  | Container/Kubernetes/load-balancer probes reach the service by pod IP or service name, not by the canonical public host. Without these aliases a correctly configured instance answers 400 "Invalid host header" to its own liveness/readiness probes and is marked dead. |
| `PATIENT_PORTAL_PROBE_ALLOWED_HOSTS_EXCLUSIVE` | `bool` | `false` |  | Setting the aliases above adds to the loopback defaults rather than replacing them, so an operator adding a pod IP does not silently lose 127.0.0.1. This is the opt-out for a deployment that must not answer to loopback at all. |
| `PATIENT_PORTAL_PUBLIC_BASE_URL` | `str \| None` | unset |  | The portal's public URL, used in the links it sends and for the allowed host. Required, and HTTPS, outside development when an SMTP host is set. |
| `PATIENT_PORTAL_SERVICE_NAME` | `str` | `CARLOS Patient Portal` |  | The service's display name. |
| `PATIENT_PORTAL_SOURCE_CODE_URL` | `str` | `https://github.com/carlos-emr/carlos-portal` |  | Linked from every page footer as the "Source code" offer AGPL-3.0 section 13 requires. Never optional: the offer must be present on every page, so a blank value fails startup. |

### Database

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_DATABASE_CONNECT_TIMEOUT_SECONDS` | `int` | `5` | 1–60 | Database connect timeout. |
| `PATIENT_PORTAL_DATABASE_LOCK_TIMEOUT_MS` | `int` | `5000` | 100–60000 | PostgreSQL lock wait timeout for the runtime role's sessions. |
| `PATIENT_PORTAL_DATABASE_MAINTENANCE_ROLE` | `str` | `portal_audit_maintenance` |  | PostgreSQL role that may prune audit rows (used by the offline maintenance command). |
| `PATIENT_PORTAL_DATABASE_MAX_OVERFLOW` | `int` | `5` | 0–100 | Extra connections a process may open above the pool. |
| `PATIENT_PORTAL_DATABASE_POOL_SIZE` | `int` | `5` | 1–100 | Connections kept in the pool per process. |
| `PATIENT_PORTAL_DATABASE_POOL_TIMEOUT_SECONDS` | `int` | `5` | 1–60 | How long a request waits for a pooled connection. |
| `PATIENT_PORTAL_DATABASE_SCHEMA_OWNER_ROLE` | `str` | `portal_schema_owner` |  | PostgreSQL role that owns the schema (migrations run as it). Must differ from the maintenance role. |
| `PATIENT_PORTAL_DATABASE_STATEMENT_TIMEOUT_MS` | `int` | `15000` | 100–120000 | PostgreSQL statement timeout for the runtime role's sessions. |
| `PATIENT_PORTAL_DATABASE_URL` | `str` | `postgresql+psycopg://localhost:5432/carlos_portal` |  | SQLAlchemy URL for the runtime role. PostgreSQL in production; SQLite only for development. |
| `PATIENT_PORTAL_MAINTENANCE_DATABASE_URL` | `str \| None` | unset |  | Used only by the offline pruning command. Keeping DELETE credentials out of the web and outbox processes lets the runtime role remain append-only for audit events. |
| `PATIENT_PORTAL_SQLITE_BUSY_TIMEOUT_MS` | `int` | `5000` | 100–60000 | SQLite busy timeout (development). |

### Secrets, tokens and caller keys

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_AUDIT_HASH_SECRET` | `SecretStr \| None` | unset |  | Keys the hashed values in audit events and throttles. Required outside development; changing it resets the counts. |
| `PATIENT_PORTAL_DEV_ADMIN_TOKEN` | `SecretStr \| None` | unset |  | Bearer token for the development invite API (32+ characters). |
| `PATIENT_PORTAL_ENABLE_DEV_ADMIN` | `bool` | `false` |  | Development invite API. Development only; needs `PATIENT_PORTAL_DEV_ADMIN_TOKEN`. |
| `PATIENT_PORTAL_IDENTITY_PROOF_SECRET` | `SecretStr \| None` | unset |  | Keys the stored invite identity proofs. Required outside development; changing it invalidates outstanding invites. |
| `PATIENT_PORTAL_INTERNAL_API_TOKEN` | `SecretStr \| None` | unset |  | Service token CARLOS presents on the internal API. Required outside development. |
| `PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS` | `SecretStr \| None` | unset |  | Accepted alongside the active token so CARLOS and the portal can be cut over one at a time. Without it, rotating the shared service token means restarting both systems in lockstep, which in practice means the token never gets rotated. |
| `PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN` | `SecretStr \| None` | unset |  | Bearer token for `/internal/health/db`. Required outside development. |
| `PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING` | `str \| None` | unset |  | Public keys for CARLOS jobs, the internal callers with no person behind them (see system_jobs.py). Unset, or a job left out, means that job's calls are refused. |
| `PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEY` | `str \| None` | unset |  | The singular key keeps local development fixtures compatible. Staging/production require the keyed JSON ring so callers can rotate signing keys without a lockstep restart. |
| `PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING` | `str \| None` | unset |  | JSON keyring of CARLOS's staff assertion public keys, keyed by key id. Required outside development (the single key is for development fixtures). Not both. |
| `PATIENT_PORTAL_OUTBOX_ACTIVE_KEY_ID` | `str` | `primary` |  | Which keyring key encrypts new outbox rows. |
| `PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING` | `SecretStr \| None` | unset |  | unlock_secrets.py already solves rotation with a keyring plus a rotation CLI; the outbox shipped with a single secret and a hard key-id check, so rotating PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET made every already-queued row permanently undecryptable. The asymmetry between the two modules was itself the trap. |
| `PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET` | `SecretStr \| None` | unset |  | Single key for the email/SMS outbox. Use the keyring below to rotate. One of the two is required outside development. |
| `PATIENT_PORTAL_SESSION_SECRET` | `SecretStr \| None` | unset |  | Root of the purpose-bound keys for CSRF, session, MFA and reset tokens (token_keys.py). Required outside development, 32+ characters, distinct from every other secret; development without it uses a per-process key, so nothing survives a restart. |
| `PATIENT_PORTAL_SMS_WEBHOOK_TOKEN` | `SecretStr \| None` | unset |  | Bearer token for the SMS webhook (32+ characters). |
| `PATIENT_PORTAL_UNLOCK_SECRET_ACTIVE_KEY_ID` | `str` | `primary` |  | Which keyring key encrypts new unlock secrets. |
| `PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING` | `SecretStr \| None` | unset |  | JSON keyring `{key id: secret}` for unlock secrets; rotate with the CLI. |
| `PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET` | `SecretStr \| None` | unset |  | Single key for stored unlock secrets. Use the keyring to rotate. One of the two is required outside development. |

### Sign-in, sessions and passwords

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_AUTH_LOCKOUT_DURATION_SECONDS` | `int` | `900` | 0–86400 | An automated lockout is time-boxed. Before this existed, reaching the failure budget set locked_at with nothing in the system able to clear it except clinic staff, so anyone who knew a username could permanently deny a patient access to their own chart with ten wrong passwords, and repeat it after every manual unlock. Staff-initiated locks are never time-boxed regardless of this value -- see auth.automation_lock_has_expired. 0 restores the previous indefinite behaviour for deployments that would rather gate recovery on staff. |
| `PATIENT_PORTAL_AUTH_MAX_FAILED_PASSWORD_ATTEMPTS` | `int` | `10` | 1–1000 | Wrong passwords before an automated lockout. |
| `PATIENT_PORTAL_AUTH_RATE_LIMIT_MAX_REQUESTS` | `int` | `10` | 1–100 | Sign-in and recovery requests per client per window. |
| `PATIENT_PORTAL_AUTH_RATE_LIMIT_WINDOW_SECONDS` | `int` | `60` | 1–3600 | Window of the per-client limit on sign-in and recovery routes. |
| `PATIENT_PORTAL_EMAIL_CHANGE_TOKEN_TTL_SECONDS` | `int` | `86400` | 300–604800 | Longer than a reset link: the patient has to reach a mailbox they may only check daily, and nothing is granted by the link beyond confirming the address can receive mail. |
| `PATIENT_PORTAL_MFA_CODE_TTL_SECONDS` | `int` | `600` | 60–3600 | How long a sign-in code is valid. |
| `PATIENT_PORTAL_MFA_EMAIL_RESEND_COOLDOWN_SECONDS` | `int` | `60` | 30–3600 | Wait before another emailed code. |
| `PATIENT_PORTAL_MFA_MAX_FAILED_ATTEMPTS` | `int` | `10` | 1–100 | Wrong codes before the challenge is spent. |
| `PATIENT_PORTAL_MFA_SMS_RESEND_COOLDOWN_SECONDS` | `int` | `300` | 60–3600 | Wait before another texted code. |
| `PATIENT_PORTAL_PASSWORD_HASH_MAX_CONCURRENCY` | `int` | `4` | 1–64 | Argon2id cost and how many hashes may run at once. Peak hashing memory is roughly max_concurrency * memory_kib (4 * 64 MiB = 256 MiB by default), which a small clinic VM and a larger deployment should not both be stuck with. Raising concurrency also raises how many Starlette threadpool workers can be parked on the semaphore holding a database session, so keep it well under database_pool_size + database_max_overflow. |
| `PATIENT_PORTAL_PASSWORD_HASH_MEMORY_KIB` | `int` | `65536` | 16384–1048576 | Argon2id memory per hash. |
| `PATIENT_PORTAL_PASSWORD_HASH_PARALLELISM` | `int` | `4` | 1–16 | Argon2id lanes. |
| `PATIENT_PORTAL_PASSWORD_HASH_TIME_COST` | `int` | `3` | 2–16 | Argon2id time cost. |
| `PATIENT_PORTAL_PASSWORD_RESET_REQUEST_COOLDOWN_SECONDS` | `int` | `60` | 30–3600 | Wait between reset requests for one account. |
| `PATIENT_PORTAL_PASSWORD_RESET_TOKEN_TTL_SECONDS` | `int` | `3600` | 300–86400 | How long a reset link is valid. |
| `PATIENT_PORTAL_PHONE_CHANGE_CODE_TTL_SECONDS` | `int` | `600` | 60–3600 | How long a phone-confirmation code is valid. |
| `PATIENT_PORTAL_PHONE_CHANGE_MAX_FAILED_ATTEMPTS` | `int` | `10` | 1–100 | Wrong phone-confirmation codes allowed. |
| `PATIENT_PORTAL_PHONE_CHANGE_RESEND_COOLDOWN_SECONDS` | `int` | `60` | 30–3600 | Wait before another phone-confirmation code. |
| `PATIENT_PORTAL_REQUIRE_MFA` | `bool` | `true` |  | Second factor at sign-in. Cannot be turned off in production. |
| `PATIENT_PORTAL_SESSION_IDLE_TIMEOUT_SECONDS` | `int` | `600` | 60–86400 | Idle sign-out (the page warns 60 s before). Not longer than the session lifetime. |
| `PATIENT_PORTAL_SESSION_TTL_SECONDS` | `int` | `3600` | 300–2592000 | A session's absolute lifetime. |

### Invites and activation

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_ACTIVATION_FAILURE_WINDOW_SECONDS` | `int` | `3600` | 60–86400 | Window for counting failed activations. |
| `PATIENT_PORTAL_ACTIVATION_MAX_FAILURES_PER_CLIENT` | `int` | `50` | 1–1000 | Failed activations allowed per client address in the window. |
| `PATIENT_PORTAL_ACTIVATION_MAX_FAILURES_PER_INVITE` | `int` | `10` | 1–100 | Failed activations allowed per invite in the window. |

### Self sign-up

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_SELF_SIGNUP_CLAIM_LEASE_SECONDS` | `int` | `300` | 30–3600 | CARLOS's claim (carlos-portal#16) leases a request for this long. A poller that stops before reporting its result releases the request to the next claim once the lease has run out. |
| `PATIENT_PORTAL_SELF_SIGNUP_CLIENT_WINDOW_SECONDS` | `int` | `3600` | 60–86400 | Window for the per-client sign-up limit. |
| `PATIENT_PORTAL_SELF_SIGNUP_ENABLED` | `bool` | `false` |  | Self sign-up (carlos-portal#15): a public page where a patient asks for an account with their health card number, date of birth and email address. Off by default; while off the page is not registered at all, so it answers 404 like any unknown path and stores nothing. |
| `PATIENT_PORTAL_SELF_SIGNUP_HEALTH_CARD_WINDOW_SECONDS` | `int` | `86400` | 3600–2592000 | Window for the per-health-card limit. Each sign-up deletes counter rows older than this plus one hour; `cleanup-transient-auth` deletes those older than 30 days plus one hour, whatever this is set to. |
| `PATIENT_PORTAL_SELF_SIGNUP_INVITE_RESEND_COOLDOWN_SECONDS` | `int` | `1800` | 60–86400 | How long after an invite was last sent the sign-up job may ask for a new code for it (the portal's clock). The CARLOS design suggests 30 minutes. |
| `PATIENT_PORTAL_SELF_SIGNUP_MAX_REQUESTS_PER_CLIENT` | `int` | `5` | 1–1000 | Database limits, shared by every web worker: the per-client limit counts sign-up audit events, the per-card limit counts rows of the counter table `patient_portal_signup_card_attempts` (no audit row holds a card's hash). A request over either limit is answered with the same page as any other and nothing is stored. Every web worker must run with the same values. |
| `PATIENT_PORTAL_SELF_SIGNUP_MAX_REQUESTS_PER_HEALTH_CARD` | `int` | `3` | 1–100 | Sign-up requests allowed per health card number in its window. |
| `PATIENT_PORTAL_SELF_SIGNUP_QUEUE_MAX_PENDING` | `int` | `1000` | 10–1000000 | Unexpired requests waiting for CARLOS. A full backlog answers one global 503 for everyone, as a full password-reset queue does, so a stopped CARLOS poller cannot grow it without limit. |
| `PATIENT_PORTAL_SELF_SIGNUP_QUEUE_RETRY_AFTER_SECONDS` | `int` | `300` | 1–3600 | `Retry-After` on the 503 a full sign-up backlog answers. |
| `PATIENT_PORTAL_SELF_SIGNUP_REQUEST_TTL_SECONDS` | `int` | `86400` | 3600–604800 | A stored request waits this long for CARLOS to collect it, and is then deleted unread. |
| `PATIENT_PORTAL_SELF_SIGNUP_RESPONSE_FLOOR_MS` | `int` | `250` | 0–5000 | Every answered request takes at least this long, so a stored request and one refused by a rate limit cannot be told apart by timing. 0 turns the floor off (tests only). |

### Email, SMS and the outbox

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX` | `bool` | `true` |  | Development only, with no SMTP host: append each email (code or link included, one JSON line each) to a private local file instead of sending it (#135). Each email carries the clinic footer and its footer audit record as over SMTP, so the `PATIENT_PORTAL_EMAIL_FOOTER_*` settings apply. `false` turns it off; an explicit `true` is refused outside development. |
| `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH` | `Path \| None` | unset |  | Where that file is; unset, `patient-portal-development-mail.jsonl` in the system temp directory. An existing file is written only if it is a regular file of the portal's user with no group or other permission. Refused outside development. |
| `PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY` | `str \| None` | unset |  | Absolute private directory (mode 0700) for the durable footer evidence of each send ([clinic email footer](clinic-email-footer.md)). Required with an SMTP host outside development. Unset in a development portal writing to the development mail outbox (no SMTP host), `patient-portal-development-footer-audit-<clinic id>` in the system temp directory (one folder per clinic id), created private; a folder already there that is not this user's and private is refused. |
| `PATIENT_PORTAL_EMAIL_FOOTER_CA_FILE` | `str \| None` | unset |  | Absolute path to a CA bundle for the footer endpoint; unset, the system trust store. |
| `PATIENT_PORTAL_EMAIL_FOOTER_READ_TOKEN` | `SecretStr \| None` | unset |  | The clinic-scoped derived footer-read credential (64 lowercase hex), never a full internal API token. Required with an SMTP host outside development. |
| `PATIENT_PORTAL_EMAIL_FOOTER_TIMEOUT_SECONDS` | `int` | `5` | 1–10 | Footer fetch timeout. |
| `PATIENT_PORTAL_EMAIL_FOOTER_URL` | `str \| None` | unset |  | CARLOS's footer endpoint: HTTPS, ending `/ws/portal/email-footer`, no credentials, query or fragment. Required with an SMTP host outside development; without the footer only sign-in/MFA codes and password resets may be sent. |
| `PATIENT_PORTAL_OUTBOX_LEASE_SECONDS` | `int` | `300` | 30–3600 | How long the outbox worker holds a row it is sending. |
| `PATIENT_PORTAL_OUTBOX_MAX_ATTEMPTS` | `int` | `14` | 1–100 | 8 attempts is 2+4+8+16+32+64+128+256 = 510 seconds, so the 15-minute backoff cap in _finish_delivery was unreachable and a commonplace ~10-minute SMTP outage terminally failed everything queued - revoking the reset token each patient was waiting on. 14 attempts reach the cap at attempt 10 and spend up to ~92 minutes (~69 expected under full jitter), which outlasts an ordinary relay outage and lets the cap do the job it was written for. |
| `PATIENT_PORTAL_OUTBOX_POLL_SECONDS` | `int` | `5` | 1–60 | How often the outbox worker looks for work. |
| `PATIENT_PORTAL_PASSWORD_RESET_QUEUE_MAX_PENDING` | `int` | `1000` | 10–1000000 | A public reset request becomes durable work before its identity is resolved. Bound that work across every web worker so a botnet cannot grow the live queue until PostgreSQL or the worker is exhausted. The endpoint returns one account-neutral 503 when this limit is reached. |
| `PATIENT_PORTAL_PASSWORD_RESET_QUEUE_RETRY_AFTER_SECONDS` | `int` | `60` | 1–3600 | `Retry-After` on the 503 a full reset queue answers. |
| `PATIENT_PORTAL_SMS_SENDER_ID` | `str` | `CARLOS` |  | SMS sender id shown to patients. |
| `PATIENT_PORTAL_SMS_TIMEOUT_SECONDS` | `int` | `10` | 1–60 | SMS webhook timeout. |
| `PATIENT_PORTAL_SMS_WEBHOOK_URL` | `str \| None` | unset |  | The SMS provider webhook. Unset, SMS is off. |
| `PATIENT_PORTAL_SMTP_FROM_ADDRESS` | `str \| None` | unset |  | Sender address for portal mail. |
| `PATIENT_PORTAL_SMTP_HOST` | `str \| None` | unset |  | SMTP relay. Unset, the portal sends no email (outside development it refuses to start without one); a development portal writes each email to the development mail outbox file instead (#135). |
| `PATIENT_PORTAL_SMTP_PASSWORD` | `SecretStr \| None` | unset |  | SMTP password; set together with the user, or neither. |
| `PATIENT_PORTAL_SMTP_PORT` | `int` | `25` | 1–65535 | SMTP port. |
| `PATIENT_PORTAL_SMTP_STARTTLS` | `bool` | `false` |  | Use STARTTLS. Must be on outside development when an SMTP host is set. |
| `PATIENT_PORTAL_SMTP_TIMEOUT_SECONDS` | `int` | `10` | 1–60 | SMTP timeout. |
| `PATIENT_PORTAL_SMTP_USERNAME` | `str \| None` | unset |  | SMTP user; set together with the password, or neither. |

### Booking and payments

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_BOOKING_CHOICE_WAIT_MINUTES` | `int` | `15` | 1–1440 | After this long without an answer from CARLOS, a patient waiting on a chosen time is told the clinic will confirm it, and to call if it is urgent, rather than left on "confirming". |
| `PATIENT_PORTAL_BOOKING_LOCATIONS` | `str \| None` | unset |  | Where an offered appointment time can be, as comma-separated `code=Label` pairs such as "main=Main Street Office,east=East Office". CARLOS sends a code with a time; the patient sees the label. Unset, CARLOS cannot send a location with an offered time. |
| `PATIENT_PORTAL_BOOKING_PROMPT_TTL_DAYS` | `int` | `90` | 1–366 | A booking prompt disappears from the patient's messages after this long. |
| `PATIENT_PORTAL_PAYMENT_INSTRUCTIONS` | `str \| None` | unset |  | How the clinic wants to be paid (for example an Interac e-Transfer address, or "at the front desk"), shown with every payment request as plain text. The clinic's own words: no markup, escaped where shown. Unset, a request tells the patient to contact the clinic. |
| `PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES` | `int` | `180` | 60–1440 | How long a request CARLOS asked to confirm waits, unseen by the patient, for CARLOS's confirm that it saved the request. Never confirmed, it expires silently. The default covers two of CARLOS's hourly reconciliation runs after a failed immediate confirm. |
| `PATIENT_PORTAL_PAYMENT_REQUEST_TTL_DAYS` | `int` | `90` | 1–366 | A payment request disappears from the patient's messages after this long unpaid; a paid one stays as a record of payment. |

### myCarlos

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_MYCARLOS_APNS_BUNDLE_ID` | `str \| None` | unset |  | myCarlos's iOS bundle id, sent as the `apns-topic`. |
| `PATIENT_PORTAL_MYCARLOS_APNS_ENABLED` | `bool` | `false` |  | iPhone push (carlos-portal, piece 7). The portal signs Apple's provider token with the team's `.p8` key, which it holds on its own disk (0600, outside the repository; see docs/apns-key-operations.md). Off by default. Needs a delivery, mailbox and availability switch on, a real encryption keyring (the device tokens are encrypted at rest) and the notice-token key below. A bad key file stops the portal at start-up. |
| `PATIENT_PORTAL_MYCARLOS_APNS_KEY_ID` | `str \| None` | unset |  | Key id of the `.p8` APNs signing key. |
| `PATIENT_PORTAL_MYCARLOS_APNS_KEY_PATH` | `Path \| None` | unset |  | Path to the `.p8` key on the portal's disk (mode 0600, outside the repository). See [APNs key operations](apns-key-operations.md). |
| `PATIENT_PORTAL_MYCARLOS_APNS_TEAM_ID` | `str \| None` | unset |  | Apple developer team id for iPhone push. |
| `PATIENT_PORTAL_MYCARLOS_APPROVAL_CONTRACT_V2_ENABLED` | `bool` | `false` |  | Device approval contract v2 (myCarlos #144): staff requests may wait 24 hours. Off, the portal lists and takes only v1. Turn it on only once this clinic's CARLOS takes v2: an app signs v2 when the portal lists it, and an older CARLOS can't approve a v2 request. |
| `PATIENT_PORTAL_MYCARLOS_APPROVAL_ENABLED` | `bool` | `false` |  | Device approval (M3). Needs delivery and the mailbox on. |
| `PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED` | `bool` | `false` |  | myCarlos document-availability notifications (carlos-portal#78, myCarlos#192). Off by default. With PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED it registers the device enrollment and revocation routes (P1, P4); with _MAILBOX_ENABLED too, each new mailbox copy queues a "documents ready" intent (P2). Nothing sends unless the runtime also carries provider credentials and notice keys (mycarlos_availability_dispatch.AvailabilityDispatch), which no setting provides yet. |
| `PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED` | `bool` | `false` |  | Send to myCarlos (carlos-portal#41). Off by default; while off, none of its pages or routes exist. The schema is there either way, so turning it on needs no migration. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_ACCOUNT_BYTES` | `int` | `1073741824` | 20971520– | Mailbox quota: bytes held for one patient account. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_ACCOUNT_COPIES` | `int` | `500` | 1– | Mailbox quota: copies held for one patient account. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_CLINIC_BYTES` | `int` | `21474836480` | 20971520– | Mailbox quota: bytes held for the whole clinic. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_CLINIC_COPIES` | `int` | `20000` | 1– | Mailbox quota: copies held for the whole clinic. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_CLINIC_SYNC_PAGES_PER_MINUTE` | `int` | `120` | 1– | Mailbox rate: delivery-feed pages per minute the clinic may read. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_CLINIC_UPLOADS_PER_MINUTE` | `int` | `60` | 1– | Mailbox rate: uploads per minute from the clinic. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_CLINIC_UPLOAD_BYTES_PER_MINUTE` | `int` | `268435456` | 20971520– | Mailbox rate: uploaded bytes per minute from the clinic. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_DEVICE_BYTES` | `int` | `268435456` | 20971520– | Mailbox quota: bytes held for one device. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_DEVICE_COPIES` | `int` | `100` | 1– | Mailbox quota: copies held for one device. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_DEVICE_DOWNLOADS_PER_MINUTE` | `int` | `60` | 1– | Mailbox rate: downloads per minute per device. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_DEVICE_LISTS_PER_MINUTE` | `int` | `60` | 1– | Mailbox rate: listings per minute per device. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_DEVICE_RECEIPTS_PER_MINUTE` | `int` | `120` | 1– | Mailbox rate: receipts per minute per device. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_ENABLED` | `bool` | `false` |  | The device mailbox (M4) and device approval (M3) have their own switches, also off by default. Their tables come from migration 0018 either way; approval also needs delivery and the mailbox on (checked in reject_unsafe_runtime_policy). |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_HOLD_DAYS` | `int` | `30` | 7–90 | The clinic's hold: how long a sealed copy may wait for a device that says it takes that long. A device that says less, or nothing (7 days), is held to its own. The floor stays 7 days while CARLOS seals every copy for 7 days. |
| `PATIENT_PORTAL_MYCARLOS_MAILBOX_ORDINARY_EVENT_BYTES` | `int` | `536870912` | 16384– | Mailbox limit on the bytes of ordinary feed events kept. |
| `PATIENT_PORTAL_MYCARLOS_NOTICE_TOKEN_KEY` | `SecretStr \| None` | unset |  | The portal's own HMAC key for the opaque notice token a push carries (URL-safe base64 of at least 32 random bytes). Never leaves the portal. |
| `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED` | `bool` | `false` |  | Sending to the clinic from myCarlos (`mycarlos-send/1`, carlos-portal#282), the deployment's ceiling over the clinic's two send switches. Off by default; while off, no send route exists (404) and the app offers no Send. Needs PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED. Slice 1b registers the upload requests, the send capabilities and the inbox key statement; nothing a patient sends is accepted yet. |

### Network, limits, maintenance and retention

| Variable | Type | Default | Range | What it does |
|---|---|---|---|---|
| `PATIENT_PORTAL_ALLOW_SHORT_AUDIT_RETENTION` | `bool` | `false` |  | Opt-in needed to set the audit retention below its default (25 years); recorded when used. |
| `PATIENT_PORTAL_AUDIT_RETENTION_DAYS` | `int` | `9150` | 30–36600 | Retention law cuts both ways: PHIPA/PIPEDA set a *minimum*, but privacy law and clinic policy can create deletion obligations the portal must not make unimplementable. The default is the safe one and shortening it requires an explicit, audited opt-in rather than direct SQL. |
| `PATIENT_PORTAL_CLIENT_IPV6_PREFIX` | `int` | `64` | 48–128 | Prefix length of the IPv6 network that shares one coarser request bucket, at 5 times the per-address budget (both the general and the login/recovery/MFA limits). IPv4 clients and the per-address bucket are unchanged; `128` turns the network bucket off. |
| `PATIENT_PORTAL_GLOBAL_RATE_LIMIT_MAX_REQUESTS` | `int` | `300` | 1–10000 | Requests per client per window, all routes. |
| `PATIENT_PORTAL_GLOBAL_RATE_LIMIT_WINDOW_SECONDS` | `int` | `60` | 1–3600 | Window of the coarse per-client request limit. |
| `PATIENT_PORTAL_MAINTENANCE_MODE` | `bool` | `false` |  | Answers every request with a 503 (a notice page in a browser, JSON for APIs, an OperationOutcome for FHIR), except health and readiness, the notice's static files and language selection. |
| `PATIENT_PORTAL_MAINTENANCE_RETRY_AFTER_SECONDS` | `int` | `300` | 60–86400 | `Retry-After` sent in maintenance mode. |
| `PATIENT_PORTAL_PAYMENT_REQUEST_RETENTION_YEARS` | `int` | `7` | 7–50 | Calendar years a paid, withdrawn or expired payment request is kept before `cleanup-transient-auth` deletes it. CRA requires business records for 6 years after the end of the tax year they relate to; 7 adds a year's margin and is also the floor. Open requests are never deleted. |
| `PATIENT_PORTAL_RATE_LIMIT_MAX_BUCKETS` | `int` | `10000` | 100–1000000 | Most client buckets the in-memory limiter keeps. |
| `PATIENT_PORTAL_TRUSTED_CLIENT_IP_HEADER` | `Optional[Literal['x-forwarded-for', 'x-real-ip']]` | unset |  | `x-forwarded-for` or `x-real-ip`: the header a trusted proxy sets with the client address. Set with the CIDRs, or neither. |
| `PATIENT_PORTAL_TRUSTED_PROXY_CIDRS` | `str \| None` | unset |  | Comma-separated proxy networks whose client-IP header is believed. |

