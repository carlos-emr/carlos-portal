# Security and privacy

- **Covers:** the security and privacy rules the portal keeps, where each is enforced, and how
  unlock secrets are stored.
- **For:** reviewers, operators and contributors.
- **Source of truth:** `carlos_patient_portal/config.py`, `main.py`, `auth.py`, `audit.py` and
  `unlock_secrets.py`, as linked from each rule.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

Who calls the portal and how each caller proves who it is are in the
[architecture overview](architecture/overview.md#who-calls-the-portal).

## The rules in short

**Patients' sign-in.**

- A password (Argon2id; cost settings in [Configuration](configuration.md#every-setting)) and a
  second factor, an emailed or texted code. Production refuses to start with
  `PATIENT_PORTAL_REQUIRE_MFA=false`.
- Wrong passwords lock the account automatically after 10 tries, for 15 minutes by default. Staff
  can unlock it sooner (`unlock_patient_account`), which ends its sessions and makes the patient
  set a new password, and can turn an account off and on (`set_patient_account_access`). Nothing
  sets a staff lock today; `auth.py` keeps one from expiring by itself in case one is added.
- Sessions last an hour and end after 10 idle minutes by default. The server decides; the page
  warns before the limit and blanks itself when time is up.
- The session and CSRF cookies are `HttpOnly` and `SameSite=Strict`, and `Secure` outside
  development. The language and appearance cookies carry no credential and are `SameSite=Lax`, so
  they are also sent when the patient arrives from a link. Every form carries a CSRF token. The
  keys for session, CSRF, MFA and reset tokens are derived from `PATIENT_PORTAL_SESSION_SECRET`,
  one per purpose (`token_keys.py`).
- Changing the password, the MFA method or a contact address needs the current password. A
  password change ends every session and gives the browser that made it a fresh one. A new email
  or phone must prove it can receive before it is used, and the old address is told. A completed
  contact change ends every session, pending code and reset link, so the patient signs in again
  with the new factors (`account_settings.py`).

**Every response.** `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy: same-origin`; a
Content-Security-Policy outside `/api/`; `Cache-Control: no-store` on sign-in, patient, API, FHIR
and internal responses; HSTS in production; and a host-header allowlist that runs before anything
else (`main.py`, `web_support.py`).

**Other callers.** CARLOS staff and jobs sign each call with Ed25519, and each signature is used
once. Devices sign theirs too. An unauthenticated internal call gets the same 404 as a missing
route. See the [overview](architecture/overview.md#who-calls-the-portal).

**Limits.** Per-client request limits, one for all routes and a tighter one for sign-in and
recovery, are kept in each worker's memory. That is why production also needs shared limits at
the edge; the packaged `nginx.conf` has route-specific ones. Activation and sign-up limits are
counted from audit events in the database, so every worker shares them.

**What is stored.** Tokens and codes are stored as hashes. Outbox rows, unlock secrets and push
tokens are encrypted under keyrings that can be rotated. Identity proofs are wiped once nothing
will check them again. myCarlos documents are ciphertext the portal cannot read. Client addresses
in audit events are keyed hashes (`PATIENT_PORTAL_AUDIT_HASH_SECRET`,
`audit.hash_sensitive_reference`). Sign-up health card numbers are not in the audit trail: the
per-card limit counts a separate table that holds the card's keyed hash for up to 30 days plus one
hour, whatever the window (each sign-up deletes the rows past the window plus one hour, and
`cleanup-transient-auth` those past 30 days plus one hour), and migration 0033 blanked the hashes
that sign-up audit rows held before it.

**What is never written out.**

- No patient value in an HL7 or FHIR error.
- No resource content in a FHIR audit row, and no id the caller typed unless it has the shape of an
  id this portal issues (anything else is stored as `unrecognized`). The row does identify the
  patient: it holds their username, account id and demographic number, so audit rows and their
  exports are patient data and need the same access control.
- No rejected configuration value in a start-up error: settings validation hides its input.
- The HTTP access log is off outside development.
- Refusals of staff, job and device calls carry fixed texts, never request details.

**Retention.** Audit events are append-only for the runtime role and kept 25 years by default.
Shortening that needs an explicit, recorded opt-in, and only the maintenance role can prune.
Expired sign-in rows are cleaned up by `carlos-patient-portal-maintenance cleanup-transient-auth`.
Self sign-up requests are deleted unread after 24 hours. Booking prompts and unpaid payment
requests disappear after 90 days.

**Before real patient data.**

- `carlos-patient-portal-preflight` must pass.
- Each clinic completes the [real-data readiness record](../deploy/REAL_DATA_READINESS.md).
- [`PRIVACY_NOTICE_DRAFT.md`](../PRIVACY_NOTICE_DRAFT.md) is the template for the clinic's privacy
  notice.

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
records. The caller sends its service Bearer token and a signed staff assertion
(`X-CARLOS-Staff-Assertion`) that carries the CARLOS provider, clinic and permissions; the portal
checks the signature, and plain provider or permission headers are not accepted. Stable provider
IDs and target secret IDs are retained in the audit trail.

The normal internal API never accepts caller-supplied plaintext. Generated values use the PR #3135
format `word-word-###-word-word-###`, selecting four words
uniformly from the reviewed 4096-word list and six independent decimal digits. This provides about
68 bits of entropy while remaining copyable and readable to patients.

The service functions require clinic scope and either account or demographic scope for reads and
revokes. Patient-facing routes should pass the authenticated account id; staff/CARLOS-side routes
can use the clinic id plus `demographic_no`.
