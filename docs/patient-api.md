# Invites, activation, sign-up and the patient API

- **Covers:** the development invite API, invites, activation, self sign-up requests, account
  settings and the patient-facing routes.
- **For:** CARLOS integrators and contributors.
- **Source of truth:** `carlos_patient_portal/invites.py`, `self_signup.py`, `accounts.py`,
  `account_settings.py` and `routes/`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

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

- **Rate limits** live in the database, so every web worker shares them, under one PostgreSQL
  transaction advisory lock that also covers the backlog count and the inserts. The per-client
  count reads `signup.request` audit events by the client's keyed hash, as activation failures
  are counted. The per-card count reads `patient_portal_signup_card_attempts`, which holds only
  the clinic, the card's keyed hash and the time of each stored request. A row is deleted once it
  is older than the per-card window: by the next submission, or by `cleanup-transient-auth`
  (`signup_card_attempts=`). Only stored requests count: a refused one is audited but does not
  extend either limit. The per-card count ignores one or two trailing letters (an Ontario version
  code), so adding or dropping them does not reset it.
- **Storage.** The health card number, date of birth, and typed email are stored only inside an
  AES-256-GCM payload under the outbox keyring (its own HKDF-derived key, bound to the clinic and
  the card hash). The row's only other identifier is the keyed card hash. A request is deleted
  when CARLOS reports a result (carlos-portal#16) or at the first submission or
  `cleanup-transient-auth` run after its TTL passes, whichever comes first.
- **Audit.** Each stored or refused request writes one `signup.request` event (`success` or
  `throttled`, with `client_rate_limited` or `health_card_rate_limited`). It carries the client
  address's keyed hash in `client_reference_hash` and, for a stored request, the request id in
  `resource_id` with `resource_type` `signup_request`. It never carries the card, not even as a
  keyed hash, nor the date of birth or the email. The audit trail is kept for years, and a keyed
  card hash in it could be checked against a known card number for that long.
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
  and name the request by its id in `resource_id` (`signup_request`), never by a card hash; a
  refusal about an id that names no request carries none. An empty claim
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
- Migration `0032_signup_card_counter` (after `0037_mycarlos_hold_length`, the line's head when it
  merged) creates `patient_portal_signup_card_attempts`
  and seeds it from the stored-request audit events of the last 30 days, so the per-card limit is
  not reset by the upgrade. Its downgrade drops the table, after which the per-card count starts from zero.
  Stop every web worker of the old version before upgrading: mixed versions are not supported (an old
  worker's stored requests make no counter row, and its audit rows would carry card hashes again).
- Migration `0033_blank_signup_card_hashes` sets `resource_type` and `resource_id` to NULL
  on the earlier `signup.request`, `signup.claim` and `signup.result` events that carried a card
  hash (`signup_health_card`). It changes audit history and nothing else: every event keeps its
  type, outcome, reason, time and client hash. Copies already exported with `export-audit` are
  not changed. Its downgrade changes nothing.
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
development, and the file is never part of an answer or a page. The outbox is portal email like
any other: each line carries the current clinic footer (`footer`), or, for a sign-in code or a
password reset during a footer outage, why it has none (`footer_skipped`), and takes the same
footer audit record as SMTP ([clinic email footer](clinic-email-footer.md)). Its audit record is
kept in `PATIENT_PORTAL_EMAIL_FOOTER_AUDIT_DIRECTORY`, or, unset, in a private
`patient-portal-development-footer-audit-<clinic id>` folder in the system temp directory (one per
clinic id, so two development portals with different clinic ids do not share it). With no footer source
configured, sign-in codes and resets still reach the outbox (`footer_skipped: "config"`) and every
other email is refused, as over SMTP. The database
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
