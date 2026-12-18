# The CARLOS internal API

- **Covers:** how CARLOS calls the portal: the service token, staff and job assertions, the
  permissions, CARLOS jobs, and the invite, account, booking prompt and offered time routes.
- **For:** CARLOS integrators and reviewers.
- **Source of truth:** `carlos_patient_portal/internal_routes.py`, `staff_identity.py`,
  `job_identity.py`, `system_jobs.py`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

## CARLOS Internal API

Set `PATIENT_PORTAL_INTERNAL_API_TOKEN` (the [service token](glossary.md#service-token)) to enable
the production staff/service contract. Requests must include it as a Bearer token and an
`X-CARLOS-Staff-Assertion` (a provider's action), or, for the [CARLOS jobs](#carlos-jobs), an
`X-CARLOS-Job-Assertion` instead. Configure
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
- `portal.upload_request.manage`: create (idempotently, by `request_ref`) and list a patient's
  upload requests for sending to the clinic (only while `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED` is
  on; see [the send contract](architecture/mycarlos-send.md#upload-requests-the-clinic-asks-first)). The portal stores
  only the opaque fields and one sealed copy per accepted device: never who asks, what is needed or
  why. 201 new, 200 the same create again, 409 `request_conflict` (the reference with other values)
  or `module_disabled` (the clinic's `patient_send_requested` switch is off), 404 no active
  account, 422 with the reason (`recipient_mismatch`, `device_not_accepted`, `expired`,
  `bad_window`, ...). `POST /internal/carlos/upload-requests/{request_ref}/withdraw` takes a
  request back, whatever the switch says: 200 with its state (`withdrawn`, now or before; or
  `declined` or `expired` when there was nothing left to withdraw), 409 `already_submitted` (a
  send used the window and goes on to the clinic), 404 for an unknown reference. A send still
  uploading against a withdrawn request is cancelled at its next part or at `complete`.
- `portal.booking_prompt.sync`: list patients' pending picks of offered times and report whether
  CARLOS booked them. Only the `booking-sync` CARLOS job holds it (see [CARLOS jobs](#carlos-jobs)), and
  the two sync endpoints take that job and nobody else. The job is refused by every other internal
  route, including prompt creation, account reads, and invite management, and a staff assertion
  carrying this permission is refused (`403`) on every route.
- `portal.mycarlos.device.manage`: read a patient's linked myCarlos devices and remove one (only
  while `PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED` is on; see [Sending to myCarlos](mycarlos-sending.md)).
- `portal.mycarlos.clinic_keys.publish`: publish the clinic's signing public keys for Send to
  myCarlos. Only the `key-publish` CARLOS job holds it; a staff assertion carrying it is refused
  (`403`) on every route.
- `portal.mycarlos.send.inbox_key.publish`: publish the clinic's signed inbox key statement, which
  the portal relays to devices in the send capabilities. Only the `key-publish` CARLOS job holds
  it; a staff assertion carrying it is refused (`403`) on every route. The portal keeps the latest
  statement and refuses one whose serial is lower (409 `serial_rollback`) or equal but naming
  another key (409 `serial_reused`); it does not check the signature, which the app does.
- `portal.upload_request.collect`: collect what patients sent the clinic (only while
  `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED` is on; see [the send contract](architecture/mycarlos-send.md#routes)).
  Only the `upload-sync` CARLOS job holds it; a staff assertion carrying it is refused (`403`) on
  every route. `POST /internal/carlos/mycarlos/sends/claim` `{"limit": 1..20, "lease_seconds":
  30..3600}` leases completed sends (default 300 s), each with its outer record and a lease token
  the portal returns once and keeps only as its SHA-256; the sealed envelope and chunks are read
  under the lease (`X-MyCarlos-Lease-Token`) as `application/octet-stream`; and `POST
  /internal/carlos/mycarlos/sends/{send_id}/result` `{lease_token, outcome, ack}` stores the
  clinic's signed acknowledgement (`collected`, `filed` or `refused`), which the portal relays to
  the device byte for byte and does not verify. An unknown send, a wrong token and a lapsed lease
  on a read are the same 404; a result after the lease ran out is 409 `lease_expired` and the send
  is claimable again; a different outcome for a finished send is 409 `conflict`; an
  acknowledgement naming another message, chain head or outcome is 422 `bad_ack`. Parts are
  deleted once the send is filed or refused. `POST /internal/carlos/mycarlos/upload-requests/closed`
  `{"after": 0.., "limit": 1..100}` (default 50) answers the requests that closed without a send,
  each with `request_ref`, `state` (`declined` or `expired`), `closed_at` and `seq`, in `seq` order
  after `after`, and `after` for the next call. The same call is the expiry sweep: it marks the
  requests whose time ran out `expired` and numbers them with the newly declined, one call at a
  time, so a cursor never skips a request that closed late. Withdrawals are not listed: CARLOS
  made them.

### CARLOS jobs

A CARLOS background job with no person behind it calls as a **job**, never as a CARLOS provider.
The portal knows its jobs in code (`carlos_patient_portal/system_jobs.py`); adding one, or giving
one another permission, is a reviewed code change:

| Job | Shown as | May hold | Routes |
| --- | --- | --- | --- |
| `payment-settlement` | Clinic payment settlement | `portal.payment.report_paid`, `portal.payment.confirm` | reports a previously recorded payment for an existing request; `POST /internal/carlos/patients/{demographic_no}/payment-confirmations` (CARLOS has saved its own record) |
| `booking-sync` | Clinic booking | `portal.booking_prompt.sync` | the two booking sync endpoints |
| `signup-poll` | Patient self sign-up | `portal.signup.manage`, `portal.invite.manage` | the six sign-up request endpoints under `/internal/carlos/signup-requests/`: `claim`, `{id}/result`, and the request's own invite: `invite/prepare`, `invite/commit-delivery`, `invite/resend` and `invite/resend/commit-delivery`; the staff invite routes still take staff only |
| `key-publish` | Clinic signing keys | `portal.mycarlos.clinic_keys.publish`, `portal.mycarlos.send.inbox_key.publish` | `PUT /internal/carlos/mycarlos/clinic-keys`, only while Send to myCarlos is on; `PUT /internal/carlos/mycarlos/send/inbox-key-statement`, only while sending to the clinic is also on |
| `delivery-sync` | Clinic document delivery | `portal.mycarlos.delivery.upload`, `portal.mycarlos.delivery.events.read`, `portal.mycarlos.delivery.events.ack`, `portal.mycarlos.delivery.holds.read` | `POST /internal/carlos/patients/{demographic_no}/mycarlos/deliveries`, `GET /internal/carlos/mycarlos/delivery-events`, `POST /internal/carlos/mycarlos/delivery-events/ack`, `GET /internal/carlos/patients/{demographic_no}/mycarlos/device-holds` (how long CARLOS may seal a copy for each device) |
| `upload-sync` | Patient uploads | `portal.upload_request.collect` | `POST /internal/carlos/mycarlos/sends/claim`, `GET /internal/carlos/mycarlos/sends/{send_id}/envelope` and `.../attachments/{attachment}/chunks/{chunk}`, `POST /internal/carlos/mycarlos/sends/{send_id}/result`, `POST /internal/carlos/mycarlos/upload-requests/closed`, only while sending to the clinic is on |
| `device-approval-sync` | Clinic device approval | the seven `portal.mycarlos.device_approval.*` permissions | `GET /internal/carlos/mycarlos/device-approval-requests`, `device-approvals` and `device-approval-codes`; `PUT .../device-approval-requests/{request_id}/challenge`, `.../decision` and `.../codes/{attempt}/consumed` |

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
  and closes a pick still waiting for CARLOS (see [Offered times](#offered-times-carlos-portal11)).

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
  [`docs/architecture/patient-portal-runtime.md`](architecture/patient-portal-runtime.md).

`PATIENT_PORTAL_BOOKING_LOCATIONS` lists where an offered time can be, as comma-separated
`code=Label` pairs, for example `main=Main Street Office,east=East Office`. Codes are 1 to 32 of
`a-z 0-9 _ -`; labels are 1 to 64 characters of plain text, shown to patients, without commas,
control characters, or hidden formatting characters. A code removed later is simply not shown.
