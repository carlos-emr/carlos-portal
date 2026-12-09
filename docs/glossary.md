# Glossary

- **Covers:** the terms the portal's documentation uses, each defined once, with the code that owns it.
- **For:** contributors, CARLOS integrators, reviewers, and anyone new to the portal.
- **Source of truth:** the code file named in each entry.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

Every other document uses these words with these meanings. A term that is not here means what it
means in plain English. Each term is a heading, so a document can link to it, for example
`glossary.md#portal-module`.

## Activation

The patient's first step: the invite code, plus the identity proof, turns an invite into a portal
account. Code: `accounts.py`, `routes/activation.py`.

## Always-on route

A route that belongs to no portal module (`ALWAYS_ON` in `ROUTE_MODULES`), so the module gate never
hides it: sign-in, recovery, the account itself, health checks, and CARLOS's invite and account
routes. Code: `modules.py`.

## Availability notice

The push message that tells a linked device "something is waiting". On main only Apple (APNs) is
wired; the Android and Windows transports exist but nothing constructs them. A notice carries fixed
words and one opaque token, never a document, name or count. Code: `mycarlos_availability.py`,
`notification_transports.py`.

## Booking choice

A patient's pick among the offered times of a booking prompt, or "none of these work", and
CARLOS's answer (`booked` or `slot_unavailable`). The portal never books an appointment; CARLOS
polls for picks. Code: `booking_choices.py`.

## Booking prompt

A message from the clinic asking the patient to book an appointment, built from fixed
vocabularies, never from staff text. A booking prompt may carry offered times. Code:
`booking_prompts.py`.

## CARLOS

The clinic's electronic medical record, and the portal's only partner. CARLOS calls the portal's
internal API (`/internal/carlos/...`); the portal never calls CARLOS or reads its database. Code:
`internal_routes.py`.

## CARLOS job

A CARLOS background process with no person behind it: `booking-sync`, `payment-settlement`,
`signup-poll`, `key-publish`, `delivery-sync` or `device-approval-sync`. Each CARLOS job signs its
calls with a job assertion that claims exactly one permission; the job itself may hold several
(see the job table in the internal API guide). The list is code, not configuration.
Code: `system_jobs.py`, `job_identity.py`.

## Confirm window

How long a payment request created with `confirm_required` waits for CARLOS to confirm that it
saved its own record (`PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES`, default 180). An
unconfirmed payment request is never shown to the patient and expires unseen. Code:
`payment_requests.py`.

## Copy (myCarlos copy)

One sealed copy of a document, made by CARLOS for one linked device. The portal holds the copy in
the mailbox, cannot open it, and deletes it once the device picks it up or it expires. Code:
`mailbox.py`, `mailbox_models.py`.

## Development mail outbox

With no SMTP host, a development portal writes each email to a private local file instead of
sending it (#135): `patient-portal-development-mail.jsonl` in the system temp directory, or
`PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX_PATH`; `PATIENT_PORTAL_DEVELOPMENT_MAIL_OUTBOX=false` turns
it off. Outside development the path and an explicit `true` are refused (the default and `false` stay
valid). Code: `email_delivery.py`
(`DevelopmentOutboxEmailSender`), `config.py`.

## Identity proof

What a patient types to show they are the person an invite was made for: email, date of birth and
health card number. An invite stores all three only as salted keyed hashes, and the proof is wiped
once nothing will check it again. Code: `identity.py`, `invites.py`.

## Invite

A one-time offer of a portal account, created by CARLOS staff for one patient chart
(`demographic_no`). An invite lives 7 days; a resend replaces it, and the old code stops working.
Code: `invites.py`.

## Job assertion

The signed header (`X-CARLOS-Job-Assertion`, Ed25519) with which a CARLOS job proves which job is
calling, with its one permission. The public keys are in
`PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING`. Code: `job_identity.py`.

## Keyring

A JSON set of keys by key ID, so that a key can be rotated without breaking what the old key
protects: new writes use the active key, and reads use the key a record names. The portal has
keyrings for the outbox, unlock secrets, staff assertions and job assertions. Code: `config.py`.

## Link code

The one-time code a patient types into myCarlos to link a device: an 8-character link ID and a
10-character secret, shown as `XXXXXXXX-XXXXX-XXXXX`. A link code lasts 10 minutes and allows 5
wrong tries. Code: `mycarlos_links.py`.

## Linked device

A myCarlos install that a patient has linked to their portal account with a link code; "device"
for short. A linked device signs its own requests, and receives copies only once CARLOS has
approved it. Code: `mycarlos_devices.py`, `device_identity.py`.

## Mailbox

Where the portal holds copies until each linked device picks its own up, with the events CARLOS
collects about them. Code: `mailbox.py`, `mailbox_worker.py`, `routes/mycarlos_mailbox.py`.

## Maintenance mode

`PATIENT_PORTAL_MAINTENANCE_MODE=true`. Every request gets 503 with `Retry-After`, except the
health checks, the notice page's own assets and language selection. Code: `main.py`,
`web_support.py` (`is_maintenance_exempt_path`).

## Module gate

The router wrapper that makes an off portal module's patient and device routes answer exactly as
an unknown path would. On main every portal module is on. Code: `modules.py`
(`install_module_gate`).

## myCarlos

The patient's own app, which keeps documents in an encrypted vault on the patient's device. The
portal only links devices and holds sealed copies until pickup. Code: `mycarlos_*.py`,
`routes/mycarlos*.py`.

## Offered time

An open appointment time that CARLOS attaches to a booking prompt for the patient to pick. Offered
times are the first appointment data the portal stores, and are deleted once not needed. Code:
`booking_offers.py`.

## Outbox

The encrypted, transactional queue of email the portal sends with no person waiting, such as reset
links and notices. A queued message is sent only if the change that caused it committed. Code:
`delivery_outbox.py`; the words are in `outbound_messages.py`.

## Outbox worker

The long-running process `carlos-patient-portal-outbox-worker`, which sends queued outbox email
with retry-safe leases. Code: `cli.py` (`outbox_worker`), `delivery_outbox.py`.

## Payment request

A clinic's request that a patient pay an amount recorded in CARLOS. The portal shows the payment
request and the clinic's payment instructions; the portal takes no payment. Code:
`payment_requests.py`, `routes/payment_requests_internal.py`.

## Portal module

A part of the portal a clinic can turn off, such as clinic messages, self booking or payment
requests; also called a clinic module. Every route belongs to one portal module or is an always-on
route. Code: `modules.py` (`PortalModule`).

## Preflight

`carlos-patient-portal-preflight`: fail-closed checks of the live configuration and database that
must pass before a deployment receives real patient data, and on every deploy. Code:
`preflight.py`, `cli.py`.

## Readiness

`GET /internal/readiness`, behind the internal health token. It answers 503 when the database is
down, the schema is not at head, or maintenance mode is on, and carries backlog counts for alerts.
Code: `routes/public.py`.

## Self sign-up request

A patient's request for a portal account from a public page (off by default), holding the
patient's health card number, date of birth and email until CARLOS claims it and decides. Code:
`self_signup.py`, `signup_claims.py`.

## Service token

`PATIENT_PORTAL_INTERNAL_API_TOKEN`, the Bearer token that authenticates CARLOS as a workload on
every internal call. A staff assertion or a job assertion then says who or what is acting. Code:
`staff_identity.py`.

## Settlement job

The CARLOS job `payment-settlement`, which reports payment requests as paid and late-confirms
payment requests created with `confirm_required`. Code: `system_jobs.py`,
`routes/payment_requests_internal.py`.

## Staff assertion

The signed header (`X-CARLOS-Staff-Assertion`, Ed25519) with which CARLOS names the provider
behind an internal call and that provider's permissions. The public keys are in
`PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING`. Code: `staff_identity.py`.

## Unlock secret

The passphrase that opens one of CARLOS's encrypted emails or PDFs. CARLOS publishes the unlock
secret to the portal, which keeps it encrypted and shows it only to that patient. Code:
`unlock_secrets.py`.

## Waiting key

A second key that a locked myCarlos uses only to ask "is anything waiting for this device?", at
most once every 120 seconds, while the device key stays locked in the vault. Code:
`mycarlos_waiting.py`.
