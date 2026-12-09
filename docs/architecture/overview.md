# Architecture overview

- **Covers:** the map of the portal: its processes, who calls it, what it sends out, what CARLOS
  and the portal exchange, and where each part lives in the code.
- **For:** new contributors and reviewers.
- **Source of truth:** `carlos_patient_portal/main.py` (the composition root), `cli.py` and the
  modules named in each section.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

The CARLOS Patient Portal is one Python (FastAPI) service with its own PostgreSQL database. It
sits beside CARLOS EMR and talks to it only over a narrow HTTP contract. Why it is built that way
is recorded in [the runtime decision](patient-portal-runtime.md).

## Processes

One package, `carlos_patient_portal`, provides six processes: the web process, the
[outbox worker](../glossary.md#outbox-worker), migrations, maintenance,
[preflight](../glossary.md#preflight) and the deployment probe. Each kind of credential has its
own example environment file under `deploy/` (web, outbox, migration, database admin and
maintenance; preflight uses the web file), so no process holds a secret it has no use for. What
each runs and when is in [Operations](../operations.md#portal-processes-and-when-each-runs); the
settings each reads are in [every setting](../configuration.md#every-setting).

## Who calls the portal

| Caller | Routes | How it proves who it is | Code |
|---|---|---|---|
| A patient in a browser | `/auth/...`, `/portal/...`, `/api/patient/...`, `/fhir/...` | Password and a second factor (email or SMS code), then a session cookie; CSRF token on every form; idle sign-out | `routes/auth.py`, `routes/portal.py`, `auth.py`, `account_settings.py`, `routes/fhir.py` |
| CARLOS, for a provider | `/internal/carlos/...` | The shared service token plus an Ed25519 staff assertion, bound to the exact request in production, nonce recorded once | `internal_routes.py`, `staff_identity.py` |
| A CARLOS job (no person behind it) | `/internal/carlos/...` | The service token plus a job assertion signed with that job's own key; exactly one permission per job, listed in code | `job_identity.py`, `system_jobs.py` |
| A linked myCarlos device | `/api/mycarlos/...` | A request signed by the device's key, recorded once | `device_identity.py`, `routes/mycarlos*.py` |
| Infrastructure | `/health`, `/internal/readiness`, `/internal/health/db`, `/internal/metrics` | None for `/health`; the internal health token for the other three | `routes/public.py` |

An unauthenticated internal call gets the same 404 as a route that does not exist, so a caller
cannot learn which internal routes are registered. Every route, with its module and handler, is in
the [route map](route-map.md). The internal API itself is described in
[the CARLOS internal API](../carlos-internal-api.md).

## What the portal sends out

- **Email.** Sign-in codes go out directly from the web process (`notifications.py`), so the
  patient is not waiting on a queue. Everything else goes through the encrypted outbox
  (`delivery_outbox.py`) and the outbox worker, which retries with backoff. SMTP settings are in
  [Configuration](../configuration.md).
- **SMS.** Sign-in and phone-confirmation codes go to the clinic's SMS provider webhook
  (`sms_delivery.py`). Unset, SMS is off.
- **myCarlos.** Documents CARLOS sends to a patient's linked device are held as opaque ciphertext
  in the mailbox (`mailbox.py`), which the portal cannot read. See
  [Sending to myCarlos](../mycarlos-sending.md) and the
  [delivery contract](mycarlos-delivery.md).
- **Push.** A "documents ready" hint carries no content. The iPhone push (APNs) goes out through
  the portal's own HTTP/2 client (`apns_http2.py`, `apns_provider.py`) and is configured by the
  `MYCARLOS_APNS_*` settings. Adapters for FCM v1 and WNS exist (`notification_transports.py`),
  but no setting supplies their credentials yet.

Nothing the portal sends carries a clinical detail: notices say only that something is waiting.

## What CARLOS and the portal exchange

Each flow is CARLOS calling the portal; the portal never calls CARLOS.

- **Invites and activation.** CARLOS issues an invite. The patient activates it with an identity
  proof, which is wiped once nothing will check it again. See [the patient API](../patient-api.md).
- **Self sign-up** (off by default). A patient asks for an account; CARLOS's sign-up job claims the
  request, decides, and reports the result (`self_signup.py`, `signup_claims.py`).
- **Booking prompts and offered times.** CARLOS asks a patient to book and may offer times; the
  patient picks one, and CARLOS collects the pick and answers it (`booking_prompts.py`,
  `booking_offers.py`, `booking_choices.py`).
- **Payment requests.** CARLOS asks a patient to pay an amount it recorded. A request created with
  `confirm_required` stays hidden until CARLOS confirms it saved its own record, and one never
  confirmed expires unseen. The portal takes no payment and holds no card data. See
  [Payment requests](../payment-requests.md).
- **Unlock secrets.** CARLOS escrows the passphrase for an encrypted email or PDF; the patient sees
  it only after CARLOS publishes it (`unlock_secrets.py`).
- **Contact changes.** A patient's verified email or phone change waits for CARLOS staff review
  before the chart is updated (`account_settings.py`).
- **myCarlos devices.** Linking with a one-time code, device keys, approval, the device's
  check-ins, and removal by the patient, by staff or from the app's own Unlink (built; myCarlos
  does not call it yet), after which the clinic is told (`mycarlos_links.py`,
  `mycarlos_devices.py`, `approvals.py`).

## Portal modules

A clinic can turn parts of the portal off. Every route belongs to one
[portal module](../glossary.md#portal-module), or to the always-on
set, in `modules.py`. A module that is off answers as an unknown path would. On main, nothing
stores a clinic's switches yet, so every module reads as on. [The module gate](module-gate.md)
explains it, and the [route map](route-map.md) lists each route's module.

## Data and audit

The rules behind these, with where each is enforced, are in
[Security and privacy](../security-privacy.md#the-rules-in-short).

- **One PostgreSQL database**, with separate roles for the runtime, the schema owner (migrations)
  and audit pruning. SQLite is for development only. The schema is the Alembic chain in
  `carlos_patient_portal/migrations/`. Readiness answers 503, and preflight fails, while the
  database is not at the chain's head.
- **Stored secrets** are hashes or ciphertext: tokens and codes are hashed; outbox rows, unlock
  secrets and push tokens are encrypted under keyrings that can be rotated.
- **Audit events** are append-only for the runtime role. They hold no patient value from FHIR or
  HL7 errors, and they are kept for the configured retention, 25 years by default.
- **Patient-facing text** is in seven languages (`locales/`).

## What changed since the runtime decision (4 Nov 2026)

The [runtime decision](patient-portal-runtime.md) still holds. These have been added on main since
it was last edited:

- Payment requests, with the confirm-before-notify flow and the settlement job's reporting.
- The portal module inventory and router gate (switches not stored yet), with payment requests as
  their own module.
- myCarlos: the device's last check-in, Unlink from the app, mailbox counts for the sending alerts
  on the readiness route, production hardening for sending, and the iPhone push.
- Self sign-up: CARLOS's claim and result API, the job's invites and code resend, and each step in
  its own savepoint.
- Idle sign-out: a warning before the limit (60 seconds, or a third of a limit under three
  minutes), a keep-alive while the page is in use, and a blanked page when time is up.
- A Preferences tab with appearance (System, Light, Dark, High contrast) and language, dark mode
  and forced-colours support, and optional clinic contact details on the Help page.
- No patient value in an HL7 error; no resource content or caller-typed id in a FHIR audit row
  (the row still identifies the patient, so it is patient data); bounded body reads on the staff
  and job API.
- Finished invites' identity proofs are wiped.
- The Merkle core of a clinic transparency log (`merkle_log.py`). It is not wired to anything yet.
