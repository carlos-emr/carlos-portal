# Open work

What the portal does not do yet, as of `main`. Each item says where it is described in full.
When an item lands, remove its line in the same pull request. Decisions already taken are in
[decisions](decisions.md).

## Built, but off or not wired

Code that exists on `main` but that no deployment uses until a later step:

- **Availability notices beyond iPhone.** The "documents waiting" push has transports for Android
  (FCM v1), Apple (APNs) and Windows (WNS) in `notification_transports.py`. Only APNs is wired,
  behind the `PATIENT_PORTAL_MYCARLOS_APNS_*` settings, which are off by default and need the
  myCarlos delivery, mailbox and availability turned on (see
  [the APNs key guide](apns-key-operations.md)). There are no FCM or WNS settings and nothing
  constructs those two transports.
- **The transparency log.** `merkle_log.py` holds the RFC 9162 tree, proofs and checks for the
  clinic's append-only log of document hashes (carlos-portal#37). Nothing imports it: there is no
  table, route, signed head or job. What a log stores and serves is still open on #37, and package
  format v1 carries no inclusion proofs.
- **Per-clinic module switches.** The [module gate](architecture/module-gate.md) is installed, but
  its reader answers "all on" and no switch is stored. So no module is ever off, no CARLOS route
  answers `module_disabled`, and no page hides links to an off module yet.
- **Modules with no route.** `patient_send_requested` and `patient_send_any_time` own no route,
  because the patient send routes do not exist (their contract is a draft; see below).
  `documents_tile` owns no route either: it only switches the dashboard's Documents tile.
- **Self sign-up** is off by default (`PATIENT_PORTAL_SELF_SIGNUP_ENABLED`). See the sign-up
  amendment in [the runtime note](architecture/patient-portal-runtime.md).

## Known limits

- **IPv6 address literals cannot be allowlisted** as hosts. A probe of `http://[::1]:8080/health`
  gets `400 Invalid host header`; point IPv6 probes at a hostname, or probe over IPv4 loopback.
  See [configuration](configuration.md).
- **Notices are email only.** A booking-prompt notice has no SMS form, since the outbox does not
  deliver SMS. Payment requests send no notice at all; the patient finds them under Messages. See
  [the CARLOS internal API](carlos-internal-api.md) and [payment requests](payment-requests.md).
- **One deployment per clinic.** One portal deployment, database, origin and clinic identity for
  each clinic; it is not a shared multi-clinic identity service. A multi-clinic deployment is one
  of the conditions for revisiting [the runtime decision](architecture/patient-portal-runtime.md).
- **CARLOS integration is not complete.** The portal side of the API is built and tested, but
  green portal CI does not show that staff can reach each action from CARLOS. The README's status
  table lists what remains for each slice, for example CARLOS invite delivery and the
  activation-link UI.
- **Pilot hardening still needed outside the portal:** external monitoring, a protected audit
  sink, managed backups and restore drills. See [operations](operations.md).
- **Link freshness (myCarlos link v1).** A portal that withholds a new revocation from a device is
  an accepted v1 limitation. See [the link lifecycle](architecture/mycarlos-link-lifecycle-v1.md).
- **Offered appointment times are deleted only if `cleanup-transient-auth` runs at least daily.**
  Deleted times remain in database backups until those expire. See the offered-times amendment in
  [the runtime note](architecture/patient-portal-runtime.md).
- **`psycopg[binary]`** is used until there is a managed production image; its bundled client
  libraries are patched by updating the locked package. See "Dependency decisions" in
  [local setup](setup.md).

## Open product questions

From "Open Decisions" in [the product spec](product-spec.md), compared with `main`:

- **The HL7 v2 profile.** The spec still says the exact message still has to be chosen; `main`
  ships v2.5.1 ADT A04 patient registration (see [interoperability](interoperability.md)). The
  spec text has not caught up.
- What revoking or regenerating an unlock password can guarantee for encrypted PDFs already sent.
- The production cloud provider and region, keeping data in Canada.
- Whether the MVP needs consent tracking, privacy masking, break-glass access or patient
  directives.
- The criteria for growing beyond the unlock-password workflows into wider document features.
  Send to myCarlos is the first such feature; a hosted document library stays out of scope.

The runtime note also lists three items only its author can answer: whether a Java service was
evaluated, who the named Python maintainer is (and the patch SLA for dependency advisories), and
whether any pilot clinic cannot run PostgreSQL.

## In flight on 8 Dec 2026

Open portal pull requests on that date, all drafts. The PR itself is the source of truth; this list
dates quickly.

| PR | what it does |
|---|---|
| #27 | Every portal email carries the CARLOS clinic footer, checked against CARLOS before sending, with its revision recorded. |
| #103 | Contract draft, no code: `mycarlos-send/1`, a patient sending a document to the clinic, only in answer to an upload request the clinic made. |
| #140 | Removes the development-only sign-in code and reset link from the verification and reset pages (#135). |
| #198 | Counts sign-ups per health card in a short-lived table instead of reading the audit trail; sign-up audit rows stop carrying the card's hash (migration 0032). |
| #222 | myCarlos hold stage 2: the portal may hold a copy up to 90 days, each device up to what its build accepts, and refuses a longer upload. |
| #223 | Stacked on #222: a job-only route that tells CARLOS how long a patient's devices take a copy, before it seals one. |
| #226 | Fixes for review findings left open on four merged pull requests (#157, #189, #218, #225), one commit each. |
