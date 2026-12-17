# Payment requests

- **Covers:** the payment request lifecycle, from CARLOS creating a payment request to the patient seeing it and CARLOS reporting it paid.
- **For:** CARLOS integrators, contributors and reviewers.
- **Source of truth:** `carlos_patient_portal/payment_requests.py`, `carlos_patient_portal/routes/payment_requests_internal.py`, `carlos_patient_portal/routes/portal.py` (`portal_payment_request`).
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

A clinic asks a patient, through the portal, to pay an amount the clinic recorded in CARLOS. The
portal takes no payment and holds no card data. The patient reads the payment request and the
clinic's own "how to pay" instructions; staff record the payment in CARLOS, and CARLOS tells the
portal that the payment request is paid. Terms such as [confirm window](glossary.md#confirm-window)
and [settlement job](glossary.md#settlement-job) are defined in the [glossary](glossary.md).

The rules are in `payment_requests.py` and the CARLOS-facing routes in
`routes/payment_requests_internal.py`. The patient's page is
`GET /portal/messages/payment/{payment_request_id}`. The whole feature is the `payment_requests`
[portal module](architecture/module-gate.md).

## What a payment request holds

A payment request is built from a closed vocabulary and integers, never from staff text, because
what a payment was for would tell a reader about the patient's care:

| field | values |
|---|---|
| `invoice_ref` | An opaque reference CARLOS maps to its own invoice: letters, digits, `-` and `_` only. Never the invoice number, never text. |
| `category` | `uninsured_service`, `form_or_note`, `missed_appointment`, `other` |
| `payment_method` | `clinic_instructions` (the only value today; a processor's hosted page would be a later value, added by a migration) |
| `currency` | `CAD` |
| `amount_cents` | The amount due now, an integer from 1 cent to CA$100,000 |
| `tax_cents` | The tax portion of that amount: from 0 to `amount_cents` |
| `due_on` | A date from today, in the clinic's time zone (`PATIENT_PORTAL_CLINIC_TIMEZONE`), up to a year ahead |

The stored row also identifies the clinic and patient. It records the display name and identifier
of the staff member who sent the request and, if it is withdrawn, of the staff member who withdrew it.

## Payment request states

CARLOS and the patient see a payment request as one of `sent`, `read`, `paid`, `withdrawn` or
`expired`. The `expired` state is not stored: it is a `sent` or `read` payment request past its
`expires_at`. A `paid` or `withdrawn` payment request never expires.

## The payment request lifecycle

### 1. CARLOS creates the payment request

`POST /internal/carlos/patients/{demographic_no}/payment-requests` creates a payment request. The
caller is CARLOS with a [staff assertion](glossary.md#staff-assertion) holding
`portal.payment.manage`.

- **Idempotent by operation id.** Repeating the same `operation_id` with the same values returns
  the stored payment request (`created: false`) and writes nothing. The same operation id with
  different values is a 409.
- **One payment request per invoice.** A different operation for an `invoice_ref` that another
  payment request still holds is a 409: staff withdraw the old payment request and send a new one
  rather than stack them. A payment request that
  [expired unseen](#2-carlos-confirms-before-the-patient-sees-it) does not hold its invoice.
- **The patient must have an active portal account in this clinic.** Without one, nothing is
  stored and the answer is 404, so CARLOS can tell staff to reach the patient another way.
- **Past due.** A `due_on` before the clinic's today is refused (422). `lookup_only: true` asks only
  whether the operation exists: it returns the stored payment request, or a 404 when there is none.

The create is audited (`payment_request.create`, actor = the staff member).

### 2. CARLOS confirms before the patient sees it

A CARLOS that sets `confirm_required: true` when it creates a payment request gets one the patient
does **not** see yet. The payment request is in no list, no unread count and no page until CARLOS
confirms that it saved its own record of it. Until then the payment request lives only for the
[confirm window](glossary.md#confirm-window),
`PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES` (default 180, from 60 to 1440, and shorter
than the payment request's lifetime).

CARLOS confirms a payment request in one of two ways:
- the staff route `POST /internal/carlos/payment-requests/{request_id}/confirm`
  (`portal.payment.manage`);
- **a late confirm from the [settlement job](glossary.md#settlement-job):**
  `POST /internal/carlos/patients/{demographic_no}/payment-confirmations`, which only the CARLOS
  job `payment-settlement` may call (job permission `portal.payment.confirm`). The payment request
  is matched by clinic, patient, operation id and invoice reference.

A confirm sets `confirmed_at` and restarts the payment request's life at the full lifetime from
that moment. Confirming again changes nothing. A withdrawn, paid or expired payment request is
returned unchanged and stays unseen.

**Never confirmed: expired unseen.** A payment request with no confirm within the confirm window
expires unseen: the patient never saw it and never will. Its invoice is free again, so CARLOS can
send a new payment request for it. The old row keeps its id, operation and audit trail, and a retry
of its own operation still returns it, expired.

A CARLOS that leaves `confirm_required` out gets a payment request confirmed at once, as before the
confirm existed. **Deploy the portal first:** an older portal refuses the field (422 on every
create).

### 3. The patient reads the payment request

A confirmed `sent` or `read` payment request is listed under Messages, newest first, up to 50,
until it expires. The dashboard's new-message count includes the confirmed `sent` ones. The patient
sees:
- the amount and its tax portion, the category, the due date;
- the clinic's `PATIENT_PORTAL_PAYMENT_INSTRUCTIONS` (plain text, at most 500 characters), or,
  without them, to contact the clinic.

The page has no pay button and no form. Opening a `sent` payment request marks it `read` and audits
it (`payment_request.read`, actor = the patient). Payment requests send no email notice today.

### 4. CARLOS withdraws the payment request

`POST /internal/carlos/payment-requests/{request_id}/withdraw` (`portal.payment.manage`) withdraws
a payment request, for example once the invoice changed. The payment request leaves the patient's
messages at once. Withdrawing again is a no-op; withdrawing a paid payment request is a 409.

### 5. CARLOS reports the payment request paid

- **Staff:** `POST /internal/carlos/payment-requests/{request_id}/paid` (`portal.payment.manage`)
  records that CARLOS recorded the payment. Paying again is a no-op, so a retry is safe; paying a
  withdrawn payment request is a 409.
- **The [settlement job](glossary.md#settlement-job):**
  `POST /internal/carlos/patients/{demographic_no}/payment-settlements`, which only the CARLOS job
  `payment-settlement` may call (job permission `portal.payment.report_paid`). It settles only the
  existing payment request whose clinic, patient, operation id and invoice reference all match. A
  withdrawn payment request is reported back as `withdrawn`, unchanged.

A signed settlement or confirm report that matches no payment request answers the same 404 as any
unknown request, but leaves an audit row (`reason: no_matching_request`), committed before the
404, so probing with a job key shows in the audit trail. A late confirm that would show a second
payment request for an invoice another confirmed payment request holds gets a 409 for that one
payment request, so the settlement job's confirm pass carries on with the others.

A paid payment request stays in the patient's messages as a record of payment.

## How long a payment request stays visible

`PATIENT_PORTAL_PAYMENT_REQUEST_TTL_DAYS` (default 90, from 1 to 366) is how long a confirmed,
unpaid payment request stays in the patient's messages. A payment request created without
`confirm_required` gets this lifetime from creation; one created with `confirm_required` gets it
from its confirm. After it, the payment request is `expired` and drops out of the patient's view;
CARLOS still lists it.

## How long the portal keeps a payment request

The portal keeps a payment request that was paid, withdrawn or has expired for
`PATIENT_PORTAL_PAYMENT_REQUEST_RETENTION_YEARS` (default 7, from 7 to 50) calendar years, counted
from the day it was paid, withdrawn, or (for one nobody paid or withdrew) expired, including a
request that expired unseen because CARLOS never confirmed it. The scheduled
`cleanup-transient-auth` then deletes it, and an old paid request stops appearing in the patient's
messages when it goes. CARLOS, not the portal, is the clinic's record of the payment; the portal's
row only lets the patient see what they were asked to pay.

Why seven: the Canada Revenue Agency requires business records for six years after the end of the
tax year they relate to, so a request made in January is needed until the end of that year plus six
more, and seven years from the day it ended covers that with a year's margin. It is also the floor:
a shorter window could delete something the clinic must still be able to produce, so a smaller
value is refused at startup. A clinic whose own records policy is longer raises it.

- A request that is still open (sent or read and not yet past its expiry) is never deleted, however
  old, and neither is one that ended inside the window.
- Each run deletes at most `--batch-size` requests (default 1000), lowest id first, which is the
  order they were created in, not the order they ended in, so a first run over a large backlog
  takes several scheduled runs. A run with nothing to delete changes nothing and writes nothing,
  so repeating it is safe.
- A withdrawn request that the settlement job replaced is deleted on its own date, like any other.
  Its replacement is untouched and keeps working: the replacement's link to the deleted request is
  cleared (the database sets it to empty). Only a retry of that replacement's create, years later,
  is refused as naming no withdrawn request, as for any request the portal no longer holds.
- A run that deletes any writes one `payment_request.purge` audit event with only the counts by
  state (`paid=`, `withdrawn=`, `expired=`), never an invoice reference, a patient number or an
  amount. `cleanup-transient-auth --dry-run` reports `payment_requests=` as what one live run would
  delete now, so at most `--batch-size`, and writes nothing. The audit events of the requests themselves are pruned separately by
  `prune-audit`.
- A report that a deleted request was paid, or a create retried after its row went, answers
  "not found", like any request the portal never held. CARLOS keeps the stored operation to
  recognize retries and reconcile late reports for as long as the portal still holds the request.
- The cleanup runs as the runtime database role, which therefore has `DELETE` on
  `patient_portal_payment_requests` (see `deploy/postgresql-audit-roles.sql`); apply that file again
  after upgrading, or the readiness check reports the missing privilege.

## Listing a patient's payment requests (CARLOS staff)

`GET /internal/carlos/patients/{demographic_no}/payment-requests` (`portal.payment.manage`) returns
the patient's payment requests, newest first, capped at 100, with each one's state. The listing
itself is audited.

## The payment_requests portal module

Payment requests are their own [portal module](glossary.md#portal-module), `payment_requests`,
apart from the clinic messages, so a clinic can run a billing-only portal. Payment requests share
the Messages page and the dashboard count with booking prompts, and each list and count follows its
own portal module. On main every portal module is on; [the module gate](architecture/module-gate.md)
describes what "off" will mean.
