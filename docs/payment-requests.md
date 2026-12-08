# Payment requests

A clinic asks a patient, through the portal, to pay an amount the clinic recorded in CARLOS. The
portal takes no payment and holds no card data. The patient reads the request and the clinic's own
"how to pay" instructions; staff record the payment in CARLOS, and CARLOS tells the portal the
request is paid.

Code: `carlos_patient_portal/payment_requests.py` (the rules), and
`carlos_patient_portal/routes/payment_requests_internal.py` (the CARLOS-facing routes). The patient
page is `GET /portal/messages/payment/{payment_request_id}` in `routes/portal.py`. The whole feature
is the `payment_requests` portal module (see [the module gate](architecture/module-gate.md)).

## What a request holds

A request is built from a closed vocabulary and integers, never from staff text, because what a
payment was for would tell a reader about the patient's care:

| field | values |
|---|---|
| `invoice_ref` | An opaque reference CARLOS maps to its own invoice: letters, digits, `-` and `_` only. Never the invoice number, never text. |
| `category` | `uninsured_service`, `form_or_note`, `missed_appointment`, `other` |
| `payment_method` | `clinic_instructions` (the only value today; a processor's hosted page would be a later value, added by a migration) |
| `currency` | `CAD` |
| `amount_cents` | The amount due now, an integer from 1 cent to CA$100,000 |
| `tax_cents` | The tax portion of that amount: from 0 to `amount_cents` |
| `due_on` | A date from today, in the clinic's time zone (`PATIENT_PORTAL_CLINIC_TIMEZONE`), up to a year ahead |

There is no description, no patient or provider name and no free text.

## States

CARLOS and the patient see one of `sent`, `read`, `paid`, `withdrawn` or `expired`. `expired` is
not stored: it is a `sent` or `read` request past its `expires_at`. A `paid` or `withdrawn` request
never expires.

## The lifecycle

### 1. Create

`POST /internal/carlos/patients/{demographic_no}/payment-requests` creates a request. The caller is
a CARLOS staff assertion holding `portal.payment.manage`.

- **Idempotent by operation id.** Repeating the same `operation_id` with the same values returns
  the stored request (`created: false`) and writes nothing. The same operation id with different
  values is a 409.
- **One request per invoice.** A different operation for an `invoice_ref` that another request
  still holds is a 409: staff withdraw the old request and send a new one rather than stack them.
  A request that expired unseen (below) does not hold its invoice.
- **The patient must have an active portal account in this clinic.** Without one nothing is
  stored and the answer is 404, so CARLOS can tell staff to reach the patient another way.
- **Past due.** A `due_on` before the clinic's today is refused (422). `lookup_only: true` asks only
  whether the operation exists: it returns the stored request, or a 404 when there is none.

The create is audited (`payment_request.create`, actor = the staff member).

### 2. Confirm before the patient is told (`confirm_required`)

A CARLOS that sets `confirm_required: true` gets a request the patient does **not** see yet. It is
in no list, no unread count and no page until CARLOS confirms that it saved its own record of the
request. Until then the request lives only for the confirm window,
`PATIENT_PORTAL_PAYMENT_REQUEST_CONFIRM_WINDOW_MINUTES` (default 180, from 60 to 1440, and shorter
than the request's lifetime).

CARLOS confirms in one of two ways:
- the staff route `POST /internal/carlos/payment-requests/{request_id}/confirm`
  (`portal.payment.manage`);
- **a late confirm from CARLOS's settlement job:**
  `POST /internal/carlos/patients/{demographic_no}/payment-confirmations`, which only the
  `payment-settlement` job may call (job permission `portal.payment.confirm`). The request is
  matched by clinic, patient, operation id and invoice reference.

A confirm sets `confirmed_at` and restarts the request's life at the full lifetime from that
moment. Confirming again changes nothing. A withdrawn, paid or expired request is returned
unchanged and stays unseen.

**Never confirmed.** A request with no confirm within the window expires unseen: the patient never
saw it and never will. Its invoice is free again, so CARLOS can send a new request for it. The old
row keeps its id, operation and audit trail, and a retry of its own operation still returns it,
expired.

A CARLOS that leaves `confirm_required` out gets a request confirmed at once, as before the
confirm existed. **Deploy the portal first:** an older portal refuses the field (422 on every
create).

### 3. The patient reads it

A confirmed `sent` or `read` request is listed under Messages, newest first, up to 50, until it
expires. The dashboard's new-message count includes the confirmed `sent` ones. The patient sees:
- the amount and its tax portion, the category, the due date;
- the clinic's `PATIENT_PORTAL_PAYMENT_INSTRUCTIONS` (plain text, at most 500 characters), or,
  without them, to contact the clinic.

There is no pay button and no form. Opening a `sent` request marks it `read` and audits it
(`payment_request.read`, actor = the patient). Payment requests send no email notice today.

### 4. Withdraw

`POST /internal/carlos/payment-requests/{request_id}/withdraw` (`portal.payment.manage`) withdraws
a request, for example once the invoice changed. The request leaves the patient's messages at
once. Withdrawing again is a no-op; withdrawing a paid request is a 409.

### 5. Paid and settlement

- **Staff:** `POST /internal/carlos/payment-requests/{request_id}/paid` (`portal.payment.manage`)
  records that CARLOS recorded the payment. Paying again is a no-op, so a retry is safe; paying a
  withdrawn request is a 409.
- **The settlement job:** `POST /internal/carlos/patients/{demographic_no}/payment-settlements`,
  which only the `payment-settlement` job may call (job permission
  `portal.payment.report_paid`). It settles only the existing request whose clinic, patient,
  operation id and invoice reference all match. A withdrawn request is reported back as
  `withdrawn`, unchanged.

A signed settlement or confirm report that matches nothing answers the same 404 as any unknown
request, but leaves an audit row (`reason: no_matching_request`), committed before the 404, so
probing with a job key shows in the audit trail. A late confirm that would show a second request
for an invoice another confirmed request holds gets a 409 for that one request, so CARLOS's confirm
pass carries on with the others.

A paid request stays in the patient's messages as a record of payment.

## Lifetime

`PATIENT_PORTAL_PAYMENT_REQUEST_TTL_DAYS` (default 90, from 1 to 366) is how long a confirmed,
unpaid request stays in the patient's messages. A request created without `confirm_required` gets
it from creation; a confirm-required request gets it from its confirm. After it, the request is
`expired` and drops out of the patient's view; CARLOS still lists it.

## Staff list

`GET /internal/carlos/patients/{demographic_no}/payment-requests` (`portal.payment.manage`) returns
the patient's requests, newest first, capped at 100, with each one's state. The listing itself is
audited.

## The `payment_requests` module

Payment requests are their own portal module, apart from the clinic messages, so a clinic can run
a billing-only portal. They share the Messages page and the dashboard count with booking prompts,
and each list and count follows its own module. On `main` today every module is on; see
[the module gate](architecture/module-gate.md) for what "off" will mean.
