# Portal modules and the module gate

A clinic will be able to turn parts of the portal off (carlos-portal#96). The code that makes this
possible is `carlos_patient_portal/modules.py`, installed by `main.py` after the last route is
registered, and tested by `tests/test_module_gate.py`.

**State on `main` today:** every module is on.
- The switch reader is `all_modules_on`; there is no stored per-clinic switch yet. So the gate is
  installed, but nothing is ever off and no answer changes.
- No CARLOS-facing handler answers `module_disabled` yet. That is the next step (below).
- Hiding navigation to an off module is a later step. The dashboard already counts and shows only
  what its own module allows.

## The modules

`PortalModule` lists the parts a clinic can turn off. Every route belongs to one of them, or to
`always_on`.

| module | owns | routes in the inventory |
|---|---|---|
| `clinic_messages` | The Messages page and a message's own page; the booking prompts CARLOS sends (eligibility, create, list, withdraw). A plain prompt still works with booking off, so the eligibility check belongs here. | 6 |
| `self_booking` | Picking or declining an offered time, and CARLOS's sync of those choices. | 4 |
| `payment_requests` | A payment request's page and every CARLOS route of [payment requests](../payment-requests.md). Its own module, so a clinic can run a billing-only portal, and turning the messages off does not break a payment link already sent. | 8 |
| `document_passwords` | The email-password pages and API, the FHIR `DocumentReference` reads (they read the unlock secret), and CARLOS's create, publish and revoke of unlock secrets. | 9 |
| `mycarlos_link_pickup` | myCarlos linking, pickup, mailbox, approval and availability, for devices, patients and CARLOS, including routes outside the myCarlos path prefixes. | 40 |
| `self_signup` | The public sign-up page and CARLOS's sign-up job routes. | 8 |
| `help_contact` | The help page. | 1 |
| `documents_tile` | No route: the dashboard's Documents tile, which reads no count while off. | 0 |
| `patient_send_requested`, `patient_send_any_time` | No route yet (the patient send routes do not exist). | 0 |
| `always_on` | Sign-in, MFA, password reset, email change, the session and logout; activation; the dashboard and account pages; the patient's own FHIR profile, organisation and practitioner reads; health, readiness, metrics, locale and static files; CARLOS's invite, account and contact-review routes; and the development-only docs and admin routes. | 60 |

136 routes in all. The counts come from `ROUTE_MODULES` on `main`.

## What "off" looks like

### Patients and devices

An off module's patient- and device-facing routes answer **exactly as a path that was never
registered**. The gate wraps each such route's `matches()`; while its module is off it answers
`Match.NONE`, so Starlette's router does what it does for an unknown path. As a result:
- there is no 307 from `redirect_slashes`, no 405 with `Allow`, and no sign-in redirect (the
  handler and its dependencies never run);
- the 404 is the same page, JSON body or FHIR `OperationOutcome` an unknown path gets, from the
  same exception handler.

Nobody can tell an off module from one that does not exist. A module switched back on answers
again at once.

Pages that stay on still build links to an off module without error (`url_for` does not go through
`matches()`). Hiding those links is the page's job. The dashboard reads the same switches the
router saw for that request:
- the new-message count adds booking prompts only while `clinic_messages` is on, and payment
  requests only while `payment_requests` is on;
- the Documents tile is not shown, and reads no count, while `documents_tile` is off.

### CARLOS

The CARLOS-facing `/internal/...` routes of a module are classified but **not gated**, so they
still match while a module is off. The plan is for their handlers to answer **409
`module_disabled`**. CARLOS can tell that apart from "not deployed", which is the router's 404 for a
route this environment never registered (for example myCarlos routes with delivery turned off).
On `main` no handler gives that answer yet, so a CARLOS call to an off module's route behaves as if
the module were on.

### Failing closed

The switches are read once per request and kept on the request scope, so every `matches()` call in
that request agrees. If the reader raises, or answers something other than a bool for a module,
every module is off for that request, and the failure is logged once. A module missing from the
reader's answer counts as off. So when the stored switches arrive, a clinic stored before a module
existed must have that module written explicitly. For `payment_requests`, the module docstring says
to copy the `clinic_messages` value.

## Classifying a new route

1. **Add the route** as usual.
2. **Add its key to `ROUTE_MODULES`** in `modules.py`. The key is the handler, not the path:
   `"<module under carlos_patient_portal>:<function name>"`, for example
   `"routes.portal:portal_payment_request"` (or `"mount:<path>"` for a mount). The value is a
   `PortalModule` or `ALWAYS_ON`.
   - Patient-keyed routes do not always follow their module's path, which is why the key is the
     handler.
   - Two routes may not share one handler key.
3. **Decide by what the route exposes**, not by its URL:
   - a route that reads or changes a module's data belongs to that module, even under another
     prefix (FHIR `DocumentReference` reads unlock secrets, so it is `document_passwords`);
   - sign-in, recovery, the account itself, and CARLOS's account and invite management stay
     `ALWAYS_ON`;
   - a CARLOS-facing route of a module goes to that module. It will not be gated, and its handler
     will answer `module_disabled` when that step lands.
4. **Run `tests/test_module_gate.py`.** It fails the build:
   - on a registered route missing from `ROUTE_MODULES`;
   - on an entry whose route no longer exists;
   - on two routes with one key;
   - on an entry naming neither a module nor `always_on`;
   - on a route type the gate was not written for (only `Route` and `Mount`);
   - if any patient- or device-facing route of a module is left ungated, or anything else is
     gated.

   It also checks that an off route answers byte for byte like a never-registered one, for HTML,
   JSON and FHIR.
5. **A new module** is a new `PortalModule` member. Give the storage step a default for clinics
   stored before it existed, since a missing module reads as off.

`install_module_gate` must run after the last route is added: `include_router` copies routes, so a
route wrapped before an include would be replaced by an ungated copy. A route missing from the
inventory is left reachable by the gate itself; the test is what refuses it.
