# Portal modules and the module gate

- **Covers:** the portal modules a clinic will be able to turn off, what each one owns, what "off" means for patients, linked devices and CARLOS, and how to classify a new route.
- **For:** contributors adding or changing a route, CARLOS integrators, and reviewers.
- **Source of truth:** `carlos_patient_portal/modules.py` (`PortalModule`, `ROUTE_MODULES`, `install_module_gate`), `carlos_patient_portal/main.py`, `tests/test_module_gate.py`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

A clinic will be able to turn parts of the portal off (carlos-portal#96). Each such part is a
[portal module](../glossary.md#portal-module), and the [module gate](../glossary.md#module-gate) is
the code that hides an off portal module's routes. The module gate lives in
`carlos_patient_portal/modules.py`, is installed by `main.py` after the last route is registered,
and is tested by `tests/test_module_gate.py`.

## The module gate on main today

On main every portal module is on.
- The switch reader is `all_modules_on`; no per-clinic switch is stored yet. So the module gate is
  installed, but no portal module is ever off and no answer changes.
- No CARLOS-facing handler answers `module_disabled` yet. That is the next step; see
  [what CARLOS sees](#what-carlos-sees-when-a-portal-module-is-off).
- Hiding navigation to an off portal module is a later step. The dashboard already counts and
  shows only what each portal module allows.

## The portal modules and what each one owns

`PortalModule` in `modules.py` lists the parts a clinic can turn off. Every route belongs to one
portal module, or is an [always-on route](../glossary.md#always-on-route).

| portal module | owns | routes |
|---|---|---|
| `clinic_messages` | The Messages page and a message's own page; the booking prompts CARLOS sends (eligibility, create, list, withdraw). A plain booking prompt still works with booking off, so the eligibility check belongs here. | 6 |
| `self_booking` | Picking or declining an offered time, and CARLOS's sync of those booking choices. | 4 |
| `payment_requests` | A payment request's page and every CARLOS route of [payment requests](../payment-requests.md). Its own portal module, so a clinic can run a billing-only portal, and turning the messages off does not break a payment link already sent. | 8 |
| `document_passwords` | The email-password pages and API, the FHIR `DocumentReference` reads (they read the unlock secret), and CARLOS's create, publish and revoke of unlock secrets. | 9 |
| `mycarlos_link_pickup` | myCarlos linking, pickup, mailbox, approval and availability, for linked devices, patients and CARLOS, including routes outside the myCarlos path prefixes. | 40 |
| `self_signup` | The public sign-up page and the CARLOS job routes for self sign-up requests. | 8 |
| `help_contact` | The help page. | 1 |
| `documents_tile` | No route: the dashboard's Documents tile, which reads no count while off. | 0 |
| `patient_send_requested`, `patient_send_any_time` | No route yet (the patient send routes do not exist). | 0 |
| always-on (`ALWAYS_ON`) | Sign-in, MFA, password reset, email change, the session and logout; activation; the dashboard and account pages; the patient's own FHIR profile, organisation and practitioner reads; health, readiness, metrics, locale and static files; CARLOS's invite, account and contact-review routes; and the development-only docs and admin routes. | 60 |

That is 136 routes, counted from `ROUTE_MODULES` at the verified commit. The per-route list is
[the route map](route-map.md), which `tests/test_docs_drift.py` keeps in step with the code.

## What patients and linked devices see when a portal module is off

An off portal module's patient- and device-facing routes answer **exactly as a path that was never
registered**. The module gate wraps each such route's `matches()`; while the route's portal module
is off, `matches()` answers `Match.NONE`, so Starlette's router does what it does for an unknown
path. As a result:
- there is no 307 from `redirect_slashes`, no 405 with `Allow`, and no sign-in redirect (the
  handler and its dependencies never run);
- the 404 is the same page, JSON body or FHIR `OperationOutcome` an unknown path gets, from the
  same exception handler.

Nobody can tell an off portal module from one that does not exist. A portal module switched back
on answers again at once.

Pages that stay on still build links to an off portal module without error (`url_for` does not go
through `matches()`). Hiding those links is each page's job. The dashboard reads the same switches
the router saw for that request:
- the new-message count adds booking prompts only while `clinic_messages` is on, and payment
  requests only while `payment_requests` is on;
- the Documents tile is not shown, and reads no count, while `documents_tile` is off.

## What CARLOS sees when a portal module is off

The CARLOS-facing `/internal/...` routes of a portal module are classified but **not gated** by the
module gate, so they still match while their portal module is off. The plan is for their handlers
to answer **409 `module_disabled`**. CARLOS can tell that apart from "not deployed", which is the
router's 404 for a route this environment never registered (for example myCarlos routes with
delivery turned off). On main no handler gives the `module_disabled` answer yet, so a CARLOS call to
an off portal module's route behaves as if the portal module were on.

## The module gate fails closed

The module gate reads the switches once per request and keeps them on the request scope, so every
`matches()` call in that request agrees. If the switch reader raises, or answers something other
than a bool for a portal module, every portal module is off for that request, and the failure is
logged once. A portal module missing from the reader's answer counts as off. So when stored
switches arrive, a clinic stored before a portal module existed must have that portal module
written explicitly. For `payment_requests`, the `PortalModule` docstring says to copy the
`clinic_messages` value.

## Classifying a new route in ROUTE_MODULES

1. **Add the route** as usual.
2. **Add its key to `ROUTE_MODULES`** in `modules.py`. The key is the handler, not the path:
   `"<module under carlos_patient_portal>:<function name>"`, for example
   `"routes.portal:portal_payment_request"` (or `"mount:<path>"` for a mount). The value is a
   `PortalModule` member or `ALWAYS_ON`.
   - Patient-keyed routes do not always follow their portal module's path, which is why the key
     is the handler.
   - Two routes may not share one handler key.
3. **Decide by what the route exposes**, not by its URL:
   - a route that reads or changes a portal module's data belongs to that portal module, even
     under another prefix (FHIR `DocumentReference` reads unlock secrets, so it is
     `document_passwords`);
   - sign-in, recovery, the account itself, and CARLOS's account and invite management stay
     `ALWAYS_ON`;
   - a CARLOS-facing route of a portal module goes to that portal module. The module gate does not
     gate it, and its handler will answer `module_disabled` when that step lands.
4. **Run `tests/test_module_gate.py`.** It fails the build:
   - on a registered route missing from `ROUTE_MODULES`;
   - on an entry whose route no longer exists;
   - on two routes with one key;
   - on an entry naming neither a portal module nor `ALWAYS_ON`;
   - on a route type the module gate was not written for (only `Route` and `Mount`);
   - if any patient- or device-facing route of a portal module is left ungated, or anything else
     is gated.

   It also checks that an off route answers byte for byte like a never-registered one, for HTML,
   JSON and FHIR.
5. **Add the route to [the route map](route-map.md)**; `tests/test_docs_drift.py` fails until the
   route is listed.
6. **A new portal module** is a new `PortalModule` member. Give the storage step a default for
   clinics stored before it existed, since a missing portal module reads as off.

## Where the module gate is installed

`install_module_gate(app)` must run after the last route is added: `include_router` copies routes,
so a route wrapped before an include would be replaced by an ungated copy. The module gate itself
leaves a route missing from `ROUTE_MODULES` reachable; `tests/test_module_gate.py` is what refuses
it.
