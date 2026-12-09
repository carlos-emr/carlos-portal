# Decisions

- **Covers:** an index of the portal's recorded decisions, one line each, with where each is written down and its issue or pull request.
- **For:** contributors and reviewers who need to know what was decided before changing it.
- **Source of truth:** the documents each section names: [the runtime note](architecture/patient-portal-runtime.md), [the product spec](product-spec.md), [the delivery contract](architecture/mycarlos-delivery.md), and `carlos_patient_portal/modules.py`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

The full reasoning stays where each decision is recorded. When a decision changes, change it there
and update its line here. Terms are defined in the [glossary](glossary.md).

## Decisions on the runtime and the CARLOS boundary

Recorded in [the runtime note](architecture/patient-portal-runtime.md).

| decision | what was decided | issue / PR |
|---|---|---|
| The runtime | The portal is a standalone Python/FastAPI service with its own PostgreSQL database, joined to CARLOS only through a narrow authenticated HTTP contract (`/internal/carlos/*`), not a shared database or deployment. The runtime note also lists the conditions for revisiting this: chart data needed directly, no staffed Python maintainer, or a multi-clinic deployment. | |
| Amendment: offered appointment times (2026-09-30) | CARLOS may push offered times with a booking prompt. They are the first appointment data the portal stores, accepted narrowly: CARLOS pushes, the portal never reads the schedule, and offered times are deleted once not needed. | carlos-portal#11 |
| Amendment: self sign-up requests (2026-10-15) | A public sign-up page, off by default, may store a health card number, date of birth and email as data CARLOS reads back. Accepted narrowly; the portal still looks nothing up and never calls CARLOS. | carlos-portal#15 |
| Amendment: CARLOS jobs as internal callers (2026-10-20) | The internal API has two caller types kept apart: a staff assertion for a provider's action, and a job assertion (its own header, audience and keyring) for a CARLOS job with exactly one permission. | |

## Decisions in the product spec

Recorded in [the product spec](product-spec.md).

| decision | what was decided | issue / PR |
|---|---|---|
| Stack | Python/FastAPI, PostgreSQL, SQLAlchemy with Alembic, server-rendered responsive UI, FHIR libraries where practical, and the CARLOS internal APIs as the boundary. | |
| Medplum | Inspiration only: not run, embedded, or used as a database or source of truth. | |
| FHIR and HL7 scope | A scoped, testable FHIR R4 surface and one CARLOS-owned HL7 v2 profile; no general FHIR server, SMART on FHIR launch or HL7 listener. On main the profile is v2.5.1 ADT A04 patient registration (see [interoperability](interoperability.md)). | |
| Post-MVP direction | The first post-MVP feature is Send to myCarlos; a hosted document library stays out of scope, and patient messaging, if built, goes through the CARLOS messaging interface. | carlos-portal#41 |
| Spec update (2026-08-13): unlock secrets | The unlock-secret escrow lives in the portal, not CARLOS. CARLOS pushes and the portal ingests. Keys are kept apart from the CARLOS email archive. Publish precedes sending and fails closed. Staff raw reveal stays out of scope. | carlos-emr/carlos#3449, #3220 |

## Decisions in the Send to myCarlos contract

Recorded in [the delivery contract](architecture/mycarlos-delivery.md). The letters are the
delivery contract's own decision names.

| decision | what was decided | issue / PR |
|---|---|---|
| B | A newly linked device stays pending in CARLOS until it is confirmed outside the portal: staff approval, a code CARLOS texts, or approval from an already linked device. CARLOS sends nothing to a pending device. | |
| C | A package's `expires_at` is at most 7 days after its `created_at`. | |
| H | Transparency-log inclusion proofs are not in format v1; they would come as v2. | carlos-portal#37 |
| L | Each link sends its own anchor of the vault history head, never the raw head hash, so two portals cannot tie their links to one device. | |
| M | The manifest carries the patient's name and birth date as on the chart, to file the document under the right person. | |
| Amendment (4 Nov): a second reading aid | An original holds at most one reading aid; a later-reviewed aid replaces an earlier one (the default is pending the maintainer). | |
| Device approval contract v2 | Only request lifetimes change, so staff can approve a linked device later in the day; fields, signatures and checks are those of v1. | myCarlos #144 |

## Decisions on portal modules, availability notices and payment requests

The numbered decisions come from the design note for per-clinic portal modules and availability
notices. The design note itself is not in this repository; the code cites these numbers.

| decision | what was decided | where on main |
|---|---|---|
| D6 | The patient's own FHIR profile stays on whatever portal modules are off. | `modules.py` (FHIR entries in `ROUTE_MODULES`) |
| D23 | A push provider learns nothing from an availability notice beyond "something is waiting": an opaque token, no ids, no count. | `notification_transports.py`, `tests/test_mycarlos_availability.py` |
| Payment requests as their own portal module | Payment requests are a portal module apart from the clinic messages, so a clinic can run a billing-only portal, and turning messages off does not break a payment link already sent. | `modules.py` (`PortalModule.PAYMENT_REQUESTS`) |
| Confirm before notify | With `confirm_required`, the patient sees a payment request only after CARLOS confirms it saved its own record; one never confirmed within the confirm window expires unseen. See [payment requests](payment-requests.md). | carlos-portal#188 |

## Dependency decisions

Recorded under "Dependency decisions" in [local setup](setup.md#dependency-decisions):
- `fhir.resources` pinned to 5.1.1, since it models FHIR R4 4.0.1 exactly;
- base `uvicorn` only at runtime;
- `psycopg[binary]` until there is a managed production image;
- `cryptography` tracks the current major with a 50.0.0 floor, and its advisories block a release;
- the CI PostgreSQL image is pinned by digest.
