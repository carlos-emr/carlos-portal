# CARLOS Patient Portal documentation

- **Covers:** where each guide is, a first day for a new contributor, and the order to read in.
- **For:** everyone: contributors, operators, CARLOS integrators and reviewers.
- **Source of truth:** the guides it links to; the [glossary](glossary.md) defines the terms.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

## First day

From a fresh clone, with Python 3.11 or 3.12:

1. Run the README's [five-minute demo](../README.md#five-minute-standalone-demo) block as written.
   It installs the hash-checked lock, migrates a disposable SQLite database to head, seeds a
   patient and starts the portal at <http://127.0.0.1:8090/>. Sign in as that patient.
2. Read the [architecture overview](architecture/overview.md): the processes, who calls the portal
   and how each proves who it is.
3. Find the area you will work on in the [route map](architecture/route-map.md), and its settings
   in [every setting](configuration.md#every-setting).
4. Run the tests and the linter as in [Testing](testing.md).
5. Before adding a route, read [the module gate](architecture/module-gate.md): a route needs its
   module entry in the same change. A new setting or route also needs its row in
   [every setting](configuration.md#every-setting) or the [route map](architecture/route-map.md),
   or `tests/test_docs_drift.py` fails.

## Reading order

1. [The README](../README.md): what the portal is, its status, and a five-minute demo.
2. [Local setup](setup.md): the virtual environment, the database and its migrations, running it.
3. [Configuration](configuration.md): the `PATIENT_PORTAL_` settings, with
   [every setting](configuration.md#every-setting) listed at the end.
4. [Testing](testing.md).
5. [Operations](operations.md), the [deployment guide](../deploy/README.md) and the
   [real-data readiness record](../deploy/REAL_DATA_READINESS.md).
6. [Security and privacy](security-privacy.md).

## Reference

- [Glossary](glossary.md): the terms these guides use, each with the code that owns it.
- [AGENTS.md](../AGENTS.md): the repository map, exact commands and rules, for agents and new
  contributors.
- [Architecture overview](architecture/overview.md): the processes, who calls the portal, what it
  sends, and what changed since the runtime decision.
- [Route map](architecture/route-map.md): every route, the module it belongs to and its handler.
- [The module gate](architecture/module-gate.md): the portal modules, what "off" looks like, and
  how to classify a new route.
- [Payment requests](payment-requests.md): the lifecycle, from create and confirm to paid.
- [The CARLOS internal API](carlos-internal-api.md): the routes CARLOS and its jobs call.
- [Invites, activation, sign-up and the patient API](patient-api.md).
- [Sending to myCarlos](mycarlos-sending.md) and the
  [myCarlos delivery contract](architecture/mycarlos-delivery.md).
- [Interoperability](interoperability.md) and
  [producer interoperability](architecture/producer-interoperability.md).
- [Why the portal is a separate Python service](architecture/patient-portal-runtime.md).
- [Decisions](decisions.md): the decisions on record, one line each, with where they are written.
- [Open work](open-work.md): what is built but off, known limits, open questions, and the pull
  requests in flight.
- [Product spec](product-spec.md).
- [APNs key operations](apns-key-operations.md).
