# Working on the CARLOS Patient Portal: a guide for agents

- **Covers:** the repository map, the exact commands, the rules that must never break, what not to
  touch, and how to check a change before pushing.
- **For:** AI coding agents and new contributors.
- **Source of truth:** `pyproject.toml`, `package.json`, `.github/workflows/ci.yml`, and the tests
  named below.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

The human documentation starts at [`docs/index.md`](docs/index.md). The terms used here are
defined in [`docs/glossary.md`](docs/glossary.md).

## Repository map

| Path | What it holds |
|---|---|
| `carlos_patient_portal/main.py` | The application factory (`create_app`) and composition root: middleware, routes, the module gate, background workers. |
| `carlos_patient_portal/config.py` | Every `PATIENT_PORTAL_` setting (pydantic) and the start-up refusals. |
| `carlos_patient_portal/routes/` | Patient, device, FHIR and public routes. |
| `carlos_patient_portal/internal_routes.py` | The CARLOS-facing internal API under `/internal/carlos/`. |
| `carlos_patient_portal/modules.py` | The portal modules, `ROUTE_MODULES` and the module gate. |
| `carlos_patient_portal/models.py`, `mailbox_models.py`, `approval_models.py` | The tables. |
| `carlos_patient_portal/migrations/` | The Alembic chain. |
| `carlos_patient_portal/locales/` | Patient-facing text; `en.py` is the source the other locales translate. |
| `carlos_patient_portal/templates/`, `static/` | Pages, CSS and the page scripts. |
| `carlos_patient_portal/deploy/` | Packaged deployment files (`nginx.conf`, database role SQL). |
| `tests/` | The pytest suite, the browser seed (`seed_browser.py`) and test support. |
| `scripts/` | Playwright, axe and mail/SMS capture checks (Node). |
| `deploy/` | Environment examples per process, the deployment guide and the real-data readiness record. |
| `docs/` | The documentation; start at `docs/index.md`. |

## Commands

Set up (Python 3.11 or 3.12):

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-build-isolation --no-deps -e .
```

Run the checks CI runs on every push:

```bash
python -m ruff check .
python -m pytest --cov=carlos_patient_portal --cov-report=term-missing --cov-report=xml:coverage.xml
python -m compileall carlos_patient_portal tests
```

The PostgreSQL tests skip unless `PORTAL_TEST_POSTGRES_URL` points at a disposable PostgreSQL
database (for example `postgresql+psycopg://carlos_portal:carlos_portal@127.0.0.1:5432/carlos_portal`).

Run the portal locally, with the seeded patient from the README's
[five-minute demo](README.md#five-minute-standalone-demo):

```bash
export PATIENT_PORTAL_ENVIRONMENT=development
python -m alembic upgrade head
python tests/seed_browser.py
python -m uvicorn carlos_patient_portal.main:create_app --factory --host 127.0.0.1 --port 8090
```

The demo block also sets the database URL and the four secrets. After `npm ci` and
`npx playwright install chromium`, the Node tests need no server, and the browser check runs
against the server above, as CI's "Run patient portal Playwright browser checks" step does:

```bash
npm run test:patient-portal-mail-capture
PORTAL_BASE_URL=http://127.0.0.1:8090 \
PORTAL_BROWSER_FIXTURE_FILE=/tmp/patient-portal-browser-fixtures.json \
PORTAL_USE_DEVELOPMENT_MFA_CODE=true \
  npm run test:patient-portal-playwright
```

`tests/seed_browser.py` writes the fixture file the browser check reads.

Regenerate the myCarlos delivery vectors after changing the contract's reference implementation:

```bash
python -m tests.delivery_contract_reference
```

## Rules that must never break

- **No patient data in logs, errors or audit text.** No patient value goes in an HL7 or FHIR error.
  A FHIR audit row stores no resource content and no id the caller typed unless it has the shape
  of an id this portal issues, but it does identify the patient (username, account id, demographic
  number), so audit rows and their exports are patient data. Settings validation hides rejected
  input. Refusals carry fixed texts. Client
  addresses in audit events are keyed hashes; no audit row holds a sign-up health card number or
  its hash (the per-card limit counts a short-lived table, and 0033 blanked the old rows). See
  [Security and privacy](docs/security-privacy.md).
- **Every route belongs to a portal module.** A new route needs its `ROUTE_MODULES` entry in
  `modules.py` in the same change; `tests/test_module_gate.py` fails otherwise. See
  [the module gate](docs/architecture/module-gate.md).
- **Every internal route declares one caller.** Each `/internal/carlos/` route names its caller
  and permission through `tag_caller_policy`; `tests/test_internal_api.py` fails on a route with
  none or more than one.
- **CARLOS jobs are code, not configuration.** Adding a job or a permission is a reviewed change to
  `system_jobs.py`; configuration only supplies public keys.
- **Fail closed outside development.** Outside development the portal refuses to start without its
  secrets, with a short or repeated secret, or with a development-only setting; production also
  refuses `PATIENT_PORTAL_REQUIRE_MFA=false`. Do not add a setting that weakens this by default.
- **The portal never calls CARLOS.** CARLOS calls the portal; keep it that way.
- **Schema changes are new Alembic revisions.** Add a revision to the chain; do not rewrite one
  that has shipped. Readiness and preflight fail while the database is not at the head.
- **The references stay in step.** A new or renamed setting needs its row in "Every setting" in
  [`docs/configuration.md`](docs/configuration.md#every-setting), and a new or changed route needs
  its row in [`docs/architecture/route-map.md`](docs/architecture/route-map.md);
  `tests/test_docs_drift.py` fails otherwise.

## What not to touch

- `.github/`: workflow changes belong to the maintainers. Describe the change needed in the pull
  request instead.
- Generated files: `requirements.lock` and `requirements-runtime.lock` (regenerate with the
  `pip-compile` commands in [Local setup](docs/setup.md)), and
  `tests/fixtures/delivery-contract.json` (regenerate with
  `python -m tests.delivery_contract_reference`).
- Shipped migrations under `carlos_patient_portal/migrations/versions/`.
- Text that is an external contract: the myCarlos delivery contract
  ([`docs/architecture/mycarlos-delivery.md`](docs/architecture/mycarlos-delivery.md)) and the
  internal API's refusal texts. Change them only with the matching change on the other side.

## Before pushing

1. `python -m ruff check .` is clean.
2. The tests for the area you changed pass, then the full `python -m pytest` run.
3. A changed setting or route has its documentation row (`tests/test_docs_drift.py` passes).
4. A changed page still passes its browser check (`npm run test:patient-portal-playwright` and
   the area's own `test:patient-portal-*` script).
5. No secrets, real patient data, local paths or personal names in the change, its commit
   messages or the pull request text.
