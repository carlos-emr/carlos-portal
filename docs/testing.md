# Testing

- **Covers:** the test tiers, the commands CI runs, and the lists a test keeps in step with the
  code.
- **For:** contributors and reviewers.
- **Source of truth:** `tests/`, `scripts/`, `pyproject.toml` and `.github/workflows/ci.yml`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

## Tests

```bash
python -m ruff check .
python -m pytest --cov=carlos_patient_portal --cov-report=term-missing --cov-report=xml:coverage.xml
python -m compileall carlos_patient_portal tests
```

The pytest run fails under 85% line coverage (`fail_under` in `pyproject.toml`) and writes
`coverage.xml`. CI runs these three commands on Python 3.11 and 3.12.

## The PostgreSQL tier

Tests that need PostgreSQL skip unless `PORTAL_TEST_POSTGRES_URL` names a disposable PostgreSQL
database. CI starts one, migrates it up, down to base and up again, then runs the files listed in
its "Run PostgreSQL security integration tests" step against it.

## Browser checks

The Playwright and axe checks in `scripts/` run against a seeded development portal. CI runs
`npm run test:patient-portal-mail-capture` and `npm run test:patient-portal-playwright`; the exact
local commands are in [AGENTS.md](../AGENTS.md#commands).

## Lists a test keeps in step

| List | Test that fails when it drifts |
|---|---|
| [Every setting](configuration.md#every-setting) (names only) | `tests/test_docs_drift.py`: every field of `Settings`, `OutboxSettings` and `MigrationDatabaseSettings` has a row, and every row is still a setting. The type, default and range columns are not checked. |
| The [route map](architecture/route-map.md) route tables | `tests/test_docs_drift.py`: every route the fullest app registers has exactly one row with the same methods, portal module and handler, and every row is still a route. |
| `ROUTE_MODULES` in `modules.py` | `tests/test_module_gate.py`: every route has an entry, by handler, naming its [portal module](glossary.md#portal-module) or marking it always on, and no entry is stale. |
| The caller of each internal route | `tests/test_internal_api.py`: every `/internal/carlos/` route declares exactly one caller policy. |
| `tests/fixtures/delivery-contract.json` | `tests/test_delivery_contract.py`: the fixture equals what `tests/delivery_contract_reference.py` generates. |
