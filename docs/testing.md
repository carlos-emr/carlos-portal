# Testing

Moved from the README unchanged; see [the documentation index](index.md).

## Tests

```bash
pytest --cov=carlos_patient_portal --cov-report=term-missing --cov-report=xml:coverage.xml
ruff check .
```

The test command enforces the configured 85% minimum Python coverage and writes the report consumed
by SonarCloud.
