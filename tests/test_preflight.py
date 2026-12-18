import json
import sys
from pathlib import Path

import pytest
from pydantic_settings import SettingsError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from carlos_patient_portal import cli, database, preflight
from carlos_patient_portal.config import Settings
from carlos_patient_portal.database import create_portal_engine
from carlos_patient_portal.preflight import (
    EXPECTED_SEQUENCE_PRIVILEGES,
    EXPECTED_TABLE_PRIVILEGES,
    PreflightCheck,
    collect_production_preflight,
    database_preflight_checks,
    evaluate_declared_database_roles,
    evaluate_runtime_database_allowlist,
    evaluate_runtime_role_policy,
)
from tests.support import production_settings


def compliant_runtime_role() -> dict[str, bool]:
    return {
        "audit_select": True,
        "audit_insert": True,
        "audit_sequence_usage": True,
        "audit_sequence_select": True,
        "schema_usage": True,
        "alembic_select": True,
        "alembic_insert": False,
        "alembic_update": False,
        "alembic_delete": False,
        "alembic_truncate": False,
        "alembic_references": False,
        "alembic_trigger": False,
        "alembic_owner": False,
        "audit_update": False,
        "audit_delete": False,
        "audit_truncate": False,
        "audit_references": False,
        "audit_trigger": False,
        "audit_owner": False,
        "schema_create": False,
        "nonpublic_schema_usage": False,
        "public_schema_privilege": False,
        "search_path_unsafe": False,
        "database_connect": True,
        "database_create": False,
        "database_temporary": False,
        "database_owner": False,
        "role_membership": False,
        "schema_object_owner": False,
        "schema_function_execute": False,
        "table_dangerous_privilege": False,
        "sequence_update": False,
        "session_role_changed": False,
        "role_elevated": False,
        "unexpected_acl_grantee": False,
        "unexpected_object_owner": False,
    }


def compliant_declared_database_roles() -> dict[str, bool]:
    return {
        "declared_roles_valid": True,
        "schema_owner_database_connect": True,
        "schema_owner_database_create": False,
        "schema_owner_schema_usage": True,
        "schema_owner_schema_create": True,
        "maintenance_database_connect": True,
        "maintenance_database_create": False,
        "maintenance_database_temporary": False,
        "maintenance_schema_usage": True,
        "maintenance_schema_create": False,
        "maintenance_nonpublic_schema_usage": False,
        "maintenance_role_membership": False,
        "maintenance_object_owner": False,
        "maintenance_audit_select": True,
        "maintenance_audit_delete": True,
        "maintenance_audit_dangerous": False,
        "maintenance_unexpected_table_privilege": False,
        "maintenance_grant_option": False,
        "maintenance_column_privilege": False,
        "maintenance_sequence_privilege": False,
        "maintenance_function_execute": False,
    }


def compliant_runtime_data_privileges() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    table_values = [
        {
            "schema": "public",
            "name": table_name,
            **{
                f"can_{privilege}": privilege in expected
                for privilege in ("select", "insert", "update", "delete")
            },
            "grant_option": False,
            "public_privilege": False,
            "unexpected_column_acl": False,
        }
        for table_name, expected in EXPECTED_TABLE_PRIVILEGES.items()
    ]
    sequence_values = [
        {
            "schema": "public",
            "name": sequence_name,
            "can_usage": "usage" in expected,
            "can_select": "select" in expected,
            "grant_option": False,
            "public_privilege": False,
        }
        for sequence_name, expected in EXPECTED_SEQUENCE_PRIVILEGES.items()
    ]
    return table_values, sequence_values


def test_runtime_role_policy_accepts_only_append_only_audit_access() -> None:
    check = evaluate_runtime_role_policy(compliant_runtime_role())

    assert check.passed
    assert check.detail == (
        "runtime role is non-admin; schema revision and audit evidence are protected"
    )


@pytest.mark.parametrize(
    "privilege",
    compliant_runtime_role(),
)
def test_runtime_role_policy_reports_each_privilege_violation(privilege: str) -> None:
    values = compliant_runtime_role()
    values[privilege] = not values[privilege]

    check = evaluate_runtime_role_policy(values)

    assert not check.passed
    assert privilege in check.detail


def test_declared_database_role_policy_accepts_only_maintenance_audit_deletion() -> None:
    check = evaluate_declared_database_roles(compliant_declared_database_roles())

    assert check.passed


@pytest.mark.parametrize("privilege", compliant_declared_database_roles())
def test_declared_database_role_policy_reports_each_violation(privilege: str) -> None:
    values = compliant_declared_database_roles()
    values[privilege] = not values[privilege]

    check = evaluate_declared_database_roles(values)

    assert not check.passed
    assert privilege in check.detail


def test_runtime_database_allowlist_accepts_only_the_exact_policy() -> None:
    tables, sequences = compliant_runtime_data_privileges()

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert check.passed


@pytest.mark.parametrize("object_kind", ["table", "sequence"])
def test_runtime_database_allowlist_rejects_privileges_on_unknown_objects(
    object_kind: str,
) -> None:
    tables, sequences = compliant_runtime_data_privileges()
    if object_kind == "table":
        tables.append(
            {
                "name": "unexpected_patient_data",
                "can_select": True,
                "can_insert": False,
                "can_update": True,
                "can_delete": False,
            }
        )
    else:
        sequences.append(
            {
                "name": "unexpected_patient_data_id_seq",
                "can_usage": True,
                "can_select": True,
            }
        )

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert not check.passed
    assert "unexpected_patient_data" in check.detail


def test_runtime_database_allowlist_rejects_missing_required_access() -> None:
    tables, sequences = compliant_runtime_data_privileges()
    tables[0]["can_select"] = False

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert not check.passed
    assert str(tables[0]["name"]) in check.detail


@pytest.mark.parametrize("missing_kind", ["table", "sequence"])
def test_runtime_database_allowlist_reports_a_missing_required_object(missing_kind: str) -> None:
    tables, sequences = compliant_runtime_data_privileges()
    objects = tables if missing_kind == "table" else sequences
    missing = objects.pop()

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert not check.passed
    assert check.detail == (
        f"runtime database allowlist failed: missing_{missing_kind}:public.{missing['name']}"
    )


def test_runtime_database_allowlist_rejects_access_outside_public() -> None:
    tables, sequences = compliant_runtime_data_privileges()
    tables.append(
        {
            "schema": "privilege_escape",
            "name": "audit_update_escape",
            "can_select": False,
            "can_insert": False,
            "can_update": True,
            "can_delete": False,
            "grant_option": False,
            "public_privilege": False,
            "unexpected_column_acl": False,
        }
    )

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert not check.passed
    assert "table:privilege_escape.audit_update_escape" in check.detail


@pytest.mark.parametrize(
    ("object_kind", "field", "violation"),
    [
        ("table", "grant_option", "table_grant_option"),
        ("table", "public_privilege", "public_table"),
        ("table", "unexpected_column_acl", "column_acl"),
        ("sequence", "grant_option", "sequence_grant_option"),
        ("sequence", "public_privilege", "public_sequence"),
    ],
)
def test_runtime_database_allowlist_rejects_acl_escape_hatches(
    object_kind: str,
    field: str,
    violation: str,
) -> None:
    tables, sequences = compliant_runtime_data_privileges()
    values = tables[0] if object_kind == "table" else sequences[0]
    values[field] = True

    check = evaluate_runtime_database_allowlist(tables, sequences)

    assert not check.passed
    assert violation in check.detail


def test_postgresql_engine_pins_the_search_path_and_read_committed_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    sentinel_engine = object()

    def capture_create_engine(
        database_url: str,
        **engine_options: object,
    ) -> object:
        captured["database_url"] = database_url
        captured.update(engine_options)
        return sentinel_engine

    monkeypatch.setattr(database, "create_engine", capture_create_engine)

    engine = database.create_portal_engine("postgresql+psycopg://portal@database/portal")

    assert engine is sentinel_engine
    assert captured["connect_args"] == {
        "connect_timeout": 5,
        "options": (
            "-c statement_timeout=15000 -c lock_timeout=5000 -c search_path=pg_catalog,public"
        ),
    }
    assert captured["isolation_level"] == "READ COMMITTED"


def test_database_preflight_rejects_sqlite_before_running_postgresql_queries() -> None:
    engine = create_portal_engine("sqlite+pysqlite:///:memory:")
    try:
        checks = database_preflight_checks(engine)
    finally:
        engine.dispose()

    assert [(check.name, check.status) for check in checks] == [("database_backend", "fail")]


def test_real_data_preflight_rejects_development_policy_and_database() -> None:
    settings = Settings(environment="development", database_url="sqlite+pysqlite:///:memory:")

    checks = collect_production_preflight(settings)

    assert [(check.name, check.status) for check in checks] == [
        ("environment", "fail"),
        ("database_backend", "fail"),
    ]


def test_preflight_cli_emits_machine_readable_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = Settings(environment="development", database_url="sqlite+pysqlite:///:memory:")
    monkeypatch.setattr(cli, "get_settings", lambda: settings)

    with pytest.raises(SystemExit) as exit_info:
        cli.production_preflight([])

    assert exit_info.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "failed"
    assert payload["checks"][0]["name"] == "environment"


def test_preflight_cli_fails_loudly_when_a_development_switch_is_set_in_production(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A production file with ENABLE_DEV_ADMIN or a dev admin token fails the preflight."""
    from tests.support import DEV_ADMIN_TOKEN, production_settings

    monkeypatch.setattr(
        cli,
        "get_settings",
        lambda: production_settings(enable_dev_admin=True, dev_admin_token=DEV_ADMIN_TOKEN),
    )

    with pytest.raises(SystemExit) as exit_info:
        cli.production_preflight([])

    assert exit_info.value.code == 1
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["status"] == "failed"
    assert payload["checks"][0]["name"] == "configuration"
    assert "PATIENT_PORTAL_ENABLE_DEV_ADMIN" in payload["checks"][0]["detail"]
    assert "PATIENT_PORTAL_DEV_ADMIN_TOKEN" in payload["checks"][0]["detail"]
    assert DEV_ADMIN_TOKEN not in output


def test_preflight_cli_omits_configuration_inputs_from_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def invalid_production_settings() -> Settings:
        return Settings(
            environment="production",
            session_secret="must-not-appear-in-preflight-output",
        )

    monkeypatch.setattr(cli, "get_settings", invalid_production_settings)

    with pytest.raises(SystemExit):
        cli.production_preflight([])

    output = capsys.readouterr().out
    assert "must-not-appear-in-preflight-output" not in output
    assert json.loads(output)["checks"][0]["name"] == "configuration"


def test_preflight_cli_omits_settings_source_values_from_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def invalid_environment_file() -> Settings:
        raise SettingsError("raw-environment-secret-must-not-appear")

    monkeypatch.setattr(cli, "get_settings", invalid_environment_file)

    with pytest.raises(SystemExit):
        cli.production_preflight([])

    output = capsys.readouterr().out
    assert "raw-environment-secret-must-not-appear" not in output
    assert "SettingsError" in output


def test_preflight_cli_reports_a_malformed_database_url_as_json(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        cli,
        "get_settings",
        lambda: production_settings(database_url="postgresql+psycopg:malformed"),
    )

    with pytest.raises(SystemExit) as exit_info:
        cli.production_preflight([])

    assert exit_info.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "failed"
    assert payload["checks"][0]["name"] == "configuration"
    assert "valid SQLAlchemy database URL" in payload["checks"][0]["detail"]


def test_packaged_runtime_grants_match_explicit_preflight_tables_and_sequences() -> None:
    import re
    from pathlib import Path

    script = (
        Path(__file__).parents[1] / "carlos_patient_portal/deploy/postgresql-audit-roles.sql"
    ).read_text()
    table_block = re.search(
        r'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE(.*?)TO :"runtime_role";', script, re.S
    )
    # Payment requests carry the ordinary grant (DELETE for the retention pass, #229), so they sit
    # in the table list and have no narrower grant of their own.
    assert not re.search(
        r"GRANT SELECT, INSERT, UPDATE ON TABLE\s+public\.patient_portal_payment_requests\b",
        script,
    )
    sequence_block = re.search(
        r'GRANT USAGE, SELECT ON SEQUENCE(.*?)TO :"runtime_role";', script, re.S
    )
    assert table_block and sequence_block
    tables = {name.strip().removeprefix("public.") for name in table_block.group(1).split(",")}
    sequences = {
        name.strip().removeprefix("public.") for name in sequence_block.group(1).split(",")
    }
    # Audit UPDATE/DELETE is revoked separately. Alembic has a narrower grant.
    assert tables == set(EXPECTED_TABLE_PRIVILEGES) - {"alembic_version"}
    assert sequences == set(EXPECTED_SEQUENCE_PRIVILEGES)
    assert EXPECTED_TABLE_PRIVILEGES["patient_portal_audit_events"] == {"select", "insert"}
    assert EXPECTED_TABLE_PRIVILEGES["alembic_version"] == {"select"}
    assert EXPECTED_TABLE_PRIVILEGES["patient_portal_payment_requests"] == {
        "select",
        "insert",
        "update",
        "delete",
    }


def footer_audit_directory(tmp_path: Path) -> str:
    """A private, existing audit directory: the production settings configure SMTP, so the preflight
    also checks the clinic footer's durable audit storage; these tests are about the database."""
    directory = tmp_path / "FAKE-footer-audit"
    directory.mkdir(mode=0o700)
    return str(directory)


@pytest.mark.parametrize(
    "failure",
    [
        ArgumentError("could not parse postgresql://portal:FAKE-Secret-9@db.example/portal"),
        ValueError("bad pool option for postgresql://portal:FAKE-Secret-9@db.example/portal"),
    ],
    ids=["sqlalchemy", "value"],
)
def test_real_data_preflight_fails_closed_when_the_engine_cannot_be_configured(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
    tmp_path: Path,
) -> None:
    """Settings validation passed, but SQLAlchemy refused the engine. The preflight must stop
    with one failed check before any database check, and name only the error's type: the error's
    own text can carry the database URL, password included, and the CLI prints these checks."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(preflight, "create_portal_engine", refuse)
    monkeypatch.setattr(
        preflight,
        "database_preflight_checks",
        lambda *_args, **_kwargs: pytest.fail("no database check may run without an engine"),
    )

    checks = collect_production_preflight(
        production_settings(email_footer_audit_directory=footer_audit_directory(tmp_path))
    )

    assert [(check.name, check.status) for check in checks] == [
        ("environment", "pass"),
        ("email_footer_audit", "pass"),
        ("database_configuration", "fail"),
    ]
    detail = checks[2].detail
    assert detail == f"database engine could not be configured ({type(failure).__name__})"
    assert "FAKE-Secret-9" not in detail and "postgresql://" not in detail


def test_real_data_preflight_fails_closed_in_json_when_the_database_driver_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """An image built without psycopg: SQLAlchemy's own import of the driver fails while the real
    engine is built. The CLI still prints its JSON verdict and exits 1, rather than a traceback,
    and the URL's password appears nowhere in what it prints."""
    fake_password = "FAKE-preflight-password-4b7e"
    url = make_url(production_settings().database_url).set(
        username="portal_fake_user", password=fake_password
    )
    settings = production_settings(
        database_url=url.render_as_string(hide_password=False),
        email_footer_audit_directory=footer_audit_directory(tmp_path),
    )
    assert settings.database_url.startswith("postgresql+psycopg://")
    assert fake_password in settings.database_url
    for name in [name for name in sys.modules if name == "psycopg" or name.startswith("psycopg.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "psycopg", None)  # import psycopg now raises ImportError
    monkeypatch.setattr(cli, "get_settings", lambda: settings)

    with pytest.raises(SystemExit) as exit_info:
        cli.production_preflight([])

    assert exit_info.value.code == 1
    printed = capsys.readouterr()
    assert printed.err == ""
    assert fake_password not in printed.out
    payload = json.loads(printed.out)
    assert payload["status"] == "failed"
    assert [(check["name"], check["status"]) for check in payload["checks"]] == [
        ("environment", "pass"),
        ("email_footer_audit", "pass"),
        ("database_configuration", "fail"),
    ]
    assert payload["checks"][2]["detail"] == (
        "database engine could not be configured (ModuleNotFoundError)"
    )


def test_real_data_preflight_fails_closed_in_json_on_an_error_no_check_expected(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Any other failure inside the checks still gives the one JSON verdict and exit 1, naming only
    the error type: its text (here carrying a FAKE URL with a password) is never printed."""
    secret_text = "postgresql+psycopg://portal:FAKE-unexpected-password-91c2@db.invalid/portal"

    def unexpected(_settings: Settings) -> list[PreflightCheck]:
        raise RuntimeError(f"query helper broke on {secret_text}")

    monkeypatch.setattr(cli, "get_settings", production_settings)
    monkeypatch.setattr(cli, "collect_production_preflight", unexpected)

    with pytest.raises(SystemExit) as exit_info:
        cli.production_preflight([])

    assert exit_info.value.code == 1
    printed = capsys.readouterr()
    assert printed.err == ""
    assert "FAKE-unexpected-password" not in printed.out
    assert json.loads(printed.out) == {
        "status": "failed",
        "checks": [
            {
                "name": "preflight",
                "status": "fail",
                "detail": "preflight could not complete (RuntimeError)",
            }
        ],
    }
