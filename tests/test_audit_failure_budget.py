"""The per-client budget for audit rows written when a bearer token is refused (#209)."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal import audit_budget
from carlos_patient_portal.audit_budget import (
    AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED,
    AuditFailureBudget,
    SuppressedSummary,
)
from carlos_patient_portal.models import (
    AUDIT_EVENT_FHIR_SEARCH,
    AUDIT_EVENT_LOGIN,
    PatientPortalAuditEvent,
)
from tests.support import migrated_development_app

WINDOW = 300
FREE = 5


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    fake = Clock()
    monkeypatch.setattr(audit_budget, "monotonic", fake)
    return fake


def rows(app, event_type: str) -> list[PatientPortalAuditEvent]:
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == event_type)
                .order_by(PatientPortalAuditEvent.id)
            )
        )


def budget(**overrides) -> AuditFailureBudget:
    return AuditFailureBudget(window_seconds=WINDOW, free_rows_per_client=FREE, **overrides)


def test_the_first_rows_of_a_client_are_written_and_the_rest_are_counted() -> None:
    limited = budget()

    decisions = [limited.admit("client-a", now=1000.0 + step) for step in range(FREE + 3)]

    assert [decision.write_row for decision in decisions] == [True] * FREE + [False] * 3
    assert [decision.first_suppressed for decision in decisions] == (
        [False] * FREE + [True, False, False]
    )


def test_clients_have_their_own_budgets() -> None:
    limited = budget()
    for _ in range(FREE + 1):
        limited.admit("client-a", now=1000.0)

    assert limited.admit("client-b", now=1000.0).write_row is True
    assert limited.admit("client-a", now=1000.0).write_row is False


def test_an_ended_window_is_summarised_once_and_the_client_starts_afresh() -> None:
    limited = budget()
    for _ in range(FREE + 4):
        limited.admit("client-a", now=1000.0)

    decision = limited.admit("client-a", now=1000.0 + WINDOW)

    assert decision.summaries == (SuppressedSummary("client-a", 4),)
    assert decision.write_row is True
    # The summary is not repeated.
    assert limited.admit("client-a", now=1000.0 + WINDOW + 1).summaries == ()


def test_a_window_with_nothing_suppressed_leaves_no_summary() -> None:
    limited = budget()
    for _ in range(FREE):
        limited.admit("client-a", now=1000.0)

    assert limited.admit("client-a", now=1000.0 + WINDOW).summaries == ()


def test_another_clients_refusal_folds_a_silent_clients_ended_window() -> None:
    limited = budget()
    for _ in range(FREE + 2):
        limited.admit("silent", now=1000.0)

    decision = limited.admit("other", now=1000.0 + WINDOW + 5)

    assert decision.summaries == (SuppressedSummary("silent", 2),)


def test_a_window_is_never_longer_than_its_length_when_many_others_ended_first() -> None:
    limited = budget()
    # More ended windows ahead of "late" than one call folds, so "late" is still tracked when it
    # is next seen after its own window ended: it must be summarised and restarted all the same.
    for number in range(audit_budget.MAX_SUMMARIES_PER_CALL + 5):
        for _ in range(FREE + 1):
            limited.admit(f"early-{number}", now=1000.0)
    for _ in range(FREE + 3):
        limited.admit("late", now=1001.0)

    decision = limited.admit("late", now=1001.0 + WINDOW)

    assert SuppressedSummary("late", 3) in decision.summaries
    assert decision.write_row is True


def test_a_client_evicted_for_room_is_summarised_not_forgotten() -> None:
    limited = budget(max_clients=2)
    for _ in range(FREE + 2):
        limited.admit("first", now=1000.0)
    limited.admit("second", now=1000.0)

    decision = limited.admit("third", now=1000.0)

    assert decision.summaries == (SuppressedSummary("first", 2),)


@pytest.mark.parametrize(
    ("path", "event_type"),
    [("/auth/session", AUDIT_EVENT_LOGIN), ("/fhir/Patient", AUDIT_EVENT_FHIR_SEARCH)],
)
def test_a_request_without_an_authorization_header_writes_no_audit_row(
    path: str, event_type: str
) -> None:
    app = migrated_development_app()
    client = TestClient(app)

    statuses = [client.get(path).status_code for _ in range(FREE * 3)]

    assert statuses == [401] * (FREE * 3)
    assert rows(app, event_type) == []
    failures = app.state.operational_metrics.snapshot()["failures"]
    assert failures["authorization_header_missing"] == FREE * 3


@pytest.mark.parametrize(
    ("path", "event_type"),
    [("/auth/session", AUDIT_EVENT_LOGIN), ("/fhir/Patient", AUDIT_EVENT_FHIR_SEARCH)],
)
def test_refused_tokens_are_written_up_to_the_budget_then_summarised_at_the_next_window(
    path: str, event_type: str, clock: Clock
) -> None:
    app = migrated_development_app(global_rate_limit_max_requests=1000)
    client = TestClient(app)
    refused = {"Authorization": "Basic FAKE-not-a-bearer-token"}

    # Control: a refused token is audited, as before, while the client is within its budget.
    assert client.get(path, headers=refused).status_code == 401
    assert [row.reason for row in rows(app, event_type)] == ["authentication_failed"]

    for _ in range(FREE + 6):
        assert client.get(path, headers=refused).status_code == 401
    written = rows(app, event_type)
    assert [row.reason for row in written] == ["authentication_failed"] * FREE
    # 1 + FREE + 6 refusals, FREE of them written: the other 7 are counted.
    clock.now += WINDOW

    assert client.get(path, headers=refused).status_code == 401

    after = rows(app, event_type)
    assert [row.reason for row in after[FREE:]] == [
        AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED,
        "authentication_failed",
    ]
    summary = after[FREE]
    assert summary.resource_id == "suppressed=7"
    assert summary.client_reference_hash == after[0].client_reference_hash
    assert summary.outcome == "failure"
    failures = app.state.operational_metrics.snapshot()["failures"]
    assert failures["audit_failure_suppressed"] == 7


def test_the_two_surfaces_keep_separate_budgets(clock: Clock) -> None:
    app = migrated_development_app(global_rate_limit_max_requests=1000)
    client = TestClient(app)
    refused = {"Authorization": "Basic FAKE-not-a-bearer-token"}

    for _ in range(FREE + 2):
        client.get("/auth/session", headers=refused)

    assert client.get("/fhir/Patient", headers=refused).status_code == 401
    assert len(rows(app, AUDIT_EVENT_FHIR_SEARCH)) == 1


def refuse_from(app, address: str, path: str = "/auth/session") -> int:
    client = TestClient(app, client=(address, 50000))
    return client.get(path, headers={"Authorization": "Basic FAKE-not-a-bearer-token"}).status_code


def test_rotating_through_an_ipv6_network_spends_one_budget(clock: Clock) -> None:
    app = migrated_development_app(global_rate_limit_max_requests=1000)

    for host in range(1, FREE * 3 + 1):
        assert refuse_from(app, f"2001:db8:1:2::{host:x}") == 401

    written = rows(app, AUDIT_EVENT_LOGIN)
    assert [row.reason for row in written] == ["authentication_failed"] * FREE
    # A written row keeps the address it came from, so the rows can still be told apart.
    assert len({row.client_reference_hash for row in written}) == FREE
    clock.now += WINDOW
    assert refuse_from(app, "2001:db8:1:2::ffff") == 401
    summary = rows(app, AUDIT_EVENT_LOGIN)[FREE]
    assert summary.reason == AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED
    assert summary.resource_id == f"suppressed={FREE * 2}"


def test_two_ipv6_networks_keep_separate_audit_budgets(clock: Clock) -> None:
    app = migrated_development_app(global_rate_limit_max_requests=1000)
    for host in range(1, FREE + 3):
        refuse_from(app, f"2001:db8:1:2::{host:x}")
    assert len(rows(app, AUDIT_EVENT_LOGIN)) == FREE

    assert refuse_from(app, "2001:db8:1:3::1") == 401

    assert len(rows(app, AUDIT_EVENT_LOGIN)) == FREE + 1
