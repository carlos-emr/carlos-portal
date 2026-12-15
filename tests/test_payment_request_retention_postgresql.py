# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""The payment request retention purge on PostgreSQL, the production database.

`test_payment_request_retention.py` runs on SQLite. These cases cover what only PostgreSQL decides:
the comparison of `timestamptz` columns with an aware cutoff, the row count of a `DELETE ... IN`
that CARLOS reads back, and the `ON DELETE SET NULL` of a replacement's link. Each test migrates its
own disposable schema; the shared database is never truncated.
"""

from collections.abc import Iterator
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateSchema, DropSchema

from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalPaymentRequest
from carlos_patient_portal.payment_request_retention import purge_retained_payment_requests
from tests.support import upgrade_to_head
from tests.test_payment_request_retention import (
    CUTOFF,
    DAY,
    NOW,
    add_request,
    purge,
    purge_events,
    remaining_ids,
)
from tests.test_postgresql_integration import POSTGRES_URL

pytestmark = pytest.mark.skipif(
    POSTGRES_URL is None,
    reason="PORTAL_TEST_POSTGRES_URL is required for PostgreSQL integration tests",
)


@pytest.fixture
def retention_postgresql() -> Iterator[tuple[Engine, int]]:
    """A migrated, owned schema and one account to attach the requests to."""
    assert POSTGRES_URL is not None
    schema = f"retention_test_{uuid4().hex}"
    admin_engine = create_engine(POSTGRES_URL)
    engine = create_engine(POSTGRES_URL, connect_args={"options": f"-csearch_path={schema}"})
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(CreateSchema(schema))
        created = True
        upgrade_to_head(engine)
        with Session(engine) as session, session.begin():
            account = PatientPortalAccount(
                clinic_id="clinic-a",
                demographic_no=1234,
                username="fake.retention",
                email="fake.retention@example.test",
                password_hash="FAKE-unused-password-hash",
                status="active",
            )
            session.add(account)
            session.flush()
            account_id = account.id
        yield engine, account_id
    finally:
        engine.dispose()
        try:
            if created:
                with admin_engine.begin() as connection:
                    connection.execute(DropSchema(schema, cascade=True))
        finally:
            admin_engine.dispose()


def test_a_paid_request_past_the_window_goes_and_one_inside_it_and_an_open_one_stay(
    retention_postgresql,
) -> None:
    engine, account_id = retention_postgresql
    with Session(engine) as session, session.begin():
        old_paid = add_request(session, account_id, 1, "paid", CUTOFF - DAY)
        new_paid = add_request(session, account_id, 2, "paid", CUTOFF + DAY)
        old_withdrawn = add_request(session, account_id, 3, "withdrawn", CUTOFF - DAY)
        old_expired = add_request(session, account_id, 4, "read", CUTOFF - DAY)
        still_open = add_request(session, account_id, 5, "sent", NOW + 30 * DAY)

    result = purge(engine)

    assert (result.paid, result.withdrawn, result.expired) == (1, 1, 1)
    assert remaining_ids(engine) == {new_paid, still_open}
    assert {old_paid, old_withdrawn, old_expired}.isdisjoint(remaining_ids(engine))
    events = purge_events(engine)
    assert [event.reason for event in events] == ["paid=1 withdrawn=1 expired=1"]
    assert purge(engine).total == 0
    assert len(purge_events(engine)) == 1


def test_a_dry_run_counts_what_a_live_run_would_delete_and_writes_nothing(
    retention_postgresql,
) -> None:
    engine, account_id = retention_postgresql
    with Session(engine) as session, session.begin():
        for serial in range(3):
            add_request(session, account_id, serial, "paid", CUTOFF - DAY)
        kept = add_request(session, account_id, 9, "paid", CUTOFF + DAY)

    with Session(engine) as session, session.begin():
        dry = purge_retained_payment_requests(
            session, retention_years=7, batch_size=2, dry_run=True, now=NOW
        )

    assert dry.total == 2  # one batch, not the three that are due
    assert len(remaining_ids(engine)) == 4
    assert purge_events(engine) == []
    assert purge(engine, batch_size=2).total == 2
    assert kept in remaining_ids(engine)


def test_a_withdrawn_request_the_job_replaced_is_deleted_and_its_replacement_kept(
    retention_postgresql,
) -> None:
    engine, account_id = retention_postgresql
    with Session(engine) as session, session.begin():
        predecessor = add_request(session, account_id, 1, "withdrawn", CUTOFF - 10 * DAY)
        replacement = add_request(
            session, account_id, 2, "sent", NOW + 30 * DAY, replaces_request_id=predecessor
        )

    result = purge(engine)

    assert (result.paid, result.withdrawn, result.expired) == (0, 1, 0)
    assert remaining_ids(engine) == {replacement}
    with Session(engine) as session:
        kept = session.scalars(
            select(PatientPortalPaymentRequest).where(PatientPortalPaymentRequest.id == replacement)
        ).one()
        # PostgreSQL applied ON DELETE SET NULL.
        assert kept.replaces_request_id is None


def test_the_scheduled_cleanup_reports_and_then_deletes_payment_requests(
    retention_postgresql,
) -> None:
    engine, account_id = retention_postgresql
    with Session(engine) as session, session.begin():
        add_request(session, account_id, 1, "paid", CUTOFF - DAY)
        add_request(session, account_id, 2, "paid", CUTOFF + DAY)

    before = NOW - 30 * DAY
    with Session(engine) as session, session.begin():
        dry = cleanup_transient_auth_rows(
            session, before=before, now=NOW, dry_run=True, payment_request_retention_years=7
        )
    assert dry.payment_requests == 1
    assert len(remaining_ids(engine)) == 2

    with Session(engine) as session, session.begin():
        live = cleanup_transient_auth_rows(
            session, before=before, now=NOW, payment_request_retention_years=7
        )
    assert live.payment_requests == 1
    assert len(remaining_ids(engine)) == 1
