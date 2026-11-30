# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""A booking prompt whose retry loses the insert race still answers as a retry (FAKE data only)."""

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal import booking_prompts
from carlos_patient_portal.models import (
    OUTBOX_KIND_BOOKING_PROMPT,
    PatientPortalBookingPrompt,
    PatientPortalOutboundDelivery,
)
from tests.support import activate_seeded_patient_account
from tests.test_booking_prompts import PATH, booking_app, headers, prompt_request


def test_a_retry_that_loses_the_insert_race_returns_the_prompt_the_first_request_made(
    monkeypatch,
) -> None:
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    real_lookup = booking_prompts._prompt_for_operation
    lookups: list[str] = []

    def lookup(session, *, clinic_id, operation_id):
        lookups.append(operation_id)
        # The first two lookups are each request's check before inserting. Reading "nothing" on
        # the second one is the retry that sent while the first was still in flight: it goes on to
        # insert, loses to the unique operation id, and must read the first request's prompt.
        if len(lookups) <= 2:
            return None
        return real_lookup(session, clinic_id=clinic_id, operation_id=operation_id)

    monkeypatch.setattr(booking_prompts, "_prompt_for_operation", lookup)

    first = client.post(PATH, headers=headers(), json=prompt_request())
    raced = client.post(PATH, headers=headers(), json=prompt_request())

    assert first.status_code == 201
    assert first.json()["created"] is True
    assert raced.status_code == 201
    assert raced.json()["created"] is False
    assert raced.json()["id"] == first.json()["id"]
    # The second lookup said "none"; the third, after the lost insert, found the first prompt.
    assert len(lookups) == 3
    with app.state.session_factory() as session:
        prompts = list(session.scalars(select(PatientPortalBookingPrompt)))
        notices = list(
            session.scalars(
                select(PatientPortalOutboundDelivery).where(
                    PatientPortalOutboundDelivery.kind == OUTBOX_KIND_BOOKING_PROMPT
                )
            )
        )
    assert [prompt.id for prompt in prompts] == [first.json()["id"]]
    assert [notice.booking_prompt_id for notice in notices] == [first.json()["id"]]


def test_a_retry_that_lost_the_race_to_a_different_prompt_is_still_refused(monkeypatch) -> None:
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    real_lookup = booking_prompts._prompt_for_operation
    lookups: list[str] = []

    def lookup(session, *, clinic_id, operation_id):
        lookups.append(operation_id)
        if len(lookups) <= 2:
            return None
        return real_lookup(session, clinic_id=clinic_id, operation_id=operation_id)

    monkeypatch.setattr(booking_prompts, "_prompt_for_operation", lookup)

    assert client.post(PATH, headers=headers(), json=prompt_request()).status_code == 201
    changed = client.post(PATH, headers=headers(), json=prompt_request(urgency="routine"))

    # Same operation id, different content: the race does not turn it into a second prompt.
    assert changed.status_code == 409
    assert changed.json() == {"detail": "operation id was used for a different booking prompt"}
    with app.state.session_factory() as session:
        assert len(list(session.scalars(select(PatientPortalBookingPrompt)))) == 1
