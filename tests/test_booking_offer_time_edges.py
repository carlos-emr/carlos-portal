# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.

"""The edges of the offered-time rules that are read from the database, at a fixed "now".

- A pick that fell through (taken, or lapsed) after its prompt expired is told to the patient for
  a short while (`closed_after_expiry_notice`): from the expiry itself, for seven days after the
  result, and only for those two outcomes.
- An offered time that starts exactly now can no longer be picked (`current_offered_slots`), and
  the sweep of started times deletes it (`delete_offered_slots(started_before=now)`); one a
  microsecond later is still offered and kept.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.booking_offers import (
    CLOSED_AFTER_EXPIRY_NOTICE,
    OfferedSlotSpec,
    add_offered_slots,
    closed_after_expiry_notice,
    current_offered_slots,
    delete_offered_slots,
)
from carlos_patient_portal.models import (
    BOOKING_CHOICE_STATE_BOOKED,
    BOOKING_CHOICE_STATE_EXPIRED,
    BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE,
    BOOKING_CHOICE_STATE_WITHDRAWN,
    PatientPortalBookingChoice,
    PatientPortalBookingOfferedSlot,
    PatientPortalBookingPrompt,
)
from tests.support import activate_seeded_patient_account
from tests.test_booking_prompts import PATH, booking_app, headers, prompt_request

# A fixed clock, so that every edge is exact. The prompt expired three days before it, inside the
# seven days a fallen-through pick is told for; the seven-day edge moves the expiry further back.
NOW = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
EXPIRED_AT = NOW - timedelta(days=3)
TICK = timedelta(microseconds=1)


@pytest.fixture
def prompt() -> Iterator[tuple[object, int]]:
    """An app with one sent prompt that expired at EXPIRED_AT; yields (app, prompt id)."""
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    prompt_id = client.post(PATH, headers=headers(), json=prompt_request()).json()["id"]
    expire(app, prompt_id, EXPIRED_AT)
    yield app, prompt_id
    app.state.database_engine.dispose()


def expire(app, prompt_id: int, expires_at: datetime) -> None:  # noqa: ANN001
    with app.state.session_factory.begin() as session:
        row = session.get(PatientPortalBookingPrompt, prompt_id)
        row.created_at = expires_at - timedelta(days=30)
        row.expires_at = expires_at


def add_result(app, prompt_id: int, *, state: str, result_at: datetime) -> None:  # noqa: ANN001
    with app.state.session_factory.begin() as session:
        session.add(
            PatientPortalBookingChoice(
                prompt_id=prompt_id,
                clinic_id="clinic-a",
                slot_id="carlos:slot:edge",
                starts_at=NOW + timedelta(days=3),
                duration_minutes=30,
                visit_mode="phone",
                state=state,
                chosen_at=result_at - timedelta(hours=1),
                result_at=result_at,
            )
        )


def told(app, prompt_id: int) -> bool:  # noqa: ANN001
    with app.state.session_factory() as session:
        return (
            session.scalar(
                select(PatientPortalBookingPrompt.id).where(
                    PatientPortalBookingPrompt.id == prompt_id,
                    closed_after_expiry_notice(NOW),
                )
            )
            is not None
        )


# --- a pick that fell through after the expiry -------------------------------------------------


@pytest.mark.parametrize(
    ("result_at", "expected"),
    [
        (EXPIRED_AT - TICK, False),  # fell through while the prompt was still open
        (EXPIRED_AT, True),  # at the expiry itself
        (EXPIRED_AT + TICK, True),
    ],
)
def test_a_pick_is_told_only_when_it_fell_through_at_or_after_the_expiry(
    prompt,
    result_at: datetime,
    expected: bool,  # noqa: ANN001
) -> None:
    app, prompt_id = prompt
    add_result(app, prompt_id, state=BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE, result_at=result_at)
    assert told(app, prompt_id) is expected


@pytest.mark.parametrize(
    ("ago", "expected"),
    [
        (CLOSED_AFTER_EXPIRY_NOTICE - TICK, True),
        (CLOSED_AFTER_EXPIRY_NOTICE, False),  # seven days to the microsecond: no longer told
    ],
)
def test_a_pick_that_fell_through_is_told_for_seven_days_and_not_a_moment_more(
    prompt,
    ago: timedelta,
    expected: bool,  # noqa: ANN001
) -> None:
    app, prompt_id = prompt
    # Expired long enough ago that only the seven days decide.
    expire(app, prompt_id, NOW - timedelta(days=10))
    add_result(app, prompt_id, state=BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE, result_at=NOW - ago)
    assert told(app, prompt_id) is expected


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (BOOKING_CHOICE_STATE_SLOT_UNAVAILABLE, True),
        (BOOKING_CHOICE_STATE_EXPIRED, True),  # the pick lapsed with no answer from the clinic
        (BOOKING_CHOICE_STATE_BOOKED, False),  # booked has its own rule (the booked time)
        (BOOKING_CHOICE_STATE_WITHDRAWN, False),  # the patient's own doing: nothing to tell
    ],
)
def test_only_a_pick_taken_or_lapsed_is_told_after_the_expiry(
    prompt,
    state: str,
    expected: bool,  # noqa: ANN001
) -> None:
    app, prompt_id = prompt
    add_result(app, prompt_id, state=state, result_at=EXPIRED_AT + timedelta(hours=1))
    assert told(app, prompt_id) is expected


# --- an offered time that starts exactly now ---------------------------------------------------


def offer(app, prompt_id: int, *starts: tuple[str, datetime]) -> None:  # noqa: ANN001
    with app.state.session_factory.begin() as session:
        delete_offered_slots(session, prompt_id)
        add_offered_slots(
            session,
            prompt_id,
            [
                OfferedSlotSpec(
                    slot_id=slot_id, starts_at=starts_at, duration_minutes=30, visit_mode="phone"
                )
                for slot_id, starts_at in starts
            ],
        )


def offered_ids(app, prompt_id: int) -> list[str]:  # noqa: ANN001
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(PatientPortalBookingOfferedSlot.slot_id)
                .where(PatientPortalBookingOfferedSlot.prompt_id == prompt_id)
                .order_by(PatientPortalBookingOfferedSlot.position)
            )
        )


def test_a_time_starting_exactly_now_can_no_longer_be_picked(prompt) -> None:  # noqa: ANN001
    app, prompt_id = prompt
    offer(app, prompt_id, ("now", NOW), ("later", NOW + TICK), ("before", NOW - TICK))
    with app.state.session_factory() as session:
        current = current_offered_slots(session, prompt_id, now=NOW)
    assert [row.slot_id for row in current] == ["later"]


def test_the_started_sweep_deletes_a_time_starting_exactly_now_and_keeps_a_later_one(
    prompt,  # noqa: ANN001
) -> None:
    app, prompt_id = prompt
    offer(app, prompt_id, ("now", NOW), ("later", NOW + TICK), ("before", NOW - TICK))
    with app.state.session_factory.begin() as session:
        deleted = delete_offered_slots(session, prompt_id, started_before=NOW)
    assert deleted == 2
    assert offered_ids(app, prompt_id) == ["later"]


def test_deleting_one_time_by_its_id_leaves_the_others_in_order(prompt) -> None:  # noqa: ANN001
    app, prompt_id = prompt
    offer(
        app,
        prompt_id,
        ("a", NOW + timedelta(days=1)),
        ("b", NOW + timedelta(days=2)),
        ("c", NOW + timedelta(days=3)),
    )
    with app.state.session_factory.begin() as session:
        assert delete_offered_slots(session, prompt_id, slot_id="b") == 1
        assert delete_offered_slots(session, prompt_id, slot_id="missing") == 0
    assert offered_ids(app, prompt_id) == ["a", "c"]
