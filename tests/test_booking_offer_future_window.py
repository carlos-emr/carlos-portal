"""Pin the time window `require_future_slots` allows an offered booking time to fall in.

An offered time must start after `now` (a start exactly at `now` is already gone) and no later than
`now` plus `MAX_OFFER_HORIZON` (366 days; exactly 366 days is allowed). Every case passes `now`
explicitly: nothing here reads the real clock, so a boundary cannot drift with the day the suite
runs.

The function raises `ValueError` and its two messages are shown to CARLOS, so they are asserted
exactly.

Things this file cannot tell apart, because the function does not distinguish them either: the
order of the slots in the sequence (it asks "is any slot too early", then "is any slot too late"),
and which of several bad slots caused the refusal. `now` must be timezone-aware: a naive `now` is
a `TypeError` from the comparison, which one test records as today's behaviour, not a promise.
"""

import copy
from datetime import UTC, datetime, timedelta, timezone

import pytest

from carlos_patient_portal.booking_offers import (
    MAX_OFFER_HORIZON,
    OfferedSlotSpec,
    require_future_slots,
)

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
TOO_EARLY = "offered times must be in the future"
TOO_LATE = "offered times must start within 366 days"
MICROSECOND = timedelta(microseconds=1)


def slot(starts_at: datetime, slot_id: str = "FAKE-slot-1") -> OfferedSlotSpec:
    return OfferedSlotSpec(
        slot_id=slot_id, starts_at=starts_at, duration_minutes=30, visit_mode="in_person"
    )


def refusal(slots: list[OfferedSlotSpec], now: datetime = NOW) -> str:
    with pytest.raises(ValueError) as refused:
        require_future_slots(slots, now=now)
    return str(refused.value)


def test_the_horizon_is_366_days() -> None:
    assert MAX_OFFER_HORIZON == timedelta(days=366)


def test_a_time_after_now_and_inside_the_horizon_is_accepted() -> None:
    require_future_slots([slot(NOW + timedelta(days=30))], now=NOW)


def test_an_empty_list_has_nothing_to_refuse() -> None:
    require_future_slots([], now=NOW)


def test_a_time_starting_exactly_now_is_refused() -> None:
    assert refusal([slot(NOW)]) == TOO_EARLY


def test_a_time_one_microsecond_after_now_is_accepted() -> None:
    require_future_slots([slot(NOW + MICROSECOND)], now=NOW)


def test_a_time_before_now_is_refused() -> None:
    assert refusal([slot(NOW - timedelta(days=1))]) == TOO_EARLY


def test_a_time_exactly_at_the_horizon_is_accepted() -> None:
    require_future_slots([slot(NOW + MAX_OFFER_HORIZON)], now=NOW)


def test_a_time_one_microsecond_past_the_horizon_is_refused() -> None:
    assert refusal([slot(NOW + MAX_OFFER_HORIZON + MICROSECOND)]) == TOO_LATE


@pytest.mark.parametrize(
    ("now", "last_allowed_start"),
    [
        # No 29 February inside the span: 366 days is one year and one day.
        (datetime(2026, 3, 1, 12, 0, tzinfo=UTC), datetime(2027, 3, 2, 12, 0, tzinfo=UTC)),
        # 29 February 2028 inside the span: 366 days is exactly one calendar year.
        (datetime(2027, 6, 1, 12, 0, tzinfo=UTC), datetime(2028, 6, 1, 12, 0, tzinfo=UTC)),
    ],
    ids=["span-without-a-leap-day", "span-with-a-leap-day"],
)
def test_the_horizon_counts_366_days_whether_or_not_a_leap_day_falls_inside(
    now: datetime, last_allowed_start: datetime
) -> None:
    require_future_slots([slot(last_allowed_start)], now=now)
    assert refusal([slot(last_allowed_start + timedelta(seconds=1))], now=now) == TOO_LATE


def test_one_bad_time_among_good_ones_refuses_the_whole_list() -> None:
    good = slot(NOW + timedelta(days=2), "FAKE-good")
    assert refusal([good, slot(NOW, "FAKE-early"), good]) == TOO_EARLY
    assert refusal([good, slot(NOW + timedelta(days=400), "FAKE-late")]) == TOO_LATE


def test_a_list_with_a_time_too_early_and_one_too_late_names_the_early_one() -> None:
    late = slot(NOW + timedelta(days=400), "FAKE-late")
    early = slot(NOW - timedelta(days=1), "FAKE-early")
    assert refusal([late, early]) == TOO_EARLY


def test_a_time_in_another_offset_is_compared_as_the_same_instant() -> None:
    plus_five = timezone(timedelta(hours=5))
    same_instant = datetime(2026, 12, 10, 17, 0, tzinfo=plus_five)
    # 17:00 at +05:00 is 12:00 UTC: exactly now.
    assert same_instant.astimezone(UTC) == NOW
    assert refusal([slot(same_instant)]) == TOO_EARLY
    require_future_slots([slot(same_instant + MICROSECOND)], now=NOW)
    # The same wall clock at -05:00 is 22:00 UTC: five hours after, so accepted.
    minus_five = timezone(timedelta(hours=-5))
    require_future_slots([slot(datetime(2026, 12, 10, 17, 0, tzinfo=minus_five))], now=NOW)


def test_a_now_in_another_offset_gives_the_same_answers() -> None:
    now_plus_five = NOW.astimezone(timezone(timedelta(hours=5)))
    assert refusal([slot(NOW)], now=now_plus_five) == TOO_EARLY
    require_future_slots([slot(NOW + MICROSECOND)], now=now_plus_five)
    require_future_slots([slot(NOW + MAX_OFFER_HORIZON)], now=now_plus_five)
    assert refusal([slot(NOW + MAX_OFFER_HORIZON + MICROSECOND)], now=now_plus_five) == TOO_LATE


def test_a_start_without_an_offset_is_read_as_utc() -> None:
    naive_now = NOW.replace(tzinfo=None)
    assert refusal([slot(naive_now)]) == TOO_EARLY
    require_future_slots([slot(naive_now + MICROSECOND)], now=NOW)
    assert refusal([slot(naive_now + MAX_OFFER_HORIZON + MICROSECOND)]) == TOO_LATE


def test_a_now_without_an_offset_is_not_accepted() -> None:
    """Today's behaviour, not a promise: an aware start against a naive `now` is a TypeError."""
    with pytest.raises(TypeError):
        require_future_slots([slot(NOW + timedelta(days=1))], now=NOW.replace(tzinfo=None))


def test_a_refusal_leaves_the_slots_as_they_were() -> None:
    slots = [slot(NOW + timedelta(days=2), "FAKE-good"), slot(NOW, "FAKE-early")]
    before = copy.deepcopy(slots)

    refusal(slots)

    assert slots == before


def test_an_accepted_list_is_left_as_it_was_and_returns_nothing() -> None:
    slots = [slot(NOW + timedelta(days=2), "FAKE-one"), slot(NOW + timedelta(days=3), "FAKE-two")]
    before = copy.deepcopy(slots)

    assert require_future_slots(slots, now=NOW) is None
    assert slots == before
