"""Pin `booking_prompt_state`: the state CARLOS and the patient see for a booking prompt.

The stored status is returned unchanged, except that a sent, read or declined-all prompt whose
expiry has been reached reads as "expired" (a state that is never stored). Withdrawn, booked and
choice-pending prompts are never reported as expired: a booked prompt stays booked, and a patient
waiting on CARLOS keeps waiting until CARLOS answers. An expiry exactly at `now` is already past.

Every case passes `now` explicitly, so no boundary depends on the real clock. The one case that
omits it checks only that the default clock is accepted and a known state comes back.

What this file does not pin: a naive `now` (the comparison raises `TypeError`, as in
`require_future_slots`), and a stored status outside the table's list (the function would return
it unchanged before its expiry and "expired" after, but the table never stores one).
"""

import re
from datetime import UTC, datetime, timedelta, timezone

import pytest

from carlos_patient_portal.booking_prompts import booking_prompt_state
from carlos_patient_portal.models import (
    BOOKING_PROMPT_STATE_EXPIRED,
    BOOKING_PROMPT_STATUS_BOOKED,
    BOOKING_PROMPT_STATUS_CHOICE_PENDING,
    BOOKING_PROMPT_STATUS_DECLINED_ALL,
    BOOKING_PROMPT_STATUS_READ,
    BOOKING_PROMPT_STATUS_SENT,
    BOOKING_PROMPT_STATUS_WITHDRAWN,
    PatientPortalBookingPrompt,
)

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)

# Statuses expiry may override, and the ones it never does.
EXPIRING = ("sent", "read", "declined_all")
NEVER_EXPIRING = ("withdrawn", "choice_pending", "booked")


def prompt(status: str, expires_at: datetime) -> PatientPortalBookingPrompt:
    return PatientPortalBookingPrompt(status=status, expires_at=expires_at)


def quoted_names(sql: str) -> set[str]:
    """Every single-quoted name in a SQL fragment: a name with a digit or capital is not skipped."""
    return set(re.findall(r"'([^']+)'", sql))


def stored_statuses() -> set[str]:
    """The statuses the table accepts, read from its own check constraint."""
    for constraint in PatientPortalBookingPrompt.__table__.constraints:
        if constraint.name == "ck_pp_booking_prompts_status":
            return quoted_names(str(constraint.sqltext))
    raise AssertionError("the status check constraint was not found")


def test_the_name_reader_keeps_names_with_digits_and_capital_letters() -> None:
    # The completeness check below is only as good as this reader: a name it drops would let a new
    # status past it unnoticed.
    sql = "status in ('sent', 'no_show', 'no_show2', 'Rescheduled')"
    assert quoted_names(sql) == {"sent", "no_show", "no_show2", "Rescheduled"}


def test_the_two_groups_cover_every_status_the_table_accepts() -> None:
    # A status added to the table without a row here fails this, so it cannot slip past unpinned.
    assert set(EXPIRING) | set(NEVER_EXPIRING) == stored_statuses()
    assert not set(EXPIRING) & set(NEVER_EXPIRING)


def test_the_status_constants_are_the_strings_the_table_stores() -> None:
    assert {
        BOOKING_PROMPT_STATUS_SENT: "sent",
        BOOKING_PROMPT_STATUS_READ: "read",
        BOOKING_PROMPT_STATUS_DECLINED_ALL: "declined_all",
        BOOKING_PROMPT_STATUS_WITHDRAWN: "withdrawn",
        BOOKING_PROMPT_STATUS_CHOICE_PENDING: "choice_pending",
        BOOKING_PROMPT_STATUS_BOOKED: "booked",
    } == {status: status for status in EXPIRING + NEVER_EXPIRING}
    assert BOOKING_PROMPT_STATE_EXPIRED == "expired"


@pytest.mark.parametrize("status", EXPIRING + NEVER_EXPIRING)
def test_a_prompt_that_has_not_expired_keeps_its_stored_status(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW + timedelta(days=1)), now=NOW) == status


@pytest.mark.parametrize("status", EXPIRING)
def test_a_sent_read_or_declined_prompt_past_its_expiry_reads_as_expired(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW - timedelta(days=1)), now=NOW) == "expired"


@pytest.mark.parametrize("status", NEVER_EXPIRING)
def test_a_withdrawn_booked_or_choice_pending_prompt_is_never_reported_as_expired(
    status: str,
) -> None:
    long_past = NOW - timedelta(days=400)
    assert booking_prompt_state(prompt(status, long_past), now=NOW) == status


@pytest.mark.parametrize("status", EXPIRING)
def test_an_expiry_exactly_at_now_is_already_expired(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW), now=NOW) == "expired"


@pytest.mark.parametrize("status", EXPIRING)
def test_an_expiry_one_microsecond_after_now_has_not_expired(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW + MICROSECOND), now=NOW) == status


@pytest.mark.parametrize("status", EXPIRING)
def test_an_expiry_one_microsecond_before_now_has_expired(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW - MICROSECOND), now=NOW) == "expired"


@pytest.mark.parametrize("status", NEVER_EXPIRING)
def test_a_never_expiring_status_is_unchanged_exactly_at_the_expiry(status: str) -> None:
    assert booking_prompt_state(prompt(status, NOW), now=NOW) == status


def test_an_expiry_in_another_offset_is_compared_as_the_same_instant() -> None:
    plus_five = timezone(timedelta(hours=5))
    same_instant = datetime(2026, 12, 10, 17, 0, tzinfo=plus_five)
    # 17:00 at +05:00 is 12:00 UTC: exactly now, so already expired.
    assert same_instant.astimezone(UTC) == NOW
    assert booking_prompt_state(prompt("sent", same_instant), now=NOW) == "expired"
    assert booking_prompt_state(prompt("sent", same_instant + MICROSECOND), now=NOW) == "sent"
    # The same wall clock at -05:00 is 22:00 UTC: ten hours after now, so not expired.
    minus_five = timezone(timedelta(hours=-5))
    later = datetime(2026, 12, 10, 17, 0, tzinfo=minus_five)
    assert booking_prompt_state(prompt("read", later), now=NOW) == "read"


def test_a_now_in_another_offset_gives_the_same_answers() -> None:
    now_plus_five = NOW.astimezone(timezone(timedelta(hours=5)))
    assert booking_prompt_state(prompt("sent", NOW), now=now_plus_five) == "expired"
    assert booking_prompt_state(prompt("sent", NOW + MICROSECOND), now=now_plus_five) == "sent"


def test_an_expiry_without_an_offset_is_read_as_utc() -> None:
    naive_now = NOW.replace(tzinfo=None)
    assert booking_prompt_state(prompt("sent", naive_now), now=NOW) == "expired"
    assert booking_prompt_state(prompt("sent", naive_now + MICROSECOND), now=NOW) == "sent"


@pytest.mark.parametrize("status", EXPIRING + NEVER_EXPIRING)
def test_leaving_out_now_uses_the_clock_and_returns_a_known_state(status: str) -> None:
    # Only that the default clock is accepted: nothing here depends on what the time is. A
    # far-future expiry makes the answer the stored status whatever day the suite runs.
    far_future = datetime(2999, 1, 1, tzinfo=UTC)
    assert booking_prompt_state(prompt(status, far_future)) == status
