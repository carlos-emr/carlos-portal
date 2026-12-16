"""`list_message_page` when no kind of message is listed: one empty first page, no query.

The Messages page never asks for this (it offers only the filters of the modules that are on and
falls back to "all"), so this is the function's own contract for a caller that does: prompts off
with the "bookings" filter, or both kinds off. An in-memory database; no account needed.
"""

import pytest

from carlos_patient_portal.message_list import MessagePage, list_message_page
from carlos_patient_portal.models import utc_now
from tests.support import migrated_development_app

EMPTY = MessagePage({}, {}, (), 1, 1, 0)


@pytest.mark.parametrize(
    ("message_filter", "prompts_on", "payment_requests_on"),
    [
        ("bookings", False, True),
        ("payments", True, False),
        ("all", False, False),
    ],
    ids=["bookings-with-prompts-off", "payments-with-payments-off", "both-off"],
)
def test_a_page_of_no_kind_is_one_empty_first_page(
    message_filter: str, prompts_on: bool, payment_requests_on: bool
) -> None:
    app = migrated_development_app()
    try:
        with app.state.session_factory() as session:
            page = list_message_page(
                session,
                1,
                now=utc_now(),
                message_filter=message_filter,
                page=3,
                prompts_on=prompts_on,
                payment_requests_on=payment_requests_on,
            )
    finally:
        app.state.database_engine.dispose()

    assert page == EMPTY


def test_the_same_filter_with_its_kind_on_is_queried_and_also_empty_for_no_rows() -> None:
    # Control: with the kind on, the same call goes through the query (the patient has no rows).
    app = migrated_development_app()
    try:
        with app.state.session_factory() as session:
            page = list_message_page(
                session, 1, now=utc_now(), message_filter="bookings", page=3, prompts_on=True
            )
    finally:
        app.state.database_engine.dispose()

    assert (page.order, page.total, page.page) == ((), 0, 1)
