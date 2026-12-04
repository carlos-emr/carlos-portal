# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""Three mailbox steps no other test reaches: the tombstone sweep's re-checks under its locks, a
pickup that records its request anchor, and the clinic event page's frozen byte limit.

The sweep (`prune_terminal_copies`) finds aged tombstones without locks and decides each one again
after locking it. These tests change the world in that gap, through a session factory that runs a
step just before the sweep opens its per-tombstone session: a concurrent sweep deleted the copy, an
event for the delivery is retained again, or the clock now reads one second before the tombstone is
due. Each time the sweep must keep what it would otherwise delete, and must not fail.

FAKE device, keys and sealed bytes only (the M4 contract fixtures).
"""

from __future__ import annotations

import pytest
from sqlalchemy import delete, insert, select

from carlos_patient_portal import mailbox
from carlos_patient_portal.mailbox import (
    accept_receipt,
    acknowledge_events,
    clinic_lock,
    events_page,
    prune_collected_events,
    prune_terminal_copies,
)
from carlos_patient_portal.mailbox_models import MailboxAnchor, MailboxCopy, MailboxEvent
from tests.test_device_identity import portal  # noqa: F401 -- reused owned migrated fixture
from tests.test_mycarlos_mailbox import (
    ASSERTION,
    LIMITS,
    NOW,
    RECEIPT,
    VALUE,
    count,
    mailbox_factory,  # noqa: F401 -- reused fixture, through `factory` below
    store,
    target,
)


@pytest.fixture
def factory(request):
    """The mailbox suite's own SQLite mailbox (its `mailbox_factory`), under a shorter name."""
    return request.getfixturevalue("mailbox_factory")


RETENTION_DAYS = 14
# The first instant the picked-up copy may go: past both its expiry and the audit horizon.
DUE = max(VALUE.outer["expires_at"], NOW + RETENTION_DAYS * 86400)


class RaceBeforeLock:
    """The real session factory, which runs `race` once, just before the sweep's second session.

    The sweep's first session finds the candidates; its second locks and decides the first one.
    """

    def __init__(self, factory, race):
        self.factory, self.race, self.opened = factory, race, 0

    def __call__(self):
        self.opened += 1
        if self.opened == 2:
            self.race(self.factory)
        return self.factory()


def picked_up(factory, *, request_anchor=None):
    """The fixture's copy picked up at NOW; its event then collected, as the sweep requires."""
    store(factory)
    with factory() as session, session.begin():
        accept_receipt(
            session,
            target(session),
            delivery_id=VALUE.outer["delivery_id"],
            compact=RECEIPT,
            request_assertion=ASSERTION,
            request_anchor=request_anchor,
            clock=lambda: NOW,
            limits=LIMITS,
        )


def collect_events(factory) -> list[dict]:
    """Acknowledge and prune every event; return the rows removed, to put one back later."""
    with factory() as session, session.begin():
        removed = [dict(row._mapping) for row in session.execute(select(MailboxEvent.__table__))]
        clinic = clinic_lock(session, "clinic-a")
        acknowledge_events(session, clinic, through=clinic.event_sequence)
        assert prune_collected_events(session, clinic) == len(removed)
    return removed


def copies(factory) -> int:
    with factory() as session:
        return count(session, MailboxCopy)


def test_the_sweep_deletes_a_due_tombstone_when_nothing_changed_before_its_lock(factory):
    picked_up(factory)
    collect_events(factory)
    racing = RaceBeforeLock(factory, lambda factory: None)

    assert prune_terminal_copies(racing, retention_days=RETENTION_DAYS, clock=lambda: DUE) == 1
    assert racing.opened == 2
    assert copies(factory) == 0


def test_a_tombstone_another_sweep_deleted_first_is_skipped_not_counted(factory):
    picked_up(factory)
    collect_events(factory)

    def other_sweep(factory):
        with factory() as session, session.begin():
            session.execute(delete(MailboxCopy))

    deleted = prune_terminal_copies(
        RaceBeforeLock(factory, other_sweep),
        retention_days=RETENTION_DAYS,
        clock=lambda: DUE,
    )

    assert deleted == 0
    assert copies(factory) == 0


def test_a_tombstone_whose_event_is_retained_again_before_the_lock_is_kept(factory):
    picked_up(factory)
    events = collect_events(factory)
    assert events

    def event_back(factory):
        with factory() as session, session.begin():
            session.execute(insert(MailboxEvent.__table__), events)

    deleted = prune_terminal_copies(
        RaceBeforeLock(factory, event_back),
        retention_days=RETENTION_DAYS,
        clock=lambda: DUE,
    )

    assert deleted == 0
    assert copies(factory) == 1


def test_a_tombstone_not_yet_due_by_the_clock_read_under_the_lock_is_kept(factory):
    picked_up(factory)
    collect_events(factory)
    # Found at DUE; under the lock the clock reads one second earlier (it was stepped back).
    readings = iter([DUE, DUE - 1])

    deleted = prune_terminal_copies(
        factory, retention_days=RETENTION_DAYS, clock=lambda: next(readings)
    )

    assert deleted == 0
    assert copies(factory) == 1
    # Read again at DUE, it goes.
    assert prune_terminal_copies(factory, retention_days=RETENTION_DAYS, clock=lambda: DUE) == 1


def test_a_pickup_with_a_request_anchor_keeps_it_beside_the_receipt_anchor(factory):
    request_anchor = "44" * 32
    picked_up(factory, request_anchor=request_anchor)

    with factory() as session:
        anchors = {
            row.proof_kind: row.vault_head_link
            for row in session.scalars(select(MailboxAnchor).order_by(MailboxAnchor.sequence))
        }
    assert anchors["request"] == request_anchor
    assert set(anchors) == {"receipt", "request"}


def test_a_pickup_without_a_request_anchor_keeps_only_the_receipt_anchor(factory):
    picked_up(factory)

    with factory() as session:
        kinds = list(session.scalars(select(MailboxAnchor.proof_kind)))
    assert kinds == ["receipt"]


def measured_as(monkeypatch, size: int) -> None:
    """Make the size check see `size` bytes for the event page, and only for it."""
    original = mailbox.json_bytes

    def measure(value):
        if isinstance(value, dict) and "events" in value:
            return b"x" * size
        return original(value)

    monkeypatch.setattr(mailbox, "json_bytes", measure)


@pytest.mark.parametrize(("size", "served"), [(1048576, True), (1048577, False)])
def test_the_event_page_is_served_at_its_byte_limit_and_refused_one_byte_past(
    factory, monkeypatch, size, served
):
    store(factory)
    measured_as(monkeypatch, size)

    with factory() as session, session.begin():
        clinic = clinic_lock(session, "clinic-a")
        if served:
            page = events_page(session, clinic, after=0, limit=25, now=NOW, limits=LIMITS)
            assert len(page["events"]) == clinic.event_sequence
        else:
            with pytest.raises(RuntimeError, match="Bounded event page exceeded"):
                events_page(session, clinic, after=0, limit=25, now=NOW, limits=LIMITS)
