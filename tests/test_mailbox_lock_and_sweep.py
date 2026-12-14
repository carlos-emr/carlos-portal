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
# ruff: noqa: F811  (the http_mailbox fixture is imported from test_mycarlos_mailbox_http)
"""The mailbox's own steps that the HTTP tests never reach: the lock refusing another clinic's
account or an unknown device, admission refusing a copy addressed to someone else or a clinic out
of event budget, a second termination of a copy, and the expiry sweep meeting a removed device.

Each calls the mailbox function directly against the seeded app of test_mycarlos_mailbox_http,
so the rows are real and only the HTTP layer is skipped. Synthetic keys and bytes only.
"""

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from carlos_patient_portal import mailbox
from carlos_patient_portal.mailbox_codec import MailboxRefusal, parse_upload
from carlos_patient_portal.mailbox_models import (
    MailboxBlob,
    MailboxClinic,
    MailboxCopy,
    MailboxEvent,
)
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalMyCarlosDevice
from tests.test_mycarlos_mailbox_http import (  # noqa: F401  (http_mailbox is a fixture)
    BODY,
    DEVICE,
    NOW,
    OUTER,
    http_mailbox,
)

UPLOAD = parse_upload(BODY)


def account_id(session):
    return session.scalar(select(PatientPortalAccount.id))


def lock(session, **changes):
    arguments = {"account_id": account_id(session), "device_key_id": DEVICE.device_key_id}
    return mailbox.mailbox_lock(session, **(arguments | changes))


def refusal(callable_, *args, **kwargs):
    with pytest.raises(MailboxRefusal) as caught:
        callable_(*args, **kwargs)
    return caught.value.code, caught.value.status


def held(session):
    """Copies by status, blobs, events by kind, and the clinic's waiting counters."""
    session.flush()  # the app's sessions do not autoflush, and these are read by query
    clinic = session.scalar(select(MailboxClinic))
    return {
        "copies": sorted(session.scalars(select(MailboxCopy.status))),
        "blobs": session.scalar(select(func.count()).select_from(MailboxBlob)),
        "events": sorted(session.scalars(select(MailboxEvent.kind))),
        "waiting": (clinic.waiting_count, clinic.waiting_bytes) if clinic else None,
    }


def admit(app):
    with app.state.session_factory() as session, session.begin():
        mailbox.admit_upload(
            session, lock(session), UPLOAD, now=NOW, limits=mailbox.DEFAULT_MAILBOX_LIMITS
        )


def test_the_lock_finds_nothing_for_another_clinic_or_an_unknown_account(http_mailbox):
    app, _client, _proxy = http_mailbox
    with app.state.session_factory() as session:
        # The account exists, but in clinic-a: a request scoped to clinic-b must not reach it.
        assert refusal(lock, session, clinic_id="clinic-b") == ("delivery_not_found", 404)
        assert refusal(lock, session, account_id=account_id(session) + 1000) == (
            "delivery_not_found",
            404,
        )
        # The account's own clinic is accepted, so the refusal above is the scope, not the account.
        assert lock(session, clinic_id="clinic-a").account.clinic_id == "clinic-a"


def test_the_lock_finds_nothing_for_a_device_key_the_account_does_not_hold(http_mailbox):
    app, _client, _proxy = http_mailbox
    with app.state.session_factory() as session:
        assert refusal(lock, session, device_key_id="FAKE-another-device-key") == (
            "delivery_not_found",
            404,
        )
        # Nothing was created for the refused request: no clinic counters, no quota rows.
        assert session.scalar(select(func.count()).select_from(MailboxClinic)) == 0


def test_admission_refuses_a_copy_addressed_to_another_recipient_and_stores_nothing(
    http_mailbox,
):
    app, _client, _proxy = http_mailbox
    with app.state.session_factory() as session, session.begin():
        m = lock(session)
        for other in (
            replace(m, recipient="FAKE-another-recipient"),
            replace(m, device=PatientPortalMyCarlosDevice(device_key_id="FAKE-other-key")),
        ):
            assert refusal(
                mailbox.admit_upload,
                session,
                other,
                UPLOAD,
                now=NOW,
                limits=mailbox.DEFAULT_MAILBOX_LIMITS,
            ) == ("delivery_not_found", 404)
        assert held(session) == {"copies": [], "blobs": 0, "events": [], "waiting": (0, 0)}


def test_admission_refuses_once_the_clinic_has_used_its_ordinary_event_bytes(http_mailbox):
    app, _client, _proxy = http_mailbox
    limits = replace(mailbox.DEFAULT_MAILBOX_LIMITS, ordinary_event_bytes=4096)
    with app.state.session_factory() as session, session.begin():
        lock(session).clinic.ordinary_event_bytes = 4096  # at the limit: no room for a copy
    # As in the route, the refusal ends its transaction, so nothing it touched is kept.
    with pytest.raises(MailboxRefusal) as caught:
        with app.state.session_factory() as session, session.begin():
            mailbox.admit_upload(session, lock(session), UPLOAD, now=NOW, limits=limits)
    assert (caught.value.code, caught.value.status) == ("mailbox_quota_exceeded", 429)
    with app.state.session_factory() as session, session.begin():
        assert held(session) == {"copies": [], "blobs": 0, "events": [], "waiting": (0, 0)}
        m = lock(session)
        assert m.clinic.reserved_terminal_bytes == 0
        # One byte of room is enough: the same upload is then admitted.
        m.clinic.ordinary_event_bytes = 4095
        answer, status = mailbox.admit_upload(session, m, UPLOAD, now=NOW, limits=limits)
        assert (status, answer["status"]) == (201, "waiting")


def test_terminating_a_copy_twice_changes_nothing_the_second_time(http_mailbox):
    app, _client, _proxy = http_mailbox
    admit(app)
    with app.state.session_factory() as session, session.begin():
        m = lock(session)
        copy = mailbox.copy_lock(session, m, OUTER["delivery_id"])
        mailbox.terminate(session, m, copy, status="expired", now=NOW + 1)
        after_first = held(session)
        assert after_first == {
            "copies": ["expired"],
            "blobs": 0,
            "events": ["expired"],
            "waiting": (0, 0),
        }
        # A copy that is no longer waiting has no blob, counter or reservation left to release.
        mailbox.terminate(session, m, copy, status="removed", now=NOW + 2)
        assert held(session) == after_first
        assert (copy.status, copy.terminal_at) == ("expired", NOW + 1)
        assert m.clinic.reserved_terminal_bytes == 0


def test_the_expiry_sweep_removes_a_removed_devices_copies_instead_of_expiring_them(
    http_mailbox,
):
    app, _client, _proxy = http_mailbox
    admit(app)
    with app.state.session_factory() as session, session.begin():
        device = session.scalar(select(PatientPortalMyCarlosDevice))
        device.status, device.removed_by = "removed", "patient"
        device.removed_at = datetime.fromtimestamp(NOW, tz=UTC)
    after_expiry = OUTER["expires_at"] + 1
    assert (
        mailbox.expire_batch(
            app.state.session_factory, clinic_id="clinic-a", clock=lambda: after_expiry
        )
        == 0
    )
    with app.state.session_factory() as session:
        # The device was removed, so its copy ends as "removed" with one device_removed event,
        # not as "expired", and its blob and counters are released all the same.
        assert held(session) == {
            "copies": ["removed"],
            "blobs": 0,
            "events": ["device_removed", "removed"],
            "waiting": (0, 0),
        }
    # A second sweep finds nothing waiting and records no second device_removed event.
    assert (
        mailbox.expire_batch(
            app.state.session_factory, clinic_id="clinic-a", clock=lambda: after_expiry + 60
        )
        == 0
    )
    with app.state.session_factory() as session:
        assert held(session)["events"] == ["device_removed", "removed"]


def test_the_expiry_sweep_expires_an_active_devices_copy_and_counts_it(http_mailbox):
    app, _client, _proxy = http_mailbox
    admit(app)
    # Not yet due: nothing is touched.
    assert (
        mailbox.expire_batch(app.state.session_factory, clinic_id="clinic-a", clock=lambda: NOW)
        == 0
    )
    with app.state.session_factory() as session:
        assert held(session)["copies"] == ["waiting"]
    assert (
        mailbox.expire_batch(
            app.state.session_factory, clinic_id="clinic-a", clock=lambda: OUTER["expires_at"]
        )
        == 1
    )
    with app.state.session_factory() as session:
        assert held(session) == {
            "copies": ["expired"],
            "blobs": 0,
            "events": ["expired"],
            "waiting": (0, 0),
        }
