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

"""The mailbox sweeps refuse rows whose ownership or ciphertext no longer adds up.

Expiry and retention run without a person watching. When a copy's stored state contradicts its
owner or its single primary blob, the sweep raises and its transaction rolls back: nothing is
expired, deleted or re-counted on the strength of rows that cannot be trusted. All data is FAKE.
"""

import pytest
from sqlalchemy import delete, select, update

from carlos_patient_portal.mailbox import expire_batch, prune_terminal_copies
from carlos_patient_portal.mailbox_models import MailboxBlob, MailboxClinic, MailboxCopy
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalMyCarlosDevice
from tests.test_device_identity import portal  # noqa: F401 -- reused owned migrated fixture
from tests.test_mycarlos_mailbox import (
    NOW,
    VALUE,
    _picked_up_for_retention,
    _retention_snapshot,
    count,
    mailbox_factory,  # noqa: F401 -- reused fixture, through `factory` below
    store,
)

FAR_FUTURE = NOW + 30 * 86400
OTHER_DEVICE_KEY_ID = "F" * 43  # FAKE: the right length, matching no registered device


@pytest.fixture
def factory(request):
    """The mailbox suite's own SQLite mailbox (its `mailbox_factory`), under a shorter name."""
    return request.getfixturevalue("mailbox_factory")


def _owner_changed(factory, change):
    with factory() as session, session.begin():
        if change == "account moved to another clinic":
            session.execute(update(PatientPortalAccount).values(clinic_id="clinic-b"))
        else:
            session.execute(
                update(PatientPortalMyCarlosDevice)
                .where(PatientPortalMyCarlosDevice.device_key_id == VALUE.outer["device_key_id"])
                .values(device_key_id=OTHER_DEVICE_KEY_ID)
            )


@pytest.mark.parametrize("change", ["account moved to another clinic", "device key replaced"])
def test_retention_refuses_a_copy_whose_owner_no_longer_matches_and_deletes_nothing(
    factory, change
):
    _picked_up_for_retention(factory)
    _owner_changed(factory, change)
    before = _retention_snapshot(factory, include_copies=True)
    with pytest.raises(RuntimeError, match="Terminal copy lacks its owning identity"):
        prune_terminal_copies(factory, retention_days=1, clock=lambda: FAR_FUTURE)
    assert _retention_snapshot(factory, include_copies=True) == before
    with factory() as session:
        assert count(session, MailboxCopy) == 1


def test_expiry_refuses_a_waiting_copy_without_its_blob_and_leaves_it_waiting(factory):
    # The guard is `rowcount != 1`, but only a missing blob can happen: copy_id is the blob
    # table's primary key, so a copy never has two.
    store(factory)
    with factory() as session, session.begin():
        session.execute(delete(MailboxBlob))
        waiting_before = session.scalar(select(MailboxClinic.waiting_count))
    after_expiry = VALUE.outer["expires_at"] + 1
    with pytest.raises(RuntimeError, match="Waiting copy lacks its single primary blob"):
        expire_batch(factory, clinic_id="clinic-a", clock=lambda: after_expiry)
    with factory() as session:
        # Rolled back: still waiting, never stamped terminal, and the clinic's counters unchanged.
        assert session.scalar(select(MailboxCopy.status)) == "waiting"
        assert session.scalar(select(MailboxCopy.terminal_at)) is None
        assert session.scalar(select(MailboxClinic.waiting_count)) == waiting_before == 1
