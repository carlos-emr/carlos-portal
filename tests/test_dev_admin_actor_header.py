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
"""The development admin API's staff actor header, refused before any invite is written.

The actor named by the header goes into every audit row the call writes, so one the invite layer
would refuse (here: longer than the actor column allows) is a 400 at the door, with a fixed text
and nothing created, rather than an error after the request has started writing.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from carlos_patient_portal.invites import MAX_ACTOR_LENGTH
from carlos_patient_portal.models import PatientPortalInvite
from tests.support import dev_admin_headers, migrated_development_app, seeded_invite_request


@pytest.mark.parametrize("length", [MAX_ACTOR_LENGTH + 1, 4 * MAX_ACTOR_LENGTH])
def test_an_over_long_staff_actor_is_refused_and_creates_nothing(length: int) -> None:
    app = migrated_development_app()
    client = TestClient(app)

    response = client.post(
        "/dev/admin/invites",
        headers=dev_admin_headers(actor="F" * length),
        json=seeded_invite_request(),
    )

    assert (response.status_code, response.json()) == (400, {"detail": "invalid staff actor"})
    with app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(PatientPortalInvite)) == 0
    # The same request with an actor of the longest allowed length goes through.
    allowed = client.post(
        "/dev/admin/invites",
        headers=dev_admin_headers(actor="F" * MAX_ACTOR_LENGTH),
        json=seeded_invite_request(),
    )
    assert allowed.status_code == 201, allowed.text
