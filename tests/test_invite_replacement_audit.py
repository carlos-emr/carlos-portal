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

"""The audit row left when a new invite replaces a patient's pending one.

Creating an invite for a patient who already has a pending invite revokes the older one, so only
the newest link can ever be used. `test_new_invite_replaces_older_pending_invite_for_patient`
pins the invite's status and who revoked it; here the trail is read: one `invite.revoke` row per
replaced invite, naming the staff member who made the new invite, the clinic, the patient and the
replaced invite, with the reason `replaced_by_new_invite`. An invite that was already revoked, or
that belongs to another patient, is not revoked again and leaves no row.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.invites import create_invite as store_invite
from carlos_patient_portal.models import PatientPortalAuditEvent, PatientPortalInvite
from tests.support import (
    IDENTITY_PROOF_SECRET,
    dev_admin_headers,
    migrated_development_app,
    seeded_identity_proof,
    seeded_invite_request,
)

CLINIC = "clinic-a"


def create_invite(client: TestClient, actor: str, **overrides: object) -> int:
    response = client.post(
        "/dev/admin/invites",
        headers=dev_admin_headers(actor=actor),
        json=seeded_invite_request(**overrides),
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def audit_rows(app, event_type: str) -> list[tuple]:
    """Every row of one event type, oldest first, as the whole row the trail keeps."""
    with app.state.session_factory() as session:
        return [
            (
                row.event_type,
                row.outcome,
                row.actor_type,
                row.actor,
                row.actor_id,
                row.clinic_id,
                row.demographic_no,
                row.invite_id,
                row.reason,
            )
            for row in session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type == event_type)
                .order_by(PatientPortalAuditEvent.id)
            )
        ]


def replaced(invite_id: int, actor: str, demographic_no: int = 1234) -> tuple:
    return (
        "invite.revoke",
        "success",
        "staff",
        actor,
        actor,
        CLINIC,
        demographic_no,
        invite_id,
        "replaced_by_new_invite",
    )


def test_a_replacing_invite_leaves_one_revoke_row_naming_who_replaced_the_older_one() -> None:
    app = migrated_development_app(clinic_id=CLINIC)
    client = TestClient(app)

    first = create_invite(client, "CarlosDoc")
    assert audit_rows(app, "invite.revoke") == []
    second = create_invite(client, "Admin example")

    assert second != first
    assert audit_rows(app, "invite.revoke") == [replaced(first, "Admin example")]
    assert len(audit_rows(app, "invite.create")) == 2


def test_only_the_pending_invite_is_replaced_each_time() -> None:
    app = migrated_development_app(clinic_id=CLINIC)
    client = TestClient(app)

    first = create_invite(client, "CarlosDoc")
    second = create_invite(client, "Admin example")
    third = create_invite(client, "Front Desk")

    assert third not in (first, second)
    # The first invite was revoked by the second, so the third replaces the second only.
    assert audit_rows(app, "invite.revoke") == [
        replaced(first, "Admin example"),
        replaced(second, "Front Desk"),
    ]


def test_an_invite_for_another_patient_is_not_replaced_and_leaves_no_row() -> None:
    app = migrated_development_app(clinic_id=CLINIC)
    client = TestClient(app)

    mine = create_invite(client, "CarlosDoc")
    other = create_invite(client, "Admin example", demographic_no=5678)

    assert other != mine
    assert audit_rows(app, "invite.revoke") == []
    listed = client.get(
        "/dev/admin/invites",
        headers=dev_admin_headers(),
        params={"demographic_no": 1234},
    ).json()
    assert [(invite["id"], invite["status"]) for invite in listed] == [(mine, "pending")]


def test_a_replacement_leaves_another_clinics_pending_invite_for_the_same_number_alone() -> None:
    app = migrated_development_app(clinic_id=CLINIC)
    client = TestClient(app)
    with app.state.session_factory.begin() as session:
        foreign_invite, _ = store_invite(
            session,
            1234,
            "Other Clinic Staff",
            identity_proof=seeded_identity_proof(),
            proof_secret=IDENTITY_PROOF_SECRET,
            clinic_id="clinic-b",
        )
        foreign = foreign_invite.id

    first = create_invite(client, "CarlosDoc")
    create_invite(client, "Admin example")

    # Only this clinic's pending invite is replaced; the other clinic's invite for the same
    # patient number stays pending and leaves no row.
    assert audit_rows(app, "invite.revoke") == [replaced(first, "Admin example")]
    with app.state.session_factory() as session:
        assert session.get(PatientPortalInvite, foreign).status == "pending"
