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

"""What the audit trail says about a patient's Organization and Practitioner reads and searches.

Every FHIR read and search by a signed-in patient leaves one row naming who asked, which
resource type, which id and how it ended. The Patient and DocumentReference routes are pinned
elsewhere; here the Organization and Practitioner routes are read row by row: the event type, the
outcome, the reason, the resource type and id, and the account, clinic and patient the row names.
A refused read (a clinic or a provider that is not the patient's own) is a 404 for the patient and
still leaves its row, because the row is committed before the refusal unwinds the request.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.interop import (
    build_fhir_organization_id,
    build_fhir_patient_id,
    build_fhir_practitioner_id,
)
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalAuditEvent
from carlos_patient_portal.unlock_secrets import create_unlock_secret
from tests.support import (
    UNLOCK_SECRET_ENCRYPTION_SECRET,
    activate_seeded_patient_account,
    bearer_headers,
    migrated_development_app,
    sign_in_patient_api_session,
)

CLINIC = "clinic-a"
OWN_PROVIDER_NAME = "FAKE provider own"
OWN_PROVIDER_ID = "FAKE-provider-own"
FOREIGN_PROVIDER_NAME = "FAKE provider foreign"
FOREIGN_PROVIDER_ID = "FAKE-provider-foreign"


def signed_in_patient():
    """The seeded patient (number 1234) of clinic-a, signed in for the API, with one provider of
    their own and one that wrote to another patient (number 5678)."""
    app = migrated_development_app(clinic_id=CLINIC, clinic_name="Example Clinic")
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    headers = bearer_headers(sign_in_patient_api_session(client))
    with app.state.session_factory() as session, session.begin():
        for demographic_no, name, provider_id in (
            (1234, OWN_PROVIDER_NAME, OWN_PROVIDER_ID),
            (5678, FOREIGN_PROVIDER_NAME, FOREIGN_PROVIDER_ID),
        ):
            create_unlock_secret(
                session,
                clinic_id=CLINIC,
                demographic_no=demographic_no,
                created_by=name,
                created_by_id=provider_id,
                encryption_secret=UNLOCK_SECRET_ENCRYPTION_SECRET,
                secret="FAKE private passphrase",
                source_reference=f"FAKE-audit-{provider_id}",
            )
    return app, client, headers


def practitioner_id(name: str, provider_id: str) -> str:
    return build_fhir_practitioner_id(clinic_id=CLINIC, name=name, provider_id=provider_id)


def fhir_rows(app) -> list[tuple]:
    """Every FHIR audit row, oldest first, as the whole row the trail keeps."""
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
                row.account_id,
                row.resource_type,
                row.resource_id,
                row.reason,
            )
            for row in session.scalars(
                select(PatientPortalAuditEvent)
                .where(PatientPortalAuditEvent.event_type.like("fhir.%"))
                .order_by(PatientPortalAuditEvent.id)
            )
        ]


def row_for(
    app,
    *,
    event_type: str,
    outcome: str,
    resource_type: str,
    resource_id: str,
    reason: str,
) -> tuple:
    """The row the trail must hold for the seeded patient's own account."""
    with app.state.session_factory() as session:
        account = session.scalar(select(PatientPortalAccount))
    assert (account.clinic_id, account.demographic_no) == (CLINIC, 1234)
    return (
        event_type,
        outcome,
        "patient",
        account.username,
        str(account.id),
        CLINIC,
        1234,
        account.id,
        resource_type,
        resource_id,
        reason,
    )


def test_an_organization_search_is_audited_under_the_id_it_asked_for() -> None:
    app, client, headers = signed_in_patient()
    own = build_fhir_organization_id(CLINIC)
    asked = build_fhir_organization_id("clinic-b")

    plain = client.get("/fhir/Organization", headers=headers)
    # A search for an id that is not this clinic's finds nothing; its row names the id asked for,
    # as a Practitioner search's does, so the trail shows what was looked up.
    other = client.get("/fhir/Organization", params={"_id": asked}, headers=headers)

    assert (plain.json()["total"], other.json()["total"]) == (1, 0)

    def expected(resource_id: str) -> tuple:
        return row_for(
            app,
            event_type="fhir.search",
            outcome="success",
            resource_type="Organization",
            resource_id=resource_id,
            reason="search",
        )

    assert fhir_rows(app) == [expected(own), expected(asked)]


def test_an_organization_read_of_the_clinics_own_organization_is_audited_as_a_read() -> None:
    app, client, headers = signed_in_patient()
    own = build_fhir_organization_id(CLINIC)

    response = client.get(f"/fhir/Organization/{own}", headers=headers)

    assert response.status_code == 200
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.read",
            outcome="success",
            resource_type="Organization",
            resource_id=own,
            reason="read",
        )
    ]


def test_an_organization_read_of_another_clinic_is_a_404_that_still_leaves_its_row() -> None:
    app, client, headers = signed_in_patient()
    foreign = build_fhir_organization_id("clinic-b")

    response = client.get(f"/fhir/Organization/{foreign}", headers=headers)

    assert response.status_code == 404
    # The row is committed before the refusal unwinds the request, and names what was asked for.
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.read",
            outcome="failure",
            resource_type="Organization",
            resource_id=foreign,
            reason="not_found",
        )
    ]


def test_a_practitioner_search_without_an_id_is_audited_under_the_patient() -> None:
    app, client, headers = signed_in_patient()

    response = client.get("/fhir/Practitioner", headers=headers)

    assert response.json()["total"] == 1
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.search",
            outcome="success",
            resource_type="Practitioner",
            resource_id=f"Patient/{build_fhir_patient_id(CLINIC, 1234)}",
            reason="search",
        )
    ]


def test_a_practitioner_search_by_id_is_audited_under_that_id() -> None:
    app, client, headers = signed_in_patient()
    own = practitioner_id(OWN_PROVIDER_NAME, OWN_PROVIDER_ID)
    foreign = practitioner_id(FOREIGN_PROVIDER_NAME, FOREIGN_PROVIDER_ID)

    found = client.get("/fhir/Practitioner", params={"_id": own}, headers=headers)
    missed = client.get("/fhir/Practitioner", params={"_id": foreign}, headers=headers)

    assert (found.json()["total"], missed.json()["total"]) == (1, 0)
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.search",
            outcome="success",
            resource_type="Practitioner",
            resource_id=asked,
            reason="search",
        )
        for asked in (own, foreign)
    ]


def test_a_practitioner_read_of_the_patients_own_provider_is_audited_as_a_read() -> None:
    app, client, headers = signed_in_patient()
    own = practitioner_id(OWN_PROVIDER_NAME, OWN_PROVIDER_ID)

    response = client.get(f"/fhir/Practitioner/{own}", headers=headers)

    assert response.status_code == 200
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.read",
            outcome="success",
            resource_type="Practitioner",
            resource_id=own,
            reason="read",
        )
    ]


def test_a_practitioner_read_of_another_patients_provider_is_a_404_with_its_row() -> None:
    app, client, headers = signed_in_patient()
    foreign = practitioner_id(FOREIGN_PROVIDER_NAME, FOREIGN_PROVIDER_ID)

    response = client.get(f"/fhir/Practitioner/{foreign}", headers=headers)

    assert response.status_code == 404
    assert FOREIGN_PROVIDER_NAME not in response.text
    assert fhir_rows(app) == [
        row_for(
            app,
            event_type="fhir.read",
            outcome="failure",
            resource_type="Practitioner",
            resource_id=foreign,
            reason="not_found",
        )
    ]
