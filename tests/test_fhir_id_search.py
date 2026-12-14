from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from fhir.resources.bundle import Bundle

from carlos_patient_portal.interop import build_fhir_patient_id
from carlos_patient_portal.models import UNLOCK_SECRET_STATUS_ACTIVE, UNLOCK_SECRET_STATUS_PENDING
from carlos_patient_portal.unlock_secrets import (
    create_unlock_secret,
    publish_unlock_secret,
    revoke_unlock_secret,
)
from tests.support import (
    UNLOCK_SECRET_ENCRYPTION_SECRET,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    activate_seeded_patient_account,
    bearer_headers,
    migrated_development_app,
    sign_in_patient_api_session,
)
from tests.test_fhir_organization_practitioner_audit import (
    CLINIC,
    FOREIGN_PROVIDER_ID,
    FOREIGN_PROVIDER_NAME,
    OWN_PROVIDER_ID,
    OWN_PROVIDER_NAME,
    practitioner_id,
    signed_in_patient,
)


def test_document_id_search_preserves_compartment_visibility_and_single_result_paging() -> None:
    app = migrated_development_app(
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
        mycarlos_delivery_enabled=False,
        mycarlos_mailbox_enabled=False,
    )
    with TestClient(app) as client:
        activate_seeded_patient_account(app, client)
        headers = bearer_headers(sign_in_patient_api_session(client))
        ids = {}
        with app.state.session_factory() as session, session.begin():
            for name, clinic, patient, kind, status in [
                ("chosen", "default", 1234, "email", UNLOCK_SECRET_STATUS_ACTIVE),
                ("other-owned", "default", 1234, "email", UNLOCK_SECRET_STATUS_ACTIVE),
                ("pending", "default", 1234, "email", UNLOCK_SECRET_STATUS_PENDING),
                ("revoked", "default", 1234, "email", UNLOCK_SECRET_STATUS_ACTIVE),
                ("other-patient", "default", 5678, "email", UNLOCK_SECRET_STATUS_ACTIVE),
                ("other-clinic", "FAKE-other-clinic", 1234, "email", UNLOCK_SECRET_STATUS_ACTIVE),
                ("pdf", "default", 1234, "pdf", UNLOCK_SECRET_STATUS_ACTIVE),
            ]:
                record = create_unlock_secret(
                    session,
                    clinic_id=clinic,
                    demographic_no=patient,
                    secret_type=kind,
                    initial_status=status,
                    created_by="FAKE provider",
                    encryption_secret=UNLOCK_SECRET_ENCRYPTION_SECRET,
                    secret="FAKE private document passphrase",
                    label=f"FAKE {name}",
                    source_reference=f"FAKE-id-search-{name}",
                ).unlock_secret
                ids[name] = record.id
            revoke_unlock_secret(
                session,
                ids["revoked"],
                clinic_id="default",
                demographic_no=1234,
                revoked_by="FAKE provider",
            )

        def search(record_id, **parameters):
            response = client.get(
                "/fhir/DocumentReference",
                params={"_id": str(record_id), **parameters},
                headers=headers,
            )
            assert response.status_code == 200
            payload = response.json()
            assert payload["resourceType"] == "Bundle"
            Bundle(payload)
            assert "FAKE private document passphrase" not in response.text
            return payload

        chosen = search(ids["chosen"])
        assert chosen["total"] == 1
        assert [entry["resource"]["id"] for entry in chosen["entry"]] == [str(ids["chosen"])]
        assert chosen["entry"][0]["resource"]["description"] == "FAKE chosen"

        for selector in [
            ids["pending"],
            ids["revoked"],
            ids["other-patient"],
            ids["other-clinic"],
            ids["pdf"],
            max(ids.values()) + 100,
            "FAKE-not-numeric",
        ]:
            hidden = search(selector)
            assert hidden["total"] == 0
            assert hidden.get("entry", []) == []

        alternate_spelling = f"0{ids['chosen']}"
        assert search(alternate_spelling)["total"] == 0
        assert (
            client.get(f"/fhir/DocumentReference/{alternate_spelling}", headers=headers).status_code
            == 404
        )

        wrong_subject = "Patient/" + build_fhir_patient_id("default", 5678)
        mismatched = search(ids["chosen"], subject=wrong_subject)
        assert mismatched["total"] == 0
        assert mismatched.get("entry", []) == []

        beyond_only_result = search(ids["chosen"], _count=1, _offset=1)
        assert beyond_only_result["total"] == 1
        assert beyond_only_result.get("entry", []) == []
        links = {link["relation"]: link["url"] for link in beyond_only_result["link"]}
        assert "next" not in links
        assert parse_qs(urlsplit(links["previous"]).query) == {
            "_id": [str(ids["chosen"])],
            "_count": ["1"],
            "_offset": ["0"],
        }

        with app.state.session_factory() as session, session.begin():
            publish_unlock_secret(
                session,
                ids["pending"],
                clinic_id="default",
                demographic_no=1234,
                published_by="FAKE provider",
            )
        published = search(ids["pending"])
        assert published["total"] == 1
        assert [entry["resource"]["id"] for entry in published["entry"]] == [str(ids["pending"])]


def test_zero_count_returns_only_the_scoped_total_and_self_link() -> None:
    app, client, headers = signed_in_patient()
    with app.state.session_factory.begin() as session:
        # Two visible documents from one practitioner, plus the fixture's foreign patient
        # and a different clinic's document for the same demographic number.
        for clinic in (CLINIC, "other-clinic"):
            create_unlock_secret(
                session,
                clinic_id=clinic,
                demographic_no=1234,
                created_by=OWN_PROVIDER_NAME,
                created_by_id=OWN_PROVIDER_ID if clinic == CLINIC else "FAKE-other-clinic",
                encryption_secret=UNLOCK_SECRET_ENCRYPTION_SECRET,
                secret="FAKE private passphrase",
                source_reference="FAKE-count-document",
            )

    def check(resource, expected, **filters):
        params = {"_count": "0", **filters}
        response = client.get(f"/fhir/{resource}", headers=headers, params=params)
        assert response.status_code == 200
        bundle = response.json()
        Bundle(bundle)
        assert bundle["type"] == "searchset"
        assert bundle["total"] == expected
        assert bundle.get("entry", []) == []
        (self_link,) = bundle["link"]
        assert self_link["relation"] == "self"
        query = parse_qs(urlsplit(self_link["url"]).query)
        assert all(query[key] == [value] for key, value in params.items())

    for resource, total in (
        ("Patient", 1),
        ("Organization", 1),
        ("Practitioner", 1),
        ("DocumentReference", 2),
    ):
        check(resource, total)
        check(resource, total, _offset="17")
        check(resource, 0, _id="FAKE-not-issued")
        normal = client.get(f"/fhir/{resource}", headers=headers).json()
        check(resource, 1, _id=normal["entry"][0]["resource"]["id"])

    check("Practitioner", 0, _id=practitioner_id(FOREIGN_PROVIDER_NAME, FOREIGN_PROVIDER_ID))
    check("DocumentReference", 0, subject="Patient/" + build_fhir_patient_id(CLINIC, 5678))
    check("DocumentReference", 2, subject="Patient/" + build_fhir_patient_id(CLINIC, 1234))
