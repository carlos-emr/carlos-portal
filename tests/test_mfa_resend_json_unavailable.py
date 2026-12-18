"""A JSON MFA resend to a method the account cannot receive: the plain 400 and nothing sent.

The browser form of this refusal re-renders the MFA page and is tested elsewhere; the JSON answer
(an app's request, not a form) had no test. FAKE patient, FAKE numbers, an in-memory database.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select

from carlos_patient_portal.models import (
    AUDIT_EVENT_MFA_RESEND,
    AUDIT_OUTCOME_FAILURE,
    PatientPortalAccount,
    PatientPortalAuditEvent,
)
from tests.support import (
    STRONG_PASSWORD,
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    activate_seeded_patient_account,
    migrated_development_app,
)


def signed_in_part_way(phone_number: str | None):  # noqa: ANN201
    """A patient past the password step, waiting for the emailed code, with the given phone."""
    email_sender = RecordingPortalEmailSender()
    sms_sender = RecordingPortalSmsSender()
    app = migrated_development_app(email_sender=email_sender, sms_sender=sms_sender)
    client = TestClient(app)
    account_id = activate_seeded_patient_account(app, client)
    with app.state.session_factory() as session, session.begin():
        account = session.get(PatientPortalAccount, account_id)
        assert account is not None
        account.phone_number = phone_number
    login = client.post(
        "/auth/login", json={"username": "patient.user", "password": STRONG_PASSWORD}
    )
    assert login.status_code == 200
    return app, client, email_sender, sms_sender, login.json()["mfa_challenge_token"]


def resend_by_sms(client: TestClient, challenge_token: str):  # noqa: ANN201
    return client.post(
        "/auth/mfa/resend",
        json={"mfa_challenge_token": challenge_token, "mfa_delivery_method": "sms"},
    )


def resend_refusals(app) -> list[str | None]:  # noqa: ANN001
    with app.state.session_factory() as session:
        return list(
            session.scalars(
                select(PatientPortalAuditEvent.reason).where(
                    PatientPortalAuditEvent.event_type == AUDIT_EVENT_MFA_RESEND,
                    PatientPortalAuditEvent.outcome == AUDIT_OUTCOME_FAILURE,
                )
            )
        )


def test_a_json_resend_by_sms_without_a_phone_is_a_plain_400_and_sends_nothing() -> None:
    app, client, email_sender, sms_sender, challenge_token = signed_in_part_way(None)

    refused = resend_by_sms(client, challenge_token)

    assert refused.status_code == 400
    assert refused.json() == {"detail": "MFA delivery method is unavailable"}
    assert sms_sender.messages == []
    assert resend_refusals(app) == ["delivery_unavailable"]
    # The refusal ends nothing: the code already emailed still signs the patient in.
    verified = client.post(
        "/auth/mfa/verify",
        json={"mfa_challenge_token": challenge_token, "code": email_sender.messages[-1]["code"]},
    )
    assert verified.status_code == 200


def test_the_same_json_resend_with_a_phone_on_file_sends_the_code() -> None:
    # Control: the refusal above is for the missing phone, not for the request's shape.
    app, client, _, sms_sender, challenge_token = signed_in_part_way("+16135550199")

    sent = resend_by_sms(client, challenge_token)

    assert sent.status_code == 200
    assert len(sms_sender.messages) == 1
    assert resend_refusals(app) == []
