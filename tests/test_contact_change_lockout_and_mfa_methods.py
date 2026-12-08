# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
"""Three pieces of account logic that no test named: a confirmed contact change, the end of an
automated lockout, and the sign-in code channels an account offers.

`apply_confirmed_contact_change` is the single place where a patient's new email and phone take
effect, so it is also where every credential that depended on the old ones must stop working. The
lockout tests pin the one configuration value (0) that turns the time limit off, and the exact
moment a limit ends. `available_mfa_delivery_methods` decides which channels a patient can be
offered at the sign-in code step. All data is synthetic.
"""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from carlos_patient_portal.account_settings import apply_confirmed_contact_change
from carlos_patient_portal.auth import (
    AUTH_LOCKED_BY_AUTOMATION,
    automation_lock_has_expired,
    available_mfa_delivery_methods,
)
from carlos_patient_portal.database import create_portal_engine
from carlos_patient_portal.models import (
    AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE,
    AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_CONFIRM,
    AUDIT_OUTCOME_SUCCESS,
    CONTACT_REVIEW_DECISION_SUPERSEDED,
    MFA_CHALLENGE_STATUS_CANCELLED,
    MFA_CHALLENGE_STATUS_PENDING,
    MFA_CHALLENGE_STATUS_VERIFIED,
    PASSWORD_RESET_STATUS_PENDING,
    PASSWORD_RESET_STATUS_REVOKED,
    PASSWORD_RESET_STATUS_USED,
    SESSION_REVOKED_REASON_CONTACT_CHANGE,
    SESSION_REVOKED_REASON_LOGOUT,
    PatientPortalAccount,
    PatientPortalAuditEvent,
    PatientPortalContactReviewRequest,
    PatientPortalEmailChangeRequest,
    PatientPortalMfaChallenge,
    PatientPortalPasswordResetToken,
    PatientPortalSession,
)
from carlos_patient_portal.runtime import auth_policy_from_settings
from tests.support import development_settings, upgrade_to_head

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
CREATED = NOW - timedelta(hours=1)
LATER = NOW + timedelta(hours=1)


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite hands datetimes back naive; the values written were UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


@pytest.fixture
def engine(tmp_path):
    engine = create_portal_engine(f"sqlite+pysqlite:///{tmp_path / 'contact-change.db'}")
    upgrade_to_head(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def new_account(session: Session, username: str, **overrides: object) -> PatientPortalAccount:
    values: dict[str, object] = {
        "clinic_id": "FAKE-clinic",
        "demographic_no": 1000 + len(username),
        "username": username,
        "email": f"{username}@old.example.test",
        "phone_number": "+14165550100",
        "password_hash": "FAKE-unused-password-hash",
        "status": "active",
    }
    account = PatientPortalAccount(**{**values, **overrides})
    session.add(account)
    session.flush()
    return account


def new_session_row(session: Session, account: PatientPortalAccount, digit: str, **overrides):
    row = PatientPortalSession(
        account_id=account.id,
        token_hash=digit * 64,
        created_at=CREATED,
        expires_at=LATER,
        **overrides,
    )
    session.add(row)
    session.flush()
    return row


def new_challenge(session: Session, account: PatientPortalAccount, digit: str, status: str):
    verified = {"verified_at": CREATED} if status == MFA_CHALLENGE_STATUS_VERIFIED else {}
    row = PatientPortalMfaChallenge(
        account_id=account.id,
        challenge_token_hash=digit * 64,
        code_hash=digit * 64,
        delivery_method="email",
        status=status,
        created_at=CREATED,
        updated_at=CREATED,
        expires_at=LATER,
        **verified,
    )
    session.add(row)
    session.flush()
    return row


def new_reset(session: Session, account: PatientPortalAccount, digit: str, status: str):
    used = {"used_at": CREATED} if status == PASSWORD_RESET_STATUS_USED else {}
    row = PatientPortalPasswordResetToken(
        account_id=account.id,
        token_hash=digit * 64,
        status=status,
        created_at=CREATED,
        expires_at=LATER,
        **used,
    )
    session.add(row)
    session.flush()
    return row


def new_request(
    session: Session,
    account: PatientPortalAccount,
    *,
    email_confirmed: bool = True,
    phone_confirmed: bool = True,
    new_email: str = "new@new.example.test",
    new_phone_number: str | None = "+14165550199",
    digit: str = "e",
) -> PatientPortalEmailChangeRequest:
    row = PatientPortalEmailChangeRequest(
        account_id=account.id,
        token_hash=digit * 64,
        status="pending",
        new_email=new_email,
        new_phone_number=new_phone_number,
        created_at=CREATED,
        expires_at=LATER,
        email_confirmed_at=CREATED if email_confirmed else None,
        phone_confirmed_at=CREATED if phone_confirmed else None,
    )
    session.add(row)
    session.flush()
    return row


def new_review(session: Session, account: PatientPortalAccount, revision: str):
    row = PatientPortalContactReviewRequest(
        account_id=account.id,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        status="pending",
        revision=revision,
        email_before="earlier@old.example.test",
        email_after=account.email,
        phone_number_before=None,
        phone_number_after=account.phone_number,
        requested_at=CREATED,
    )
    session.add(row)
    session.flush()
    return row


def new_approved_review(session: Session, account: PatientPortalAccount, revision: str):
    row = PatientPortalContactReviewRequest(
        account_id=account.id,
        clinic_id=account.clinic_id,
        demographic_no=account.demographic_no,
        status="reviewed",
        revision=revision,
        email_before="first@old.example.test",
        email_after="second@old.example.test",
        phone_number_before=None,
        phone_number_after=None,
        requested_at=CREATED,
        reviewed_at=CREATED,
        reviewed_by="FAKE-staff",
        reviewed_by_id="staff-1",
        review_decision="approved",
    )
    session.add(row)
    session.flush()
    return row


def audit_rows(session: Session, account: PatientPortalAccount):
    return list(
        session.scalars(
            select(PatientPortalAuditEvent).where(PatientPortalAuditEvent.account_id == account.id)
        )
    )


# ---- apply_confirmed_contact_change ---------------------------------------------------------


@pytest.mark.parametrize(
    ("email_confirmed", "phone_confirmed"),
    [(True, False), (False, True), (False, False)],
)
def test_a_change_with_one_proof_missing_changes_nothing(
    engine, email_confirmed, phone_confirmed
) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.half")
        live = new_session_row(session, account, "1")
        challenge = new_challenge(session, account, "2", MFA_CHALLENGE_STATUS_PENDING)
        reset = new_reset(session, account, "3", PASSWORD_RESET_STATUS_PENDING)
        request = new_request(
            session, account, email_confirmed=email_confirmed, phone_confirmed=phone_confirmed
        )

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        assert result.review_request is None
        assert result.notice_recipients == ()
        assert account.email == "fake.half@old.example.test"
        assert account.phone_number == "+14165550100"
        assert request.status == "pending"
        assert request.confirmed_at is None
        assert live.revoked_at is None
        assert challenge.status == MFA_CHALLENGE_STATUS_PENDING
        assert reset.status == PASSWORD_RESET_STATUS_PENDING
        assert session.scalars(select(PatientPortalContactReviewRequest)).all() == []
        assert audit_rows(session, account) == []


def test_both_proofs_move_the_account_to_the_new_email_and_phone(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.moved")
        request = new_request(session, account)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        assert account.email == "new@new.example.test"
        assert account.phone_number == "+14165550199"
        assert as_utc(account.updated_at) == NOW
        assert request.status == "confirmed"
        assert as_utc(request.confirmed_at) == NOW


def test_a_confirmed_change_with_no_new_phone_clears_the_phone(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.nophone")
        request = new_request(session, account, new_phone_number=None, phone_confirmed=True)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        assert account.phone_number is None


def test_every_live_session_of_the_account_is_revoked_with_the_contact_change_reason(
    engine,
) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.sessions")
        stranger = new_account(session, "fake.stranger", demographic_no=9001)
        first = new_session_row(session, account, "1")
        second = new_session_row(session, account, "2")
        earlier = new_session_row(
            session,
            account,
            "3",
            revoked_at=CREATED,
            revoked_reason=SESSION_REVOKED_REASON_LOGOUT,
        )
        other = new_session_row(session, stranger, "4")
        request = new_request(session, account)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        for revoked in (first, second):
            assert as_utc(revoked.revoked_at) == NOW
            assert revoked.revoked_reason == SESSION_REVOKED_REASON_CONTACT_CHANGE
        # A session that had already ended keeps its own end and reason.
        assert as_utc(earlier.revoked_at) == CREATED
        assert earlier.revoked_reason == SESSION_REVOKED_REASON_LOGOUT
        assert other.revoked_at is None


def test_a_pending_sign_in_code_is_cancelled_and_other_challenges_are_left_alone(
    engine,
) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.challenges")
        stranger = new_account(session, "fake.stranger", demographic_no=9001)
        pending = new_challenge(session, account, "1", MFA_CHALLENGE_STATUS_PENDING)
        verified = new_challenge(session, account, "2", MFA_CHALLENGE_STATUS_VERIFIED)
        other = new_challenge(session, stranger, "3", MFA_CHALLENGE_STATUS_PENDING)
        request = new_request(session, account)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        assert pending.status == MFA_CHALLENGE_STATUS_CANCELLED
        assert as_utc(pending.updated_at) == NOW
        assert verified.status == MFA_CHALLENGE_STATUS_VERIFIED
        assert as_utc(verified.updated_at) == CREATED
        assert other.status == MFA_CHALLENGE_STATUS_PENDING


def test_a_pending_password_reset_link_is_revoked_and_a_used_one_is_left_alone(
    engine,
) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.resets")
        stranger = new_account(session, "fake.stranger", demographic_no=9001)
        pending = new_reset(session, account, "1", PASSWORD_RESET_STATUS_PENDING)
        used = new_reset(session, account, "2", PASSWORD_RESET_STATUS_USED)
        other = new_reset(session, stranger, "3", PASSWORD_RESET_STATUS_PENDING)
        request = new_request(session, account)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        assert pending.status == PASSWORD_RESET_STATUS_REVOKED
        assert used.status == PASSWORD_RESET_STATUS_USED
        assert as_utc(used.used_at) == CREATED
        assert other.status == PASSWORD_RESET_STATUS_PENDING


def test_the_change_queues_one_pending_review_holding_the_before_and_after(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.review", demographic_no=4242)
        request = new_request(session, account)

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        review = result.review_request
        assert review is not None
        assert session.scalars(select(PatientPortalContactReviewRequest)).all() == [review]
        assert review.account_id == account.id
        assert review.clinic_id == "FAKE-clinic"
        assert review.demographic_no == 4242
        assert review.status == "pending"
        assert review.email_before == "fake.review@old.example.test"
        assert review.email_after == "new@new.example.test"
        assert review.phone_number_before == "+14165550100"
        assert review.phone_number_after == "+14165550199"
        assert as_utc(review.requested_at) == NOW
        assert review.revision
        assert review.review_decision is None
        assert review.reviewed_by is None


def test_an_earlier_pending_review_of_the_account_is_superseded_by_the_new_one(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.supersede")
        stranger = new_account(session, "fake.stranger", demographic_no=9001)
        # Inserted first, so a lookup that ignored the account or the pending state would pick them.
        strangers = new_review(session, stranger, "stranger-revision")
        approved = new_approved_review(session, account, "approved-revision")
        earlier = new_review(session, account, "earlier-revision")
        request = new_request(session, account)

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        assert earlier.status == "reviewed"
        assert earlier.review_decision == CONTACT_REVIEW_DECISION_SUPERSEDED
        assert as_utc(earlier.reviewed_at) == NOW
        assert earlier.reviewed_by == "fake.supersede"
        assert earlier.reviewed_by_id == str(account.id)
        assert result.review_request is not None
        assert result.review_request.status == "pending"
        assert result.review_request.revision != "earlier-revision"
        assert strangers.status == "pending"
        assert strangers.review_decision is None
        assert approved.status == "reviewed"
        assert approved.review_decision == "approved"
        assert approved.reviewed_by == "FAKE-staff"
        assert as_utc(approved.reviewed_at) == CREATED


def test_another_accounts_pending_review_is_left_alone_when_the_account_has_none(engine) -> None:
    with Session(engine) as session, session.begin():
        stranger = new_account(session, "fake.stranger", demographic_no=9001)
        account = new_account(session, "fake.noreview")
        strangers = new_review(session, stranger, "stranger-revision")
        request = new_request(session, account)

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        assert strangers.status == "pending"
        assert strangers.review_decision is None
        assert strangers.reviewed_by is None
        assert result.review_request is not None
        assert result.review_request.account_id == account.id
        assert result.review_request.status == "pending"


def test_a_finished_review_is_left_alone_when_no_review_of_the_account_is_pending(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.finished")
        approved = new_approved_review(session, account, "approved-revision")
        request = new_request(session, account)

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        assert approved.status == "reviewed"
        assert approved.review_decision == "approved"
        assert approved.reviewed_by == "FAKE-staff"
        assert approved.reviewed_by_id == "staff-1"
        assert as_utc(approved.reviewed_at) == CREATED
        assert result.review_request is not None
        assert result.review_request.status == "pending"


def test_two_successive_changes_queue_two_reviews_with_different_revisions(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.twice")
        first_request = new_request(session, account, digit="1")
        first = apply_confirmed_contact_change(session, account, first_request, now=NOW)
        second_request = new_request(
            session,
            account,
            digit="2",
            new_email="third@new.example.test",
            new_phone_number="+14165550188",
        )

        second = apply_confirmed_contact_change(
            session, account, second_request, now=NOW + timedelta(minutes=5)
        )

        assert first.review_request is not None and second.review_request is not None
        assert first.review_request.revision != second.review_request.revision
        assert first.review_request.status == "reviewed"
        assert first.review_request.review_decision == CONTACT_REVIEW_DECISION_SUPERSEDED
        assert second.review_request.status == "pending"
        assert second.review_request.email_before == "new@new.example.test"
        assert second.review_request.email_after == "third@new.example.test"
        assert second.review_request.phone_number_before == "+14165550199"
        assert second.review_request.phone_number_after == "+14165550188"


def test_an_email_only_change_is_audited_as_an_email_change_and_keeps_the_phone(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.emailonly")
        request = new_request(session, account, new_phone_number="+14165550100")

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        (event,) = audit_rows(session, account)
        assert event.event_type == AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_CONFIRM
        assert account.email == "new@new.example.test"
        assert account.phone_number == "+14165550100"
        assert result.notice_recipients == (
            "fake.emailonly@old.example.test",
            "new@new.example.test",
        )
        assert result.review_request is not None
        assert result.review_request.phone_number_before == "+14165550100"
        assert result.review_request.phone_number_after == "+14165550100"


def test_a_changed_email_is_audited_as_a_confirmed_email_change(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.audit")
        request = new_request(session, account)

        apply_confirmed_contact_change(session, account, request, now=NOW)

        (event,) = audit_rows(session, account)
        assert event.event_type == AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_CONFIRM
        assert event.outcome == AUDIT_OUTCOME_SUCCESS
        assert event.reason == "updated"
        assert event.actor == "fake.audit"
        assert event.clinic_id == "FAKE-clinic"
        assert event.demographic_no == account.demographic_no


def test_a_phone_only_change_is_audited_as_a_contact_update_and_notifies_one_address(
    engine,
) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.phoneonly")
        request = new_request(
            session,
            account,
            new_email="fake.phoneonly@old.example.test",
            new_phone_number="+14165550177",
        )

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        (event,) = audit_rows(session, account)
        assert event.event_type == AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE
        assert result.notice_recipients == ("fake.phoneonly@old.example.test",)


def test_a_changed_email_notifies_the_old_address_then_the_new_one(engine) -> None:
    with Session(engine) as session, session.begin():
        account = new_account(session, "fake.notice")
        request = new_request(session, account)

        result = apply_confirmed_contact_change(session, account, request, now=NOW)

        assert result.notice_recipients == (
            "fake.notice@old.example.test",
            "new@new.example.test",
        )


# ---- the end of an automated lockout ----------------------------------------------------------


def locked_account(locked_by: str | None, locked_at: datetime | None) -> PatientPortalAccount:
    return PatientPortalAccount(
        clinic_id="FAKE-clinic",
        demographic_no=1,
        username="fake.locked",
        email="fake.locked@example.test",
        password_hash="FAKE-unused-password-hash",
        status="active",
        locked_at=locked_at,
        locked_by=locked_by,
    )


def policy_for(**overrides: object):
    return auth_policy_from_settings(development_settings(**overrides))


def test_the_default_policy_ends_an_automated_lock_exactly_900_seconds_after_it_began() -> None:
    policy = policy_for()
    account = locked_account(AUTH_LOCKED_BY_AUTOMATION, NOW)

    assert policy.lockout_duration == timedelta(seconds=900)
    just_before = NOW + timedelta(seconds=899)
    exactly = NOW + timedelta(seconds=900)
    assert not automation_lock_has_expired(account, policy=policy, now=just_before)
    assert automation_lock_has_expired(account, policy=policy, now=exactly)
    assert automation_lock_has_expired(account, policy=policy, now=exactly + timedelta(seconds=1))


def test_a_configured_duration_sets_the_moment_a_lock_ends() -> None:
    policy = policy_for(auth_lockout_duration_seconds=60)
    account = locked_account(AUTH_LOCKED_BY_AUTOMATION, NOW)

    assert policy.lockout_duration == timedelta(seconds=60)
    assert not automation_lock_has_expired(account, policy=policy, now=NOW + timedelta(seconds=59))
    assert automation_lock_has_expired(account, policy=policy, now=NOW + timedelta(seconds=60))


def test_a_duration_of_zero_turns_the_time_limit_off_so_an_automated_lock_never_ends() -> None:
    policy = policy_for(auth_lockout_duration_seconds=0)
    account = locked_account(AUTH_LOCKED_BY_AUTOMATION, NOW)

    assert policy.lockout_duration is None
    for later in (timedelta(seconds=1), timedelta(days=1), timedelta(days=36_500)):
        assert not automation_lock_has_expired(account, policy=policy, now=NOW + later)


def test_a_lock_set_by_staff_never_ends_by_itself_whatever_the_duration() -> None:
    policy = policy_for()
    account = locked_account("FAKE-staff-user", NOW)

    assert not automation_lock_has_expired(account, policy=policy, now=NOW + timedelta(days=30))


def test_an_account_that_is_not_locked_has_no_lock_to_end() -> None:
    policy = policy_for()

    assert not automation_lock_has_expired(
        locked_account(None, None), policy=policy, now=NOW + timedelta(days=30)
    )


def test_a_lock_time_read_back_without_a_zone_ends_at_the_same_moment() -> None:
    policy = policy_for()
    account = locked_account(AUTH_LOCKED_BY_AUTOMATION, NOW.replace(tzinfo=None))

    assert not automation_lock_has_expired(
        account, policy=policy, now=NOW + timedelta(seconds=899)
    )
    assert automation_lock_has_expired(account, policy=policy, now=NOW + timedelta(seconds=900))


@pytest.mark.parametrize("seconds", [0, 1, 86_400])
def test_the_setting_accepts_zero_and_up_to_one_day(seconds: int) -> None:
    settings = development_settings(auth_lockout_duration_seconds=seconds)

    assert settings.auth_lockout_duration_seconds == seconds


@pytest.mark.parametrize("seconds", [-1, 86_401])
def test_the_setting_refuses_a_negative_or_longer_than_a_day_duration(seconds: int) -> None:
    with pytest.raises(ValidationError):
        development_settings(auth_lockout_duration_seconds=seconds)


# ---- the sign-in code channels an account offers ----------------------------------------------


def account_with(email: str, phone_number: str | None) -> PatientPortalAccount:
    return PatientPortalAccount(
        clinic_id="FAKE-clinic",
        demographic_no=1,
        username="fake.channels",
        email=email,
        phone_number=phone_number,
        password_hash="FAKE-unused-password-hash",
        status="active",
    )


@pytest.mark.parametrize(
    ("email", "phone_number", "allow_email", "offered"),
    [
        ("p@example.test", "+14165550100", True, ("email", "sms")),
        ("p@example.test", "+14165550100", False, ("sms",)),
        ("", "+14165550100", True, ("sms",)),
        ("p@example.test", None, True, ("email",)),
        ("p@example.test", "   ", True, ("email",)),
        ("p@example.test", None, False, ()),
        ("", None, True, ()),
    ],
)
def test_an_account_is_offered_the_channels_it_has_and_the_deployment_allows(
    email, phone_number, allow_email, offered
) -> None:
    account = account_with(email, phone_number)

    assert available_mfa_delivery_methods(account, allow_email=allow_email) == offered


def test_email_is_allowed_unless_the_caller_says_otherwise() -> None:
    account = account_with("p@example.test", "+14165550100")

    assert available_mfa_delivery_methods(account) == ("email", "sms")


@pytest.mark.parametrize("phone_number", ["(416) 555-0100", "416-555-0100", "1 416 555 0100"])
def test_a_north_american_number_written_with_punctuation_still_offers_sms(phone_number) -> None:
    account = account_with("", phone_number)

    assert available_mfa_delivery_methods(account) == ("sms",)


def test_a_stored_number_in_no_accepted_form_makes_the_call_fail_as_current_behaviour() -> None:
    account = account_with("p@example.test", "12345")

    with pytest.raises(ValueError, match="international format"):
        available_mfa_delivery_methods(account)
