# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.

"""An invite's identity proof is wiped once nothing will check it again.

The proof is three salted HMACs of a patient's email, date of birth and health card number; with the
database and the proof secret they fall out quickly, so each terminal transition wipes them in its
own transaction, cleanup wipes any left over, and migration 0036 wipes the ones stored before.
FAKE patients and invites only.
"""

from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from carlos_patient_portal import invites as invite_module
from carlos_patient_portal.accounts import (
    ActivationError,
    ActivationRateLimit,
    activate_patient_account,
)
from carlos_patient_portal.identity import verify_identity_proof
from carlos_patient_portal.invites import (
    activate_prepared_invite,
    prepare_create_invite,
    prepare_resend_invite,
    resend_invite,
    revoke_invite,
)
from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import (
    INVITE_STATUS_ACCEPTED,
    INVITE_STATUS_PENDING,
    INVITE_STATUS_PREPARED,
    INVITE_STATUS_REVOKED,
    INVITE_STATUS_SUPERSEDED,
    PatientPortalAccount,
    PatientPortalInvite,
    PatientPortalSignupRequest,
    utc_now,
)
from tests.support import (
    IDENTITY_PROOF_SECRET,
    STRONG_PASSWORD,
    TEST_CLINIC_ID,
    create_service_invite,
    lent_last_locale,
    migrated_development_app,
    seeded_identity_proof,
)
from tests.test_signup_claims import CLINIC, report, signup_app, typed_identity
from tests.test_signup_invite import commit, leased, prepare

PROOF_COLUMNS = (
    "proof_email_hash",
    "proof_date_of_birth_hash",
    "proof_health_card_hash",
    "proof_salt",
    "proof_hash_version",
)
STAFF = "FAKE Staff"
SECRET = "e" * 32
KEYS = {"test-key": SECRET}
ROOMY = ActivationRateLimit(
    failure_window=timedelta(minutes=15), max_failures_per_invite=50, max_failures_per_client=50
)


def proof_of(invite: PatientPortalInvite) -> tuple[object, ...]:
    return tuple(getattr(invite, column) for column in PROOF_COLUMNS)


def assert_wiped(invite: PatientPortalInvite) -> None:
    assert proof_of(invite) == (None,) * len(PROOF_COLUMNS), invite.status


def assert_kept(invite: PatientPortalInvite, identity=None) -> None:  # noqa: ANN001
    assert all(proof_of(invite)), invite.status
    assert verify_identity_proof(
        identity or seeded_identity_proof(),
        IDENTITY_PROOF_SECRET,
        salt=invite.proof_salt,
        email_hash=invite.proof_email_hash,
        date_of_birth_hash=invite.proof_date_of_birth_hash,
        health_card_hash=invite.proof_health_card_hash,
    )


@pytest.fixture
def app():  # noqa: ANN201
    application = migrated_development_app()
    yield application
    application.state.database_engine.dispose()


def activate(session: Session, code: str, *, identity=None, clinic_id: str = TEST_CLINIC_ID):  # noqa: ANN001, ANN201
    return activate_patient_account(
        session,
        invite_code=code,
        identity_proof=identity or seeded_identity_proof(),
        username=f"fake.{uuid4().hex[:10]}",
        password=STRONG_PASSWORD,
        proof_secret=IDENTITY_PROOF_SECRET,
        client_reference_hash=sha256(uuid4().bytes).hexdigest(),
        rate_limit=ROOMY,
        expected_clinic_id=clinic_id,
    )


def by_token(session: Session, code: str) -> PatientPortalInvite:
    return session.scalar(
        select(PatientPortalInvite).where(
            PatientPortalInvite.token_hash == invite_module.hash_invite_token(code)
        )
    )


# --- revoking --------------------------------------------------------------------------------


def test_revoking_an_invite_wipes_its_proof_in_the_same_transaction(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        invite, _ = create_service_invite(session, 4101)
        assert_kept(invite)
        revoke_invite(session, invite.id, STAFF)
        assert invite.status == INVITE_STATUS_REVOKED
        assert_wiped(invite)
    with app.state.session_factory() as session:
        assert_wiped(session.get(PatientPortalInvite, invite.id))


def test_a_new_invite_for_the_patient_wipes_the_proof_of_the_one_it_revokes(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        first, _ = create_service_invite(session, 4102)
        second, _ = create_service_invite(session, 4102)
        assert first.status == INVITE_STATUS_REVOKED
        assert_wiped(first)
        assert_kept(second)


def test_an_abandoned_preparation_that_is_released_loses_its_proof(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        stale, _ = prepare_create_invite(
            session,
            4103,
            STAFF,
            delivery_operation_id="op-stale",
            identity_proof=seeded_identity_proof(),
            proof_secret=IDENTITY_PROOF_SECRET,
            encryption_secret=SECRET,
            encryption_key_id="test-key",
            encryption_keys=KEYS,
        )
        stale.created_at = utc_now() - timedelta(days=30)
        stale.expires_at = utc_now() - timedelta(seconds=1)
        session.flush()
        fresh, _ = prepare_create_invite(
            session,
            4103,
            STAFF,
            delivery_operation_id="op-fresh",
            identity_proof=seeded_identity_proof(),
            proof_secret=IDENTITY_PROOF_SECRET,
            encryption_secret=SECRET,
            encryption_key_id="test-key",
            encryption_keys=KEYS,
        )
        assert stale.status == INVITE_STATUS_REVOKED
        assert_wiped(stale)
        assert fresh.status == INVITE_STATUS_PREPARED
        assert_kept(fresh)


def test_a_retired_invite_holding_a_proof_is_refused_by_the_database(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session:
        invite, _ = create_service_invite(session, 4104)
        session.commit()
        for status, extra in (
            (INVITE_STATUS_REVOKED, {"revoked_at": utc_now(), "revoked_by": STAFF}),
            (INVITE_STATUS_SUPERSEDED, {}),
        ):
            invite.status = status
            for name, value in extra.items():
                setattr(invite, name, value)
            with pytest.raises(IntegrityError, match="ck_pp_invites_proof_wiped_when_retired"):
                session.commit()
            session.rollback()


# --- superseding -------------------------------------------------------------------------------


def test_an_immediate_resend_moves_the_proof_to_the_replacement(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        original, _ = create_service_invite(session, 4201)
        replacement, _ = resend_invite(session, original.id, STAFF)
        assert original.status == INVITE_STATUS_SUPERSEDED
        assert_wiped(original)
        assert replacement.status == INVITE_STATUS_PENDING
        assert_kept(replacement)


def test_committing_a_prepared_resend_wipes_the_original_and_the_new_code_still_works(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        original, _ = create_service_invite(session, 4202)
        prepared, code = prepare_resend_invite(
            session,
            original.id,
            STAFF,
            delivery_operation_id="op-resend",
            encryption_secret=SECRET,
            encryption_key_id="test-key",
            encryption_keys=KEYS,
        )
        # Prepared, not yet released: the original still answers its own activation.
        assert_kept(original)
        activate_prepared_invite(
            session,
            prepared.id,
            delivery_operation_id="op-resend",
            delivery_reference="FAKE-reference",
            clinic_id=prepared.clinic_id,
            actor=STAFF,
        )
        assert original.status == INVITE_STATUS_SUPERSEDED
        assert_wiped(original)
        assert prepared.status == INVITE_STATUS_PENDING
        assert_kept(prepared)
    with app.state.session_factory() as session, session.begin():
        account = activate(session, code, clinic_id=prepared.clinic_id)
        assert account.demographic_no == 4202


# --- activation --------------------------------------------------------------------------------


def test_activation_wipes_the_proof_and_a_replay_is_refused_as_before(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        _, code = create_service_invite(session, 4301, clinic_id=TEST_CLINIC_ID)
    with app.state.session_factory() as session, session.begin():
        activate(session, code)
        invite = by_token(session, code)
        assert invite.status == INVITE_STATUS_ACCEPTED
        assert_wiped(invite)
    # The same code and the same, correct details again: the generic refusal every used code
    # gets, decided on the status before any proof is read, and nothing else changes.
    with app.state.session_factory() as session, session.begin():
        with pytest.raises(ActivationError) as caught:
            activate(session, code)
        assert type(caught.value) is ActivationError
    with app.state.session_factory() as session:
        invite = by_token(session, code)
        assert invite.status == INVITE_STATUS_ACCEPTED
        assert_wiped(invite)
        assert (
            session.scalar(
                select(PatientPortalAccount.id).where(PatientPortalAccount.demographic_no == 4301)
            )
            == invite.accepted_account_id
        )


def test_a_failed_activation_leaves_the_proof_for_the_next_attempt(app) -> None:  # noqa: ANN001
    with app.state.session_factory() as session, session.begin():
        _, code = create_service_invite(session, 4302, clinic_id=TEST_CLINIC_ID)
    wrong = seeded_identity_proof()
    wrong = type(wrong)(
        email="someone.else@example.test",
        date_of_birth=wrong.date_of_birth,
        health_card_number=wrong.health_card_number,
    )
    with app.state.session_factory() as session, session.begin():
        with pytest.raises(ActivationError):
            activate(session, code, identity=wrong)
    with app.state.session_factory() as session, session.begin():
        assert_kept(by_token(session, code))
        activate(session, code)
        assert_wiped(by_token(session, code))


def test_an_activation_before_the_signup_result_keeps_the_proof_until_the_result() -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    code = prepare(client, request_id, token).json()["invite_token"]
    assert commit(client, request_id, token).status_code == 200
    # The patient follows the emailed link before CARLOS reports the match.
    with app.state.session_factory() as session, session.begin():
        activate(session, code, identity=typed_identity(), clinic_id=CLINIC)
        invite = by_token(session, code)
        invite_id = invite.id
        assert invite.status == INVITE_STATUS_ACCEPTED
        assert_kept(invite, typed_identity())

    reported = report(client, request_id, token, "matched", invite_id)

    assert reported.status_code == 200, reported.text
    assert reported.json()["recorded"] is True
    with app.state.session_factory() as session:
        assert_wiped(session.get(PatientPortalInvite, invite_id))
    # A repeated report is answered from the recorded result, not from the wiped proof.
    again = report(client, request_id, token, "matched", invite_id)
    assert again.status_code == 200
    assert again.json()["recorded"] is False


def test_a_match_on_a_pending_invite_keeps_the_proof_for_the_patients_activation() -> None:
    app = signup_app()
    client, [(request_id, token)] = leased(app)
    body = prepare(client, request_id, token).json()
    assert commit(client, request_id, token).status_code == 200

    assert report(client, request_id, token, "matched", body["id"]).status_code == 200

    with app.state.session_factory() as session:
        invite = session.get(PatientPortalInvite, body["id"])
        assert invite.status == INVITE_STATUS_PENDING
        assert_kept(invite, typed_identity())
    with app.state.session_factory() as session, session.begin():
        activate(session, body["invite_token"], identity=typed_identity(), clinic_id=CLINIC)
        # The request has its result, so nothing waits on the proof any more.
        assert_wiped(session.get(PatientPortalInvite, body["id"]))


# --- cleanup -----------------------------------------------------------------------------------


def test_cleanup_wipes_a_proof_left_on_an_accepted_invite_and_spares_live_ones(app) -> None:  # noqa: ANN001
    now = utc_now()
    with app.state.session_factory() as session, session.begin():
        # An accepted invite still holding its proof: as an activation that crossed a result, or
        # one whose waiting request was purged, leaves it. The invite comes first: create_invite
        # refuses a patient who already has an account.
        leftover, _ = create_service_invite(session, 4401)
        session.flush()
        account = PatientPortalAccount(
            clinic_id="default",
            demographic_no=4401,
            username="fake.cleanup.proof",
            email="fake.cleanup.proof@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        leftover.status = INVITE_STATUS_ACCEPTED
        leftover.accepted_at = now
        leftover.accepted_account_id = account.id
        waited_on, _ = create_service_invite(session, 4402)
        pending, _ = create_service_invite(session, 4403)
        session.flush()
        account_two = PatientPortalAccount(
            clinic_id="default",
            demographic_no=4402,
            username="fake.cleanup.waiting",
            email="fake.cleanup.waiting@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account_two)
        session.flush()
        waited_on.status = INVITE_STATUS_ACCEPTED
        waited_on.accepted_at = now
        waited_on.accepted_account_id = account_two.id
        session.add(
            PatientPortalSignupRequest(
                clinic_id="default",
                health_card_hash="a" * 64,
                encrypted_payload=b"FAKE",
                encryption_nonce=b"n" * 12,
                encryption_key_id="k",
                created_at=now - timedelta(minutes=5),
                expires_at=now + timedelta(days=1),
                prepared_invite_id=waited_on.id,
            )
        )
        ids = (leftover.id, waited_on.id, pending.id)

    with app.state.session_factory() as session, session.begin():
        dry = cleanup_transient_auth_rows(session, before=now - timedelta(days=30), dry_run=True)
        assert dry.invite_proofs == 1
        assert_kept(session.get(PatientPortalInvite, ids[0]))
    with app.state.session_factory() as session, session.begin():
        result = cleanup_transient_auth_rows(session, before=now - timedelta(days=30))
        assert result.invite_proofs == 1
    with app.state.session_factory() as session, session.begin():
        assert_wiped(session.get(PatientPortalInvite, ids[0]))
        assert_kept(session.get(PatientPortalInvite, ids[1]))
        assert_kept(session.get(PatientPortalInvite, ids[2]))
        assert (
            cleanup_transient_auth_rows(session, before=now - timedelta(days=30)).invite_proofs == 0
        )


# --- migration 0036 ----------------------------------------------------------------------------


def test_the_migration_wipes_spent_proofs_on_a_seeded_database(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    # The invite service's audit writes are not this test's subject.
    monkeypatch.setattr(invite_module, "record_audit_event", lambda *_a, **_k: None)
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    database_url = f"sqlite+pysqlite:///{tmp_path / 'proof-wipe.db'}"
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "0030_signup_invite_unique")
    engine = create_engine(database_url)
    now = utc_now()
    try:
        # The account model is today's; 0030's table is lent its newest column for the seeding.
        with lent_last_locale(engine), Session(engine) as session, session.begin():
            made = {}
            for number, name in enumerate(
                (
                    "pending",
                    "prepared",
                    "revoked",
                    "superseded",
                    "accepted",
                    "accepted_waited_on",
                    "accepted_reported",
                ),
                start=4501,
            ):
                if name == "prepared":
                    invite, _ = prepare_create_invite(
                        session,
                        number,
                        STAFF,
                        delivery_operation_id="op-seed",
                        identity_proof=seeded_identity_proof(),
                        proof_secret=IDENTITY_PROOF_SECRET,
                        encryption_secret=SECRET,
                        encryption_key_id="test-key",
                        encryption_keys=KEYS,
                    )
                else:
                    invite, _ = create_service_invite(session, number)
                made[name] = invite
            session.flush()
            # Before 0036 nothing wiped a proof: set the states as the old code left them.
            made["revoked"].status = INVITE_STATUS_REVOKED
            made["revoked"].revoked_at = now
            made["revoked"].revoked_by = STAFF
            made["superseded"].status = INVITE_STATUS_SUPERSEDED
            for offset, name in enumerate(("accepted", "accepted_waited_on", "accepted_reported")):
                account = PatientPortalAccount(
                    clinic_id="default",
                    demographic_no=made[name].demographic_no,
                    username=f"fake.seed.{offset}",
                    email=f"fake.seed.{offset}@example.test",
                    password_hash="FAKE-unused",
                    status="active",
                )
                session.add(account)
                session.flush()
                made[name].status = INVITE_STATUS_ACCEPTED
                made[name].accepted_at = now
                made[name].accepted_account_id = account.id
            request = {
                "clinic_id": "default",
                "encryption_key_id": "k",
                "created_at": now - timedelta(minutes=5),
                "expires_at": now + timedelta(days=1),
            }
            session.add(
                PatientPortalSignupRequest(
                    **request,
                    health_card_hash="a" * 64,
                    encrypted_payload=b"FAKE",
                    encryption_nonce=b"n" * 12,
                    prepared_invite_id=made["accepted_waited_on"].id,
                )
            )
            session.add(
                PatientPortalSignupRequest(
                    **request,
                    health_card_hash="b" * 64,
                    lease_token_hash="c" * 64,
                    lease_expires_at=now + timedelta(minutes=5),
                    prepared_invite_id=made["accepted_reported"].id,
                    result="no_match",
                    resulted_at=now,
                )
            )
            session.flush()
            ids = {name: invite.id for name, invite in made.items()}
            seeded = {name: proof_of(invite) for name, invite in made.items()}
            assert all(all(values) for values in seeded.values())

        command.upgrade(config, "0036_wipe_spent_invite_proofs")

        with Session(engine) as session:
            after = {name: session.get(PatientPortalInvite, ids[name]) for name in ids}
            for name in ("revoked", "superseded", "accepted", "accepted_reported"):
                assert_wiped(after[name])
            for name in ("pending", "prepared", "accepted_waited_on"):
                assert proof_of(after[name]) == seeded[name], name
            # Statuses and everything else are untouched.
            assert after["accepted"].status == INVITE_STATUS_ACCEPTED
            assert after["revoked"].revoked_by == STAFF
        # The check holds from now on.
        with pytest.raises(IntegrityError, match="ck_pp_invites_proof_wiped_when_retired"):
            with engine.begin() as connection:
                connection.execute(
                    text("UPDATE patient_portal_invites SET status = 'superseded' WHERE id = :id"),
                    {"id": ids["pending"]},
                )

        command.downgrade(config, "0030_signup_invite_unique")
        # Downgrade drops the check only; what was wiped stays wiped.
        with engine.begin() as connection:
            connection.execute(
                text("UPDATE patient_portal_invites SET status = 'superseded' WHERE id = :id"),
                {"id": ids["pending"]},
            )
        with Session(engine) as session:
            assert_wiped(session.get(PatientPortalInvite, ids["accepted"]))
        command.upgrade(config, "head")
        with Session(engine) as session:
            # Upgrading again wipes the one the downgraded schema let through.
            assert_wiped(session.get(PatientPortalInvite, ids["pending"]))
    finally:
        engine.dispose()
