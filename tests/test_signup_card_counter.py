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

"""The per-card sign-up limit counts a short-lived counter, and no audit row holds a card hash.

The limit used to count `signup.request` audit events by the card's keyed hash, which kept that
hash for the audit trail's whole retention. Now each stored request adds one
`patient_portal_signup_card_attempts` row that is deleted soon after it leaves the window, and
audit rows name a request by its id. FAKE patients only.
"""

import inspect as pyinspect
import json
from datetime import UTC, date, datetime, timedelta

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.orm import Session

from carlos_patient_portal.config import Settings
from carlos_patient_portal.maintenance import cleanup_transient_auth_rows
from carlos_patient_portal.models import PatientPortalSignupCardAttempt, utc_now
from carlos_patient_portal.self_signup import (
    MAX_SIGNUP_HEALTH_CARD_WINDOW,
    SIGNUP_CARD_PURGE_MARGIN,
    SIGNUP_OUTCOME_RATE_LIMITED,
    SIGNUP_OUTCOME_STORED,
    SelfSignupPolicy,
    SignupRequestDetails,
    hash_signup_client,
    hash_signup_health_card,
    submit_signup_request,
)
from tests.support import AUDIT_HASH_SECRET, OUTBOX_ENCRYPTION_SECRET
from tests.test_self_signup import client_at
from tests.test_signup_claims import (
    FAKE_CARD_NORMALIZED,
    claim,
    claimed,
    report,
    signup_app,
    store_requests,
)
from tests.test_signup_invite import commit, prepare

FAKE_CARD = "9876543210"


def policy_of(app) -> SelfSignupPolicy:
    return SelfSignupPolicy.from_settings(app.state.settings)


def submit(app, *, at: datetime, client: str, card: str = FAKE_CARD) -> str:
    with app.state.session_factory.begin() as session:
        return submit_signup_request(
            session,
            details=SignupRequestDetails(
                health_card_number=card,
                date_of_birth=date(1975, 3, 14),
                email="fake.patient@example.test",
            ),
            clinic_id=app.state.settings.clinic_id,
            client_reference_hash=hash_signup_client(AUDIT_HASH_SECRET, client),
            health_card_hash=hash_signup_health_card(AUDIT_HASH_SECRET, card),
            encryption_secret=OUTBOX_ENCRYPTION_SECRET,
            encryption_key_id="primary",
            policy=policy_of(app),
            now=at,
        )


def add_attempts(app, *times: datetime, card: str = FAKE_CARD) -> None:
    """Counter rows as a stored request leaves them, without the submission's own purge."""
    card_hash = hash_signup_health_card(AUDIT_HASH_SECRET, card)
    with app.state.session_factory.begin() as session:
        for at in times:
            session.add(
                PatientPortalSignupCardAttempt(
                    clinic_id=app.state.settings.clinic_id,
                    health_card_hash=card_hash,
                    created_at=at,
                )
            )


def attempt_times(app) -> list[datetime]:
    with app.state.session_factory() as session:
        rows = session.scalars(
            select(PatientPortalSignupCardAttempt.created_at).order_by(
                PatientPortalSignupCardAttempt.id
            )
        )
        return [row if row.tzinfo else row.replace(tzinfo=UTC) for row in rows]


def everything_audited(app) -> str:
    with app.state.database_engine.connect() as connection:
        rows = connection.execute(text("select * from patient_portal_audit_events"))
        return json.dumps([[str(value) for value in row] for row in rows])


def test_the_longest_allowed_window_matches_the_setting_bound() -> None:
    bound = Settings.model_fields["self_signup_health_card_window_seconds"].metadata
    longest = max(item.le for item in bound if getattr(item, "le", None) is not None)
    assert MAX_SIGNUP_HEALTH_CARD_WINDOW == timedelta(seconds=longest)


def test_the_limit_trips_at_the_nth_request_in_the_window_and_resets_after_it() -> None:
    app = signup_app()
    limit = policy_of(app).max_requests_per_health_card
    window = policy_of(app).health_card_window
    start = utc_now() - window - timedelta(hours=2)

    first = [
        submit(app, at=start + timedelta(minutes=index), client=f"203.0.113.{index}")
        for index in range(limit + 1)
    ]
    # Just inside the window of the first request: still refused.
    inside = submit(app, at=start + window - timedelta(seconds=1), client="203.0.113.90")
    # Once the first requests have left the window, the card may ask again.
    after = submit(app, at=start + window + timedelta(minutes=limit), client="203.0.113.91")

    assert first == [SIGNUP_OUTCOME_STORED] * limit + [SIGNUP_OUTCOME_RATE_LIMITED]
    assert inside == SIGNUP_OUTCOME_RATE_LIMITED
    assert after == SIGNUP_OUTCOME_STORED
    # Refusals added no rows. The first ones no longer count, but stay for the purge margin.
    stored_at = [start + timedelta(minutes=index) for index in range(limit)]
    after_at = start + window + timedelta(minutes=limit)
    assert attempt_times(app) == [*stored_at, after_at]
    # Past the window and the margin, the next submission (any card) deletes them.
    last_at = start + window + SIGNUP_CARD_PURGE_MARGIN + timedelta(minutes=limit)
    assert submit(app, at=last_at, client="203.0.113.92", card="1234567890") == (
        SIGNUP_OUTCOME_STORED
    )
    assert attempt_times(app) == [after_at, last_at]


def test_another_card_has_its_own_count() -> None:
    app = signup_app()
    limit = policy_of(app).max_requests_per_health_card
    now = utc_now()
    for index in range(limit):
        assert submit(app, at=now, client=f"203.0.113.{index}") == SIGNUP_OUTCOME_STORED

    assert submit(app, at=now, client="203.0.113.50") == SIGNUP_OUTCOME_RATE_LIMITED
    assert submit(app, at=now, client="203.0.113.51", card="1234567890") == SIGNUP_OUTCOME_STORED


def test_cleanup_keeps_every_row_the_longest_window_could_count_whatever_is_configured() -> None:
    # Configured for the shortest window the settings allow; cleanup must still not use it.
    app = signup_app(self_signup_health_card_window_seconds=3600)
    now = utc_now()
    longest = MAX_SIGNUP_HEALTH_CARD_WINDOW + SIGNUP_CARD_PURGE_MARGIN
    old = now - longest - timedelta(minutes=5)
    kept = [
        now - longest + timedelta(minutes=5),
        # Past the configured window, inside the longest one: a worker configured longer counts it.
        now - policy_of(app).health_card_window - timedelta(hours=2),
    ]
    add_attempts(app, old, old, *kept)

    with app.state.session_factory.begin() as session:
        dry_run = cleanup_transient_auth_rows(
            session, before=now - timedelta(days=30), dry_run=True, now=now
        )
    with app.state.session_factory.begin() as session:
        first = cleanup_transient_auth_rows(
            session, before=now - timedelta(days=30), batch_size=1, now=now
        )
    with app.state.session_factory.begin() as session:
        rest = cleanup_transient_auth_rows(session, before=now - timedelta(days=30), now=now)

    assert dry_run.signup_card_attempts == 2
    assert (first.signup_card_attempts, rest.signup_card_attempts) == (1, 1)
    assert first.total >= 1
    assert attempt_times(app) == kept


def test_cleanup_takes_no_window_so_none_shorter_than_a_workers_can_be_passed() -> None:
    assert "signup_health_card_window" not in pyinspect.signature(
        cleanup_transient_auth_rows
    ).parameters


def test_a_cleanup_whose_clock_runs_ahead_leaves_rows_a_submission_still_counts() -> None:
    # A worker on the longest window, where cleanup's own cutoff is closest to what it counts.
    app = signup_app(
        self_signup_health_card_window_seconds=int(MAX_SIGNUP_HEALTH_CARD_WINDOW.total_seconds())
    )
    limit = policy_of(app).max_requests_per_health_card
    window = policy_of(app).health_card_window
    now = utc_now()
    # The card's requests, just inside the window of a submission at `now`.
    add_attempts(app, *[now - window + timedelta(minutes=10)] * limit)

    # Between them and the next submission, cleanup runs on a host whose clock is 50 minutes ahead.
    with app.state.session_factory.begin() as session:
        cleanup_transient_auth_rows(
            session, before=now - timedelta(days=30), now=now + timedelta(minutes=50)
        )

    assert submit(app, at=now, client="203.0.113.70") == SIGNUP_OUTCOME_RATE_LIMITED


def test_a_submission_on_a_clock_ahead_purges_no_row_another_still_counts() -> None:
    app = signup_app()
    limit = policy_of(app).max_requests_per_health_card
    window = policy_of(app).health_card_window
    now = utc_now()
    add_attempts(app, *[now - window + timedelta(minutes=10)] * limit)

    # Another card's request on a worker whose clock is 50 minutes ahead purges first...
    assert (
        submit(app, at=now + timedelta(minutes=50), client="203.0.113.71", card="1234567890")
        == SIGNUP_OUTCOME_STORED
    )
    # ...and the card is still at its limit for a worker on the right time.
    assert submit(app, at=now, client="203.0.113.72") == SIGNUP_OUTCOME_RATE_LIMITED


def test_a_submission_purges_rows_only_once_they_are_past_its_window_and_the_margin() -> None:
    app = signup_app()
    window = policy_of(app).health_card_window
    now = utc_now()
    gone = now - window - SIGNUP_CARD_PURGE_MARGIN - timedelta(minutes=1)
    kept = now - window - SIGNUP_CARD_PURGE_MARGIN + timedelta(minutes=1)
    add_attempts(app, gone, kept)

    assert submit(app, at=now, client="203.0.113.73", card="1234567890") == (
        SIGNUP_OUTCOME_STORED
    )

    assert attempt_times(app) == [kept, now]


def test_no_audit_row_of_a_whole_sign_up_holds_the_cards_hash() -> None:
    app = signup_app(self_signup_max_requests_per_health_card=1)
    card_hash = hash_signup_health_card(AUDIT_HASH_SECRET, FAKE_CARD_NORMALIZED)
    # One stored, then one refused by the per-card limit.
    store_requests(app, 1)
    store_requests(app, 1)
    client = client_at(app, "198.51.100.1")
    [item] = claimed(claim(client))
    request_id, token = item["request_id"], item["lease_token"]
    invite_id = prepare(client, request_id, token).json()["id"]
    assert commit(client, request_id, token).status_code == 200
    assert report(client, request_id, token, "matched", invite_id).status_code == 200
    # A refused result names the request too.
    assert report(client, request_id, token, "no_match").status_code == 409

    audited = everything_audited(app)
    assert card_hash not in audited
    assert '"signup_health_card"' not in audited
    with app.state.database_engine.connect() as connection:
        kinds = connection.execute(
            text(
                "select event_type, outcome, resource_type, resource_id "
                "from patient_portal_audit_events where event_type like 'signup.%' order by id"
            )
        ).all()
    assert [tuple(row) for row in kinds] == [
        ("signup.request", "success", "signup_request", str(request_id)),
        ("signup.request", "throttled", None, None),
        ("signup.claim", "success", "signup_request", str(request_id)),
        ("signup.result", "success", "signup_request", str(request_id)),
        ("signup.result", "failure", "signup_request", str(request_id)),
    ]
    # The counter is the one place the hash is, and only while it can count.
    assert len(attempt_times(app)) == 1


_AUDIT = sa.table(
    "patient_portal_audit_events",
    sa.column("event_type", sa.String),
    sa.column("outcome", sa.String),
    sa.column("actor_type", sa.String),
    sa.column("clinic_id", sa.String),
    sa.column("resource_type", sa.String),
    sa.column("resource_id", sa.String),
    sa.column("created_at", sa.DateTime(timezone=True)),
)


def test_the_migration_seeds_the_counter_from_the_last_thirty_days_of_stored_requests(
    tmp_path,
) -> None:
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    database_url = f"sqlite+pysqlite:///{tmp_path / 'counter.db'}"
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "0030_signup_invite_unique")
    engine = create_engine(database_url)
    now = datetime.now(UTC)
    stored = {"event_type": "signup.request", "outcome": "success", "actor_type": "patient"}
    seeded = [
        # Copied: stored requests of the last 30 days.
        {
            **stored,
            "clinic_id": "default",
            "resource_id": "a" * 64,
            "created_at": now - timedelta(hours=1),
        },
        {
            **stored,
            "clinic_id": "default",
            "resource_id": "a" * 64,
            "created_at": now - timedelta(days=29),
        },
        # Not copied: older, refused, another resource, no clinic, or not a hash.
        {
            **stored,
            "clinic_id": "default",
            "resource_id": "b" * 64,
            "created_at": now - timedelta(days=31),
        },
        {
            **stored,
            "outcome": "throttled",
            "clinic_id": "default",
            "resource_id": "c" * 64,
            "created_at": now,
        },
        {
            **stored,
            "event_type": "signup.claim",
            "clinic_id": "default",
            "resource_id": "d" * 64,
            "created_at": now,
        },
        {**stored, "clinic_id": None, "resource_id": "e" * 64, "created_at": now},
        {**stored, "clinic_id": "default", "resource_id": "short", "created_at": now},
    ]
    try:
        with engine.begin() as connection:
            for row in seeded:
                connection.execute(
                    _AUDIT.insert().values(resource_type="signup_health_card", **row)
                )
            connection.execute(
                _AUDIT.insert().values(
                    **stored,
                    clinic_id="default",
                    resource_type="invite",
                    resource_id="f" * 64,
                    created_at=now,
                )
            )

        command.upgrade(config, "0032_signup_card_counter")

        with Session(engine) as session:
            copied = session.execute(
                select(
                    PatientPortalSignupCardAttempt.clinic_id,
                    PatientPortalSignupCardAttempt.health_card_hash,
                    PatientPortalSignupCardAttempt.created_at,
                )
            ).all()
            # Each copy keeps its request's own time, not the upgrade's: a 29-day-old request
            # must leave the window in a day, not count for another whole window.
            assert sorted(
                (clinic, card, at if at.tzinfo else at.replace(tzinfo=UTC))
                for clinic, card, at in copied
            ) == [
                ("default", "a" * 64, now - timedelta(days=29)),
                ("default", "a" * 64, now - timedelta(hours=1)),
            ]
            # The audit rows themselves are untouched here (0033 decides about them).
            assert session.scalar(
                select(func.count()).select_from(_AUDIT).where(
                    _AUDIT.c.resource_type == "signup_health_card"
                )
            ) == len(seeded)

        command.downgrade(config, "0030_signup_invite_unique")
        assert "patient_portal_signup_card_attempts" not in inspect(engine).get_table_names()
        command.upgrade(config, "0032_signup_card_counter")
        assert "patient_portal_signup_card_attempts" in inspect(engine).get_table_names()
    finally:
        engine.dispose()
