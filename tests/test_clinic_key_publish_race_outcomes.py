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
"""Two first publishes of one clinic key, where the one that wins stored it differently.

`publish_clinic_keys` reads the clinic's keys, validates the list, then inserts each new key. A
concurrent publish can store the same `kid` between that read and the insert; the insert then
returns the row that won, and that row is checked like an already published key. These tests
store the winner at exactly that moment (inside the insert step) and check that a winner with
other replacement details is `key_changed`, a revoked winner listed as active is `key_revoked`, and
in both cases the losing publish stores nothing. (On the test app's single SQLite connection the
winner's row shares the loser's transaction, so it is rolled back with it; that the winner's own
committed row survives is the database's job, not shown here.) FAKE keys.
"""

import pytest
from sqlalchemy import insert, select

from carlos_patient_portal import mycarlos_devices
from carlos_patient_portal.models import PatientPortalClinicKey, utc_now
from carlos_patient_portal.mycarlos_devices import (
    ClinicKeyPublishError,
    ClinicKeySpec,
    publish_clinic_keys,
)
from tests.test_mycarlos_internal_routes import CLINIC, clinic_spki, key_entry, mycarlos_app


def winner_stores_first(monkeypatch, **winner: object) -> None:
    """Store the concurrent winner's row just before the loser inserts, after the loser's read.

    The test app's SQLite has one shared connection, so the row goes in through the loser's own
    connection as a plain INSERT outside the loser's savepoint: at insert time the row exists, as it
    would once a concurrent publish committed, though the loser's earlier read did not see it.
    """
    real_insert = mycarlos_devices.insert_clinic_key

    def insert_after_the_winner(session, *, clinic_id, spec, now):
        session.execute(
            insert(PatientPortalClinicKey).values(
                kid=spec.kid,
                clinic_id=clinic_id,
                spki=spec.spki,
                published_at=utc_now(),
                **winner,
            )
        )
        return real_insert(session, clinic_id=clinic_id, spec=spec, now=now)

    monkeypatch.setattr(mycarlos_devices, "insert_clinic_key", insert_after_the_winner)


def stored(app) -> list[tuple[str, str, str | None]]:
    with app.state.session_factory() as session:
        return [
            (key.kid, key.status, key.replaces_kid)
            for key in session.scalars(
                select(PatientPortalClinicKey).order_by(PatientPortalClinicKey.kid)
            )
        ]


def loser_spec(label: str) -> ClinicKeySpec:
    return ClinicKeySpec(kid=key_entry(label)["kid"], spki=clinic_spki(label), status="active")


def test_a_raced_key_the_winner_stored_as_a_replacement_is_key_changed(monkeypatch) -> None:
    app = mycarlos_app()
    spec = loser_spec("raced-replacement")
    predecessor = key_entry("raced-predecessor")["kid"]
    winner_stores_first(
        monkeypatch,
        status="active",
        replaces_kid=predecessor,
        replacement_signature=b"FAKE replacement signature",
    )

    with pytest.raises(ClinicKeyPublishError, match="key_changed"):
        with app.state.session_factory() as session, session.begin():
            publish_clinic_keys(session, clinic_id=CLINIC, specs=[spec])

    # The refused publish was rolled back whole: nothing of it is stored.
    assert stored(app) == []


def test_a_raced_key_the_winner_stored_as_revoked_is_never_listed_as_active(monkeypatch) -> None:
    app = mycarlos_app()
    spec = loser_spec("raced-revoked")
    winner_stores_first(monkeypatch, status="revoked", revoked_at=utc_now())

    with pytest.raises(ClinicKeyPublishError, match="key_revoked"):
        with app.state.session_factory() as session, session.begin():
            publish_clinic_keys(session, clinic_id=CLINIC, specs=[spec])

    assert stored(app) == []


def test_a_raced_key_the_winner_stored_identically_is_published_once(monkeypatch) -> None:
    """The control: the same key stored the same way by the winner is no conflict at all."""
    app = mycarlos_app()
    spec = loser_spec("raced-same")
    winner_stores_first(monkeypatch, status="active")

    with app.state.session_factory() as session, session.begin():
        result = publish_clinic_keys(session, clinic_id=CLINIC, specs=[spec])

    assert [(key.kid, key.status) for key in result.keys] == [(spec.kid, "active")]
    assert stored(app) == [(spec.kid, "active", None)]
