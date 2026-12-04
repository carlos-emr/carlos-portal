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

"""Migration 0033 blanks the card hashes earlier sign-up audit events carried, and nothing else.

It rewrites audit history, so this test pins exactly which rows and columns change. FAKE data only.
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine

_AUDIT = sa.table(
    "patient_portal_audit_events",
    sa.column("id", sa.Integer),
    sa.column("event_type", sa.String),
    sa.column("outcome", sa.String),
    sa.column("actor_type", sa.String),
    sa.column("clinic_id", sa.String),
    sa.column("client_reference_hash", sa.String),
    sa.column("resource_type", sa.String),
    sa.column("resource_id", sa.String),
    sa.column("reason", sa.String),
    sa.column("created_at", sa.DateTime(timezone=True)),
)


def test_0033_blanks_only_the_card_hashes_of_signup_events(tmp_path) -> None:
    config = Config()
    config.set_main_option("script_location", "carlos_patient_portal:migrations")
    database_url = f"sqlite+pysqlite:///{tmp_path / 'blank.db'}"
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "0032_signup_card_counter")
    engine = create_engine(database_url)
    now = datetime.now(UTC)
    card = {"resource_type": "signup_health_card", "resource_id": "a" * 64}
    base = {
        "outcome": "success",
        "actor_type": "patient",
        "clinic_id": "default",
        "client_reference_hash": "c" * 64,
        "created_at": now,
    }
    seeded = {
        "request": {**base, "event_type": "signup.request", **card},
        "refused": {
            **base,
            "event_type": "signup.request",
            "outcome": "throttled",
            "reason": "health_card_rate_limited",
            **card,
        },
        "claim": {**base, "event_type": "signup.claim", **card},
        "result": {**base, "event_type": "signup.result", "reason": "matched", **card},
        # Kept: a sign-up event of 0032 on, and another event type.
        "new_request": {
            **base,
            "event_type": "signup.request",
            "resource_type": "signup_request",
            "resource_id": "7",
        },
        "other": {**base, "event_type": "login", "resource_type": "account", "resource_id": "9"},
    }
    try:
        ids = {}
        with engine.begin() as connection:
            for name, row in seeded.items():
                ids[name] = connection.execute(
                    _AUDIT.insert().values(**row).returning(_AUDIT.c.id)
                ).scalar_one()
        with engine.connect() as connection:
            before = {
                name: connection.execute(sa.select(_AUDIT).where(_AUDIT.c.id == ids[name])).one()
                for name in ids
            }

        command.upgrade(config, "0033_blank_signup_audit_card_hashes")

        with engine.connect() as connection:
            after = {
                name: connection.execute(sa.select(_AUDIT).where(_AUDIT.c.id == ids[name])).one()
                for name in ids
            }
        for name in ("request", "refused", "claim", "result"):
            row = after[name]._asdict()
            assert (row.pop("resource_type"), row.pop("resource_id")) == (None, None), name
            # Every other column, the event, its outcome, reason, time and client, is untouched.
            expected = before[name]._asdict()
            del expected["resource_type"], expected["resource_id"]
            assert row == expected, name
        for name in ("new_request", "other"):
            assert after[name] == before[name], name

        # Downgrade changes nothing, and the hashes stay gone.
        command.downgrade(config, "0032_signup_card_counter")
        with engine.connect() as connection:
            assert (
                connection.scalar(
                    sa.select(sa.func.count())
                    .select_from(_AUDIT)
                    .where(_AUDIT.c.resource_type == "signup_health_card")
                )
                == 0
            )
        command.upgrade(config, "head")
    finally:
        engine.dispose()
