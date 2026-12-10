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

"""Count sign-ups per card in a short-lived counter, not in the audit trail.

The per-card sign-up limit counted `signup.request` audit events by the keyed health card hash in
`resource_id`, so that hash stayed in the audit trail for its whole retention (25 years by
default). The keyed hash is not salted per row: with the database and the audit hash secret, a
card number can be confirmed against it.

Upgrade creates `patient_portal_signup_card_attempts`: one row per stored request, holding only
the clinic, the card's keyed hash and when. The application deletes rows soon after they leave the
per-card window. Upgrade seeds it from the stored-request audit events of the last 30 days (the
longest window the settings allow), each with its event's own time, so the limit is not reset by
the upgrade. From this revision on, audit rows name a request by its id and carry no card hash.
Rows written before it keep theirs; 0033 blanks them.

Deploy with no older worker running: stop every web worker of the old version before this
upgrade, and start only workers of this version after it. Mixed versions are not supported. An
old worker would write stored requests that make no counter row, so new workers would not count
them, and would write card hashes into audit rows after 0033 has blanked the earlier ones.

Downgrade drops the table. The code before this revision counts audit events again, which from
here on carry no card hash, so after a downgrade the per-card limit starts again from zero.

Written to revise 0030; 0036, 0031 and 0037 landed first, so this revises the line's head at the
time of merging, 0037. The number stays 0032: revision ids are names, the chain is the order.

Revision ID: 0032_signup_card_counter
Revises: 0037_mycarlos_hold_length
Create Date: 2026-12-04 19:00:00+00:00
"""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0032_signup_card_counter",
    "down_revision": "0037_mycarlos_hold_length",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_TABLE = "patient_portal_signup_card_attempts"
# The longest per-card window the settings allow (self_signup_health_card_window_seconds).
_LONGEST_WINDOW = timedelta(days=30)

_audit_events = sa.table(
    "patient_portal_audit_events",
    sa.column("clinic_id", sa.String(64)),
    sa.column("event_type", sa.String(64)),
    sa.column("outcome", sa.String(32)),
    sa.column("resource_type", sa.String(64)),
    sa.column("resource_id", sa.String(128)),
    sa.column("created_at", sa.DateTime(timezone=True)),
)
_attempts = sa.table(
    _TABLE,
    sa.column("clinic_id", sa.String(64)),
    sa.column("health_card_hash", sa.String(64)),
    sa.column("created_at", sa.DateTime(timezone=True)),
)


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("clinic_id", sa.String(64), nullable=False),
        sa.Column("health_card_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(clinic_id) between 1 and 64",
            name="ck_pp_signup_card_attempts_clinic_id_length",
        ),
        sa.CheckConstraint(
            "length(health_card_hash) = 64",
            name="ck_pp_signup_card_attempts_health_card_hash_length",
        ),
    )
    op.create_index(
        "ix_pp_signup_card_attempts_card_created",
        _TABLE,
        ["clinic_id", "health_card_hash", "created_at"],
    )
    op.create_index("ix_pp_signup_card_attempts_created", _TABLE, ["created_at", "id"])

    # Only stored requests counted (a refusal never did), and only a well-formed hash can be
    # copied into a column the CHECK holds to 64 characters.
    since = datetime.now(UTC) - _LONGEST_WINDOW
    op.execute(
        _attempts.insert().from_select(
            ["clinic_id", "health_card_hash", "created_at"],
            sa.select(
                _audit_events.c.clinic_id,
                _audit_events.c.resource_id,
                _audit_events.c.created_at,
            ).where(
                _audit_events.c.event_type == "signup.request",
                _audit_events.c.outcome == "success",
                _audit_events.c.resource_type == "signup_health_card",
                _audit_events.c.clinic_id.is_not(None),
                sa.func.length(_audit_events.c.resource_id) == 64,
                _audit_events.c.created_at >= since,
            ),
        )
    )


def downgrade() -> None:
    op.drop_index("ix_pp_signup_card_attempts_created", table_name=_TABLE)
    op.drop_index("ix_pp_signup_card_attempts_card_created", table_name=_TABLE)
    op.drop_table(_TABLE)
