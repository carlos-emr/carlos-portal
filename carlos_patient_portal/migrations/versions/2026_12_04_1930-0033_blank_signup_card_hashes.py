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

"""Blank the health card hashes that earlier sign-up audit events carried.

Until 0032, `signup.request`, `signup.claim` and `signup.result` events carried the card's keyed
hash in `resource_id` (`resource_type` `signup_health_card`), and the audit trail keeps them for
its whole retention. From 0032 on, new events name the request by its id and carry no card hash,
and the per-card limit counts its own short-lived table. This revision removes the hashes the
earlier events still hold: on each such event it sets `resource_type` and `resource_id` to NULL.
The event type, outcome, reason, time, clinic, actor, invite id, client hash and assertion ids
are kept. An earlier row said which card a request was for; afterwards it says only that a
request was stored, refused, claimed or reported.

This changes audit history, which is otherwise never updated, so it is a separate revision to
ship or hold on its own. Audit events already exported with `export-audit` keep their copies.

Downgrade changes nothing: the hashes are gone and cannot be recomputed without the card numbers.

Revision ID: 0033_blank_signup_card_hashes
Revises: 0032_signup_card_counter
Create Date: 2026-12-04 19:30:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    # At most 32 characters: alembic_version.version_num is VARCHAR(32) on PostgreSQL.
    "revision": "0033_blank_signup_card_hashes",
    "down_revision": "0032_signup_card_counter",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_audit_events = sa.table(
    "patient_portal_audit_events",
    sa.column("event_type", sa.String(64)),
    sa.column("resource_type", sa.String(64)),
    sa.column("resource_id", sa.String(128)),
)


def upgrade() -> None:
    op.execute(
        _audit_events.update()
        .where(
            _audit_events.c.event_type.in_(("signup.request", "signup.claim", "signup.result")),
            _audit_events.c.resource_type == "signup_health_card",
        )
        .values(resource_type=None, resource_id=None)
    )


def downgrade() -> None:
    """Nothing to undo: blanked hashes cannot be restored."""
