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

"""A request CARLOS's settlement job creates names the request it replaces, once.

The settlement job may only create the replacement for a request it has just withdrawn (Ben,
15 Dec 2026): `replaces_request_id` names that withdrawn request, and the unique index lets each
withdrawn request have one replacement. A staff create leaves it NULL. Nothing is rewritten: no
stored request was made by the job before this.

Downgrade refuses while any request names one it replaces, then drops the column. Numbered 0038
because the module-switch branches used 0034 and 0035 and main has 0036 and 0037; it follows 0033,
the head.

Revision ID: 0038_payment_request_replaces
Revises: 0033_blank_signup_card_hashes
Create Date: 2026-12-15 16:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0038_payment_request_replaces",
    "down_revision": "0033_blank_signup_card_hashes",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_TABLE = "patient_portal_payment_requests"
_COLUMN = "replaces_request_id"
_FOREIGN_KEY = "fk_pp_payment_requests_replaces"
_INDEX = "ux_pp_payment_requests_replaces"
_PRESENT = "replaces_request_id is not null"


def upgrade() -> None:
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.add_column(sa.Column(_COLUMN, sa.Integer(), nullable=True))
        batch_op.create_foreign_key(_FOREIGN_KEY, _TABLE, [_COLUMN], ["id"], ondelete="SET NULL")
    op.create_index(
        _INDEX,
        _TABLE,
        [_COLUMN],
        unique=True,
        postgresql_where=sa.text(_PRESENT),
        sqlite_where=sa.text(_PRESENT),
    )


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0038 downgrade requires an online connection to check retained rows"
        )
    connection = op.get_bind()
    # `_TABLE` and `_PRESENT` are module constants, not input.
    if connection.scalar(
        sa.text(f"select count(*) from {_TABLE} where {_PRESENT}")  # noqa: S608
    ):
        raise RuntimeError(
            "cannot downgrade migration 0038 while a payment request names the one it replaces"
        )
    op.drop_index(_INDEX, table_name=_TABLE)
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_constraint(_FOREIGN_KEY, type_="foreignkey")
        batch_op.drop_column(_COLUMN)
