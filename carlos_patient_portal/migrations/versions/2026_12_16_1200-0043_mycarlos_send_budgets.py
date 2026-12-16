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

"""myCarlos sending to the clinic: budgets and the reservation check (#282, slice 2b).

- `patient_portal_mycarlos_sends` gains `sealed_bytes`, the outer record's `total_size` (every
  sealed byte the send will hold), so the waiting-bytes quotas are one sum. Rows already stored
  are filled from their outer record. Two indexes serve the per-device and per-account counts,
  and one the cleanup of sends whose time ran out.
- `patient_portal_mycarlos_send_rates`: one counter per (device, bucket) for the current UTC
  minute, the per-minute caps of the device routes.
- The upload request table gains a CHECK that a `reserved` request names the send holding it and
  when it last stored a part.

Downgrade drops all three; the counters and the sizes are recomputed or refilled on upgrade.

0043 follows this branch's 0042; all four are renumbered together when the earlier portal
migrations merge.

Revision ID: 0043_mycarlos_send_budgets
Revises: 0042_mycarlos_request_close
Create Date: 2026-12-16 12:00:00+00:00
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0043_mycarlos_send_budgets",
    "down_revision": "0042_mycarlos_request_close",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_REQUESTS = "patient_portal_mycarlos_upload_requests"
_SENDS = "patient_portal_mycarlos_sends"
_RATES = "patient_portal_mycarlos_send_rates"
_RESERVED_CHECK = "ck_pp_upload_requests_reserved_send"
_SEALED_CHECK = "ck_pp_mycarlos_sends_sealed_bytes"
_DEVICE_INDEX = "ix_pp_mycarlos_sends_device_state"
_ACCOUNT_INDEX = "ix_pp_mycarlos_sends_account_state"
_EXPIRY_INDEX = "ix_pp_mycarlos_sends_state_expires"


def upgrade() -> None:
    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.create_check_constraint(
            _RESERVED_CHECK,
            "state <> 'reserved' or (reserved_send_id is not null and reserved_at is not null)",
        )

    with op.batch_alter_table(_SENDS) as batch_op:
        batch_op.add_column(sa.Column("sealed_bytes", sa.BigInteger(), nullable=True))
    connection = op.get_bind()
    rows = connection.execute(sa.text(f"select id, outer_record from {_SENDS}")).all()  # noqa: S608
    for send_id, outer_record in rows:
        # Stored only after it parsed as the canonical outer record, so `total_size` is there.
        total = json.loads(bytes(outer_record))["total_size"]
        connection.execute(
            sa.text(f"update {_SENDS} set sealed_bytes = :total where id = :id"),  # noqa: S608
            {"total": total, "id": send_id},
        )
    with op.batch_alter_table(_SENDS) as batch_op:
        batch_op.alter_column("sealed_bytes", existing_type=sa.BigInteger(), nullable=False)
        batch_op.create_check_constraint(_SEALED_CHECK, "sealed_bytes >= 1")
    op.create_index(_DEVICE_INDEX, _SENDS, ["device_id", "state"])
    op.create_index(_ACCOUNT_INDEX, _SENDS, ["account_id", "state"])
    op.create_index(_EXPIRY_INDEX, _SENDS, ["state", "expires_at"])

    op.create_table(
        _RATES,
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("bucket", sa.String(16), nullable=False),
        sa.Column("minute", sa.BigInteger(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["device_id"], ["patient_portal_mycarlos_devices.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("device_id", "bucket"),
        sa.CheckConstraint("bucket in ('parts', 'calls')", name="ck_pp_mycarlos_send_rates_bucket"),
        sa.CheckConstraint("count >= 0", name="ck_pp_mycarlos_send_rates_count"),
    )


def downgrade() -> None:
    op.drop_table(_RATES)
    op.drop_index(_EXPIRY_INDEX, table_name=_SENDS)
    op.drop_index(_ACCOUNT_INDEX, table_name=_SENDS)
    op.drop_index(_DEVICE_INDEX, table_name=_SENDS)
    with op.batch_alter_table(_SENDS) as batch_op:
        batch_op.drop_constraint(_SEALED_CHECK, type_="check")
        batch_op.drop_column("sealed_bytes")
    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.drop_constraint(_RESERVED_CHECK, type_="check")
