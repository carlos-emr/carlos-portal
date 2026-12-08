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

"""A mailbox copy may wait up to 90 days; each device records the longest it takes.

The hold-length design, stage 2. A copy's lifetime bound goes from 7 days to 90 (the longest any
myCarlos build takes); the clinic's hold and the device's own maximum are enforced at upload, per
device, in code. Each mailbox device row gets `max_hold_seconds`, set by the device's own listings:
existing rows start at 7 days (604800), what every build before the hold takes, until they list
again. Nothing is rewritten; no copy changes.

Downgrade refuses while any copy lives longer than 7 days (the old bound would reject it), then
drops the column. Numbered 0037 after the open 0031-0036 (#188, #198, the module switches, #197's
invite-proof wipe); it follows 0031 (#188's payment request confirm), which merges first and itself
follows 0036, so the line keeps one head.

Revision ID: 0037_mycarlos_hold_length
Revises: 0031_payment_request_confirm
Create Date: 2026-12-05 12:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0037_mycarlos_hold_length",
    "down_revision": "0031_payment_request_confirm",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_DEVICES = "patient_portal_mycarlos_mailbox_devices"
_COPIES = "patient_portal_mycarlos_mailbox_copies"
_DEVICE_HOLD = "ck_pp_mailbox_device_max_hold"
_COPY_STATE = "ck_pp_mailbox_copy_state"
_COPY_STATE_PREFIX = (
    "status in ('waiting','picked_up','expired','removed') and sequence>0 and "
    "size between 49 and 20971520 and expires_at>created_at and "
)
_SEVEN_DAYS = 604800
_NINETY_DAYS = 7776000


def _copy_state(bound: int) -> str:
    return f"{_COPY_STATE_PREFIX}expires_at-created_at<={bound}"


def upgrade() -> None:
    with op.batch_alter_table(_DEVICES) as batch_op:
        batch_op.add_column(
            sa.Column(
                "max_hold_seconds",
                sa.Integer(),
                nullable=False,
                server_default=str(_SEVEN_DAYS),
            )
        )
        batch_op.create_check_constraint(
            _DEVICE_HOLD, f"max_hold_seconds between 86400 and {_NINETY_DAYS}"
        )
    with op.batch_alter_table(_COPIES) as batch_op:
        batch_op.drop_constraint(_COPY_STATE, type_="check")
        batch_op.create_check_constraint(_COPY_STATE, _copy_state(_NINETY_DAYS))


def downgrade() -> None:
    longer = (
        op.get_bind()
        .execute(
            sa.text(
                "select count(*) from patient_portal_mycarlos_mailbox_copies "
                "where expires_at-created_at>:bound"
            ),
            {"bound": _SEVEN_DAYS},
        )
        .scalar_one()
    )
    if longer:
        raise RuntimeError(
            f"downgrade would violate the 7-day copy bound: {longer} mailbox cop(ies) live longer; "
            "wait until they expire and are pruned before retrying"
        )
    with op.batch_alter_table(_COPIES) as batch_op:
        batch_op.drop_constraint(_COPY_STATE, type_="check")
        batch_op.create_check_constraint(_COPY_STATE, _copy_state(_SEVEN_DAYS))
    with op.batch_alter_table(_DEVICES) as batch_op:
        batch_op.drop_constraint(_DEVICE_HOLD, type_="check")
        batch_op.drop_column("max_hold_seconds")
