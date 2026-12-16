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

"""myCarlos sending to the clinic: the sends themselves (#282, slice 1c).

Two tables for `mycarlos-send/1` (docs/architecture/mycarlos-send.md), phase 1 (database blobs):

- `patient_portal_mycarlos_sends`: one row per (device, message_id): the outer record as the
  device signed it, the copied fields the portal acts on, the state, CARLOS's lease (only the
  token's SHA-256) and the clinic's signed acknowledgement;
- `patient_portal_mycarlos_send_parts`: the sealed envelope and chunks, deleted once the send
  is filed, refused, expired or cancelled.

The upload request table gains the reservation (`reserved_send_id`, `reserved_at`). The audit
event-type CHECK is rewritten from the list 0040 left, with three types added. Everything is
empty and unused while PATIENT_PORTAL_MYCARLOS_SEND_ENABLED is off. Downgrade is refused while
a send exists, a request holds a reservation, or an audit event of the new types exists.

0041 follows this branch's 0040; both are renumbered together when the earlier portal
migrations merge.

Revision ID: 0041_mycarlos_sends
Revises: 0040_mycarlos_upload_requests
Create Date: 2026-12-15 23:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0041_mycarlos_sends",
    "down_revision": "0040_mycarlos_upload_requests",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_AUDIT_TABLE = "patient_portal_audit_events"
_EVENT_CHECK = "ck_patient_portal_audit_events_event_type"
_REQUESTS = "patient_portal_mycarlos_upload_requests"
_SENDS = "patient_portal_mycarlos_sends"
_PARTS = "patient_portal_mycarlos_send_parts"
_NEW_TYPES = ("mycarlos.send_complete", "mycarlos.send_claim", "mycarlos.send_result")
_OUTER_MAX = 16 * 1024
_ACK_MAX = 6 * 1024
_PART_MAX = 4 * 1024 * 1024 + 16

# The policy 0040 left.
_OLD_EVENT_TYPES = (
    "'activation', 'account.contact_update', 'account.disable', "
    "'account.email_change_confirm', 'account.email_change_request', "
    "'account.enable', 'account.lock', "
    "'account.mfa_update', 'account.password_change', 'account.unlock', "
    "'invite.create', 'invite.list', 'invite.resend', 'invite.revoke', "
    "'job.auth_refused', "
    "'mycarlos.clinic_keys_publish', 'mycarlos.device_list', "
    "'mycarlos.device_remove', 'mycarlos.link', 'mycarlos.link_code_create', "
    "'mycarlos.inbox_key_publish', 'mycarlos.upload_request_create', "
    "'mycarlos.upload_request_list', "
    "'login', 'mfa.challenge', 'mfa.delivery', 'mfa.resend', 'mfa.verify', "
    "'password_reset.complete', 'password_reset.delivery', "
    "'password_reset.request', 'retention.policy_override', 'session.logout', "
    "'signup.request', 'signup.claim', 'signup.result', "
    "'staff.action', "
    "'fhir.read', 'fhir.search', "
    "'booking_prompt.create', 'booking_prompt.delivery', 'booking_prompt.list', "
    "'booking_prompt.read', 'booking_prompt.withdraw', "
    "'booking_prompt.offer', 'booking_prompt.choice', 'booking_prompt.result', "
    "'booking_prompt.decline', "
    "'payment_request.confirm', "
    "'payment_request.create', 'payment_request.list', 'payment_request.paid', "
    "'payment_request.read', 'payment_request.withdraw', "
    "'unlock_secret.create', 'unlock_secret.list', 'unlock_secret.read', "
    "'unlock_secret.publish', 'unlock_secret.revoke'"
)
_NEW_EVENT_TYPES = _OLD_EVENT_TYPES.replace(
    "'mycarlos.upload_request_list', ",
    "'mycarlos.upload_request_list', "
    "'mycarlos.send_complete', 'mycarlos.send_claim', 'mycarlos.send_result', ",
)


def upgrade() -> None:
    op.create_table(
        _SENDS,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("clinic_id", sa.String(64), nullable=False),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("message_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.Integer(), nullable=True),
        sa.Column("outer_record", sa.LargeBinary(_OUTER_MAX), nullable=False),
        sa.Column("chain_head", sa.String(64), nullable=False),
        sa.Column("attachment_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_token_sha256", sa.String(64), nullable=True),
        sa.Column("lease_expires_at", sa.BigInteger(), nullable=True),
        sa.Column("ack", sa.String(_ACK_MAX), nullable=True),
        sa.ForeignKeyConstraint(["account_id"], ["patient_portal_accounts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["device_id"], ["patient_portal_mycarlos_devices.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["request_id"], [f"{_REQUESTS}.id"], ondelete="CASCADE"),
        sa.CheckConstraint(
            "length(clinic_id) between 1 and 64", name="ck_pp_mycarlos_sends_clinic_id_length"
        ),
        sa.CheckConstraint("length(message_id) = 36", name="ck_pp_mycarlos_sends_message_id"),
        sa.CheckConstraint(
            "state in ('queued', 'received', 'collected', 'filed', 'refused', 'expired', "
            "'cancelled')",
            name="ck_pp_mycarlos_sends_state",
        ),
        sa.CheckConstraint(
            f"length(outer_record) between 1 and {_OUTER_MAX}",
            name="ck_pp_mycarlos_sends_outer_length",
        ),
        sa.CheckConstraint("length(chain_head) = 64", name="ck_pp_mycarlos_sends_chain_head"),
        sa.CheckConstraint(
            "attachment_count between 0 and 10", name="ck_pp_mycarlos_sends_attachment_count"
        ),
        sa.CheckConstraint(
            "(lease_token_sha256 is null) = (lease_expires_at is null)",
            name="ck_pp_mycarlos_sends_lease_pair",
        ),
        sa.CheckConstraint(
            f"ack is null or length(ack) between 3 and {_ACK_MAX}",
            name="ck_pp_mycarlos_sends_ack_length",
        ),
    )
    op.create_index(
        "ux_pp_mycarlos_sends_device_message", _SENDS, ["device_id", "message_id"], unique=True
    )
    op.create_index(
        "ix_pp_mycarlos_sends_clinic_state_received",
        _SENDS,
        ["clinic_id", "state", "received_at"],
    )
    op.create_index("ix_pp_mycarlos_sends_request", _SENDS, ["request_id"])

    op.create_table(
        _PARTS,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("send_id", sa.Integer(), nullable=False),
        sa.Column("attachment_index", sa.Integer(), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("data", sa.LargeBinary(_PART_MAX), nullable=False),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["send_id"], [f"{_SENDS}.id"], ondelete="CASCADE"),
        sa.CheckConstraint(
            "attachment_index between -1 and 9", name="ck_pp_mycarlos_send_parts_attachment"
        ),
        sa.CheckConstraint("chunk_index between 0 and 127", name="ck_pp_mycarlos_send_parts_chunk"),
        sa.CheckConstraint("length(sha256) = 64", name="ck_pp_mycarlos_send_parts_sha256"),
        sa.CheckConstraint(
            f"length(data) between 1 and {_PART_MAX}",
            name="ck_pp_mycarlos_send_parts_data_length",
        ),
    )
    op.create_index(
        "ux_pp_mycarlos_send_parts_place",
        _PARTS,
        ["send_id", "attachment_index", "chunk_index"],
        unique=True,
    )

    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.add_column(sa.Column("reserved_send_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("reserved_at", sa.BigInteger(), nullable=True))

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_NEW_EVENT_TYPES})")


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0041 downgrade requires an online connection to check retained rows"
        )
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(
            sa.text("LOCK TABLE patient_portal_audit_events IN ACCESS EXCLUSIVE MODE")
        )
    elif connection.dialect.name == "sqlite":
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
    else:
        raise RuntimeError("migration 0041 supports only SQLite and PostgreSQL")
    if connection.scalar(sa.text(f"select count(*) from {_SENDS}")):  # noqa: S608
        raise RuntimeError(f"cannot downgrade migration 0041 while {_SENDS} has rows")
    if connection.scalar(
        sa.text(f"select count(*) from {_REQUESTS} where reserved_send_id is not null")  # noqa: S608
    ):
        raise RuntimeError("cannot downgrade migration 0041 while a request holds a reservation")
    if connection.scalar(
        sa.text(
            "select count(*) from patient_portal_audit_events where event_type in "
            "(:first, :second, :third)"
        ),
        dict(zip(("first", "second", "third"), _NEW_TYPES, strict=True)),
    ):
        raise RuntimeError("cannot downgrade migration 0041 while its audit events exist")

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_OLD_EVENT_TYPES})")
    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.drop_column("reserved_at")
        batch_op.drop_column("reserved_send_id")
    op.drop_index("ux_pp_mycarlos_send_parts_place", table_name=_PARTS)
    op.drop_table(_PARTS)
    op.drop_index("ix_pp_mycarlos_sends_request", table_name=_SENDS)
    op.drop_index("ix_pp_mycarlos_sends_clinic_state_received", table_name=_SENDS)
    op.drop_index("ux_pp_mycarlos_sends_device_message", table_name=_SENDS)
    op.drop_table(_SENDS)
