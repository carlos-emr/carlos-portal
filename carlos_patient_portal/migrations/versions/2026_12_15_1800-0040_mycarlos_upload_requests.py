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

"""myCarlos sending to the clinic: upload requests and the inbox key statement (#282, slice 1b).

Three tables for `mycarlos-send/1` (docs/architecture/mycarlos-send.md):

- `patient_portal_mycarlos_upload_requests`: the opaque fields of each clinic upload request
  (the random `request_ref`, the signed request's times, its file and byte limits, its state);
- `patient_portal_mycarlos_upload_request_copies`: one sealed copy of the clinic-signed request
  per device, which the portal cannot open;
- `patient_portal_mycarlos_inbox_key_statements`: the clinic's latest signed inbox key statement,
  relayed to devices in the send capabilities.

The audit event-type CHECK is rewritten from the list 0031 left, with three types added. The
tables are empty and unused while PATIENT_PORTAL_MYCARLOS_SEND_ENABLED is off. Downgrade is
refused while any of the tables holds a row or an audit event of the new types exists.

The number is 0040 because 0038 belongs to the payment request change in carlos-portal #256 and
0039 to carlos-portal #229, which merge first. Until they do, this revision follows 0033, the
head on main; once they have, `down_revision` becomes #229's 0039 revision (revision ids are
names, the chain is the order), and if either adds audit event types, the CHECK list here starts
from theirs.

Revision ID: 0040_mycarlos_upload_requests
Revises: 0033_blank_signup_card_hashes
Create Date: 2026-12-15 18:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    # At most 32 characters: alembic_version.version_num is VARCHAR(32) on PostgreSQL.
    "revision": "0040_mycarlos_upload_requests",
    "down_revision": "0033_blank_signup_card_hashes",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_AUDIT_TABLE = "patient_portal_audit_events"
_EVENT_CHECK = "ck_patient_portal_audit_events_event_type"
_REQUESTS = "patient_portal_mycarlos_upload_requests"
_COPIES = "patient_portal_mycarlos_upload_request_copies"
_STATEMENTS = "patient_portal_mycarlos_inbox_key_statements"
_NEW_TYPES = (
    "mycarlos.inbox_key_publish",
    "mycarlos.upload_request_create",
    "mycarlos.upload_request_list",
)

# The policy 0031 left, unchanged since.
_OLD_EVENT_TYPES = (
    "'activation', 'account.contact_update', 'account.disable', "
    "'account.email_change_confirm', 'account.email_change_request', "
    "'account.enable', 'account.lock', "
    "'account.mfa_update', 'account.password_change', 'account.unlock', "
    "'invite.create', 'invite.list', 'invite.resend', 'invite.revoke', "
    "'job.auth_refused', "
    "'mycarlos.clinic_keys_publish', 'mycarlos.device_list', "
    "'mycarlos.device_remove', 'mycarlos.link', 'mycarlos.link_code_create', "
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
    "'mycarlos.link_code_create', ",
    "'mycarlos.link_code_create', "
    "'mycarlos.inbox_key_publish', 'mycarlos.upload_request_create', "
    "'mycarlos.upload_request_list', ",
)


def upgrade() -> None:
    op.create_table(
        _REQUESTS,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("clinic_id", sa.String(64), nullable=False),
        sa.Column("demographic_no", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("request_ref", sa.String(22), nullable=False),
        sa.Column("body_sha256", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("max_files", sa.Integer(), nullable=False),
        sa.Column("max_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_by_id", sa.String(128), nullable=True),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["account_id"], ["patient_portal_accounts.id"], ondelete="CASCADE"),
        sa.CheckConstraint(
            "length(clinic_id) between 1 and 64", name="ck_pp_upload_requests_clinic_id_length"
        ),
        sa.CheckConstraint(
            "demographic_no > 0", name="ck_pp_upload_requests_demographic_no_positive"
        ),
        sa.CheckConstraint(
            "length(request_ref) = 22", name="ck_pp_upload_requests_request_ref_length"
        ),
        sa.CheckConstraint("length(body_sha256) = 64", name="ck_pp_upload_requests_body_sha256"),
        sa.CheckConstraint(
            "state in ('open', 'reserved', 'submitted', 'withdrawn', 'expired', 'declined')",
            name="ck_pp_upload_requests_state",
        ),
        sa.CheckConstraint("max_files between 1 and 10", name="ck_pp_upload_requests_max_files"),
        sa.CheckConstraint(
            "max_bytes between 1 and 67108864", name="ck_pp_upload_requests_max_bytes"
        ),
        sa.CheckConstraint(
            "expires_at > created_at and expires_at - created_at <= 2592000",
            name="ck_pp_upload_requests_window",
        ),
        sa.CheckConstraint(
            "length(created_by) between 1 and 128",
            name="ck_pp_upload_requests_created_by_length",
        ),
    )
    op.create_index(
        "ux_pp_upload_requests_clinic_request_ref",
        _REQUESTS,
        ["clinic_id", "request_ref"],
        unique=True,
    )
    op.create_index(
        "ix_pp_upload_requests_clinic_patient_stored",
        _REQUESTS,
        ["clinic_id", "demographic_no", "stored_at"],
    )
    op.create_index("ix_pp_upload_requests_account_state", _REQUESTS, ["account_id", "state"])

    op.create_table(
        _COPIES,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("request_id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("sealed", sa.LargeBinary(4096), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], [f"{_REQUESTS}.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["device_id"], ["patient_portal_mycarlos_devices.id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "length(sealed) between 49 and 4096",
            name="ck_pp_upload_request_copies_sealed_length",
        ),
    )
    op.create_index(
        "ux_pp_upload_request_copies_request_device",
        _COPIES,
        ["request_id", "device_id"],
        unique=True,
    )
    op.create_index(
        "ix_pp_upload_request_copies_device_request", _COPIES, ["device_id", "request_id"]
    )

    op.create_table(
        _STATEMENTS,
        sa.Column("clinic_id", sa.String(64), primary_key=True),
        sa.Column("statement", sa.String(4096), nullable=False),
        sa.Column("serial", sa.BigInteger(), nullable=False),
        sa.Column("not_after", sa.BigInteger(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(clinic_id) between 1 and 64",
            name="ck_pp_inbox_key_statements_clinic_id_length",
        ),
        sa.CheckConstraint(
            "length(statement) between 1 and 4096",
            name="ck_pp_inbox_key_statements_statement_length",
        ),
        sa.CheckConstraint("serial >= 1", name="ck_pp_inbox_key_statements_serial"),
    )

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_NEW_EVENT_TYPES})")


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0040 downgrade requires an online connection to check retained rows"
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
        raise RuntimeError("migration 0040 supports only SQLite and PostgreSQL")
    for table in (_REQUESTS, _STATEMENTS):
        # `table` is a module constant, not input.
        if connection.scalar(sa.text(f"select count(*) from {table}")):  # noqa: S608
            raise RuntimeError(f"cannot downgrade migration 0040 while {table} has rows")
    if connection.scalar(
        sa.text(
            "select count(*) from patient_portal_audit_events where event_type in "
            "(:first, :second, :third)"
        ),
        dict(zip(("first", "second", "third"), _NEW_TYPES, strict=True)),
    ):
        raise RuntimeError("cannot downgrade migration 0040 while its audit events exist")

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_OLD_EVENT_TYPES})")
    op.drop_table(_STATEMENTS)
    op.drop_index("ix_pp_upload_request_copies_device_request", table_name=_COPIES)
    op.drop_index("ux_pp_upload_request_copies_request_device", table_name=_COPIES)
    op.drop_table(_COPIES)
    op.drop_index("ix_pp_upload_requests_account_state", table_name=_REQUESTS)
    op.drop_index("ix_pp_upload_requests_clinic_patient_stored", table_name=_REQUESTS)
    op.drop_index("ux_pp_upload_requests_clinic_request_ref", table_name=_REQUESTS)
    op.drop_table(_REQUESTS)
