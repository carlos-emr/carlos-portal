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

"""myCarlos sending to the clinic: requests that close without a send (#282, slice 2).

A staff withdrawal, the patient's decline and the expiry sweep close an upload request. The
request table gains `closed_seq`, the order CARLOS's upload-sync job reads declined and expired
requests in (`POST /internal/carlos/mycarlos/upload-requests/closed`), unique per clinic. The
audit event-type CHECK is rewritten from the list 0041 left, with three types added. Downgrade is
refused while a request is numbered or an audit event of the new types exists.

0042 follows this branch's 0041; all three are renumbered together when the earlier portal
migrations merge.

Revision ID: 0042_mycarlos_request_close
Revises: 0041_mycarlos_sends
Create Date: 2026-12-16 04:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0042_mycarlos_request_close",
    "down_revision": "0041_mycarlos_sends",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_AUDIT_TABLE = "patient_portal_audit_events"
_EVENT_CHECK = "ck_patient_portal_audit_events_event_type"
_REQUESTS = "patient_portal_mycarlos_upload_requests"
_SEQ_CHECK = "ck_pp_upload_requests_closed_seq"
_SEQ_INDEX = "ux_pp_upload_requests_clinic_closed_seq"
_NEW_TYPES = (
    "mycarlos.upload_request_withdraw",
    "mycarlos.upload_request_decline",
    "mycarlos.upload_request_closed",
)

# The policy 0041 left.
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
    "'mycarlos.send_complete', 'mycarlos.send_claim', 'mycarlos.send_result', "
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
    "'mycarlos.send_complete', 'mycarlos.send_claim', 'mycarlos.send_result', ",
    "'mycarlos.send_complete', 'mycarlos.send_claim', 'mycarlos.send_result', "
    "'mycarlos.upload_request_withdraw', 'mycarlos.upload_request_decline', "
    "'mycarlos.upload_request_closed', ",
)


def upgrade() -> None:
    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.add_column(sa.Column("closed_seq", sa.BigInteger(), nullable=True))
        batch_op.create_check_constraint(
            _SEQ_CHECK,
            "closed_seq is null or (closed_seq >= 1 and state in ('declined', 'expired'))",
        )
    op.create_index(_SEQ_INDEX, _REQUESTS, ["clinic_id", "closed_seq"], unique=True)

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_NEW_EVENT_TYPES})")


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0042 downgrade requires an online connection to check retained rows"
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
        raise RuntimeError("migration 0042 supports only SQLite and PostgreSQL")
    if connection.scalar(
        sa.text(f"select count(*) from {_REQUESTS} where closed_seq is not null")  # noqa: S608
    ):
        raise RuntimeError("cannot downgrade migration 0042 while a closed request is numbered")
    if connection.scalar(
        sa.text(
            "select count(*) from patient_portal_audit_events where event_type in "
            "(:first, :second, :third)"
        ),
        dict(zip(("first", "second", "third"), _NEW_TYPES, strict=True)),
    ):
        raise RuntimeError("cannot downgrade migration 0042 while its audit events exist")

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_OLD_EVENT_TYPES})")
    op.drop_index(_SEQ_INDEX, table_name=_REQUESTS)
    with op.batch_alter_table(_REQUESTS) as batch_op:
        batch_op.drop_constraint(_SEQ_CHECK, type_="check")
        batch_op.drop_column("closed_seq")
