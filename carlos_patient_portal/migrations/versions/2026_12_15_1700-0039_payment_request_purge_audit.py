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

"""The retention pass that deletes old payment requests leaves an audit row (#229).

Paid, withdrawn and expired payment requests are kept seven years and then deleted by the
scheduled cleanup (`cleanup-transient-auth`). Each run that deletes any writes one
`payment_request.purge` audit event holding only the counts, so a later question of why a request
is gone has an answer in the trail. The only change is the audit event-type CHECK, rewritten with
that type added; no row is rewritten.

Downgrade is refused while a purge audit event exists: the old CHECK would reject it, and
deleting the trail to make room is not a downgrade's call.

Numbered 0039 because it was written after #256's 0038 (`payment_request_replaces`). The myCarlos
migrations 0040 to 0043 merged first, so this follows 0043 on the one line, and the event list it
starts from is the one 0042 left (0043 does not touch it).

Revision ID: 0039_payment_request_purge_audit
Revises: 0043_mycarlos_send_budgets
Create Date: 2026-12-15 17:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0039_payment_request_purge_audit",
    "down_revision": "0043_mycarlos_send_budgets",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_AUDIT_TABLE = "patient_portal_audit_events"
_EVENT_CHECK = "ck_patient_portal_audit_events_event_type"

# The policy 0042 left (0040, 0041 and 0042 each added myCarlos event types to 0031's).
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
    "'mycarlos.upload_request_withdraw', 'mycarlos.upload_request_decline', "
    "'mycarlos.upload_request_closed', "
    "'login','mfa.challenge', 'mfa.delivery', 'mfa.resend', 'mfa.verify', "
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
    "'payment_request.paid', ",
    "'payment_request.paid', 'payment_request.purge', ",
)


def upgrade() -> None:
    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_NEW_EVENT_TYPES})")


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0039 downgrade requires an online connection to check retained rows"
        )
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text(f"LOCK TABLE {_AUDIT_TABLE} IN ACCESS EXCLUSIVE MODE"))
    elif connection.dialect.name == "sqlite":
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
    else:
        raise RuntimeError("migration 0039 supports only SQLite and PostgreSQL")
    if connection.scalar(
        sa.text(
            f"select count(*) from {_AUDIT_TABLE} "  # noqa: S608
            "where event_type = 'payment_request.purge'"
        )
    ):
        raise RuntimeError(
            "cannot downgrade migration 0039 while payment request purge events exist"
        )
    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_OLD_EVENT_TYPES})")
