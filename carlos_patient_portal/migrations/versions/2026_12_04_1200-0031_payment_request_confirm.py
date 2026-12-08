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

"""Payment requests wait for CARLOS's confirm before the patient sees them.

Ben's decision (4 Dec 2026, Michael's question b on CARLOS #6430): the portal must not show the
patient a payment request until CARLOS confirms it saved its own record of it. The request table
gains a nullable `confirmed_at`; every existing request was shown when it was stored, so it is
backfilled with its `created_at`, and an INSERT that leaves it out (the old code, while a deploy
swaps containers) gets the current time from a database default. A read request must have been
confirmed (a CHECK), and the audit event-type CHECK is rewritten from the list 0028 left with
`payment_request.confirm` added.

The invoice reference stays unique per clinic among confirmed requests only (a partial index). A
request CARLOS never confirmed expires unseen, and it must not block that invoice's next request,
or the invoice could never reach the patient again; the application refuses a second request while
an earlier one still stands.

Downgrade is refused while an unconfirmed request or a confirm audit event exists: the old schema
would show the first to the patient and cannot hold the second. With every request confirmed, the
partial index already held each invoice once, so the full unique index can be restored.

Revision ID: 0031_payment_request_confirm
Revises: 0036_wipe_spent_invite_proofs
Create Date: 2026-12-04 12:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0031_payment_request_confirm",
    "down_revision": "0036_wipe_spent_invite_proofs",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_AUDIT_TABLE = "patient_portal_audit_events"
_TABLE = "patient_portal_payment_requests"
_EVENT_CHECK = "ck_patient_portal_audit_events_event_type"
_READ_CHECK = "ck_pp_payment_requests_read_was_confirmed"
_INVOICE_INDEX = "ux_pp_payment_requests_clinic_invoice_ref"
_CONFIRMED = "confirmed_at is not null"

# The policy 0028 left, unchanged since.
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
    "'payment_request.create', 'payment_request.list', 'payment_request.paid', "
    "'payment_request.read', 'payment_request.withdraw', "
    "'unlock_secret.create', 'unlock_secret.list', 'unlock_secret.read', "
    "'unlock_secret.publish', 'unlock_secret.revoke'"
)
_NEW_EVENT_TYPES = _OLD_EVENT_TYPES.replace(
    "'payment_request.create', ",
    "'payment_request.confirm', 'payment_request.create', ",
)


def upgrade() -> None:
    # A deploy migrates before it replaces the web container, so for a short while the old code
    # still takes CARLOS's creates. Its INSERT leaves this column out, and a NULL would hide that
    # request from the patient for its whole life: the old code never confirms. The database
    # default shows it at once, as the old code meant. New code always sends the value (NULL for a
    # confirm-required create), so the default never applies to it; the model has none on purpose.
    # SQLite cannot add a column with a non-constant default, so there the batch copies the table.
    recreate = "always" if op.get_context().dialect.name == "sqlite" else "auto"
    with op.batch_alter_table(_TABLE, recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "confirmed_at",
                sa.DateTime(timezone=True),
                nullable=True,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )
    # `_TABLE` is a module constant, not input. Every request stored before this was shown at once.
    op.execute(sa.text(f"update {_TABLE} set confirmed_at = created_at"))  # noqa: S608
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.create_check_constraint(
            _READ_CHECK, "status != 'read' or confirmed_at is not null"
        )
    op.drop_index(_INVOICE_INDEX, table_name=_TABLE)
    op.create_index(
        _INVOICE_INDEX,
        _TABLE,
        ["clinic_id", "invoice_ref"],
        unique=True,
        postgresql_where=sa.text(_CONFIRMED),
        sqlite_where=sa.text(_CONFIRMED),
    )
    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_NEW_EVENT_TYPES})")


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "migration 0031 downgrade requires an online connection to check retained rows"
        )
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text(f"LOCK TABLE {_TABLE}, {_AUDIT_TABLE} IN ACCESS EXCLUSIVE MODE"))
    elif connection.dialect.name == "sqlite":
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
    else:
        raise RuntimeError("migration 0031 supports only SQLite and PostgreSQL")
    if connection.scalar(
        sa.text(f"select count(*) from {_TABLE} where confirmed_at is null")  # noqa: S608
    ):
        raise RuntimeError(
            "cannot downgrade migration 0031 while an unconfirmed payment request exists"
        )
    if connection.scalar(
        sa.text(
            "select count(*) from patient_portal_audit_events "
            "where event_type = 'payment_request.confirm'"
        )
    ):
        raise RuntimeError(
            "cannot downgrade migration 0031 while payment request confirm audit events exist"
        )

    with op.batch_alter_table(_AUDIT_TABLE) as batch_op:
        batch_op.drop_constraint(_EVENT_CHECK, type_="check")
        batch_op.create_check_constraint(_EVENT_CHECK, f"event_type in ({_OLD_EVENT_TYPES})")
    op.drop_index(_INVOICE_INDEX, table_name=_TABLE)
    op.create_index(_INVOICE_INDEX, _TABLE, ["clinic_id", "invoice_ref"], unique=True)
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_constraint(_READ_CHECK, type_="check")
        batch_op.drop_column("confirmed_at")
