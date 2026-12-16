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

"""Each account keeps the display language its patient last signed in with.

Booking notices are queued by the clinic while the patient is away, so no request says which
language to write them in. `last_locale` is set at each sign-in (password, or password and code)
to the language the patient was using, and the notices are sent in it. Existing rows start empty:
the default language, as before, until the patient next signs in. Nothing is rewritten.

Downgrade drops the column in place (no table rebuild); the notices go back to the default
language.

Numbered 0044 after the open 0039-0043; it follows main's head (0038, the payment request
replacement link) for now. At merge time point `down_revision` at whichever head is newest (the
payment request retention's 0039 or the 0043 of the pull request numbered 0040-0043): it must
follow whichever of those merges last, so the line keeps one head.

Revision ID: 0044_account_last_locale
Revises: 0038_payment_request_replaces
Create Date: 2026-12-15 12:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0044_account_last_locale",
    "down_revision": "0038_payment_request_replaces",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_ACCOUNTS = "patient_portal_accounts"


def upgrade() -> None:
    with op.batch_alter_table(_ACCOUNTS) as batch_op:
        batch_op.add_column(sa.Column("last_locale", sa.String(length=16), nullable=True))


def downgrade() -> None:
    # Dropped in place, not in batch mode: on SQLite a batch drop rebuilds the accounts table, and
    # dropping the old copy fails while other rows reference it and foreign keys are on (a caller
    # migrating inside its own transaction, see env.py). SQLite (3.35 and later) and PostgreSQL both
    # drop a plain column that no index or constraint names in place.
    op.drop_column(_ACCOUNTS, "last_locale")
