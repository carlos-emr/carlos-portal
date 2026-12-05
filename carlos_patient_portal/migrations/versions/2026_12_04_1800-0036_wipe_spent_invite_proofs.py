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

"""Wipe the identity proofs of finished invites, and keep revoked and superseded ones wiped.

An invite's proof is three HMACs of the patient's email, date of birth and health card number
under a per-invite salt. With the database and the proof secret, a date of birth falls out at once
and a health card number in minutes, so a proof is kept only while it can still be checked.
Until now nothing wiped it: an accepted invite kept it for good, and revoked and superseded ones
until cleanup deleted the row.

Upgrade nulls all five proof columns (the three hashes, the salt and the hash version, which
`ck_patient_portal_invites_proof_fields_complete` keeps together) on every revoked and superseded
invite, and on every accepted one that no sign-up request is still waiting on (a request given
the invite whose result is not recorded: the result is checked against the proof). It then adds
`ck_pp_invites_proof_wiped_when_retired`, so a revoked or superseded invite can never hold one
again. Pending and prepared invites keep theirs for activation.

Downgrade drops the check only. The wiped proofs are gone: nothing can or should bring them back,
and no older code reads the proof of a finished invite.

Numbered 0036: 0031 to 0035 are reserved for other open work (payment confirmation, the sign-up
card counter, the audit blanking and the clinic module switches). Whichever lands later points its
down_revision at the line's head.

Revision ID: 0036_wipe_spent_invite_proofs
Revises: 0030_signup_invite_unique
Create Date: 2026-12-04 18:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

_ALEMBIC_REVISION_IDENTIFIERS: dict[str, str | Sequence[str] | None] = {
    "revision": "0036_wipe_spent_invite_proofs",
    "down_revision": "0030_signup_invite_unique",
    "branch_labels": None,
    "depends_on": None,
}
globals().update(_ALEMBIC_REVISION_IDENTIFIERS)

_INVITES = "patient_portal_invites"
_CHECK = "ck_pp_invites_proof_wiped_when_retired"
# The same text as models.INVITE_PROOF_WIPED_WHEN_RETIRED_SQL; a migration never imports the model.
_CHECK_SQL = "status not in ('revoked', 'superseded') or proof_salt is null"

_WIPE_SPENT_PROOFS = sa.text(
    """
    UPDATE patient_portal_invites
    SET proof_email_hash = NULL,
        proof_date_of_birth_hash = NULL,
        proof_health_card_hash = NULL,
        proof_salt = NULL,
        proof_hash_version = NULL
    WHERE proof_salt IS NOT NULL
      AND (
        status IN ('revoked', 'superseded')
        OR (
          status = 'accepted'
          AND NOT EXISTS (
            SELECT 1 FROM patient_portal_signup_requests AS waiting
            WHERE waiting.prepared_invite_id = patient_portal_invites.id
              AND waiting.result IS NULL
          )
        )
      )
    """
)


def upgrade() -> None:
    op.execute(_WIPE_SPENT_PROOFS)
    with op.batch_alter_table(_INVITES) as batch_op:
        batch_op.create_check_constraint(_CHECK, _CHECK_SQL)


def downgrade() -> None:
    with op.batch_alter_table(_INVITES) as batch_op:
        batch_op.drop_constraint(_CHECK, type_="check")
