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

"""SQLite migrations run with foreign keys off, so env.py checks every reference before commit.

A dangling reference must abort the whole migration (nothing of it committed) and the keys must
be on again afterwards. All data is FAKE.
"""

import pytest
from sqlalchemy import inspect

from carlos_patient_portal.routes import mycarlos_mailbox
from tests.test_mailbox_hold_length import migrate
from tests.test_mycarlos_mailbox_http import NOW, build_http_mailbox

BEFORE_0037 = "0030_signup_invite_unique"


def test_a_dangling_reference_aborts_the_whole_migration_and_keys_come_back_on(monkeypatch):
    monkeypatch.setattr(mycarlos_mailbox, "time", lambda: NOW)
    app, _client, _proxy = build_http_mailbox()
    engine = app.state.database_engine
    migrate(app, "downgrade", BEFORE_0037)
    # A blob for a copy that does not exist: only possible with the keys off, as here.
    with engine.connect() as connection:
        raw = connection.connection.dbapi_connection
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(
            "insert into patient_portal_mycarlos_mailbox_blobs (copy_id, sealed) values (?, ?)",
            (999999, b"\x00" * 49),
        )
        raw.execute("PRAGMA foreign_keys=ON")

    with pytest.raises(RuntimeError, match="would reference a missing row"):
        migrate(app, "upgrade", "head")

    with engine.connect() as connection:
        # Nothing of the upgrade was committed: the version and 0037's column are as before it.
        version = connection.exec_driver_sql("select version_num from alembic_version")
        assert version.scalars().all() == [BEFORE_0037]
        columns = {
            column["name"]
            for column in inspect(connection).get_columns("patient_portal_mycarlos_mailbox_devices")
        }
        assert "max_hold_seconds" not in columns
        # And the keys are enforced again on the connection the migration used.
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
