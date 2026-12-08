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

import sqlite3
from contextlib import closing

import pytest
from alembic import command
from sqlalchemy import inspect

from carlos_patient_portal.routes import mycarlos_mailbox
from tests.support import alembic_config_for_tests
from tests.test_mailbox_hold_length import migrate
from tests.test_mycarlos_mailbox_http import NOW, build_http_mailbox

BEFORE_0037 = "0036_wipe_spent_invite_proofs"


def schema_and_version(path) -> tuple[list[tuple[str, str, str]], list[str]]:
    with closing(sqlite3.connect(path)) as raw:
        schema = raw.execute(
            "select type, name, coalesce(sql, '') from sqlite_master order by type, name"
        ).fetchall()
        version = [row[0] for row in raw.execute("select version_num from alembic_version")]
    return schema, version


def test_the_migrate_command_path_rolls_back_every_schema_change_when_refused(tmp_path):
    # The migrate command (cli.py) hands env.py no connection, so env.py builds its own engine.
    # A refused run must leave the database exactly as it was: no table, column or index of the
    # run committed without its version row (a plain pysqlite engine commits DDL as it goes).
    path = tmp_path / "portal.db"
    config = alembic_config_for_tests()
    config.set_main_option("sqlalchemy.url", f"sqlite+pysqlite:///{path}")
    command.upgrade(config, BEFORE_0037)
    with closing(sqlite3.connect(path)) as raw:
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(
            "insert into patient_portal_mycarlos_mailbox_blobs (copy_id, sealed) values (?, ?)",
            (999999, b"\x00" * 49),
        )
        raw.commit()
    before = schema_and_version(path)
    assert before[1] == [BEFORE_0037]

    with pytest.raises(RuntimeError, match="would reference a missing row"):
        command.upgrade(config, "head")

    assert schema_and_version(path) == before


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
