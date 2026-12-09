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

from collections.abc import Iterator
from contextlib import contextmanager
from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, engine_from_config, pool
from sqlalchemy.engine import make_url

from carlos_patient_portal import models
from carlos_patient_portal.approval_models import ApprovalBase
from carlos_patient_portal.config import get_migration_database_url
from carlos_patient_portal.database import create_portal_engine
from carlos_patient_portal.mailbox_models import MailboxBase

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = [models.Base.metadata, MailboxBase.metadata, ApprovalBase.metadata]


def get_url() -> str:
    configured_url = config.get_main_option("sqlalchemy.url")
    if configured_url:
        return configured_url
    return get_migration_database_url()


@contextmanager
def sqlite_foreign_keys_off(connection: Connection) -> Iterator[None]:
    """Let SQLite rebuild a table other rows reference; checked by `migrate_checked`.

    To change a table, SQLite batch mode builds a new one and drops the old. With foreign keys on,
    dropping a table that other rows reference fails, so 0037's rebuild of the mailbox copies table
    failed whenever a copy existed (deferring the keys does not help). The pragma is a no-op inside
    a transaction, so it is switched off on the connection before the migration's transaction and
    back on after it, whatever happened. PostgreSQL alters in place and never needs this.

    A connection the caller already holds in a transaction is left exactly as it was, silently:
    there the pragma could not take effect. Callers that migrate an empty database that way (the
    begin()-based test helpers) are unaffected, but migrating a populated database through such a
    connection still fails as before; hand over a connection outside a transaction instead.
    """
    if connection.dialect.name != "sqlite" or connection.in_transaction():
        yield
        return
    # No transaction is open, so the pragma takes effect now: on the portal's own engine (every
    # SQLite migration uses it) the raw connection is in autocommit until database.py's BEGIN.
    raw = connection.connection.dbapi_connection
    raw.execute("PRAGMA foreign_keys=OFF")
    try:
        yield
    finally:
        raw.execute("PRAGMA foreign_keys=ON")


def one_transaction(connection: Connection) -> dict[str, bool]:
    """The `context.configure` option that makes a SQLite migration one transaction.

    Alembic treats SQLite's DDL as non-transactional, so by default `begin_transaction()` below is a
    no-op there and every revision commits on its own: the reference check would then run after
    everything had committed (and roll nothing back), and its own query would open a transaction,
    so the finally's `PRAGMA foreign_keys=ON` would land inside it, where SQLite ignores it. SQLite
    does run DDL inside a transaction, so it is told so. PostgreSQL already defaults to this.
    """
    return {"transactional_ddl": True} if connection.dialect.name == "sqlite" else {}


def migrate_checked(connection: Connection) -> None:
    """Run the migrations in one transaction; on SQLite, refuse to commit a dangling reference.

    Needs `context.configure(..., **one_transaction(connection))`, or on SQLite there is no one
    transaction to refuse. With foreign keys off nothing else would notice a rebuild that lost a
    referenced row, so every reference is checked before the commit, and any dangling one rolls the
    migration back. The connection must come from the portal's engine (database.py emits a real
    BEGIN), so that is the whole migration, DDL included: the test harness hands one over, and the
    migrate command (cli.py) gets one from run_migrations_online() below.
    """
    with context.begin_transaction():
        context.run_migrations()
        if connection.dialect.name == "sqlite":
            dangling = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
            if dangling:
                raise RuntimeError(
                    f"migration refused: {len(dangling)} row(s) would reference a missing row"
                )


def run_migrations_offline() -> None:
    context.configure(
        url=get_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    # An embedding caller (the test harness, or anything migrating a database it already holds open)
    # can hand us a live connection. Honouring it matters for in-memory SQLite, where building a
    # second engine would silently migrate a different, throwaway database. The connection is not
    # closed here because it belongs to the caller.
    existing_connection = config.attributes.get("connection")
    if existing_connection is not None:
        context.configure(
            connection=existing_connection,
            target_metadata=target_metadata,
            **one_transaction(existing_connection),
        )
        with sqlite_foreign_keys_off(existing_connection):
            migrate_checked(existing_connection)
        return

    url = get_url()
    if make_url(url).drivername.startswith("sqlite"):
        # The migrate command (cli.py) lands here. A plain engine would use pysqlite's legacy mode,
        # which opens no transaction before DDL: a refused or failed run would leave its schema
        # changes committed with no version row for them. The portal's own engine sends a real
        # BEGIN, so the whole run is the one transaction migrate_checked() rolls back. Not for
        # PostgreSQL: that engine sets statement and lock timeouts a long migration must not get.
        connectable = create_portal_engine(url)
    else:
        configuration = config.get_section(config.config_ini_section, {})
        configuration["sqlalchemy.url"] = url
        connectable = engine_from_config(
            configuration,
            prefix="sqlalchemy.",
            poolclass=pool.NullPool,
        )

    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                **one_transaction(connection),
            )
            with sqlite_foreign_keys_off(connection):
                migrate_checked(connection)
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
