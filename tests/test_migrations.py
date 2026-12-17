"""Schema migrations and storage guarantees."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from deizzen import migrations
from deizzen.database import Database
from deizzen.errors import AccountExistsError
from deizzen.models import AccountStatus, Protocol


def test_migrate_creates_the_schema(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    report = database.migrate()
    assert report.applied == (1, 2, 3)
    assert report.version == migrations.latest_version()
    assert database.quick_check() == "ok"


def test_migrate_is_idempotent(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    second = database.migrate()
    assert second.changed is False
    assert second.version == migrations.latest_version()


def test_expected_tables_exist(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert {
        "accounts",
        "ssh_account_map",
        "operations",
        "audit_events",
        "traffic_daily",
        "traffic_counters",
        "schema_migrations",
    } <= names


def test_foreign_keys_cascade(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00')"
        )
        account_id = connection.execute("SELECT id FROM accounts").fetchone()[0]
        connection.execute(
            "INSERT INTO ssh_account_map (account_id, linux_uid) VALUES (?, 1001)", (account_id,)
        )
        connection.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
        remaining = connection.execute("SELECT COUNT(*) FROM ssh_account_map").fetchone()[0]
    assert remaining == 0


def test_status_check_constraint_rejects_unknown_status(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('alice', 'ssh', 'banana', '2026-01-01T00:00:00+00:00')"
        )


def test_quota_check_rejects_zero(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at, quota_bytes) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00', 0)"
        )


def test_connection_limit_check_rejects_zero(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO accounts "
            "(username, protocol, status, created_at, max_connections) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00', 0)"
        )


def test_username_is_unique_per_protocol(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    from deizzen.accounts import AccountRepository
    from deizzen.timeutil import utcnow

    with database.session() as connection:
        repository = AccountRepository(connection)
        repository.add("alice", created_at=utcnow())
        with pytest.raises(AccountExistsError):
            repository.add("alice", created_at=utcnow(), protocol=Protocol.SSH)


def test_wal_mode_is_enabled(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"


def test_database_directory_is_created(tmp_path: Path) -> None:
    database = Database(tmp_path / "nested" / "dir" / "deizzen.db")
    database.migrate()
    assert database.path.exists()


def test_quick_check_reports_a_missing_database(tmp_path: Path) -> None:
    database = Database(tmp_path / "missing.db")
    assert "does not exist" in database.quick_check()


def test_status_enum_covers_every_value_in_the_schema(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    for status in AccountStatus:
        with database.session() as connection:
            connection.execute(
                "INSERT INTO accounts (username, protocol, status, created_at) "
                "VALUES (?, 'ssh', ?, '2026-01-01T00:00:00+00:00')",
                (f"user_{status.value}", status.value),
            )


def test_schema_two_database_upgrades_without_losing_accounts(tmp_path: Path) -> None:
    from deizzen.accounts import AccountRepository

    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        migrations.migrate(connection, migrations.MIGRATIONS[:2])
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00')"
        )
    report = database.migrate()
    assert report.applied == (3,)
    with database.session() as connection:
        account = AccountRepository(connection).require("alice")
    assert account.username == "alice"
    assert account.max_connections is None
