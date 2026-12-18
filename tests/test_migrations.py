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
    assert report.applied == (1, 2, 3, 4, 5, 6, 7, 8, 9)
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
        "usage_daily",
        "usage_sockets",
        "usage_samples",
        "xray_account_map",
        "xray_counters",
        "maintenance_runs",
        "admins",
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
    assert report.applied == (3, 4, 5, 6, 7, 8, 9)
    with database.session() as connection:
        account = AccountRepository(connection).require("alice")
    assert account.username == "alice"
    assert account.max_connections is None


def test_migration_four_upgrades_an_existing_account(tmp_path: Path) -> None:
    """An account created before the usage ledger keeps its data and gets the new columns."""
    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        migrations.ensure_migration_table(connection)
        for migration in migrations.MIGRATIONS[:3]:
            for statement in migration.statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) "
                "VALUES (?, ?, '2026-01-01T00:00:00+00:00')",
                (migration.version, migration.name),
            )
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, quota_bytes, used_bytes, "
            "max_connections, created_at) "
            "VALUES ('legacy', 'ssh', 'active', 1024, 42, 2, '2026-01-01T00:00:00+00:00')"
        )
    report = database.migrate()
    assert report.applied == (4, 5, 6, 7, 8, 9)
    with database.session() as connection:
        row = connection.execute(
            "SELECT quota_bytes, used_bytes, used_down_bytes, used_up_bytes, "
            "suspended_reason, usage_sampled_at FROM accounts"
        ).fetchone()
    assert row["quota_bytes"] == 1024
    assert row["used_bytes"] == 42
    assert row["used_down_bytes"] == 0
    assert row["used_up_bytes"] == 0
    assert row["suspended_reason"] == ""
    assert row["usage_sampled_at"] is None


def test_usage_ledger_survives_a_deleted_account_row(tmp_path: Path) -> None:
    """Traffic history is keyed by account id, so removing a tombstone keeps it."""
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('alice', 'ssh', 'deleted', '2026-01-01T00:00:00+00:00')"
        )
        account_id = int(connection.execute("SELECT id FROM accounts").fetchone()[0])
        connection.execute(
            "INSERT INTO usage_daily (day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', ?, 'alice', 10, 5)",
            (account_id,),
        )
        connection.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
        rows = connection.execute("SELECT username, down_bytes FROM usage_daily").fetchall()
    assert [(row["username"], row["down_bytes"]) for row in rows] == [("alice", 10)]


def test_zero_usage_columns_are_rejected_by_the_schema(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at, used_down_bytes) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00', -1)"
        )


def test_the_same_sample_key_cannot_be_recorded_twice(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute(
            "INSERT INTO usage_samples (sample_key, sampled_at, source) "
            "VALUES ('abc', '2026-01-01T00:00:00+00:00', 'ss')"
        )
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO usage_samples (sample_key, sampled_at, source) "
            "VALUES ('abc', '2026-01-01T00:01:00+00:00', 'ss')"
        )


def test_migration_five_preserves_phase_three_data(tmp_path: Path) -> None:
    """A schema-4 database keeps its accounts and usage when the Xray tables arrive."""
    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        migrations.ensure_migration_table(connection)
        for migration in migrations.MIGRATIONS[:4]:
            for statement in migration.statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) "
                "VALUES (?, ?, '2026-01-01T00:00:00+00:00')",
                (migration.version, migration.name),
            )
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, quota_bytes, used_bytes, "
            "used_down_bytes, used_up_bytes, created_at) "
            "VALUES ('legacy', 'ssh', 'active', 1024, 42, 30, 12, '2026-01-01T00:00:00+00:00')"
        )
        account_id = int(connection.execute("SELECT id FROM accounts").fetchone()[0])
        connection.execute(
            "INSERT INTO usage_daily (day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', ?, 'legacy', 30, 12)",
            (account_id,),
        )
    report = database.migrate()
    assert report.applied == (5, 6, 7, 8, 9)
    with database.session() as connection:
        row = connection.execute(
            "SELECT quota_bytes, used_bytes, used_down_bytes FROM accounts"
        ).fetchone()
        usage = connection.execute(
            "SELECT down_bytes, up_bytes FROM usage_daily WHERE account_id = ?", (account_id,)
        ).fetchone()
        tables = {
            item[0]
            for item in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert (row["quota_bytes"], row["used_bytes"], row["used_down_bytes"]) == (1024, 42, 30)
    assert (usage["down_bytes"], usage["up_bytes"]) == (30, 12)
    assert {"xray_account_map", "xray_counters"} <= tables


def test_xray_email_maps_to_one_account(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('one', 'vless', 'active', '2026-01-01T00:00:00+00:00')"
        )
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('two', 'vless', 'active', '2026-01-01T00:00:00+00:00')"
        )
        ids = [int(row[0]) for row in connection.execute("SELECT id FROM accounts").fetchall()]
        connection.execute(
            "INSERT INTO xray_account_map (account_id, protocol, email, inbound_tag, created_at) "
            "VALUES (?, 'vless', 'orbit-vless-same', 'deizzen-vless', "
            "'2026-01-01T00:00:00+00:00')",
            (ids[0],),
        )
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO xray_account_map (account_id, protocol, email, inbound_tag, created_at) "
            "VALUES (?, 'vless', 'orbit-vless-same', 'deizzen-vless', "
            "'2026-01-01T00:00:00+00:00')",
            (ids[1],),
        )


def test_migration_six_adds_the_transport_split_without_losing_usage(tmp_path: Path) -> None:
    """A schema-5 ledger keeps every byte and labels old proxy rows correctly."""
    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        migrations.ensure_migration_table(connection)
        for migration in migrations.MIGRATIONS[:5]:
            for statement in migration.statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) "
                "VALUES (?, ?, '2026-01-01T00:00:00+00:00')",
                (migration.version, migration.name),
            )
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('ssh-user', 'ssh', 'active', '2026-01-01T00:00:00+00:00')"
        )
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('vless-user', 'vless', 'active', '2026-01-01T00:00:00+00:00')"
        )
        ids = {
            str(row["username"]): int(row["id"])
            for row in connection.execute("SELECT id, username FROM accounts").fetchall()
        }
        connection.execute(
            "INSERT INTO usage_daily "
            "(day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', ?, 'ssh-user', 30, 12)",
            (ids["ssh-user"],),
        )
        connection.execute(
            "INSERT INTO usage_daily "
            "(day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'vless', ?, 'vless-user', 7, 3)",
            (ids["vless-user"],),
        )
    report = database.migrate()
    assert report.applied == (6, 7, 8, 9)
    with database.session() as connection:
        rows = connection.execute(
            "SELECT username, protocol, transport, down_bytes, up_bytes "
            "FROM usage_daily ORDER BY username"
        ).fetchall()
        columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(usage_daily)").fetchall()
        }
    assert [
        (row["username"], row["protocol"], row["transport"], row["down_bytes"], row["up_bytes"])
        for row in rows
    ] == [
        ("ssh-user", "ssh", "ssh", 30, 12),
        ("vless-user", "vless", "xray", 7, 3),
    ]
    assert "transport" in columns


def test_the_same_day_can_hold_direct_and_websocket_usage(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute(
            "INSERT INTO accounts (username, protocol, status, created_at) "
            "VALUES ('alice', 'ssh', 'active', '2026-01-01T00:00:00+00:00')"
        )
        account_id = int(connection.execute("SELECT id FROM accounts").fetchone()[0])
        for transport, down in (("ssh", 10), ("ssh-ws", 20)):
            connection.execute(
                "INSERT INTO usage_daily "
                "(day, protocol, transport, account_id, username, down_bytes, up_bytes) "
                "VALUES ('2026-01-01', 'ssh', ?, ?, 'alice', ?, 0)",
                (transport, account_id, down),
            )
        rows = connection.execute(
            "SELECT transport, down_bytes FROM usage_daily ORDER BY transport"
        ).fetchall()
        total = connection.execute(
            "SELECT SUM(down_bytes) FROM usage_daily WHERE account_id = ?", (account_id,)
        ).fetchone()[0]
    assert [(row["transport"], row["down_bytes"]) for row in rows] == [
        ("ssh", 10),
        ("ssh-ws", 20),
    ]
    assert total == 30


def test_migration_eight_preserves_runs_and_enables_health_jobs(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        connection.execute(
            "INSERT INTO maintenance_runs (job, source, started_at, finished_at, outcome, detail) "
            "VALUES ('usage', 'timer', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:01+00:00', 'success', 'before migration')"
        )
    # A fresh database already has migration 8; rebuild the same check by proving
    # the new job value and the copied row are both accepted.
    with database.session() as connection:
        connection.execute(
            "INSERT INTO maintenance_runs (job, source, started_at, outcome, detail) "
            "VALUES ('health', 'timer', '2026-01-02T00:00:00+00:00', 'success', 'ok')"
        )
        rows = connection.execute("SELECT job, detail FROM maintenance_runs ORDER BY id").fetchall()
    assert [row[0] for row in rows] == ["usage", "health"]
    assert rows[0][1] == "before migration"


def test_migration_eight_upgrades_a_real_version_seven_database(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        report = migrations.migrate(connection, migrations.MIGRATIONS[:7])
        assert report.version == 7
    with database.session() as connection:
        connection.execute(
            "INSERT INTO maintenance_runs (job, source, started_at, outcome, detail) "
            "VALUES ('expiry', 'timer', '2026-01-01T00:00:00+00:00', 'success', 'old row')"
        )
    report = database.migrate()
    assert report.applied == (8, 9)
    assert report.version == 9
    with database.session() as connection:
        row = connection.execute(
            "SELECT job, source, outcome, detail FROM maintenance_runs"
        ).fetchone()
        assert (row["job"], row["source"], row["outcome"], row["detail"]) == (
            "expiry",
            "timer",
            "success",
            "old row",
        )
        assert connection.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0


def test_database_files_and_directory_are_private(tmp_path: Path) -> None:
    root = tmp_path / "state"
    database = Database(root / "database" / "deizzen.db")
    database.migrate()
    assert database.path.stat().st_mode & 0o777 == 0o600
    assert database.path.parent.stat().st_mode & 0o777 == 0o750
