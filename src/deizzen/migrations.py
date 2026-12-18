"""Schema migrations.

Migrations are plain SQL statements with a version number. They are applied in
order inside a transaction and recorded in ``schema_migrations``, so running
``deizzen db migrate`` twice is a no-op instead of a failure.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass

from .timeutil import format_timestamp, utcnow

MIGRATION_TABLE = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
"""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="core_account_schema",
        statements=(
            """
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                protocol TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('pending', 'active', 'suspended', 'expired', 'deleted')),
                quota_bytes INTEGER
                    CHECK (quota_bytes IS NULL OR quota_bytes > 0),
                used_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (used_bytes >= 0),
                created_at TEXT NOT NULL,
                expires_on TEXT,
                last_seen_at TEXT,
                notes TEXT NOT NULL DEFAULT '',
                UNIQUE (protocol, username)
            )
            """,
            "CREATE INDEX accounts_status_idx ON accounts (status)",
            "CREATE INDEX accounts_expires_idx ON accounts (expires_on) "
            "WHERE expires_on IS NOT NULL",
            """
            CREATE TABLE ssh_account_map (
                account_id INTEGER PRIMARY KEY
                    REFERENCES accounts (id) ON DELETE CASCADE,
                linux_uid INTEGER,
                linux_gid INTEGER,
                home_dir TEXT,
                shell TEXT,
                expiry_applied_on TEXT
            )
            """,
            """
            CREATE TABLE operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER REFERENCES accounts (id) ON DELETE SET NULL,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                result TEXT NOT NULL
                    CHECK (result IN ('running', 'succeeded', 'failed', 'skipped')),
                dry_run INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX operations_username_idx ON operations (username)",
            "CREATE INDEX operations_started_idx ON operations (started_at)",
            """
            CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL,
                environment TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at)",
        ),
    ),
    Migration(
        version=2,
        name="server_traffic_ledger",
        statements=(
            # One row per local calendar day and interface. The dashboard reads
            # this table, so a restart never loses a measurement.
            """
            CREATE TABLE traffic_daily (
                day TEXT NOT NULL,
                interface TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (rx_bytes >= 0),
                tx_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (tx_bytes >= 0),
                PRIMARY KEY (day, interface)
            )
            """,
            # Last counter reading per interface, used to compute the delta of
            # the next sample.
            """
            CREATE TABLE traffic_counters (
                interface TEXT PRIMARY KEY,
                rx_bytes INTEGER NOT NULL CHECK (rx_bytes >= 0),
                tx_bytes INTEGER NOT NULL CHECK (tx_bytes >= 0),
                sampled_at TEXT NOT NULL
            )
            """,
        ),
    ),
    Migration(
        version=3,
        name="account_connection_limit",
        statements=(
            # NULL means unlimited, matching the account form. The check mirrors
            # the quota rule: a stored limit is always a positive number.
            "ALTER TABLE accounts ADD COLUMN max_connections INTEGER "
            "CHECK (max_connections IS NULL OR max_connections > 0)",
        ),
    ),
    Migration(
        version=4,
        name="account_traffic_usage",
        statements=(
            # Usage counted against the current quota period. ``reset usage``
            # zeroes these; the immutable daily ledger below keeps the history.
            "ALTER TABLE accounts ADD COLUMN used_down_bytes INTEGER NOT NULL DEFAULT 0 "
            "CHECK (used_down_bytes >= 0)",
            "ALTER TABLE accounts ADD COLUMN used_up_bytes INTEGER NOT NULL DEFAULT 0 "
            "CHECK (used_up_bytes >= 0)",
            "ALTER TABLE accounts ADD COLUMN usage_sampled_at TEXT",
            "ALTER TABLE accounts ADD COLUMN usage_reset_at TEXT",
            # Why an account is suspended, so a quota suspension can be told
            # apart from one the administrator made by hand.
            "ALTER TABLE accounts ADD COLUMN suspended_reason TEXT NOT NULL DEFAULT ''",
            # Last byte counters seen per TCP connection. The next sample only
            # counts the increase, which is what makes repeated collection safe.
            """
            CREATE TABLE usage_sockets (
                protocol TEXT NOT NULL,
                boot_id TEXT NOT NULL,
                connection TEXT NOT NULL,
                account_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                down_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (down_bytes >= 0),
                up_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (up_bytes >= 0),
                first_sampled_at TEXT NOT NULL,
                sampled_at TEXT NOT NULL,
                PRIMARY KEY (protocol, boot_id, connection)
            )
            """,
            # Immutable per-account ledger, one row per local day. It has no
            # foreign key on purpose: deleting an account must not delete the
            # traffic it used, and a reused username must not inherit it.
            """
            CREATE TABLE usage_daily (
                day TEXT NOT NULL,
                protocol TEXT NOT NULL,
                account_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                down_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (down_bytes >= 0),
                up_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (up_bytes >= 0),
                PRIMARY KEY (day, protocol, account_id)
            )
            """,
            "CREATE INDEX usage_daily_account_idx ON usage_daily (account_id)",
            # One row per collection run. The primary key is how a replayed
            # measurement is rejected instead of counted twice.
            """
            CREATE TABLE usage_samples (
                sample_key TEXT PRIMARY KEY,
                sampled_at TEXT NOT NULL,
                source TEXT NOT NULL,
                connections INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX usage_samples_sampled_idx ON usage_samples (sampled_at)",
        ),
    ),
    Migration(
        version=5,
        name="xray_proxy_accounts",
        statements=(
            # The database stores the mapping from an ORBIT account to one Xray
            # identity (the client ``email``). The credential itself lives in the
            # root-only secret store and in the engine configuration, never in an
            # ordinary database column.
            """
            CREATE TABLE xray_account_map (
                account_id INTEGER PRIMARY KEY
                    REFERENCES accounts (id) ON DELETE CASCADE,
                protocol TEXT NOT NULL
                    CHECK (protocol IN ('trojan', 'vless', 'vmess')),
                email TEXT NOT NULL UNIQUE,
                inbound_tag TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX xray_account_map_email_idx ON xray_account_map (email)",
            # Cumulative Xray counters as last seen. A delta is only the increase,
            # so a replayed query adds nothing; a counter that went backwards is a
            # restarted engine and is counted from zero.
            """
            CREATE TABLE xray_counters (
                protocol TEXT NOT NULL,
                email TEXT NOT NULL,
                account_id INTEGER NOT NULL
                    REFERENCES accounts (id) ON DELETE CASCADE,
                down_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (down_bytes >= 0),
                up_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (up_bytes >= 0),
                engine_id TEXT NOT NULL DEFAULT '',
                sampled_at TEXT NOT NULL,
                PRIMARY KEY (protocol, email)
            )
            """,
        ),
    ),
    Migration(
        version=6,
        name="ssh_ws_transport_split",
        statements=(
            # The daily ledger gains the channel a byte crossed on. The primary
            # key must include it, so the table is rebuilt instead of altered;
            # every existing row is copied and keeps its totals.
            """
            CREATE TABLE usage_daily_new (
                day TEXT NOT NULL,
                protocol TEXT NOT NULL,
                transport TEXT NOT NULL DEFAULT 'ssh'
                    CHECK (transport IN ('ssh', 'ssh-ws', 'xray')),
                account_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                down_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (down_bytes >= 0),
                up_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (up_bytes >= 0),
                PRIMARY KEY (day, protocol, transport, account_id)
            )
            """,
            """
            INSERT INTO usage_daily_new
                (day, protocol, transport, account_id, username, down_bytes, up_bytes)
            SELECT day, protocol,
                CASE WHEN protocol IN ('trojan', 'vless', 'vmess') THEN 'xray' ELSE 'ssh' END,
                account_id, username, down_bytes, up_bytes
            FROM usage_daily
            """,
            "DROP TABLE usage_daily",
            "ALTER TABLE usage_daily_new RENAME TO usage_daily",
            "CREATE INDEX usage_daily_account_idx ON usage_daily (account_id)",
        ),
    ),
    Migration(
        version=7,
        name="scheduled_run_history",
        statements=(
            # One row per automatic or manual maintenance run. It records the
            # outcome even when no traffic could be sampled, which is what makes
            # "last failed run" a real fact instead of a guess from usage_samples.
            """
            CREATE TABLE maintenance_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job TEXT NOT NULL
                    CHECK (job IN ('usage', 'expiry')),
                source TEXT NOT NULL DEFAULT 'manual'
                    CHECK (source IN ('manual', 'timer', 'recovery')),
                started_at TEXT NOT NULL,
                finished_at TEXT,
                outcome TEXT NOT NULL
                    CHECK (outcome IN ('running', 'success', 'failed', 'skipped')),
                detail TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX maintenance_runs_job_idx ON maintenance_runs (job, started_at)",
            "CREATE INDEX maintenance_runs_started_idx ON maintenance_runs (started_at)",
        ),
    ),
    Migration(
        version=8,
        name="administrators_and_health_runs",
        statements=(
            # Local administrator identities. A password is stored only as a
            # salted scrypt hash; the plaintext never reaches the database, a log
            # or a command line.
            """
            CREATE TABLE admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL
                    CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
                    CHECK (disabled IN (0, 1)),
                last_login_at TEXT
            )
            """,
            "CREATE INDEX admins_role_idx ON admins (role)",
            # The maintenance run table gains the scheduled health check. SQLite
            # cannot alter a CHECK constraint, so the table is rebuilt and every
            # existing run row is copied unchanged.
            """
            CREATE TABLE maintenance_runs_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job TEXT NOT NULL
                    CHECK (job IN ('usage', 'expiry', 'health')),
                source TEXT NOT NULL DEFAULT 'manual'
                    CHECK (source IN ('manual', 'timer', 'recovery')),
                started_at TEXT NOT NULL,
                finished_at TEXT,
                outcome TEXT NOT NULL
                    CHECK (outcome IN ('running', 'success', 'failed', 'skipped')),
                detail TEXT NOT NULL DEFAULT ''
            )
            """,
            """
            INSERT INTO maintenance_runs_new
                (id, job, source, started_at, finished_at, outcome, detail)
            SELECT id, job, source, started_at, finished_at, outcome, detail
            FROM maintenance_runs
            """,
            "DROP TABLE maintenance_runs",
            "ALTER TABLE maintenance_runs_new RENAME TO maintenance_runs",
            "CREATE INDEX maintenance_runs_job_idx ON maintenance_runs (job, started_at)",
            "CREATE INDEX maintenance_runs_started_idx ON maintenance_runs (started_at)",
        ),
    ),
    Migration(
        version=9,
        name="dropbear_transport",
        statements=(
            # Dropbear is a second SSH daemon, not an account family. Its bytes
            # belong to the same Linux account and quota as a direct SSH login,
            # but they get their own ledger transport so the channels stay
            # distinguishable. The table is rebuilt because SQLite cannot alter
            # a CHECK constraint; every existing row is copied unchanged.
            """
            CREATE TABLE usage_daily_new (
                day TEXT NOT NULL,
                protocol TEXT NOT NULL,
                transport TEXT NOT NULL DEFAULT 'ssh'
                    CHECK (transport IN ('ssh', 'ssh-ws', 'dropbear', 'xray')),
                account_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                down_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (down_bytes >= 0),
                up_bytes INTEGER NOT NULL DEFAULT 0
                    CHECK (up_bytes >= 0),
                PRIMARY KEY (day, protocol, transport, account_id)
            )
            """,
            """
            INSERT INTO usage_daily_new
                (day, protocol, transport, account_id, username, down_bytes, up_bytes)
            SELECT day, protocol, transport, account_id, username, down_bytes, up_bytes
            FROM usage_daily
            """,
            "DROP TABLE usage_daily",
            "ALTER TABLE usage_daily_new RENAME TO usage_daily",
            "CREATE INDEX usage_daily_account_idx ON usage_daily (account_id)",
        ),
    ),
)


@dataclass(frozen=True)
class MigrationReport:
    applied: tuple[int, ...]
    version: int

    @property
    def changed(self) -> bool:
        return bool(self.applied)


def latest_version() -> int:
    return max((migration.version for migration in MIGRATIONS), default=0)


def ensure_migration_table(connection: sqlite3.Connection) -> None:
    connection.execute(MIGRATION_TABLE)


def applied_versions(connection: sqlite3.Connection) -> set[int]:
    ensure_migration_table(connection)
    rows = connection.execute("SELECT version FROM schema_migrations").fetchall()
    return {int(row[0]) for row in rows}


def migrate(
    connection: sqlite3.Connection, migrations: Iterable[Migration] | None = None
) -> MigrationReport:
    """Apply pending migrations and return what was applied."""
    ensure_migration_table(connection)
    applied = applied_versions(connection)
    pending = sorted(
        (m for m in (migrations or MIGRATIONS) if m.version not in applied),
        key=lambda m: m.version,
    )
    done: list[int] = []
    for migration in pending:
        try:
            for statement in migration.statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (migration.version, migration.name, format_timestamp(utcnow())),
            )
        except sqlite3.Error:
            connection.rollback()
            raise
        done.append(migration.version)
    connection.commit()
    return MigrationReport(applied=tuple(done), version=current_version(connection))


def current_version(connection: sqlite3.Connection) -> int:
    versions = applied_versions(connection)
    return max(versions, default=0)
