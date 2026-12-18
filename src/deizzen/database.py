"""SQLite storage.

One small database per VPS. WAL mode keeps readers (the dashboard) from being
blocked by the writer (provisioning, expiry sweep), foreign keys are enforced so
a deleted account cannot leave orphaned mapping rows, and the file is created
inside a directory only the service user can traverse.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import migrations
from .errors import DeizzenError

SCHEMA_VERSION_KEY = "schema_version"


class DatabaseError(DeizzenError):
    """The database cannot be opened or migrated."""


@dataclass
class Database:
    """Owns the connection settings for one database file."""

    path: Path

    def connect(self) -> sqlite3.Connection:
        """Open a connection with the pragmas DEIZZEN relies on."""
        self._ensure_parent()
        try:
            connection = sqlite3.connect(str(self.path), timeout=15.0)
        except sqlite3.Error as exc:
            raise DatabaseError(f"cannot open database {self.path}: {exc}") from exc
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA busy_timeout = 15000")
        # The database contains account, usage and audit records. The installer
        # documents owner-only access, so enforce it even when an older file was
        # created under a permissive umask.
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        for suffix in ("-wal", "-shm"):
            sidecar = self.path.with_name(self.path.name + suffix)
            if sidecar.exists():
                with contextlib.suppress(OSError):
                    os.chmod(sidecar, 0o600)
        return connection

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """Connection that commits on success and always closes."""
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def migrate(self) -> migrations.MigrationReport:
        with self.session() as connection:
            return migrations.migrate(connection)

    def version(self) -> int:
        with self.session() as connection:
            return migrations.current_version(connection)

    def quick_check(self) -> str:
        """Run SQLite's integrity check; returns 'ok' when healthy."""
        if not self.path.exists():
            return "database file does not exist yet"
        with self.session() as connection:
            row = connection.execute("PRAGMA quick_check").fetchone()
        return str(row[0]) if row else "unknown"

    def size_bytes(self) -> int:
        try:
            return self.path.stat().st_size
        except OSError:
            return 0

    def _ensure_parent(self) -> None:
        parent = self.path.parent
        try:
            if not parent.exists():
                parent.mkdir(parents=True, exist_ok=True, mode=0o750)
                # Only tighten a directory this process created. A configured
                # database path may live under a shared directory such as /tmp,
                # and chmod on its parent would be an unrelated side effect.
                with contextlib.suppress(OSError):
                    os.chmod(parent, 0o750)
        except OSError as exc:
            raise DatabaseError(f"cannot create {parent}: {exc}") from exc
