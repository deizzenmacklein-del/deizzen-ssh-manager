"""Account persistence.

The repository is the only place that knows the SQL for accounts. Business rules
that must hold for every caller (legal status transitions, uniqueness) are
enforced here as well, so no code path can bypass them.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from datetime import date, datetime

from .errors import AccountExistsError, AccountNotFoundError
from .models import Account, AccountStatus, Protocol, SshAccountLink, ensure_transition
from .timeutil import format_date, format_timestamp, parse_date, parse_timestamp

_ACCOUNT_COLUMNS = (
    "id, username, protocol, status, quota_bytes, max_connections, used_bytes, "
    "created_at, expires_on, last_seen_at, notes"
)


def _row_to_account(row: sqlite3.Row) -> Account:
    return Account(
        id=int(row["id"]),
        username=str(row["username"]),
        protocol=Protocol(row["protocol"]),
        status=AccountStatus(row["status"]),
        quota_bytes=int(row["quota_bytes"]) if row["quota_bytes"] is not None else None,
        max_connections=(
            int(row["max_connections"]) if row["max_connections"] is not None else None
        ),
        used_bytes=int(row["used_bytes"]),
        created_at=parse_timestamp(row["created_at"]) or datetime.min,
        expires_on=parse_date(row["expires_on"]),
        last_seen_at=parse_timestamp(row["last_seen_at"]),
        notes=str(row["notes"] or ""),
    )


class AccountRepository:
    """Storage for account records."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def add(
        self,
        username: str,
        created_at: datetime,
        protocol: Protocol = Protocol.SSH,
        status: AccountStatus = AccountStatus.ACTIVE,
        quota_bytes: int | None = None,
        expires_on: date | None = None,
        notes: str = "",
        max_connections: int | None = None,
    ) -> Account:
        try:
            self._connection.execute(
                f"INSERT INTO accounts ({_ACCOUNT_COLUMNS}) "
                "VALUES (NULL, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)",
                (
                    username,
                    protocol.value,
                    status.value,
                    quota_bytes,
                    max_connections,
                    format_timestamp(created_at),
                    format_date(expires_on),
                    notes,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise AccountExistsError(
                f"an account named {username!r} already exists for protocol {protocol.value}"
            ) from exc
        account = self.get(username, protocol)
        if account is None:  # pragma: no cover - insert would have raised
            raise AccountNotFoundError(f"{username!r} vanished after insert")
        return account

    def get(self, username: str, protocol: Protocol = Protocol.SSH) -> Account | None:
        row = self._connection.execute(
            f"SELECT {_ACCOUNT_COLUMNS} FROM accounts WHERE username = ? AND protocol = ?",
            (username, protocol.value),
        ).fetchone()
        return _row_to_account(row) if row else None

    def require(self, username: str, protocol: Protocol = Protocol.SSH) -> Account:
        account = self.get(username, protocol)
        if account is None:
            raise AccountNotFoundError(f"no {protocol.value} account named {username!r}")
        return account

    def list(
        self,
        protocol: Protocol | None = None,
        statuses: Sequence[AccountStatus] | None = None,
    ) -> list[Account]:
        query = f"SELECT {_ACCOUNT_COLUMNS} FROM accounts"
        clauses: list[str] = []
        params: list[str] = []
        if protocol is not None:
            clauses.append("protocol = ?")
            params.append(protocol.value)
        if statuses:
            placeholders = ", ".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(status.value for status in statuses)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC, id DESC"
        rows = self._connection.execute(query, params).fetchall()
        return [_row_to_account(row) for row in rows]

    def remove_deleted(self, username: str, protocol: Protocol = Protocol.SSH) -> bool:
        """Drop the tombstone of a deleted account so its name can be reused.

        Only the ``accounts`` row disappears; the history of the deleted account
        stays in ``operations`` and ``audit_events``.
        """
        cursor = self._connection.execute(
            "DELETE FROM accounts WHERE username = ? AND protocol = ? AND status = ?",
            (username, protocol.value, AccountStatus.DELETED.value),
        )
        return bool(cursor.rowcount)

    def set_status(self, account_id: int, status: AccountStatus) -> None:
        current = self._current_status(account_id)
        ensure_transition(current, status)
        if current == status:
            return
        self._connection.execute(
            "UPDATE accounts SET status = ? WHERE id = ?", (status.value, account_id)
        )

    def set_expiry(self, account_id: int, expires_on: date | None) -> None:
        self._connection.execute(
            "UPDATE accounts SET expires_on = ? WHERE id = ?",
            (format_date(expires_on), account_id),
        )

    def set_notes(self, account_id: int, notes: str) -> None:
        self._connection.execute("UPDATE accounts SET notes = ? WHERE id = ?", (notes, account_id))

    def set_connection_limit(self, account_id: int, limit: int | None) -> None:
        self._connection.execute(
            "UPDATE accounts SET max_connections = ? WHERE id = ?", (limit, account_id)
        )

    def count_by_status(self) -> dict[AccountStatus, int]:
        rows = self._connection.execute(
            "SELECT status, COUNT(*) AS total FROM accounts GROUP BY status"
        ).fetchall()
        return {AccountStatus(row["status"]): int(row["total"]) for row in rows}

    def count_by_protocol(self) -> dict[Protocol, int]:
        """Managed accounts per family; tombstones of deleted accounts are history."""
        rows = self._connection.execute(
            "SELECT protocol, COUNT(*) AS total FROM accounts WHERE status != ? GROUP BY protocol",
            (AccountStatus.DELETED.value,),
        ).fetchall()
        return {Protocol(row["protocol"]): int(row["total"]) for row in rows}

    def _current_status(self, account_id: int) -> AccountStatus:
        row = self._connection.execute(
            "SELECT status FROM accounts WHERE id = ?", (account_id,)
        ).fetchone()
        if row is None:
            raise AccountNotFoundError(f"account id {account_id} does not exist")
        return AccountStatus(row["status"])


class SshAccountMapRepository:
    """Storage for the Linux user backing each SSH account."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def upsert(self, link: SshAccountLink) -> None:
        self._connection.execute(
            """
            INSERT INTO ssh_account_map (
                account_id, linux_uid, linux_gid, home_dir, shell, expiry_applied_on
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (account_id) DO UPDATE SET
                linux_uid = excluded.linux_uid,
                linux_gid = excluded.linux_gid,
                home_dir = excluded.home_dir,
                shell = excluded.shell,
                expiry_applied_on = excluded.expiry_applied_on
            """,
            (
                link.account_id,
                link.linux_uid,
                link.linux_gid,
                link.home_dir,
                link.shell,
                format_date(link.expiry_applied_on),
            ),
        )

    def get(self, account_id: int) -> SshAccountLink | None:
        row = self._connection.execute(
            "SELECT * FROM ssh_account_map WHERE account_id = ?", (account_id,)
        ).fetchone()
        if row is None:
            return None
        return SshAccountLink(
            account_id=int(row["account_id"]),
            linux_uid=int(row["linux_uid"]) if row["linux_uid"] is not None else None,
            linux_gid=int(row["linux_gid"]) if row["linux_gid"] is not None else None,
            home_dir=row["home_dir"],
            shell=row["shell"],
            expiry_applied_on=parse_date(row["expiry_applied_on"]),
        )

    def set_shell(self, account_id: int, shell: str | None) -> None:
        """Record the shell the host now uses for this account."""
        self._connection.execute(
            "UPDATE ssh_account_map SET shell = ? WHERE account_id = ?", (shell, account_id)
        )

    def set_expiry(self, account_id: int, expires_on: date | None) -> None:
        """Record the expiry date last applied with chage."""
        self._connection.execute(
            "UPDATE ssh_account_map SET expiry_applied_on = ? WHERE account_id = ?",
            (format_date(expires_on), account_id),
        )
