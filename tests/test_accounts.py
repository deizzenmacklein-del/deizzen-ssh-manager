"""Account repository rules."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from deizzen.accounts import AccountRepository, SshAccountMapRepository
from deizzen.database import Database
from deizzen.errors import AccountExistsError, AccountNotFoundError, InvalidTransitionError
from deizzen.models import AccountStatus, Protocol, SshAccountLink
from deizzen.timeutil import utcnow


def test_add_and_read_back(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        created = repository.add(
            "alice",
            created_at=utcnow(),
            quota_bytes=1024,
            expires_on=date(2026, 6, 30),
            notes="first customer",
            max_connections=2,
        )
        assert created.id > 0
        fetched = repository.require("alice")
        assert fetched.username == "alice"
        assert fetched.protocol is Protocol.SSH
        assert fetched.status is AccountStatus.ACTIVE
        assert fetched.quota_bytes == 1024
        assert fetched.expires_on == date(2026, 6, 30)
        assert fetched.notes == "first customer"
        assert fetched.max_connections == 2
        assert fetched.connections_label == "2 simultaneous"


def test_connection_limit_can_be_changed_and_removed(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        alice = repository.add("alice", created_at=utcnow())
        assert repository.require("alice").max_connections is None
        repository.set_connection_limit(alice.id, 4)
        assert repository.require("alice").max_connections == 4
        repository.set_connection_limit(alice.id, None)
        assert repository.require("alice").max_connections is None


def test_duplicate_name_is_rejected(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        repository.add("alice", created_at=utcnow())
        with pytest.raises(AccountExistsError):
            repository.add("alice", created_at=utcnow())


def test_missing_account_raises(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        assert repository.get("nobody") is None
        with pytest.raises(AccountNotFoundError):
            repository.require("nobody")


def test_list_filters_by_status(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        alice = repository.add("alice", created_at=utcnow())
        repository.add("bob", created_at=utcnow())
        repository.set_status(alice.id, AccountStatus.SUSPENDED)
        assert [a.username for a in repository.list(statuses=[AccountStatus.ACTIVE])] == ["bob"]
        assert [a.username for a in repository.list(statuses=[AccountStatus.SUSPENDED])] == [
            "alice"
        ]


def test_status_transitions_are_enforced(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        alice = repository.add("alice", created_at=utcnow())
        repository.set_status(alice.id, AccountStatus.DELETED)
        with pytest.raises(InvalidTransitionError):
            repository.set_status(alice.id, AccountStatus.ACTIVE)


def test_setting_the_same_status_is_a_no_op(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        alice = repository.add("alice", created_at=utcnow())
        repository.set_status(alice.id, AccountStatus.ACTIVE)
        assert repository.require("alice").status is AccountStatus.ACTIVE


def test_set_status_on_unknown_account_raises(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        with pytest.raises(AccountNotFoundError):
            repository.set_status(999, AccountStatus.SUSPENDED)


def test_remove_deleted_frees_the_name(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        alice = repository.add("alice", created_at=utcnow())
        repository.set_status(alice.id, AccountStatus.DELETED)
        assert repository.remove_deleted("alice") is True
        assert repository.get("alice") is None
        assert repository.add("alice", created_at=utcnow()).id > 0


def test_remove_deleted_keeps_live_accounts(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        repository.add("alice", created_at=utcnow())
        assert repository.remove_deleted("alice") is False
        assert repository.require("alice").status is AccountStatus.ACTIVE


def test_count_by_status(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        repository.add("alice", created_at=utcnow())
        bob = repository.add("bob", created_at=utcnow())
        repository.set_status(bob.id, AccountStatus.SUSPENDED)
        counts = repository.count_by_status()
        assert counts[AccountStatus.ACTIVE] == 1
        assert counts[AccountStatus.SUSPENDED] == 1


def test_ssh_map_round_trip(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        repository = AccountRepository(connection)
        mapping = SshAccountMapRepository(connection)
        account = repository.add("alice", created_at=utcnow())
        mapping.upsert(
            SshAccountLink(
                account_id=account.id,
                linux_uid=1001,
                linux_gid=1001,
                home_dir="/home/alice",
                shell="/bin/bash",
                expiry_applied_on=date(2026, 6, 30),
            )
        )
        stored = mapping.get(account.id)
        assert stored is not None
        assert stored.linux_uid == 1001
        assert stored.expiry_applied_on == date(2026, 6, 30)

        mapping.set_shell(account.id, "/usr/sbin/nologin")
        mapping.set_expiry(account.id, date(2027, 1, 1))
        updated = mapping.get(account.id)
        assert updated is not None
        assert updated.shell == "/usr/sbin/nologin"
        assert updated.expiry_applied_on == date(2027, 1, 1)
        # unchanged fields survive a targeted update
        assert updated.linux_uid == 1001
        assert updated.home_dir == "/home/alice"
