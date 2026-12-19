"""Provisioning: keeping the database and the host in step."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from deizzen.accounts import AccountRepository
from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import (
    AccountExistsError,
    AccountNotFoundError,
    BackendError,
    InvalidTransitionError,
    LimitEnforcementError,
    LimitError,
    ValidationError,
    VerificationError,
)
from deizzen.login_limits import LoginLimitStore
from deizzen.models import AccountStatus, SshAccountLink
from deizzen.provisioning import SshAccountService
from deizzen.run import Command, CommandResult, CommandRunner
from deizzen.timeutil import utcnow
from deizzen.validation import AccountRequest
from tests.conftest import FakeHost

PASSWORD = "correct-horse-battery"
FIXED_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def build_service(
    config: Config,
    database: Database,
    host: FakeHost,
    dry_run: bool = False,
    runner: CommandRunner | None = None,
    limit_store: LoginLimitStore | None = None,
    proc_root: Path | None = None,
) -> SshAccountService:
    arguments: dict[str, object] = {}
    if proc_root is not None:
        arguments["proc_root"] = proc_root
    return SshAccountService(
        config=config,
        database=database,
        runner=runner or host,
        actor="tester",
        lookup=host.lookup,
        clock=lambda: FIXED_NOW,
        dry_run=dry_run,
        limit_store=limit_store,
        **arguments,  # type: ignore[arg-type]
    )


def make_request(
    username: str = "alice",
    expiry: str = "30d",
    quota: str = "unlimited",
    notes: str = "",
    max_connections: str = "unlimited",
) -> AccountRequest:
    return AccountRequest.build(
        username,
        PASSWORD,
        expiry,
        quota,
        notes,
        today=date(2026, 1, 1),
        max_connections=max_connections,
    )


def make_limit_store(tmp_path: Path, *, dry_run: bool = False) -> LoginLimitStore:
    pam_dir = tmp_path / "pam.d"
    pam_dir.mkdir(parents=True, exist_ok=True)
    (pam_dir / "sshd").write_text("session required pam_limits.so\n", encoding="utf-8")
    utmp = pam_dir / "utmp"
    utmp.touch()
    return LoginLimitStore(
        tmp_path / "limits.d" / "deizzen.conf", pam_dir, dry_run=dry_run, utmp_file=utmp
    )


def test_create_creates_the_linux_account_and_the_record(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    result = service.create(make_request(quota="50G"))

    assert result.dry_run is False
    assert result.host_user is not None
    assert result.host_user.name == "alice"
    assert fake_host.command_names() == ["useradd", "chpasswd"]

    account = service.get_account("alice")
    assert account.status is AccountStatus.ACTIVE
    assert account.expires_on == date(2026, 1, 31)
    assert account.quota_bytes == 50 * 1024**3

    with database.session() as connection:
        link = connection.execute("SELECT * FROM ssh_account_map").fetchone()
    assert link["linux_uid"] == result.host_user.uid
    assert link["shell"] == "/usr/sbin/nologin"


def test_create_writes_an_audit_event_and_a_successful_operation(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())

    with database.session() as connection:
        audit = connection.execute("SELECT * FROM audit_events").fetchall()
        operations = connection.execute("SELECT * FROM operations").fetchall()
    assert len(audit) == 1
    assert audit[0]["action"] == "ssh.create"
    assert audit[0]["target"] == "alice"
    assert audit[0]["outcome"] == "success"
    assert audit[0]["actor"] == "tester"
    assert len(operations) == 1
    assert operations[0]["result"] == "succeeded"


def test_create_rejects_a_duplicate_record(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    with pytest.raises(AccountExistsError):
        service.create(make_request())


def test_create_rejects_an_existing_linux_user(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    fake_host.run(Command.of("useradd", "--create-home", "--shell", "/bin/bash", "bob"))
    service = build_service(config, database, fake_host)
    with pytest.raises(AccountExistsError, match="already exists on this host"):
        service.create(make_request("bob"))


def test_create_refuses_invalid_input_before_touching_the_host(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    with pytest.raises(ValidationError):
        service.create(
            AccountRequest(username="Root", password=PASSWORD, expires_on=None, quota_bytes=None)
        )
    assert fake_host.commands == []


def test_failed_host_command_leaves_no_record(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    fake_host.failing.add("chpasswd")
    service = build_service(config, database, fake_host)

    with pytest.raises(BackendError, match="chpasswd"):
        service.create(make_request())

    # the half-created Linux account is removed again
    assert "alice" not in fake_host.users
    assert fake_host.commands[-1].argv[:2] == ("userdel", "--remove")
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        operation = connection.execute("SELECT * FROM operations").fetchone()
        audit = connection.execute("SELECT * FROM audit_events").fetchone()
    assert operation["result"] == "failed"
    assert "chpasswd failed" in operation["detail"]
    assert audit["outcome"] == "failure"


def test_database_failure_removes_the_linux_account(
    config: Config, database: Database, fake_host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = build_service(config, database, fake_host)

    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(AccountRepository, "add", explode)

    with pytest.raises(RuntimeError, match="disk full"):
        service.create(make_request())
    assert "alice" not in fake_host.users
    assert fake_host.command_names()[-1] == "userdel"


def test_suspend_disables_login_and_updates_the_record(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    account = service.suspend("alice")

    assert account.status is AccountStatus.SUSPENDED
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"
    assert fake_host.users["alice"].locked is True
    with database.session() as connection:
        assert connection.execute("SELECT shell FROM ssh_account_map").fetchone()[0] == (
            "/usr/sbin/nologin"
        )


def test_activate_restores_login(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.suspend("alice")
    account = service.activate("alice")

    assert account.status is AccountStatus.ACTIVE
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"
    assert fake_host.users["alice"].locked is False


def test_suspend_verifies_the_host_state(
    config: Config, database: Database, fake_host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())

    # the host silently ignores the shell change
    fake_host.run(Command.of("usermod", "--shell", "/bin/bash", "alice"))
    monkeypatch.setattr(fake_host, "_usermod", lambda command: CommandResult(command, 0))
    with pytest.raises(VerificationError, match="non-login shell"):
        service.suspend("alice")
    assert service.get_account("alice").status is AccountStatus.ACTIVE


def test_renew_extends_and_verifies_the_expiry(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    account = service.renew("alice", date(2027, 3, 1))

    assert account.expires_on == date(2027, 3, 1)
    assert fake_host.users["alice"].expires_on == "2027-03-01"
    with database.session() as connection:
        link = connection.execute("SELECT * FROM ssh_account_map").fetchone()
    assert link["expiry_applied_on"] == "2027-03-01"


def test_renew_reactivates_an_expired_account(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.expire("alice")
    assert service.get_account("alice").status is AccountStatus.EXPIRED

    account = service.renew("alice", date(2027, 1, 1))
    assert account.status is AccountStatus.ACTIVE
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"


def test_renew_rejects_a_host_that_ignores_the_command(
    config: Config, database: Database, fake_host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    monkeypatch.setattr(
        fake_host,
        "_chage",
        lambda command: CommandResult(command, 0, stdout="Account expires : never\n"),
    )
    with pytest.raises(VerificationError, match="different expiry"):
        service.renew("alice", date(2027, 1, 1))


def test_change_password_sends_the_secret_on_stdin(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    fake_host.commands.clear()
    service.change_password("alice", "another-good-password")

    assert len(fake_host.commands) == 1
    command = fake_host.commands[0]
    assert command.argv == ("chpasswd",)
    assert command.stdin == "alice:another-good-password\n"
    assert fake_host.users["alice"].password == "another-good-password"


def test_delete_removes_host_account_and_marks_the_record(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    account = service.delete("alice")

    assert account.status is AccountStatus.DELETED
    assert "alice" not in fake_host.users


def test_delete_keeps_a_record_for_history(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.delete("alice")
    assert service.get_account("alice").status is AccountStatus.DELETED


def test_name_can_be_reused_after_deletion(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.delete("alice")
    again = service.create(make_request())
    assert again.account is not None
    assert again.account.status is AccountStatus.ACTIVE
    assert "alice" in fake_host.users


def test_unknown_account_raises(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    with pytest.raises(AccountNotFoundError):
        service.suspend("ghost")


def test_invalid_transition_is_rejected(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.delete("alice")
    with pytest.raises(InvalidTransitionError):
        service.activate("alice")


def test_dry_run_changes_nothing_but_records_the_plan(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    from deizzen.run import DryRunRunner

    service = build_service(config, database, fake_host, dry_run=True, runner=DryRunRunner())
    result = service.create(make_request())

    assert result.dry_run is True
    assert result.account is None
    assert "useradd" in " ".join(result.commands)
    assert fake_host.users == {}
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        operation = connection.execute("SELECT * FROM operations").fetchone()
        audit = connection.execute("SELECT * FROM audit_events").fetchone()
    assert operation["result"] == "skipped"
    assert operation["dry_run"] == 1
    assert audit["outcome"] == "dry-run"


def test_dry_run_never_reaches_the_host_even_with_a_real_runner(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    """Regression: a dry run used to execute the real commands."""
    service = build_service(config, database, fake_host, dry_run=True)
    service.create(make_request())
    assert fake_host.commands == []
    assert fake_host.users == {}


def test_dry_run_suspend_leaves_the_status_alone(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    from deizzen.run import DryRunRunner

    service = build_service(config, database, fake_host)
    service.create(make_request())
    dry_service = build_service(config, database, fake_host, dry_run=True, runner=DryRunRunner())
    account = dry_service.suspend("alice")
    assert account.status is AccountStatus.ACTIVE
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"


def test_list_and_counts(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request("alice"))
    service.create(make_request("bob"))
    service.suspend("bob")

    assert {account.username for account in service.list_accounts()} == {"alice", "bob"}
    assert [a.username for a in service.list_accounts([AccountStatus.SUSPENDED])] == ["bob"]
    counts = service.counts()
    assert counts[AccountStatus.ACTIVE] == 1
    assert counts[AccountStatus.SUSPENDED] == 1


def test_host_user_reports_real_state(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    user = service.host_user("alice")
    assert user is not None
    assert user.home == "/home/alice"


def test_ssh_map_link_can_be_read_from_the_repository(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    result = service.create(make_request())
    assert result.account is not None
    from deizzen.accounts import SshAccountMapRepository

    with database.session() as connection:
        link = SshAccountMapRepository(connection).get(result.account.id)
    assert isinstance(link, SshAccountLink)
    assert link.home_dir == "/home/alice"


def test_created_at_uses_the_injected_clock(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    account = service.create(make_request()).account
    assert account is not None
    assert account.created_at == FIXED_NOW
    assert utcnow() > account.created_at


def test_create_with_a_connection_limit_writes_the_pam_entry_and_the_record(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    limits = make_limit_store(tmp_path)
    service = build_service(config, database, fake_host, limit_store=limits)
    result = service.create(make_request(max_connections="2"))

    assert result.account is not None
    assert result.account.max_connections == 2
    assert service.get_account("alice").max_connections == 2
    assert "alice hard maxlogins 2" in limits.path.read_text(encoding="utf-8")
    assert limits.get("alice") == 2


def test_create_with_a_limit_refuses_when_pam_cannot_enforce_it(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    empty_pam = tmp_path / "empty-pam.d"
    empty_pam.mkdir()
    limits = LoginLimitStore(tmp_path / "limits.d" / "deizzen.conf", empty_pam)
    service = build_service(config, database, fake_host, limit_store=limits)

    with pytest.raises(LimitEnforcementError, match="cannot be enforced"):
        service.create(make_request(max_connections="2"))

    assert fake_host.users == {}
    assert fake_host.commands == []
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        operation = connection.execute("SELECT * FROM operations").fetchone()
    assert operation["result"] == "failed"


def test_a_failed_limit_write_removes_the_new_linux_account(
    config: Config,
    database: Database,
    fake_host: FakeHost,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = make_limit_store(tmp_path)

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("deizzen.login_limits.tempfile.mkstemp", fail)
    service = build_service(config, database, fake_host, limit_store=limits)

    with pytest.raises(LimitError, match="cannot write"):
        service.create(make_request(max_connections="2"))

    assert "alice" not in fake_host.users
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        operation = connection.execute("SELECT * FROM operations").fetchone()
    assert operation["result"] == "failed"


def test_delete_removes_the_login_limit(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    limits = make_limit_store(tmp_path)
    service = build_service(config, database, fake_host, limit_store=limits)
    service.create(make_request(max_connections="2"))

    service.delete("alice")

    assert limits.get("alice") is None
    assert "alice" not in limits.path.read_text(encoding="utf-8")


def test_set_connection_limit_updates_host_and_record(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    limits = make_limit_store(tmp_path)
    service = build_service(config, database, fake_host, limit_store=limits)
    service.create(make_request())

    account = service.set_connection_limit("alice", 3)
    assert account.max_connections == 3
    assert limits.get("alice") == 3
    assert service.get_account("alice").max_connections == 3

    account = service.set_connection_limit("alice", None)
    assert account.max_connections is None
    assert limits.get("alice") is None


def test_set_connection_limit_refuses_an_unenforceable_limit(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    empty_pam = tmp_path / "empty-pam.d"
    empty_pam.mkdir()
    limits = LoginLimitStore(tmp_path / "limits.d" / "deizzen.conf", empty_pam)
    service = build_service(config, database, fake_host, limit_store=limits)
    service.create(make_request())

    with pytest.raises(LimitEnforcementError):
        service.set_connection_limit("alice", 2)
    assert service.get_account("alice").max_connections is None


def test_dry_run_plans_the_limit_without_writing_it(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    from deizzen.run import DryRunRunner

    limits = make_limit_store(tmp_path, dry_run=True)
    service = build_service(
        config,
        database,
        fake_host,
        dry_run=True,
        runner=DryRunRunner(),
        limit_store=limits,
    )
    result = service.create(make_request(max_connections="2"))

    assert result.dry_run is True
    assert any("maxlogins 2" in command for command in result.commands)
    assert not limits.path.exists()
    assert fake_host.users == {}


def test_database_failure_after_a_limit_write_removes_the_limit_and_account(
    config: Config,
    database: Database,
    fake_host: FakeHost,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = make_limit_store(tmp_path)
    service = build_service(config, database, fake_host, limit_store=limits)

    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(AccountRepository, "add", explode)

    with pytest.raises(RuntimeError, match="disk full"):
        service.create(make_request(max_connections="2"))

    assert "alice" not in fake_host.users
    assert limits.get("alice") is None


def test_database_failure_restores_the_previous_connection_limit(
    config: Config,
    database: Database,
    fake_host: FakeHost,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = make_limit_store(tmp_path)
    service = build_service(config, database, fake_host, limit_store=limits)
    service.create(make_request(max_connections="2"))

    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(AccountRepository, "set_connection_limit", explode)

    with pytest.raises(RuntimeError, match="disk full"):
        service.set_connection_limit("alice", 4)

    assert limits.get("alice") == 2
    assert service.get_account("alice").max_connections == 2


def test_dry_run_set_connection_limit_reports_the_requested_value(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    from deizzen.run import DryRunRunner

    limits = make_limit_store(tmp_path, dry_run=True)
    service = build_service(config, database, fake_host, limit_store=limits)
    service.create(make_request())
    dry_service = build_service(
        config,
        database,
        fake_host,
        dry_run=True,
        runner=DryRunRunner(),
        limit_store=limits,
    )
    account = dry_service.set_connection_limit("alice", 4)
    assert account.max_connections == 4
    assert limits.path.exists() is False
    assert service.get_account("alice").max_connections is None


def test_create_without_a_limit_clears_a_stale_entry(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    limits = make_limit_store(tmp_path)
    limits.set("alice", 9)
    service = build_service(config, database, fake_host, limit_store=limits)

    service.create(make_request())

    assert limits.get("alice") is None


# --------------------------------------------------------------------------- #
# Bandwidth quotas and measured usage
# --------------------------------------------------------------------------- #


def fake_proc(tmp_path: Path, processes: dict[int, tuple[str, int]]) -> Path:
    """A /proc lookalike holding the process identities a test needs."""
    root = tmp_path / "proc"
    root.mkdir(parents=True, exist_ok=True)
    for pid, (name, uid) in processes.items():
        directory = root / str(pid)
        directory.mkdir()
        (directory / "status").write_text(
            f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8"
        )
    return root


def test_suspend_for_quota_locks_the_account_and_ends_its_sessions(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    proc = fake_proc(
        tmp_path,
        {
            900: ("sshd", 1001),  # the session process of alice
            901: ("bash", 1001),  # alice's shell: not an SSH session process
            902: ("sshd", 1002),  # somebody else's session
        },
    )
    service = build_service(config, database, fake_host, proc_root=proc)
    service.create(make_request(quota="1G"))

    account = service.suspend_for_quota("alice", "quota exhausted: 1.0 GiB of 1.0 GiB used")

    assert account.status is AccountStatus.SUSPENDED
    assert account.suspended_reason == "quota"
    assert account.suspended_for_quota
    assert fake_host.users["alice"].locked
    assert fake_host.users["alice"].shell != "/bin/bash"
    kills = [command for command in fake_host.commands if command.argv[0] == "kill"]
    assert len(kills) == 1
    assert kills[0].argv == ("kill", "-TERM", "900")
    with database.session() as connection:
        events = connection.execute("SELECT action, outcome FROM audit_events").fetchall()
        operation = connection.execute(
            "SELECT detail FROM operations ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert ("ssh.quota_suspend", "success") in [(row["action"], row["outcome"]) for row in events]
    assert "1 open session(s) ended" in operation["detail"]


def test_a_quota_suspension_is_recorded_with_its_own_action(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    service = build_service(config, database, fake_host, proc_root=fake_proc(tmp_path, {}))
    service.create(make_request())
    service.suspend_for_quota("alice", "quota exhausted")
    with database.session() as connection:
        rows = connection.execute(
            "SELECT action, detail, result FROM operations ORDER BY id"
        ).fetchall()
    assert rows[-1]["action"] == "quota_suspend"
    assert rows[-1]["result"] == "succeeded"
    assert "quota exhausted" in rows[-1]["detail"]


def test_activate_clears_a_quota_suspension(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    service = build_service(config, database, fake_host, proc_root=fake_proc(tmp_path, {}))
    service.create(make_request())
    service.suspend_for_quota("alice", "quota exhausted")

    account = service.activate("alice")

    assert account.status is AccountStatus.ACTIVE
    assert account.suspended_reason == ""
    assert not account.suspended_for_quota


def test_a_manual_suspension_has_no_reason(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    account = service.suspend("alice")
    assert account.suspended_reason == ""
    assert not account.suspended_for_quota


def test_set_quota_changes_the_record_and_the_audit_trail(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request(quota="10G"))

    account = service.set_quota("alice", 20 * 1024**3)

    assert account.quota_bytes == 20 * 1024**3
    with database.session() as connection:
        rows = connection.execute(
            "SELECT action FROM audit_events WHERE action = 'ssh.quota'"
        ).fetchall()
    assert len(rows) == 1


def test_set_quota_to_unlimited(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request(quota="10G"))
    assert service.set_quota("alice", None).quota_bytes is None


def test_dry_run_set_quota_changes_nothing(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request(quota="10G"))
    from deizzen.run import DryRunRunner

    dry = build_service(config, database, fake_host, dry_run=True, runner=DryRunRunner())
    projected = dry.set_quota("alice", 999)
    assert projected.quota_bytes == 999
    assert service.get_account("alice").quota_bytes == 10 * 1024**3


def test_reset_usage_zeroes_the_counters_and_keeps_history(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request(quota="10G"))
    account = service.get_account("alice")
    with database.session() as connection:
        AccountRepository(connection).add_usage(account.id, 500, 100, FIXED_NOW)
        connection.execute(
            "INSERT INTO usage_daily (day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', ?, 'alice', 500, 100)",
            (account.id,),
        )

    reset = service.reset_usage("alice")

    assert reset.used_bytes == 0
    assert reset.used_down_bytes == 0
    assert reset.used_up_bytes == 0
    assert reset.usage_reset_at is not None
    with database.session() as connection:
        rows = connection.execute("SELECT down_bytes FROM usage_daily").fetchall()
    assert int(rows[0]["down_bytes"]) == 500


def test_quota_actions_refuse_a_deleted_account(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    service.create(make_request())
    service.delete("alice")
    with pytest.raises(ValidationError, match="has been deleted"):
        service.set_quota("alice", 1024)
    with pytest.raises(ValidationError, match="has been deleted"):
        service.reset_usage("alice")


def test_a_failed_session_termination_does_not_hide_the_lock(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    """The account is already locked; a kill failure must be reported, not fatal."""
    proc = fake_proc(tmp_path, {900: ("sshd", 1001)})
    service = build_service(config, database, fake_host, proc_root=proc)
    service.create(make_request())
    fake_host.failing.add("kill")

    account = service.suspend_for_quota("alice", "quota exhausted")

    assert account.status is AccountStatus.SUSPENDED
    assert account.suspended_for_quota
    assert fake_host.users["alice"].shell != "/bin/bash"
    with database.session() as connection:
        operation = connection.execute(
            "SELECT detail, result FROM operations ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert operation["result"] == "succeeded"
    assert "could not be ended" in operation["detail"]


def test_delete_stops_orphaned_account_processes_before_userdel(
    config: Config, database: Database, fake_host: FakeHost, tmp_path: Path
) -> None:
    proc = fake_proc(tmp_path, {900: ("sshd", 1001), 901: ("bash", 1001)})
    service = build_service(config, database, fake_host, proc_root=proc)
    service.create(make_request())
    service.delete("alice")
    commands = [command.argv for command in fake_host.commands]
    kill = next(argv for argv in commands if argv[0] == "kill")
    assert kill == ("kill", "-KILL", "900", "901")
    userdel = next(index for index, argv in enumerate(commands) if argv[0] == "userdel")
    assert commands.index(kill) < userdel
