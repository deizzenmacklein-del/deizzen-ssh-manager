"""The managed Dropbear daemon: unit, host key, lifecycle and accounting.

The unit is rendered and exercised with a simulated systemd and a simulated
Dropbear key generator; the real daemon is not installed on the test host. The
accounting tests use the same captured ``ss`` format as the SSH tests and prove
that a root-owned Dropbear handler is mapped through its managed shell child.
"""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from deizzen import dropbear, migrations, usage
from deizzen.accounts import AccountRepository, SshAccountMapRepository
from deizzen.auth import Permission
from deizzen.backup import BackupManager
from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import BackendError, ConfigError, ValidationError
from deizzen.models import SshAccountLink, Transport
from deizzen.run import Command, CommandResult
from deizzen.ssh_manager import (
    LinuxAccountBackend,
    dropbear_session_owners,
    dropbear_session_pids,
)
from tests.conftest import FakeHost, FakeUser


class DropbearRunner:
    """Systemd and dropbearkey stand-in that creates a key like the real tool."""

    def __init__(self, units: dict[str, str], *, fail: tuple[str, ...] = ()) -> None:
        self.units = units
        self.fail = fail
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        binary = command.argv[0]
        if binary == "systemctl":
            if command.argv[1] in self.fail:
                return CommandResult(command, 1, stderr=f"{command.argv[1]} failed")
            unit = command.argv[-1]
            if command.argv[1] == "list-unit-files":
                if unit in self.units:
                    return CommandResult(
                        command,
                        0,
                        stdout=f"{unit}.service  enabled\n1 unit files listed.\n",
                    )
                return CommandResult(command, 0, stdout="0 unit files listed.\n")
            if command.argv[1] == "is-active":
                state = self.units.get(unit, "inactive")
                return CommandResult(command, 0 if state == "active" else 3, stdout=f"{state}\n")
            if command.argv[1] == "is-failed":
                return CommandResult(command, 1, stdout="inactive\n")
            return CommandResult(command, 0)
        if binary.endswith("dropbearkey"):
            if "-y" in command.argv and "verify" in self.fail:
                return CommandResult(command, 1, stderr="bad key")
            if "-t" in command.argv:
                target = Path(command.argv[command.argv.index("-f") + 1])
                target.write_text("generated host key", encoding="utf-8")
            return CommandResult(command, 0, stdout="ssh-ed25519 AAAA test\n")
        return CommandResult(command, 0)


def make_config(config: Config, tmp_path: Path, *, port: int = 2222) -> Config:
    binary = tmp_path / "dropbear-bin"
    binary.write_bytes(b"\x7fELF fake dropbear libpam.so.0")
    keygen = tmp_path / "dropbearkey"
    keygen.write_text("keygen", encoding="utf-8")
    return replace(
        config,
        dropbear_binary=binary,
        dropbear_keygen=keygen,
        dropbear_key_dir=tmp_path / "dropbear",
        dropbear_port=port,
        paths=replace(config.paths, systemd_dir=tmp_path / "systemd"),
    )


def manager(
    config: Config,
    runner: DropbearRunner,
    *,
    listening: dict[int, str] | None = None,
) -> dropbear.DropbearManager:
    return dropbear.DropbearManager(
        config,
        runner,
        listening=listening if listening is not None else {},
        banner=lambda _port: "SSH-2.0-dropbear_2022.83",
    )


def test_settings_defaults_and_validation(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    settings = dropbear.DropbearSettings.from_config(configured)
    assert settings.port == 2222
    assert settings.bind == "0.0.0.0"
    assert settings.unit == "deizzen-dropbear.service"
    assert settings.host_key.name == "dropbear_ed25519_host_key"
    assert settings.listen_spec() == "2222"
    assert replace(settings, bind="::1").listen_spec() == "[::1]:2222"
    with pytest.raises(ConfigError, match="between 1 and 65535"):
        replace(configured, dropbear_port=0)
    with pytest.raises(ConfigError, match="IP address"):
        replace(configured, dropbear_bind="not-an-address")
    with pytest.raises(ConfigError, match="another DEIZZEN unit"):
        replace(configured, dropbear_unit="deizzen-xray")
    with pytest.raises(ConfigError, match="dedicated directory"):
        replace(configured, dropbear_key_dir=Path("/etc"))


def test_unit_and_environment_file_are_rendered_from_one_source(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path, port=2223)
    settings = dropbear.DropbearSettings.from_config(configured)
    unit = dropbear._service_text(settings)
    env = dropbear._env_text(settings)
    assert "DROPBEAR_PORT=2223" in env
    assert "DROPBEAR_LISTEN=2223" in env
    assert str(settings.host_key) in env
    assert "EnvironmentFile=" + str(settings.env_file) in unit
    assert "${DROPBEAR_LISTEN}" in unit
    assert "${DROPBEAR_HOST_KEY}" in unit
    assert "Restart=on-failure" in unit
    assert "-w -j -k" in unit
    assert "ProtectSystem=full" in unit
    # Dropbear must be able to authenticate and setuid; it is not a DynamicUser.
    assert "DynamicUser" not in unit
    assert "NoNewPrivileges" not in unit


def test_dry_run_does_not_create_the_key_directory(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({})
    manager(configured, runner).__class__(configured, runner, dry_run=True, listening={}).install()
    assert not (tmp_path / "dropbear").exists()
    assert not (tmp_path / "systemd").exists()


def test_install_creates_host_key_unit_and_private_environment(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({"deizzen-dropbear.service": "active"})
    change = manager(configured, runner, listening={2222: "tcp"}).install()
    settings = dropbear.DropbearSettings.from_config(configured)
    assert settings.host_key.is_file()
    assert settings.host_key.stat().st_mode & 0o777 == 0o600
    assert settings.env_file.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "systemd" / "deizzen-dropbear.service").is_file()
    assert "systemctl restart deizzen-dropbear.service" in change.commands
    assert manager(configured, runner, listening={2222: "tcp"}).status().running is True


def test_install_is_idempotent_and_keeps_an_existing_host_key(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path)
    settings = dropbear.DropbearSettings.from_config(configured)
    settings.key_dir.mkdir(parents=True)
    settings.host_key.write_text("existing key", encoding="utf-8")
    settings.host_key.chmod(0o644)
    runner = DropbearRunner({"deizzen-dropbear.service": "active"})
    manager(configured, runner, listening={2222: "tcp"}).install()
    assert settings.host_key.read_text(encoding="utf-8") == "existing key"
    assert settings.host_key.stat().st_mode & 0o777 == 0o600
    create_calls = [
        c for c in runner.commands if c.argv[0].endswith("dropbearkey") and "-t" in c.argv
    ]
    assert create_calls == []


def test_an_invalid_existing_host_key_is_never_overwritten(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    settings = dropbear.DropbearSettings.from_config(configured)
    settings.key_dir.mkdir(parents=True)
    settings.host_key.write_text("truncated", encoding="utf-8")
    runner = DropbearRunner({"deizzen-dropbear.service": "active"}, fail=("verify",))
    with pytest.raises(BackendError, match="refusing to overwrite"):
        manager(configured, runner, listening={2222: "tcp"}).install()
    assert settings.host_key.read_text(encoding="utf-8") == "truncated"


def test_install_refuses_a_distribution_dropbear(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({"dropbear.service": "active"})
    with pytest.raises(ValidationError, match="will not replace"):
        manager(configured, runner).install()


def test_install_refuses_a_busy_port(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({})
    with pytest.raises(ValidationError, match="already listening"):
        manager(configured, runner, listening={2222: "sshd"}).install()


def test_install_refuses_a_port_assigned_to_another_orbit_role(
    config: Config, tmp_path: Path
) -> None:
    configured = replace(make_config(config, tmp_path), ssh_port=2222)
    with pytest.raises(ValidationError, match="OpenSSH"):
        manager(configured, DropbearRunner({})).install()


def test_a_failed_restart_restores_the_previous_unit_and_environment(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path)
    settings = dropbear.DropbearSettings.from_config(configured)
    settings.env_file.parent.mkdir(parents=True)
    settings.env_file.write_text("OLD ENV\n", encoding="utf-8")
    unit_path = tmp_path / "systemd" / "deizzen-dropbear.service"
    unit_path.parent.mkdir(parents=True)
    unit_path.write_text("OLD UNIT\n", encoding="utf-8")
    runner = DropbearRunner({"deizzen-dropbear.service": "active"}, fail=("restart",))
    with pytest.raises(BackendError, match="restart"):
        manager(configured, runner, listening={2222: "tcp"}).install()
    assert unit_path.read_text(encoding="utf-8") == "OLD UNIT\n"
    assert settings.env_file.read_text(encoding="utf-8") == "OLD ENV\n"
    restarts = [c for c in runner.commands if c.argv[:2] == ("systemctl", "restart")]
    assert len(restarts) == 2  # the failed install and the rollback attempt


def test_status_distinguishes_inactive_from_active(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({})
    without_unit = manager(configured, runner, listening={})
    assert without_unit.status().state_label == "NOT CONFIGURED"
    (tmp_path / "systemd").mkdir()
    (tmp_path / "systemd" / "deizzen-dropbear.service").write_text("unit", encoding="utf-8")
    missing_key = manager(configured, runner, listening={})
    assert missing_key.status().state_label == "HOST KEY MISSING"
    settings = dropbear.DropbearSettings.from_config(configured)
    settings.key_dir.mkdir(parents=True, exist_ok=True)
    settings.host_key.write_text("key", encoding="utf-8")
    inactive = manager(configured, runner, listening={})
    assert inactive.status().state_label == "INACTIVE"
    runner.units["deizzen-dropbear.service"] = "active"
    active = manager(configured, runner, listening={2222: "tcp"})
    assert active.status().state_label == "ACTIVE"
    assert active.status().running is True
    assert "UNSUPPORTED" in active.status().connection_limits


def test_pam_linkage_is_reported_but_not_claimed_as_a_limit(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    settings = dropbear.DropbearSettings.from_config(configured)
    assert dropbear.binary_links_libpam(settings.binary) is True
    runner = DropbearRunner({"deizzen-dropbear.service": "active"})
    text = dropbear.status_text(configured, manager(configured, runner, listening={2222: "tcp"}))
    assert "PAM linkage : linked" in text
    assert "Limits      : UNSUPPORTED" in text


def proc(proc_root: Path, pid: int, name: str, uid: int, ppid: int) -> None:
    directory = proc_root / str(pid)
    directory.mkdir(parents=True)
    (directory / "status").write_text(
        f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t{ppid}\n",
        encoding="utf-8",
    )


def test_sampling_trusts_only_an_active_managed_unit(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    runner = DropbearRunner({})
    (tmp_path / "systemd").mkdir()
    (tmp_path / "systemd" / "deizzen-dropbear.service").write_text("unit", encoding="utf-8")
    assert manager(configured, runner).service_running() is False
    runner.units["deizzen-dropbear.service"] = "active"
    assert manager(configured, runner).service_running() is True


def test_dropbear_handlers_are_mapped_through_the_managed_shell_child(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    proc(root, 100, "dropbear", 0, 1)
    proc(root, 101, "dropbear", 0, 100)
    proc(root, 102, "bash", 1001, 101)
    assert dropbear_session_owners({1001}, root) == {101: 1001}
    assert dropbear_session_pids(1001, root) == (101,)
    # A handler with two managed users (or no managed child) is never guessed.
    proc(root, 103, "bash", 1002, 101)
    assert dropbear_session_owners({1001, 1002}, root) == {}


def test_session_termination_includes_the_dropbear_handler(
    tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.users["alice"] = FakeUser(name="alice", uid=1001, gid=1001, home="/home/alice")
    root = tmp_path / "proc"
    proc(root, 100, "dropbear", 0, 1)
    proc(root, 101, "dropbear", 0, 100)
    proc(root, 102, "bash", 1001, 101)
    backend = LinuxAccountBackend(fake_host, lookup=fake_host.lookup, proc_root=root)
    pids = backend.terminate_sessions("alice")
    assert 101 in pids
    kill = next(command for command in fake_host.commands if command.argv[0] == "kill")
    assert "101" in kill.argv


def make_account(database: Database, username: str = "alice", uid: int = 1001) -> int:
    now = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    with database.session() as connection:
        account = AccountRepository(connection).add(username, now)
        SshAccountMapRepository(connection).upsert(
            SshAccountLink(account_id=account.id, linux_uid=uid)
        )
        return account.id


def dropbear_socket(down: int = 100, up: int = 10, pid: int = 101) -> str:
    return (
        f'ESTAB 0 0 10.0.0.5:2222 198.51.100.7:41000 users:(("dropbear",pid={pid},fd=4))\n'
        f"\t bytes_acked:{down} bytes_received:{up}\n"
    )


def test_dropbear_traffic_is_a_separate_ledger_transport(database: Database) -> None:
    make_account(database)
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    snapshot = usage.parse_ss(dropbear_socket())
    result = usage.attribute(
        snapshot,
        by_uid,
        ssh_port=22,
        owner=lambda _pid: None,
        dropbear_port=2222,
        dropbear_owners={101: 1001},
    )
    assert [item.transport for item in result.sockets] == [Transport.DROPBEAR]
    with database.session() as connection:
        outcome = usage.record_sample(
            connection,
            result.sockets,
            sampled_at=datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc),
            tz=ZoneInfo("UTC"),
            boot_id="boot-1",
            sample_key="dropbear-1",
        )
        rows = connection.execute(
            "SELECT transport, down_bytes, up_bytes FROM usage_daily"
        ).fetchall()
    assert outcome.total_bytes == 110
    assert [(row[0], row[1], row[2]) for row in rows] == [("dropbear", 100, 10)]


def test_a_replayed_dropbear_sample_adds_nothing(database: Database) -> None:
    make_account(database)
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    snapshot = usage.parse_ss(dropbear_socket())
    attributed = usage.attribute(
        snapshot,
        by_uid,
        ssh_port=22,
        owner=lambda _pid: None,
        dropbear_port=2222,
        dropbear_owners={101: 1001},
    ).sockets
    now = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    with database.session() as connection:
        first = usage.record_sample(
            connection,
            attributed,
            sampled_at=now,
            tz=ZoneInfo("UTC"),
            boot_id="boot-1",
            sample_key="dropbear-1",
        )
        second = usage.record_sample(
            connection,
            attributed,
            sampled_at=now,
            tz=ZoneInfo("UTC"),
            boot_id="boot-1",
            sample_key="dropbear-2",
        )
    assert first.total_bytes == 110
    assert second.total_bytes == 0
    assert second.duplicate is False


def test_migration_nine_preserves_existing_usage_and_accepts_dropbear(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    with database.session() as connection:
        report = migrations.migrate(connection, migrations.MIGRATIONS[:8])
        assert report.version == 8
        connection.execute(
            "INSERT INTO usage_daily "
            "(day, protocol, transport, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', 'ssh', 1, 'alice', 10, 2)"
        )
    report = database.migrate()
    assert report.applied == (9,)
    with database.session() as connection:
        connection.execute(
            "INSERT INTO usage_daily "
            "(day, protocol, transport, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', 'dropbear', 1, 'alice', 3, 1)"
        )
        rows = connection.execute(
            "SELECT transport, down_bytes FROM usage_daily ORDER BY transport"
        ).fetchall()
    assert [row[0] for row in rows] == ["dropbear", "ssh"]
    assert [row[1] for row in rows] == [3, 10]


def test_backup_includes_the_dropbear_host_key_and_environment(
    config: Config, database: Database, tmp_path: Path
) -> None:
    import json
    import tarfile

    from deizzen.backup import MANIFEST_NAME

    settings = dropbear.DropbearSettings.from_config(make_config(config, tmp_path))
    settings.key_dir.mkdir(parents=True, exist_ok=True)
    settings.host_key.write_text("private key", encoding="utf-8")
    settings.env_file.write_text("DROPBEAR_PORT=2222\n", encoding="utf-8")
    result = BackupManager(
        config=config,
        database=database,
        dropbear_key_dir=settings.key_dir,
    ).create()
    with tarfile.open(result.entry.path, "r:gz") as archive:
        handle = archive.extractfile(MANIFEST_NAME)
        assert handle is not None
        manifest = json.loads(handle.read())
    names = {item["path"] for item in manifest["files"]}
    assert "dropbear/dropbear_ed25519_host_key" in names
    assert "dropbear/dropbear.env" in names


def test_restore_puts_back_the_dropbear_key_and_private_directory(
    config: Config, database: Database, tmp_path: Path
) -> None:
    settings = dropbear.DropbearSettings.from_config(make_config(config, tmp_path))
    settings.key_dir.mkdir(parents=True)
    settings.host_key.write_text("private key", encoding="utf-8")
    settings.env_file.write_text("DROPBEAR_PORT=2222\n", encoding="utf-8")
    backup = BackupManager(
        config=config,
        database=database,
        dropbear_key_dir=settings.key_dir,
    )
    backup.create(include_secrets=True, audit=False)
    settings.host_key.unlink()
    settings.env_file.unlink()
    settings.key_dir.rmdir()
    backup.restore("latest", safety=False, audit=False)
    assert settings.host_key.read_text(encoding="utf-8") == "private key"
    assert settings.host_key.stat().st_mode & 0o777 == 0o600
    assert settings.env_file.stat().st_mode & 0o777 == 0o600
    assert settings.key_dir.stat().st_mode & 0o777 == 0o700


def test_sqlite_check_rejects_an_unknown_transport(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with pytest.raises(sqlite3.IntegrityError), database.session() as connection:
        connection.execute(
            "INSERT INTO usage_daily "
            "(day, protocol, transport, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', 'telnet', 1, 'alice', 1, 1)"
        )


def test_permission_constant_exists_for_management() -> None:
    assert Permission.SETTINGS_WRITE.value
