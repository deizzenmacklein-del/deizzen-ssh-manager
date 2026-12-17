"""SSH configuration parsing and the Linux account backend."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from deizzen.errors import BackendError, VerificationError
from deizzen.run import Command, DryRunRunner
from deizzen.ssh_manager import (
    LOGIN_SHELL,
    NON_LOGIN_SHELL,
    LinuxAccountBackend,
    parse_chage_expiry,
    parse_port_directive,
    resolve_ssh_port,
)
from tests.conftest import FakeHost


class TestPortDirective:
    def test_simple_port(self) -> None:
        assert parse_port_directive(["Port 2222"]) == 2222

    def test_uses_the_first_directive(self) -> None:
        assert parse_port_directive(["Port 2222", "Port 22"]) == 2222

    def test_ignores_comments_and_blank_lines(self) -> None:
        assert parse_port_directive(["# Port 9999", "", "Port 2020  # main"]) == 2020

    def test_ignores_match_blocks(self) -> None:
        assert parse_port_directive(["Match User bob", "  Port 9999"]) is None

    @pytest.mark.parametrize("value", ["Port", "Port abc", "Port 70000"])
    def test_ignores_invalid_values(self, value: str) -> None:
        assert parse_port_directive([value]) is None


class TestResolvePort:
    def test_reads_the_main_file(self, tmp_path: Path) -> None:
        target = tmp_path / "sshd_config"
        target.write_text("Port 2200\n", encoding="utf-8")
        reading = resolve_ssh_port(target)
        assert reading.port == 2200
        assert reading.source == str(target)

    def test_follows_include_drop_ins(self, tmp_path: Path) -> None:
        drop_in = tmp_path / "sshd_config.d"
        drop_in.mkdir()
        (drop_in / "10-port.conf").write_text("Port 2222\n", encoding="utf-8")
        target = tmp_path / "sshd_config"
        target.write_text(f"Include {drop_in}/*.conf\n", encoding="utf-8")
        reading = resolve_ssh_port(target)
        assert reading.port == 2222
        assert reading.source.endswith("10-port.conf")

    def test_missing_file_is_reported_not_guessed(self, tmp_path: Path) -> None:
        reading = resolve_ssh_port(tmp_path / "nope")
        assert reading.port is None
        assert reading.available is False
        assert "not found" in reading.detail

    def test_no_port_directive_is_reported(self, tmp_path: Path) -> None:
        target = tmp_path / "sshd_config"
        target.write_text("PermitRootLogin no\n", encoding="utf-8")
        reading = resolve_ssh_port(target)
        assert reading.port is None
        assert "no Port directive" in reading.detail


class TestChageParsing:
    def test_never(self) -> None:
        assert parse_chage_expiry("Account expires : never\n") is None

    def test_locale_c_date(self) -> None:
        assert parse_chage_expiry("Account expires : Jun 30, 2026\n") == date(2026, 6, 30)

    def test_iso_date(self) -> None:
        assert parse_chage_expiry("Account expires : 2026-06-30\n") == date(2026, 6, 30)

    def test_unrelated_output(self) -> None:
        assert parse_chage_expiry("") is None


class TestLinuxAccountBackend:
    def backend(self, host: FakeHost) -> LinuxAccountBackend:
        return LinuxAccountBackend(host, lookup=host.lookup)

    def test_create_records_useradd_then_chpasswd(self, fake_host: FakeHost) -> None:
        user = self.backend(fake_host).create("alice", "correct-horse-battery", date(2026, 6, 30))
        assert user is not None
        assert user.name == "alice"
        assert user.home == "/home/alice"
        assert fake_host.command_names() == ["useradd", "chpasswd"]
        useradd = fake_host.commands[0].argv
        assert "--expiredate" in useradd
        assert useradd[useradd.index("--expiredate") + 1] == "2026-06-30"

    def test_password_never_appears_in_argv(self, fake_host: FakeHost) -> None:
        self.backend(fake_host).create("alice", "correct-horse-battery", None)
        for command in fake_host.commands:
            assert "correct-horse-battery" not in " ".join(command.argv)
        chpasswd = fake_host.commands[1]
        assert chpasswd.sensitive is True
        assert chpasswd.stdin == "alice:correct-horse-battery\n"

    def test_create_refuses_an_existing_user(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None)
        with pytest.raises(BackendError, match="already exists"):
            backend.create("alice", "correct-horse-battery", None)

    def test_create_verifies_the_account_exists(self, fake_host: FakeHost) -> None:
        # useradd reports success but the user database does not show the account
        backend = LinuxAccountBackend(fake_host, lookup=lambda name: None)
        with pytest.raises(VerificationError, match="not in the user database"):
            backend.create("alice", "correct-horse-battery", None)

    def test_create_reports_command_failure(self, fake_host: FakeHost) -> None:
        fake_host.failing.add("useradd")
        with pytest.raises(BackendError, match="useradd failed"):
            self.backend(fake_host).create("alice", "correct-horse-battery", None)

    def test_suspend_locks_and_disables_login(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None)
        fake_host.commands.clear()
        backend.suspend("alice")
        assert fake_host.users["alice"].locked is True
        assert fake_host.users["alice"].shell == NON_LOGIN_SHELL
        assert fake_host.command_names() == ["usermod", "usermod"]

    def test_activate_restores_login_and_expiry(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None)
        backend.suspend("alice")
        backend.activate("alice", expires_on=date(2027, 1, 1))
        assert fake_host.users["alice"].locked is False
        assert fake_host.users["alice"].shell == LOGIN_SHELL
        assert fake_host.users["alice"].expires_on == "2027-01-01"

    def test_set_expiry_uses_minus_one_for_never(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", date(2026, 6, 30))
        backend.set_expiry("alice", None)
        assert fake_host.users["alice"].expires_on is None

    def test_read_expiry_round_trip(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", date(2026, 6, 30))
        assert backend.read_expiry("alice") == date(2026, 6, 30)

    def test_read_expiry_forces_a_stable_locale(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", date(2026, 6, 30))
        before = len(fake_host.commands)
        backend.read_expiry("alice")
        list_command = fake_host.commands[before]
        assert list_command.argv[:2] == ("chage", "--list")
        assert list_command.env == {"LC_ALL": "C"}

    def test_delete_removes_the_user(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None)
        backend.delete("alice")
        assert "alice" not in fake_host.users
        assert fake_host.commands[-1].argv == ("userdel", "--remove", "alice")

    def test_delete_can_keep_the_home_directory(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None)
        backend.delete("alice", remove_home=False)
        assert fake_host.commands[-1].argv == ("userdel", "alice")

    def test_operations_on_a_missing_user_fail_cleanly(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        with pytest.raises(BackendError, match="does not exist"):
            backend.suspend("ghost")
        with pytest.raises(BackendError, match="does not exist"):
            backend.delete("ghost")

    def test_dry_run_runner_executes_nothing(self) -> None:
        runner = DryRunRunner()
        host = FakeHost()
        backend = LinuxAccountBackend(runner, lookup=host.lookup)
        with pytest.raises(VerificationError):
            backend.create("alice", "correct-horse-battery", None)
        assert host.users == {}
        assert [command.argv[0] for command in runner.commands] == ["useradd", "chpasswd"]

    def test_commands_are_argv_lists_without_a_shell(self, fake_host: FakeHost) -> None:
        self.backend(fake_host).create("alice", "correct-horse-battery", None)
        for command in fake_host.commands:
            assert isinstance(command, Command)
            assert all(isinstance(token, str) for token in command.argv)
            assert not any(token in {"sh", "bash", "-c"} for token in command.argv)
