"""SSH configuration parsing and the Linux account backend."""

from __future__ import annotations

from collections.abc import Iterator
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
    read_session_process,
    resolve_ssh_port,
    session_processes,
    user_processes,
)
from tests.conftest import FakeHost, FakeUser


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

    def test_relative_include_is_resolved_against_the_config_directory(
        self, tmp_path: Path
    ) -> None:
        drop_in = tmp_path / "sshd_config.d"
        drop_in.mkdir()
        (drop_in / "10-port.conf").write_text("Port 2222\n", encoding="utf-8")
        target = tmp_path / "sshd_config"
        target.write_text("Include sshd_config.d/*.conf\n", encoding="utf-8")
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

    def test_mixed_case_names_are_created_and_used_verbatim(self, fake_host: FakeHost) -> None:
        backend = self.backend(fake_host)
        user = backend.create("HomeUser", "correct-horse-battery", date(2026, 6, 30))
        assert user is not None
        assert user.name == "HomeUser"
        assert user.home == "/home/HomeUser"
        assert fake_host.commands[0].argv[-1] == "HomeUser"
        assert fake_host.commands[1].stdin == "HomeUser:correct-horse-battery\n"
        assert backend.get("HomeUser") is not None
        assert backend.get("homeuser") is None

    def test_tunnel_only_accounts_use_nologin_and_keep_it_after_activate(
        self, fake_host: FakeHost
    ) -> None:
        backend = self.backend(fake_host)
        backend.create("alice", "correct-horse-battery", None, shell=NON_LOGIN_SHELL)
        assert fake_host.users["alice"].shell == NON_LOGIN_SHELL
        backend.suspend("alice")
        backend.activate("alice", shell=NON_LOGIN_SHELL)
        assert fake_host.users["alice"].shell == NON_LOGIN_SHELL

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


# --------------------------------------------------------------------------- #
# Session processes
# --------------------------------------------------------------------------- #


def make_proc(tmp_path: Path, processes: dict[int, tuple[str, int]]) -> Path:
    """Write the /proc entries a test needs: pid -> (name, real uid)."""
    root = tmp_path / "proc"
    root.mkdir(exist_ok=True)
    for pid, (name, uid) in processes.items():
        directory = root / str(pid)
        directory.mkdir()
        (directory / "status").write_text(
            f"Name:\t{name}\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
            encoding="utf-8",
        )
    return root


def test_read_session_process_reads_name_and_uid(tmp_path: Path) -> None:
    proc = make_proc(tmp_path, {321: ("sshd", 1005)})
    process = read_session_process(321, proc)
    assert process is not None
    assert (process.name, process.uid) == ("sshd", 1005)


def test_read_session_process_of_a_vanished_pid(tmp_path: Path) -> None:
    assert read_session_process(999, tmp_path / "proc") is None


def test_session_processes_match_uid_and_name_only(tmp_path: Path) -> None:
    proc = make_proc(
        tmp_path,
        {
            1: ("systemd", 0),
            2: ("sshd", 1005),  # the login session of the account
            3: ("sshd-session", 1005),  # OpenSSH >= 9.8 splits the session out
            4: ("bash", 1005),  # the account's shell, never signalled
            5: ("sshd", 1006),  # another account
        },
    )
    pids = sorted(process.pid for process in session_processes(1005, proc))
    assert pids == [2, 3]


def test_terminate_sessions_signals_each_session(tmp_path: Path, fake_host: FakeHost) -> None:
    proc = make_proc(tmp_path, {77: ("sshd", 1005), 78: ("bash", 1005)})
    fake_host.users["alice"] = FakeUser(name="alice", uid=1005, gid=1005, home="/home/alice")
    backend = LinuxAccountBackend(fake_host, lookup=fake_host.lookup, proc_root=proc)
    killed = backend.terminate_sessions("alice")
    assert killed == (77,)
    assert fake_host.commands[-1].argv == ("kill", "-TERM", "77")


def test_terminate_sessions_without_a_session_runs_nothing(
    tmp_path: Path, fake_host: FakeHost
) -> None:
    proc = make_proc(tmp_path, {78: ("bash", 1005)})
    fake_host.users["alice"] = FakeUser(name="alice", uid=1005, gid=1005, home="/home/alice")
    backend = LinuxAccountBackend(fake_host, lookup=fake_host.lookup, proc_root=proc)
    assert backend.terminate_sessions("alice") == ()
    assert fake_host.commands == []


def test_terminate_sessions_of_a_missing_user_is_a_no_op(
    tmp_path: Path, fake_host: FakeHost
) -> None:
    backend = LinuxAccountBackend(
        fake_host, lookup=fake_host.lookup, proc_root=make_proc(tmp_path, {})
    )
    assert backend.terminate_sessions("nobody-here") == ()
    assert fake_host.commands == []


def test_user_processes_include_the_accounts_shell(tmp_path: Path) -> None:
    proc = make_proc(
        tmp_path,
        {1: ("systemd", 0), 2: ("sshd", 1005), 3: ("bash", 1005), 4: ("sleep", 1005)},
    )
    assert sorted(process.pid for process in user_processes(1005, proc)) == [2, 3, 4]


def test_processes_are_listed_in_ascending_pid_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``/proc`` order varies by filesystem; signal commands must not."""
    proc = make_proc(
        tmp_path,
        {900: ("sshd", 1005), 9: ("sshd", 1005), 90: ("bash", 1005)},
    )
    real_iterdir = Path.iterdir

    def reversed_order(path: Path) -> Iterator[Path]:
        return iter(sorted(real_iterdir(path), reverse=True))

    monkeypatch.setattr(Path, "iterdir", reversed_order)
    assert [process.pid for process in user_processes(1005, proc)] == [9, 90, 900]
    assert [process.pid for process in session_processes(1005, proc)] == [9, 900]


def test_terminate_user_processes_uses_sigkill_for_deletion(
    tmp_path: Path, fake_host: FakeHost
) -> None:
    proc = make_proc(tmp_path, {77: ("sshd", 1005), 78: ("bash", 1005)})
    fake_host.users["alice"] = FakeUser(name="alice", uid=1005, gid=1005, home="/home/alice")
    backend = LinuxAccountBackend(fake_host, lookup=fake_host.lookup, proc_root=proc)
    killed = backend.terminate_user_processes("alice")
    assert killed == (77, 78)
    assert fake_host.commands[-1].argv == ("kill", "-KILL", "77", "78")
