"""Shared test fixtures.

The test suite never touches the host user database. :class:`FakeHost` is a
small simulated machine that understands the exact commands the backend issues,
so a test can assert both the recorded command list and the resulting state.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from deizzen.config import Config
from deizzen.database import Database
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult
from deizzen.ssh_manager import LOGIN_SHELL, LinuxUser


@dataclass
class FakeUser:
    name: str
    uid: int
    gid: int
    home: str
    shell: str = LOGIN_SHELL
    password: str | None = None
    locked: bool = False
    expires_on: str | None = None


@dataclass
class FakeHost:
    """A simulated Ubuntu host."""

    users: dict[str, FakeUser] = field(default_factory=dict)
    commands: list[Command] = field(default_factory=list)
    failing: set[str] = field(default_factory=set)
    next_uid: int = 1001
    #: Canned ``ss -H -t -n -p -i`` output; empty means "nothing is connected".
    ss_output: str = ""
    #: Set to make ``ss`` fail, as it would for a missing iproute2 package.
    ss_missing: bool = False

    # -- runner interface -------------------------------------------------- #

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        binary = command.argv[0]
        if binary in self.failing:
            return CommandResult(command=command, returncode=1, stderr=f"{binary} failed")
        handlers: dict[str, Callable[[Command], CommandResult]] = {
            "useradd": self._useradd,
            "chpasswd": self._chpasswd,
            "usermod": self._usermod,
            "chage": self._chage,
            "userdel": self._userdel,
            "ss": self._ss,
            "kill": self._kill,
        }
        handler = handlers.get(binary)
        if handler is None:
            return CommandResult(command=command, returncode=127, stderr=f"{binary}: not found")
        return handler(command)

    # -- lookup interface -------------------------------------------------- #

    def lookup(self, name: str) -> LinuxUser | None:
        user = self.users.get(name)
        if user is None:
            return None
        return LinuxUser(
            name=user.name, uid=user.uid, gid=user.gid, home=user.home, shell=user.shell
        )

    # -- command handlers -------------------------------------------------- #

    def _useradd(self, command: Command) -> CommandResult:
        argv = list(command.argv[1:])
        expires_on = None
        shell = LOGIN_SHELL
        name = argv[-1]
        for index, token in enumerate(argv):
            if token == "--shell":
                shell = argv[index + 1]
            elif token == "--expiredate":
                expires_on = argv[index + 1]
        user = FakeUser(
            name=name,
            uid=self.next_uid,
            gid=self.next_uid,
            home=f"/home/{name}",
            shell=shell,
            expires_on=expires_on,
        )
        self.next_uid += 1
        self.users[name] = user
        return CommandResult(command=command, returncode=0)

    def _chpasswd(self, command: Command) -> CommandResult:
        assert command.stdin is not None
        name, _, password = command.stdin.strip().partition(":")
        if name not in self.users:
            return CommandResult(command=command, returncode=1, stderr="no such user")
        self.users[name].password = password
        self.users[name].locked = False
        return CommandResult(command=command, returncode=0)

    def _usermod(self, command: Command) -> CommandResult:
        argv = list(command.argv[1:])
        name = argv[-1]
        user = self.users.get(name)
        if user is None:
            return CommandResult(command=command, returncode=6, stderr="no such user")
        if "--lock" in argv:
            user.locked = True
        if "--unlock" in argv:
            user.locked = False
        if "--shell" in argv:
            user.shell = argv[argv.index("--shell") + 1]
        return CommandResult(command=command, returncode=0)

    def _chage(self, command: Command) -> CommandResult:
        argv = list(command.argv[1:])
        name = argv[-1]
        user = self.users.get(name)
        if user is None:
            return CommandResult(command=command, returncode=1, stderr="no such user")
        if "--list" in argv:
            expires = user.expires_on or "never"
            if expires != "never":
                # chage prints a locale dependent date; DEIZZEN forces LC_ALL=C
                year, month, day = expires.split("-")
                expires = f"{_MONTHS[int(month) - 1]} {day.lstrip('0')}, {year}"
            return CommandResult(
                command=command,
                returncode=0,
                stdout=(
                    "Last password change                                    : never\n"
                    f"Account expires                                         : {expires}\n"
                ),
            )
        value = argv[argv.index("--expiredate") + 1]
        user.expires_on = None if value == "-1" else value
        return CommandResult(command=command, returncode=0)

    def _ss(self, command: Command) -> CommandResult:
        if self.ss_missing:
            return CommandResult(command=command, returncode=127, stderr="ss: not found")
        return CommandResult(command=command, returncode=0, stdout=self.ss_output)

    def _kill(self, command: Command) -> CommandResult:
        return CommandResult(command=command, returncode=0)

    def _userdel(self, command: Command) -> CommandResult:
        name = command.argv[-1]
        if name not in self.users:
            return CommandResult(command=command, returncode=6, stderr="no such user")
        del self.users[name]
        return CommandResult(command=command, returncode=0)

    # -- helpers ----------------------------------------------------------- #

    def command_names(self) -> list[str]:
        return [command.argv[0] for command in self.commands]

    def transcript(self) -> list[str]:
        return [command.label() for command in self.commands]


_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


@pytest.fixture
def fake_host() -> FakeHost:
    return FakeHost()


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "state"
    directory.mkdir()
    return directory


@pytest.fixture
def utmp_file(state_dir: Path) -> Path:
    """The session records ``pam_limits`` counts logins in.

    Tests create their own file so a limit is judged on PAM configuration alone,
    not on whether the machine running the tests happens to have ``/run/utmp``.
    """
    path = state_dir / "utmp"
    path.touch()
    return path


@pytest.fixture
def paths(state_dir: Path, utmp_file: Path) -> Paths:
    return Paths(
        config_file=state_dir / "deizzen.yaml",
        state_dir=state_dir,
        log_dir=state_dir / "log",
        utmp_file=utmp_file,
    )


@pytest.fixture
def database(paths: Paths) -> Database:
    db = Database(paths.database_file)
    db.migrate()
    return db


@pytest.fixture
def config(paths: Paths) -> Config:
    return Config(
        paths=paths,
        primary_domain="panel.example.com",
        timezone="UTC",
        environment="lab",
    )
