"""Linux SSH account integration.

Two responsibilities live here:

* reading the real SSH configuration, so DEIZZEN reports the port that sshd
  actually uses instead of assuming 22;
* creating, changing and removing the underlying Linux user through
  ``useradd``/``usermod``/``chage``/``chpasswd``/``userdel``.

Every command is an argv list, executed through :mod:`deizzen.run`. Passwords
travel on stdin, never in argv, so they cannot be read from the process table or
a shell history file.
"""

from __future__ import annotations

import glob
import pwd
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from .errors import BackendError, VerificationError
from .logsetup import get_logger
from .run import Command, CommandRunner
from .validation import validate_password, validate_username

LOGIN_SHELL = "/bin/bash"
NON_LOGIN_SHELL = "/usr/sbin/nologin"
MAX_INCLUDE_DEPTH = 5
PROC_ROOT = Path("/proc")

#: Process names that own an SSH login session. OpenSSH 9.7 and older run the
#: connection inside ``sshd``; 9.8 and later use a separate ``sshd-session``
#: binary, so both spellings are accepted.
SSH_SESSION_PROCESS_NAMES = frozenset({"sshd", "sshd-session"})

log = get_logger("ssh_manager")


@dataclass(frozen=True)
class LinuxUser:
    """A real entry from the host user database."""

    name: str
    uid: int
    gid: int
    home: str
    shell: str

    @property
    def is_login_shell(self) -> bool:
        return self.shell not in {NON_LOGIN_SHELL, "/bin/false", "/usr/bin/false", ""}


LookupFn = Callable[[str], LinuxUser | None]


def passwd_lookup(name: str) -> LinuxUser | None:
    """Read the user from the system user database. This is the source of truth."""
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return None
    return LinuxUser(
        name=entry.pw_name,
        uid=entry.pw_uid,
        gid=entry.pw_gid,
        home=entry.pw_dir,
        shell=entry.pw_shell,
    )


@dataclass(frozen=True)
class SessionProcess:
    """One running SSH session process, as the kernel reports it."""

    pid: int
    name: str
    uid: int


def read_session_process(pid: int, proc_root: Path = PROC_ROOT) -> SessionProcess | None:
    """Read the name and real uid of one process from ``/proc``."""
    try:
        text = (proc_root / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    uid: int | None = None
    name = ""
    for raw in text.splitlines():
        if raw.startswith("Uid:"):
            fields = raw.split()
            if len(fields) > 1 and fields[1].isdigit():
                uid = int(fields[1])
        elif raw.startswith("Name:"):
            name = raw.partition(":")[2].strip()
        if uid is not None and name:
            break
    if uid is None:
        return None
    return SessionProcess(pid=pid, name=name, uid=uid)


def user_processes(uid: int, proc_root: Path = PROC_ROOT) -> tuple[SessionProcess, ...]:
    """Every process owned by one uid, whatever its name.

    A suspended account can leave a shell loop or a child process behind after
    its sshd session is closed. Deleting the account then fails because
    ``userdel`` refuses a user that is still running something. This list is
    used only for that deletion cleanup; quota enforcement still targets the
    session processes alone.
    """
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return ()
    found: list[SessionProcess] = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        process = read_session_process(int(entry.name), proc_root)
        if process is not None and process.uid == uid:
            found.append(process)
    return tuple(found)


def session_processes(uid: int, proc_root: Path = PROC_ROOT) -> tuple[SessionProcess, ...]:
    """SSH session processes owned by one uid.

    Used to end an already authenticated login, which locking the password
    cannot do. Both the uid and the process name have to match, so a process
    that merely belongs to the account (a shell, a daemon) is never signalled.
    """
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return ()
    found: list[SessionProcess] = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        process = read_session_process(int(entry.name), proc_root)
        if process is None or process.uid != uid:
            continue
        if process.name not in SSH_SESSION_PROCESS_NAMES:
            continue
        found.append(process)
    return tuple(found)


# --------------------------------------------------------------------------- #
# sshd configuration
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SshPortReading:
    """The SSH port sshd is configured to listen on, and where that came from."""

    port: int | None
    source: str
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.port is not None


def parse_port_directive(lines: Iterable[str]) -> int | None:
    """Return the first ``Port`` value, ignoring ``Match`` blocks.

    sshd uses the first value it obtains for a keyword, and directives inside a
    ``Match`` block only apply to matching connections, so they are skipped.
    """
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        keyword = parts[0].lower()
        if keyword == "match":
            break
        if keyword == "port" and len(parts) == 2:
            value = parts[1].strip()
            if value.isdigit() and 1 <= int(value) <= 65535:
                return int(value)
    return None


def resolve_ssh_port(config_path: Path) -> SshPortReading:
    """Read the SSH port from sshd_config, following ``Include`` drop-ins."""
    return _resolve_ssh_port(config_path, depth=0)


def _resolve_ssh_port(config_path: Path, depth: int) -> SshPortReading:
    try:
        text = config_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return SshPortReading(port=None, source=str(config_path), detail="file not found")
    except OSError as exc:
        return SshPortReading(port=None, source=str(config_path), detail=f"unreadable: {exc}")

    lines = text.splitlines()
    port = parse_port_directive(lines)
    if port is not None:
        return SshPortReading(port=port, source=str(config_path))

    if depth < MAX_INCLUDE_DEPTH:
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if parts[0].lower() == "match":
                break
            if parts[0].lower() == "include" and len(parts) == 2:
                for pattern in parts[1].split():
                    for included in sorted(glob.glob(pattern)):
                        reading = _resolve_ssh_port(Path(included), depth + 1)
                        if reading.available:
                            return reading

    return SshPortReading(
        port=None,
        source=str(config_path),
        detail="no Port directive found; sshd falls back to its compiled-in default",
    )


# --------------------------------------------------------------------------- #
# Command parsers
# --------------------------------------------------------------------------- #


def parse_chage_expiry(output: str) -> date | None:
    """Parse the ``Account expires`` line of ``chage -l`` (LC_ALL=C)."""
    for raw in output.splitlines():
        line = raw.strip()
        if not line.lower().startswith("account expires"):
            continue
        _, _, value = line.partition(":")
        value = value.strip()
        if not value or value.lower() == "never":
            return None
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
        for fmt in ("%b %d, %Y", "%b %d %Y"):
            try:
                return datetime.strptime(value, fmt).date()
            except ValueError:
                continue
    return None


# --------------------------------------------------------------------------- #
# Backend
# --------------------------------------------------------------------------- #


class LinuxAccountBackend:
    """Applies SSH account changes to the real host user database."""

    def __init__(
        self,
        runner: CommandRunner,
        lookup: LookupFn = passwd_lookup,
        login_shell: str = LOGIN_SHELL,
        non_login_shell: str = NON_LOGIN_SHELL,
        proc_root: Path = PROC_ROOT,
    ) -> None:
        self._runner = runner
        self._lookup = lookup
        self._login_shell = login_shell
        self._non_login_shell = non_login_shell
        self._proc_root = proc_root

    # -- reads ------------------------------------------------------------- #

    def get(self, username: str) -> LinuxUser | None:
        return self._lookup(username)

    def current_shell(self, username: str) -> str | None:
        user = self.get(username)
        return user.shell if user else None

    # -- writes ------------------------------------------------------------ #

    def create(
        self,
        username: str,
        password: str,
        expires_on: date | None = None,
        verify: bool = True,
    ) -> LinuxUser | None:
        """Create the Linux account and set its password.

        With ``verify`` the account is read back from the user database, which is
        the only proof that it really exists. Dry runs skip that check because
        nothing was executed.
        """
        name = validate_username(username)
        validate_password(password, name)
        if self.get(name) is not None:
            raise BackendError(f"Linux user {name!r} already exists on this host")

        argv = ["useradd", "--create-home", "--shell", self._login_shell]
        if expires_on is not None:
            argv += ["--expiredate", expires_on.isoformat()]
        argv += ["--comment", "DEIZZEN managed account", name]
        self._run(Command.of(*argv, description="create Linux account"))
        try:
            self._run(self._password_command(name, password))
        except BackendError:
            self._roll_back_partial_account(name)
            raise
        user = self.get(name)
        if user is None and verify:
            raise VerificationError(
                f"useradd reported success but {name!r} is not in the user database"
            )
        return user

    def set_password(self, username: str, password: str) -> None:
        name = validate_username(username)
        validate_password(password, name)
        self._require(name)
        self._run(self._password_command(name, password))

    def suspend(self, username: str) -> None:
        """Lock the password and replace the shell with a non-login shell."""
        name = self._require(username)
        self._run(Command.of("usermod", "--lock", name, description="lock password"))
        self._run(
            Command.of(
                "usermod",
                "--shell",
                self._non_login_shell,
                name,
                description="disable login shell",
            )
        )

    def activate(self, username: str, expires_on: date | None = None) -> None:
        """Restore the login shell, unlock the password and apply the expiry."""
        name = self._require(username)
        self._run(
            Command.of(
                "usermod",
                "--shell",
                self._login_shell,
                name,
                description="restore login shell",
            )
        )
        self._run(Command.of("usermod", "--unlock", name, description="unlock password"))
        self.set_expiry(name, expires_on)

    def set_expiry(self, username: str, expires_on: date | None) -> None:
        """Apply a hard account expiry (``chage -E``); ``None`` means never."""
        name = self._require(username)
        value = expires_on.isoformat() if expires_on is not None else "-1"
        self._run(Command.of("chage", "--expiredate", value, name, description="set expiry"))

    def delete(self, username: str, remove_home: bool = True, verify: bool = True) -> None:
        name = self._require(username)
        argv = ["userdel"]
        if remove_home:
            argv.append("--remove")
        argv.append(name)
        self._run(Command.of(*argv, description="delete Linux account"))
        if verify and self.get(name) is not None:
            raise VerificationError(f"userdel reported success but {name!r} still exists")

    def read_expiry(self, username: str) -> date | None:
        """Ask ``chage`` when the account expires. Empty means "never"."""
        name = self._require(username)
        result = self._runner.run(
            Command.of(
                "chage",
                "--list",
                name,
                description="read expiry",
                env={"LC_ALL": "C"},
            )
        )
        result.raise_for_failure()
        return parse_chage_expiry(result.stdout)

    def terminate_sessions(self, username: str) -> tuple[int, ...]:
        """End the account's open login sessions now.

        Locking the password stops the *next* login; a session that is already
        authenticated keeps running. Quota enforcement has to stop the traffic
        that is flowing right now, so the session processes are signalled after
        the account is locked. Only processes whose uid matches this account and
        whose name is an SSH session process are killed.
        """
        user = self.get(username)
        if user is None:
            return ()
        processes = session_processes(user.uid, self._proc_root)
        if not processes:
            return ()
        pids = tuple(process.pid for process in processes)
        self._run(
            Command.of(
                "kill",
                "-TERM",
                *(str(pid) for pid in pids),
                description=f"end {len(pids)} open session(s)",
            )
        )
        return pids

    def terminate_user_processes(self, username: str) -> tuple[int, ...]:
        """Kill every process of an account before its Linux user is deleted.

        ``userdel`` refuses to remove a user that still has a running process.
        The account is being deleted, so its remaining children are stopped
        with SIGKILL; this is deliberately a separate operation from the
        session-only termination used by quota enforcement.
        """
        user = self.get(username)
        if user is None:
            return ()
        processes = user_processes(user.uid, self._proc_root)
        if not processes:
            return ()
        pids = tuple(process.pid for process in processes)
        self._run(
            Command.of(
                "kill",
                "-KILL",
                *(str(pid) for pid in pids),
                description=f"stop {len(pids)} remaining account process(es)",
            )
        )
        return pids

    # -- helpers ----------------------------------------------------------- #

    def _password_command(self, name: str, password: str) -> Command:
        return Command.of(
            "chpasswd",
            stdin=f"{name}:{password}\n",
            description="set account password",
            sensitive=True,
        )

    def _roll_back_partial_account(self, name: str) -> None:
        """Remove a freshly created account whose password could not be set.

        A password-less account cannot be used, but leaving it behind would make
        the next attempt fail with "user already exists".
        """
        try:
            self._run(Command.of("userdel", "--remove", name, description="roll back creation"))
        except BackendError as exc:
            log.error("partial account %s could not be removed: %s", name, exc)

    def _require(self, username: str) -> str:
        name = validate_username(username)
        if self.get(name) is None:
            raise BackendError(f"Linux user {name!r} does not exist on this host")
        return name

    def _run(self, command: Command) -> None:
        self._runner.run(command).raise_for_failure()
