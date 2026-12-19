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

import contextlib
import fnmatch
import glob
import os
import pwd
import shutil
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from . import netcheck
from .config import Config
from .errors import BackendError, DeizzenError, ValidationError, VerificationError
from .logsetup import get_logger
from .run import Command, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState
from .timeutil import utcnow
from .tunnel import TUNNEL_SHELL
from .validation import validate_password, validate_username

LOGIN_SHELL = "/bin/bash"
NON_LOGIN_SHELL = "/usr/sbin/nologin"
MAX_INCLUDE_DEPTH = 5
PROC_ROOT = Path("/proc")

#: Process names that own an SSH login session. OpenSSH 9.7 and older run the
#: connection inside ``sshd``; 9.8 and later use a separate ``sshd-session``
#: binary, so both spellings are accepted. Dropbear uses ``dropbear`` for both
#: the daemon and the per-connection handler; the handler is told apart by its
#: parent and by the account process below it.
SSH_SESSION_PROCESS_NAMES = frozenset({"sshd", "sshd-session", "dropbear"})
DROPBEAR_PROCESS_NAME = "dropbear"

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
        # The managed tunnel shell sleeps instead of reading input, so it is a
        # non-login shell even though it is not the system nologin binary.
        return self.shell not in {
            NON_LOGIN_SHELL,
            TUNNEL_SHELL,
            "/bin/false",
            "/usr/bin/false",
            "",
        }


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
    # /proc directory order is filesystem-dependent; signal in ascending pid
    # order so the command is reproducible from one host to the next.
    found.sort(key=lambda process: process.pid)
    return tuple(found)


@dataclass(frozen=True)
class ProcEntry:
    """One ``/proc/<pid>/status`` reading used to map a session process tree."""

    pid: int
    name: str
    uid: int
    ppid: int


def read_process_entry(pid: int, proc_root: Path = PROC_ROOT) -> ProcEntry | None:
    """Read name, real uid and parent pid of one process, or ``None`` if gone."""
    try:
        text = (proc_root / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    name = ""
    uid: int | None = None
    ppid: int | None = None
    for raw in text.splitlines():
        if raw.startswith("Name:"):
            name = raw.partition(":")[2].strip()
        elif raw.startswith("Uid:"):
            fields = raw.split()
            if len(fields) > 1 and fields[1].isdigit():
                uid = int(fields[1])
        elif raw.startswith("PPid:"):
            fields = raw.split()
            if len(fields) > 1 and fields[1].isdigit():
                ppid = int(fields[1])
        if name and uid is not None and ppid is not None:
            break
    if not name or uid is None or ppid is None:
        return None
    return ProcEntry(pid=pid, name=name, uid=uid, ppid=ppid)


def process_table(proc_root: Path = PROC_ROOT) -> dict[int, ProcEntry]:
    """Every readable process, keyed by pid. Read-only and directory-order safe."""
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return {}
    table: dict[int, ProcEntry] = {}
    for entry in entries:
        if not entry.name.isdigit():
            continue
        process = read_process_entry(int(entry.name), proc_root)
        if process is not None:
            table[process.pid] = process
    return table


def dropbear_session_owners(
    known_uids: Iterable[int], proc_root: Path = PROC_ROOT
) -> dict[int, int]:
    """Map each Dropbear connection handler to the Linux account behind it.

    Dropbear keeps the connection socket in a root-owned handler and only drops
    privileges in the shell child. ``ss`` therefore reports root, not the logged
    in user. The handler is identified as a ``dropbear`` process whose parent is
    the daemon, and its descendants are searched for exactly one uid that belongs
    to a managed account. If a handler has no such child (for example a
    forwarding-only session), it is deliberately not guessed: it stays
    unattributed and is reported as unmeasured.
    """
    wanted = set(known_uids)
    table = process_table(proc_root)
    children: dict[int, list[ProcEntry]] = {}
    for entry in table.values():
        children.setdefault(entry.ppid, []).append(entry)
    owners: dict[int, int] = {}
    for entry in table.values():
        if entry.name != DROPBEAR_PROCESS_NAME:
            continue
        parent = table.get(entry.ppid)
        if parent is None or parent.name != DROPBEAR_PROCESS_NAME:
            # The listening daemon itself has no managed user below it; only
            # per-connection handlers have a dropbear parent.
            continue
        found: set[int] = set()
        pending = list(children.get(entry.pid, []))
        seen: set[int] = set()
        while pending:
            child = pending.pop()
            if child.pid in seen:
                continue
            seen.add(child.pid)
            if child.uid in wanted:
                found.add(child.uid)
            pending.extend(children.get(child.pid, []))
        if len(found) == 1:
            owners[entry.pid] = next(iter(found))
    return owners


def dropbear_session_pids(uid: int, proc_root: Path = PROC_ROOT) -> tuple[int, ...]:
    """Connection-handler pids that belong to one account, in pid order."""
    owners = dropbear_session_owners({uid}, proc_root)
    return tuple(sorted(pid for pid, owner in owners.items() if owner == uid))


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
    # Ascending pid keeps the signal command deterministic on every host.
    found.sort(key=lambda process: process.pid)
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


def parse_port_directive(
    lines: Iterable[str], excluded: frozenset[int] = frozenset()
) -> int | None:
    """Return the first ``Port`` value, ignoring ``Match`` blocks.

    sshd uses the first value it obtains for a keyword, and directives inside a
    ``Match`` block only apply to matching connections, so they are skipped. A
    port in ``excluded`` is the dedicated relay listener, not the direct SSH
    port receipts should show.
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
            if value.isdigit() and 1 <= int(value) <= 65535 and int(value) not in excluded:
                return int(value)
    return None


def resolve_ssh_port(config_path: Path, exclude: Iterable[int] = ()) -> SshPortReading:
    """Read the direct SSH port, following ``Include`` drop-ins.

    ``exclude`` removes the dedicated SSH-WebSocket listener, which is a second
    ``Port`` in the same file and must not be shown as the main SSH port.
    """
    return _resolve_ssh_port(config_path, depth=0, excluded=frozenset(exclude))


def _resolve_ssh_port(
    config_path: Path, depth: int, excluded: frozenset[int] = frozenset()
) -> SshPortReading:
    try:
        text = config_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return SshPortReading(port=None, source=str(config_path), detail="file not found")
    except OSError as exc:
        return SshPortReading(port=None, source=str(config_path), detail=f"unreadable: {exc}")

    lines = text.splitlines()
    port = parse_port_directive(lines, excluded)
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
                    for included in sorted(_include_matches(pattern, config_path)):
                        reading = _resolve_ssh_port(Path(included), depth + 1, excluded)
                        if reading.available:
                            return reading

    return SshPortReading(
        port=None,
        source=str(config_path),
        detail="no Port directive found; sshd falls back to its compiled-in default",
    )


def find_sshd_binary(binary: str | None = None) -> str | None:
    """Locate the sshd binary used for read-only ``sshd -T`` queries."""
    if binary:
        return binary
    found = shutil.which("sshd")
    if found:
        return found
    for candidate in ("/usr/sbin/sshd", "/usr/local/sbin/sshd"):
        if Path(candidate).is_file():
            return candidate
    return None


def sshd_effective_settings(
    config_path: Path,
    runner: CommandRunner,
    *,
    binary: str | None = None,
) -> dict[str, list[str]] | None:
    """Return ``sshd -T`` settings, or ``None`` when sshd cannot be asked.

    Ubuntu ships no active ``Port`` line, so the effective port and the
    forwarding policy only exist in the daemon's merged view. This is a
    read-only query; it never validates or applies a configuration.
    """
    executable = find_sshd_binary(binary)
    if executable is None:
        return None
    try:
        result = runner.run(
            Command.of(
                executable,
                "-T",
                "-f",
                str(config_path),
                description="read effective SSH settings",
                env={"LC_ALL": "C"},
            )
        )
    except DeizzenError:
        return None
    if not result.ok:
        return None
    settings: dict[str, list[str]] = {}
    for raw in result.stdout.splitlines():
        fields = raw.split(None, 1)
        if len(fields) == 2:
            settings.setdefault(fields[0].lower(), []).append(fields[1].strip())
    return settings


def effective_ssh_port(
    config_path: Path,
    runner: CommandRunner,
    *,
    exclude: Iterable[int] = (),
    binary: str | None = None,
) -> int | None:
    """The port sshd itself reports, excluding any relay-only listener."""
    settings = sshd_effective_settings(config_path, runner, binary=binary)
    if settings is None:
        return None
    excluded = set(exclude)
    for value in settings.get("port", []):
        if value.isdigit():
            port = int(value)
            if port not in excluded:
                return port
    return None


def forwarding_policy(
    settings: Mapping[str, Sequence[str]] | None,
) -> tuple[bool | None, str]:
    """Whether TCP forwarding is allowed, and the effective values behind it.

    ``DisableForwarding yes`` overrides ``AllowTcpForwarding``. sshd defaults to
    forwarding enabled when neither keyword is present in its merged view.
    """
    if settings is None:
        return None, "sshd -T could not be read"
    allow = (settings.get("allowtcpforwarding") or ["yes"])[-1].lower()
    disabled = (settings.get("disableforwarding") or ["no"])[-1].lower()
    detail = f"allowtcpforwarding={allow}, disableforwarding={disabled}"
    if disabled in {"yes", "true", "on", "1"} or allow == "no":
        return False, detail
    return True, detail


# --------------------------------------------------------------------------- #
# Safe SSH port change
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PortDirective:
    """One active global ``Port`` line found in sshd's included configuration."""

    path: Path
    line_index: int
    port: int
    line: str


@dataclass(frozen=True)
class SshPortStatus:
    """What the configuration, service and live socket say about the SSH port."""

    port: int | None
    source: str
    service_unit: str | None
    service_state: ServiceState
    listening: bool
    detail: str = ""

    @property
    def state_label(self) -> str:
        if self.service_state is ServiceState.RUNNING and self.listening:
            return "ACTIVE"
        if self.service_state is ServiceState.UNKNOWN:
            return "UNKNOWN"
        if self.service_state is ServiceState.NOT_INSTALLED:
            return "NOT INSTALLED"
        if self.service_state is ServiceState.RUNNING:
            return "LISTENER MISSING"
        return "INACTIVE"


WS_LISTENER_BEGIN = "# BEGIN DEIZZEN ORBIT managed SSH-WebSocket listener"
WS_LISTENER_END = "# END DEIZZEN ORBIT managed SSH-WebSocket listener"
WS_LISTENER_FILE = "99-deizzen-ssh-ws.conf"

#: Socket-activated hosts ignore ``sshd_config`` listeners, so the relay
#: listener lives in a managed drop-in for ``ssh.socket`` instead.
WS_SOCKET_BEGIN = "# BEGIN DEIZZEN ORBIT managed SSH-WebSocket socket listener"
WS_SOCKET_END = "# END DEIZZEN ORBIT managed SSH-WebSocket socket listener"
WS_SOCKET_FILE = "99-deizzen-ssh-ws.conf"


@dataclass(frozen=True)
class SshWsListenerChange:
    """Result of adding or removing the dedicated relay-facing sshd listener."""

    action: str
    port: int
    changed: tuple[Path, ...] = ()
    backup_dir: Path | None = None
    reloaded_unit: str | None = None
    banner: str | None = None
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines: list[str] = []
        if self.dry_run:
            lines.append("DRY RUN: no sshd file was written and the service was not reloaded.")
        lines.append(f"SSH-WS listener : {self.action} port {self.port}")
        for path in self.changed:
            lines.append(f"changed         : {path}")
        if self.backup_dir is not None:
            lines.append(f"backup          : {self.backup_dir}")
        if self.reloaded_unit:
            lines.append(f"reloaded        : {self.reloaded_unit}")
        if self.banner:
            lines.append(f"banner          : {self.banner}")
        lines.extend(f"note            : {note}" for note in self.notes)
        return "\n".join(lines)


@dataclass(frozen=True)
class SshPortChange:
    """Result of a validated port change, including its rollback copy."""

    old_port: int
    new_port: int
    changed: tuple[Path, ...]
    backup_dir: Path | None
    reloaded_unit: str | None
    banner: str | None = None
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines: list[str] = []
        if self.dry_run:
            lines.append("DRY RUN: no sshd file was written and the service was not reloaded.")
        lines.append(f"SSH port : {self.old_port} -> {self.new_port}")
        for path in self.changed:
            lines.append(f"changed  : {path}")
        if self.backup_dir is not None:
            lines.append(f"backup   : {self.backup_dir}")
        if self.reloaded_unit:
            lines.append(f"reloaded : {self.reloaded_unit}")
        lines.append(f"banner   : {self.banner}" if self.banner else "banner   : not read")
        lines.extend(f"note     : {note}" for note in self.notes)
        return "\n".join(lines)


def find_port_directives(config_path: Path) -> tuple[PortDirective, ...]:
    """Every active global ``Port`` line, following includes like sshd does.

    A ``Match`` block ends the global section of that file, exactly as it does
    in the resolver above. Relative include patterns are resolved against the
    including file's directory, which is how sshd treats them on Ubuntu.
    """
    return _find_port_directives(config_path, depth=0, seen=set())


def _find_port_directives(
    config_path: Path, depth: int, seen: set[Path]
) -> tuple[PortDirective, ...]:
    try:
        resolved = config_path.resolve()
    except OSError:
        resolved = config_path
    if resolved in seen:
        return ()
    seen.add(resolved)
    try:
        text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    found: list[PortDirective] = []
    for index, raw in enumerate(text.splitlines()):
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
                found.append(PortDirective(config_path, index, int(value), raw))
        if keyword == "include" and len(parts) == 2 and depth < MAX_INCLUDE_DEPTH:
            for pattern in parts[1].split():
                for included in sorted(_include_matches(pattern, config_path)):
                    found.extend(_find_port_directives(Path(included), depth + 1, seen))
    return tuple(found)


def has_global_listen_address(
    config_path: Path, depth: int = 0, seen: set[Path] | None = None
) -> bool:
    """Whether any active global ``ListenAddress`` exists in sshd's includes."""
    visited = seen if seen is not None else set()
    try:
        resolved = config_path.resolve()
    except OSError:
        resolved = config_path
    if resolved in visited:
        return False
    visited.add(resolved)
    try:
        text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        keyword = parts[0].lower()
        if keyword == "match":
            break
        if keyword == "listenaddress":
            return True
        if keyword == "include" and len(parts) == 2 and depth < MAX_INCLUDE_DEPTH:
            for pattern in parts[1].split():
                for included in sorted(_include_matches(pattern, config_path)):
                    if has_global_listen_address(Path(included), depth + 1, visited):
                        return True
    return False


def _include_matches(pattern: str, including: Path) -> list[str]:
    if os.path.isabs(pattern):
        return glob.glob(pattern)
    return glob.glob(str(including.parent / pattern))


def _pattern_matches(target: Path, pattern: str, including: Path) -> bool:
    """Match an include pattern even when the target file does not exist yet."""
    if os.path.isabs(pattern):
        return fnmatch.fnmatchcase(str(target), pattern)
    try:
        relative = target.relative_to(including.parent)
    except ValueError:
        return False
    return fnmatch.fnmatchcase(str(relative), pattern)


def _has_include_for(config_path: Path, target: Path, depth: int = 0) -> bool:
    """Whether sshd's Include lines would read ``target``."""
    try:
        text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        keyword = parts[0].lower()
        if keyword == "match":
            break
        if keyword != "include" or len(parts) != 2 or depth >= MAX_INCLUDE_DEPTH:
            continue
        for pattern in parts[1].split():
            if _pattern_matches(target, pattern, config_path):
                return True
            for candidate in _include_matches(pattern, config_path):
                path = Path(candidate)
                if path.resolve() == target.resolve():
                    return True
                if path.is_file() and _has_include_for(path, target, depth + 1):
                    return True
    return False


def _atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=".deizzen-sshd-", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        Path(temporary).unlink(missing_ok=True)
        raise


def _listen_address(host: str) -> str:
    value = host.strip()
    if value in {"", "*", "0.0.0.0"}:
        return "0.0.0.0"
    if value == "::":
        return "[::]"
    if ":" in value:
        return f"[{value}]"
    return value


def _ws_block(port: int, preserve: tuple[str, ...]) -> str:
    # A single explicit Loopback ListenAddress would replace sshd's default
    # wildcard listener, potentially locking the administrator out of the main
    # SSH port. When no ListenAddress exists yet, the addresses sshd is really
    # listening on are written **without a port**, so they continue to apply to
    # the main Port and move with a later port change. The relay listener has an
    # explicit port and is therefore unaffected by those wildcard entries.
    lines = [WS_LISTENER_BEGIN]
    for host in preserve:
        lines.append(f"ListenAddress {_listen_address(host)}")
    lines.append(f"ListenAddress 127.0.0.1:{port}")
    lines.append(WS_LISTENER_END)
    return "\n".join(lines) + "\n"


def _replace_managed_block(text: str, block: str) -> str | None:
    begin = text.find(WS_LISTENER_BEGIN)
    if begin < 0:
        return None
    end = text.find(WS_LISTENER_END, begin)
    if end < 0:
        return None
    end += len(WS_LISTENER_END)
    while end < len(text) and text[end] in "\r\n":
        end += 1
    return text[:begin] + block + text[end:]


def _insert_global_block(text: str, block: str) -> str:
    lines = text.splitlines(keepends=True)
    match_index = _first_active_match_line(lines)
    if match_index is None:
        separator = "" if not text or text.endswith("\n") else "\n"
        return text + separator + block
    prefix = "".join(lines[:match_index])
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    return prefix + block + "".join(lines[match_index:])


def _remove_managed_block(text: str) -> str | None:
    begin = text.find(WS_LISTENER_BEGIN)
    if begin < 0:
        return None
    end = text.find(WS_LISTENER_END, begin)
    if end < 0:
        return None
    end += len(WS_LISTENER_END)
    while end < len(text) and text[end] in "\r\n":
        end += 1
    return text[:begin] + text[end:]


def _ws_socket_block(port: int) -> str:
    """One loopback socket listener added to the existing public one."""
    return (
        "\n".join(
            [
                WS_SOCKET_BEGIN,
                "[Socket]",
                f"ListenStream=127.0.0.1:{port}",
                WS_SOCKET_END,
            ]
        )
        + "\n"
    )


def _replace_socket_block(text: str, block: str) -> str | None:
    begin = text.find(WS_SOCKET_BEGIN)
    if begin < 0:
        return None
    end = text.find(WS_SOCKET_END, begin)
    if end < 0:
        return None
    end += len(WS_SOCKET_END)
    while end < len(text) and text[end] in "\r\n":
        end += 1
    return text[:begin] + block + text[end:]


def _remove_socket_block(text: str) -> str | None:
    begin = text.find(WS_SOCKET_BEGIN)
    if begin < 0:
        return None
    end = text.find(WS_SOCKET_END, begin)
    if end < 0:
        return None
    end += len(WS_SOCKET_END)
    while end < len(text) and text[end] in "\r\n":
        end += 1
    return text[:begin] + text[end:]


class SshdPortManager:
    """Change one SSH listener port with validation, backup and rollback.

    The live daemon is never restarted. The candidate file is written, checked
    with ``sshd -t`` and only then reloaded. If the reload or the post-reload
    listener check fails, the previous files are put back and the service is
    reloaded again. An existing administrative session is not terminated by a
    reload, which is why this is safer than restarting sshd.
    """

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        probe: ServiceProbe | None = None,
        listen_ports: Callable[[], Mapping[int, str]] | None = None,
        banner: Callable[[int], str | None] | None = None,
        binary: str | None = None,
        clock: Callable[[], datetime] = utcnow,
        timeout: float = 5.0,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self._probe = probe or ServiceProbe(runner)
        self._listen_ports = listen_ports or netcheck.listening_ports
        self._banner = banner or netcheck.ssh_banner
        self._binary = binary
        self.clock = clock
        self.timeout = timeout

    @property
    def config_path(self) -> Path:
        return self.config.paths.sshd_config

    def _sshd(self) -> str:
        found = find_sshd_binary(self._binary)
        if found is not None:
            return found
        raise BackendError(
            "the sshd binary was not found; install the OpenSSH server or put sshd on PATH"
        )

    def _service(self) -> tuple[str | None, ServiceState, str]:
        statuses = [
            self._probe.status(ServiceSpec(unit, "OpenSSH server")) for unit in ("ssh", "sshd")
        ]
        for status in statuses:
            if status.state is ServiceState.RUNNING:
                return status.unit, status.state, status.detail
        for status in statuses:
            if status.state not in (ServiceState.NOT_INSTALLED, ServiceState.NOT_CONFIGURED):
                return None, status.state, status.detail
        return None, ServiceState.NOT_INSTALLED, "no ssh or sshd unit was found"

    def _socket_activation(self) -> ServiceState:
        return self._probe.status(ServiceSpec("ssh.socket", "OpenSSH socket")).state

    def status(self) -> SshPortStatus:
        excluded = (self.config.ssh_ws_listener_port,) if self.config.ssh_ws_listener_port else ()
        reading = resolve_ssh_port(self.config_path, exclude=excluded)
        port = reading.port
        source = reading.source
        if port is None:
            # Stock Ubuntu has no active Port line; report the daemon's value
            # rather than claiming the port is not configured.
            effective = self.effective_port(excluded)
            if effective is not None:
                port = effective
                source = "sshd -T"
        unit, state, detail = self._service()
        if self._socket_activation() is ServiceState.RUNNING and state is not ServiceState.RUNNING:
            detail = (
                "ssh.socket is active; this host uses socket activation, so the "
                "sshd_config Port directive is not the listening socket"
            )
        listening = False
        if port is not None:
            try:
                listening = port in self._listen_ports()
            except OSError as exc:  # pragma: no cover - /proc is always present
                detail = f"{detail}; cannot read listeners: {exc}".strip("; ")
        messages = [message for message in (detail, reading.detail) if message]
        return SshPortStatus(
            port=port,
            source=source,
            service_unit=unit,
            service_state=state,
            listening=listening,
            detail="; ".join(dict.fromkeys(messages)),
        )

    def change(self, value: str | int) -> SshPortChange:
        port = _parse_port(value)
        if self._socket_activation() is ServiceState.RUNNING:
            raise ValidationError(
                "this host uses OpenSSH socket activation (ssh.socket), which owns the "
                "listening port independently of sshd_config. Disable it first with "
                "'systemctl disable --now ssh.socket' and enable ssh.service, or change "
                "the socket unit manually; DEIZZEN will not edit it silently."
            )
        if self.config.ssh_ws_listener_port == port:
            raise ValidationError(
                f"port {port} is the dedicated SSH-WebSocket listener; changing SSH to it "
                "would destroy the transport split"
            )
        for label, other in (
            ("SSH-WS public", self.config.ssh_ws_port),
            ("SSH-WS relay", self.config.ssh_ws_relay_port),
            ("Trojan", self.config.xray_trojan_port),
            ("VLESS", self.config.xray_vless_port),
            ("VMess", self.config.xray_vmess_port),
        ):
            if other == port:
                raise ValidationError(f"port {port} is already assigned to {label}")
        status = self.status()
        old_port = status.port
        if old_port is None:
            old_port = self._effective_port()
        if old_port == port:
            return SshPortChange(
                old_port,
                port,
                changed=(),
                backup_dir=None,
                reloaded_unit=status.service_unit,
                notes=(f"sshd already listens on port {port}; nothing changed",),
            )
        listening = self._listen_ports()
        if port in listening:
            raise ValidationError(
                f"port {port} is already listening ({listening[port]}); stop that service "
                "or choose another port"
            )
        unit = status.service_unit
        if unit is None:
            raise ValidationError(
                "sshd is not running under a systemd unit, so DEIZZEN cannot reload it "
                "safely; start the OpenSSH service first"
            )
        directives = find_port_directives(self.config_path)
        ws_port = self.config.ssh_ws_listener_port
        main_directives = tuple(
            directive for directive in directives if ws_port is None or directive.port != ws_port
        )
        if len(main_directives) > 1:
            raise ValidationError(
                "sshd_config contains more than one direct Port directive; edit it to one "
                "direct SSH port before changing it."
            )
        directives = main_directives
        drop_in = self.config_path.parent / "sshd_config.d" / "99-deizzen-port.conf"
        previous: dict[Path, tuple[str, int] | None] = {}
        changed: tuple[Path, ...]
        if directives:
            directive = directives[0]
            target = directive.path
            saved_target = _read_with_mode(target)
            if saved_target is None:
                raise BackendError(f"cannot read {target}: the file disappeared")
            previous[target] = saved_target
            lines = saved_target[0].splitlines(keepends=True)
            original = lines[directive.line_index]
            lines[directive.line_index] = _replace_port_line(original, port)
            candidate = "".join(lines)
            changed = (target,)
        elif _has_include_for(self.config_path, drop_in):
            target = drop_in
            previous[target] = _read_with_mode(target)
            candidate = (
                f"# Managed by DEIZZEN ORBIT. Change it with 'deizzen ssh-port set'.\nPort {port}\n"
            )
            changed = (target,)
        else:
            target = self.config_path
            saved_target = _read_with_mode(target)
            if saved_target is None:
                raise BackendError(f"cannot read {target}: the file disappeared")
            previous[target] = saved_target
            current = saved_target[0]
            block = (
                "# BEGIN DEIZZEN ORBIT managed SSH port\n"
                + f"Port {port}\n"
                + "# END DEIZZEN ORBIT managed SSH port\n"
            )
            lines = current.splitlines(keepends=True)
            match_index = _first_active_match_line(lines)
            if match_index is None:
                separator = "" if current.endswith("\n") else "\n"
                candidate = current + separator + block
            else:
                prefix = "".join(lines[:match_index])
                if prefix and not prefix.endswith("\n"):
                    prefix += "\n"
                candidate = prefix + block + "".join(lines[match_index:])
            changed = (target,)
        if self.dry_run:
            return SshPortChange(
                old_port,
                port,
                changed=changed,
                backup_dir=None,
                reloaded_unit=unit,
                notes=(
                    f"would write {target.name}, run 'sshd -t', reload {unit}, "
                    f"verify {port} and restore the previous file on failure",
                ),
                dry_run=True,
            )
        backup_dir = self._backup(previous)
        reloaded = False
        try:
            saved_target = previous.get(target)
            mode = saved_target[1] if saved_target is not None else 0o644
            _atomic_write(target, candidate, mode)
            self._validate()
            self._reload(unit)
            reloaded = True
            self._verify_listener(port, old_port)
        except Exception as exc:
            self._restore(previous)
            if reloaded:
                try:
                    self._reload(unit)
                except BackendError as rollback_error:
                    raise BackendError(
                        f"port change failed ({exc}); the previous configuration was restored "
                        f"but reloading {unit} also failed: {rollback_error}"
                    ) from exc
            if isinstance(exc, (ValidationError, BackendError)):
                raise
            raise BackendError(f"SSH port change failed and was rolled back: {exc}") from exc
        banner = self._read_banner(port)
        notes: list[str] = [
            "existing SSH sessions are not terminated by a reload",
            "open the new port in the firewall/NAT before closing the old one; "
            "DEIZZEN cannot verify an external firewall",
        ]
        if banner is None:
            notes.append(
                "the new port is listening but an SSH banner was not readable from "
                "loopback; check ListenAddress and the firewall"
            )
        return SshPortChange(
            old_port,
            port,
            changed=changed,
            backup_dir=backup_dir,
            reloaded_unit=unit,
            banner=banner,
            notes=tuple(notes),
        )

    @property
    def ws_listener_path(self) -> Path:
        return self.config_path.parent / "sshd_config.d" / WS_LISTENER_FILE

    @property
    def ws_socket_path(self) -> Path:
        return self.config.paths.systemd_dir / "ssh.socket.d" / WS_SOCKET_FILE

    def _bindings(self, port: int) -> tuple[str, ...]:
        """Addresses the running host reports for one listening port."""
        try:
            result = self.runner.run(
                Command.of(
                    "ss",
                    "-H",
                    "-ltn",
                    description="read listener addresses",
                    env={"LC_ALL": "C"},
                )
            )
        except BackendError:
            return ()
        if not result.ok:
            return ()
        hosts: list[str] = []
        for raw in result.stdout.splitlines():
            fields = raw.split()
            if len(fields) < 4:
                continue
            local = fields[3]
            host, _, value = local.rpartition(":")
            if not value.isdigit() or int(value) != port:
                continue
            address = host.strip("[]") or "*"
            if address not in hosts:
                hosts.append(address)
        return tuple(hosts)

    def _main_bindings(self, port: int) -> tuple[str, ...]:
        return self._bindings(port)

    def add_ws_listener(self, value: str | int) -> SshWsListenerChange:
        """Add a second, dedicated sshd listener for the relay.

        The main SSH port is not changed. The new listener is a marked
        ``ListenAddress 127.0.0.1:<port>`` block in a drop-in when sshd includes
        one, otherwise in the main file. It is loopback-only by construction;
        a bare ``Port`` would become a second public SSH entrance. The candidate
        is validated, reloaded and both listeners are checked before the change
        is accepted.
        """
        port = _parse_port(value)
        socket_activated = self._socket_activation() is ServiceState.RUNNING
        status = self.status()
        base = self.config.ssh_port or status.port or self._effective_port()
        if port == base:
            raise ValidationError(
                f"port {port} is the main SSH listener; the relay needs a different port"
            )
        for label, other in (
            ("SSH-WebSocket public", self.config.ssh_ws_port),
            ("SSH-WebSocket relay", self.config.ssh_ws_relay_port),
            ("Trojan", self.config.xray_trojan_port),
            ("VLESS", self.config.xray_vless_port),
            ("VMess", self.config.xray_vmess_port),
        ):
            if other == port:
                raise ValidationError(f"port {port} is already assigned to {label}")
        if socket_activated:
            return self._add_socket_listener(port, base)
        directives = find_port_directives(self.config_path)
        managed_path: Path | None = None
        for candidate_path in (self.ws_listener_path, self.config_path):
            saved = _read_with_mode(candidate_path)
            if (
                saved is not None
                and WS_LISTENER_BEGIN in saved[0]
                and (f"ListenAddress 127.0.0.1:{port}" in saved[0] or f"Port {port}" in saved[0])
            ):
                managed_path = candidate_path
                break
        if any(directive.port == port for directive in directives) and managed_path is None:
            raise ValidationError(
                f"sshd already has a Port {port} directive that DEIZZEN does not manage"
            )
        if managed_path is not None:
            ports = self._listen_ports()
            if port in ports and base in ports:
                return SshWsListenerChange(
                    "already present",
                    port,
                    reloaded_unit=status.service_unit,
                    notes=(f"port {port} is already configured and listening",),
                )
            return SshWsListenerChange(
                "configured, not listening",
                port,
                changed=(),
                reloaded_unit=status.service_unit,
                notes=(
                    f"the managed Port {port} block exists but the listener is not active; "
                    "reload sshd or inspect its journal",
                ),
            )
        if port in self._listen_ports():
            raise ValidationError(
                f"port {port} is already listening; stop that service or choose another port"
            )
        unit = status.service_unit
        if unit is None:
            raise ValidationError(
                "sshd is not running under a systemd unit, so the listener cannot be "
                "reloaded safely"
            )
        preserve: tuple[str, ...] = ()
        if not has_global_listen_address(self.config_path):
            preserve = self._main_bindings(base)
            if not preserve:
                raise ValidationError(
                    "sshd has no explicit ListenAddress and its current addresses could not "
                    "be read. Keep sshd running and install 'ss', or add a ListenAddress to "
                    "sshd_config before adding the relay listener."
                )
        block = _ws_block(port, preserve)
        drop_in = self.ws_listener_path
        previous: dict[Path, tuple[str, int] | None] = {}
        if _has_include_for(self.config_path, drop_in):
            target = drop_in
            saved = _read_with_mode(target)
            previous[target] = saved
            existing = saved[0] if saved is not None else ""
            if existing and WS_LISTENER_BEGIN not in existing:
                raise ValidationError(
                    f"{target} exists and is not managed by DEIZZEN; refusing to overwrite it"
                )
            candidate = _replace_managed_block(existing, block)
            if candidate is None:
                separator = "" if not existing or existing.endswith("\n") else "\n"
                candidate = existing + separator + block
            mode = saved[1] if saved is not None else 0o644
        else:
            target = self.config_path
            saved = _read_with_mode(target)
            if saved is None:
                raise BackendError(f"cannot read {target}: the file disappeared")
            previous[target] = saved
            candidate = _replace_managed_block(saved[0], block)
            if candidate is None:
                candidate = _insert_global_block(saved[0], block)
            mode = saved[1]
        if self.dry_run:
            return SshWsListenerChange(
                "add",
                port,
                changed=(target,),
                reloaded_unit=unit,
                notes=(
                    f"would write {target.name}, validate with sshd -t, reload {unit} and "
                    f"verify ports {base} and {port}",
                ),
                dry_run=True,
            )
        backup_dir = self._backup(previous)
        reloaded = False
        try:
            _atomic_write(target, candidate, mode)
            self._validate()
            self._reload(unit)
            reloaded = True
            self._verify_ws_listener(port, base)
        except Exception as exc:
            self._restore(previous)
            if reloaded:
                with contextlib.suppress(BackendError):
                    self._reload(unit)
            if isinstance(exc, (ValidationError, BackendError)):
                raise
            raise BackendError(
                f"the SSH-WebSocket listener change failed and was rolled back: {exc}"
            ) from exc
        banner = self._read_banner(port)
        notes = [
            "the main SSH listener was not changed",
            "open the relay-facing port only on the loopback interface; the relay connects "
            "to 127.0.0.1",
            "the firewall/NAT is outside DEIZZEN and cannot be verified",
        ]
        if banner is None:
            notes.append(
                "the new port is listening but an SSH banner was not readable; check "
                "ListenAddress and sshd_config"
            )
        return SshWsListenerChange(
            "add",
            port,
            changed=(target,),
            backup_dir=backup_dir,
            reloaded_unit=unit,
            banner=banner,
            notes=tuple(notes),
        )

    def remove_ws_listener(self, value: str | int | None = None) -> SshWsListenerChange:
        """Remove only the marked SSH-WebSocket listener, never the main port."""
        port = _parse_port(value if value is not None else (self.config.ssh_ws_listener_port or 0))
        if self._socket_activation() is ServiceState.RUNNING:
            return self._remove_socket_listener(port)
        status = self.status()
        unit = status.service_unit
        if unit is None:
            raise ValidationError("sshd is not running under a systemd unit")
        drop_in = self.ws_listener_path
        target: Path | None = None
        previous: dict[Path, tuple[str, int] | None] = {}
        for candidate_path in (drop_in, self.config_path):
            saved = _read_with_mode(candidate_path)
            if saved is not None and WS_LISTENER_BEGIN in saved[0]:
                target = candidate_path
                previous[target] = saved
                break
        if target is None:
            return SshWsListenerChange(
                "absent",
                port,
                notes=("no DEIZZEN-managed SSH-WebSocket listener block was found",),
            )
        saved = previous[target]
        assert saved is not None
        candidate = _remove_managed_block(saved[0])
        if candidate is None:
            raise ValidationError(f"the managed block in {target} could not be parsed")
        if self.dry_run:
            return SshWsListenerChange(
                "remove",
                port,
                changed=(target,),
                reloaded_unit=unit,
                notes=(f"would remove the managed block from {target} and reload {unit}",),
                dry_run=True,
            )
        backup_dir = self._backup(previous)
        reloaded = False
        try:
            if target != self.config_path and not candidate.strip():
                target.unlink(missing_ok=True)
            else:
                _atomic_write(target, candidate, saved[1])
            self._validate()
            self._reload(unit)
            reloaded = True
            self._verify_ws_listener_removed(port, status.port or self.config.ssh_port or 22)
        except Exception as exc:
            self._restore(previous)
            if reloaded:
                with contextlib.suppress(BackendError):
                    self._reload(unit)
            if isinstance(exc, (ValidationError, BackendError)):
                raise
            raise BackendError(
                f"removing the SSH-WebSocket listener failed and was rolled back: {exc}"
            ) from exc
        return SshWsListenerChange(
            "remove",
            port,
            changed=(target,),
            backup_dir=backup_dir,
            reloaded_unit=unit,
            notes=("the main SSH listener and every existing session were left alone",),
        )

    def _add_socket_listener(self, port: int, base: int) -> SshWsListenerChange:
        """Add a second listener through a managed ``ssh.socket`` drop-in.

        Socket activation owns the listening sockets, so a ``ListenAddress`` in
        ``sshd_config`` is ignored. The drop-in adds only a loopback stream and
        leaves the public SSH socket untouched; the unit is restarted (not
        stopped) so established sessions survive.
        """
        target = self.ws_socket_path
        saved = _read_with_mode(target)
        existing = saved[0] if saved is not None else ""
        if saved is not None and WS_SOCKET_BEGIN not in existing:
            raise ValidationError(
                f"{target} exists and is not managed by DEIZZEN; refusing to overwrite it"
            )
        managed = f"ListenStream=127.0.0.1:{port}" in existing
        if port in self._listen_ports():
            if managed:
                return SshWsListenerChange(
                    "already present",
                    port,
                    reloaded_unit="ssh.socket",
                    notes=(f"port {port} is already configured and listening",),
                )
            raise ValidationError(
                f"port {port} is already listening; stop that service or choose another port"
            )
        candidate = _replace_socket_block(existing, _ws_socket_block(port))
        if candidate is None:
            separator = "" if not existing or existing.endswith("\n") else "\n"
            candidate = existing + separator + _ws_socket_block(port)
        if self.dry_run:
            return SshWsListenerChange(
                "add",
                port,
                changed=(target,),
                reloaded_unit="ssh.socket",
                notes=(
                    f"would write {target.name}, restart ssh.socket and verify ports "
                    f"{base} and {port}",
                ),
                dry_run=True,
            )
        previous: dict[Path, tuple[str, int] | None] = {target: saved}
        backup_dir = self._backup(previous)
        try:
            _atomic_write(target, candidate, saved[1] if saved is not None else 0o644)
            self._systemctl("daemon-reload")
            self._systemctl("restart", "ssh.socket")
            self._verify_ws_listener(port, base)
        except Exception as exc:
            self._restore(previous)
            with contextlib.suppress(BackendError):
                self._systemctl("daemon-reload")
            with contextlib.suppress(BackendError):
                self._systemctl("restart", "ssh.socket")
            if isinstance(exc, (ValidationError, BackendError)):
                raise
            raise BackendError(
                f"the SSH-WebSocket socket listener failed and was rolled back: {exc}"
            ) from exc
        banner = self._read_banner(port)
        return SshWsListenerChange(
            "add",
            port,
            changed=(target,),
            backup_dir=backup_dir,
            reloaded_unit="ssh.socket",
            banner=banner,
            notes=(
                "the public SSH socket was not changed",
                "only a loopback stream was added; sshd receives the accepted socket",
                "the firewall/NAT is outside DEIZZEN and cannot be verified",
            ),
        )

    def _remove_socket_listener(self, port: int) -> SshWsListenerChange:
        """Remove only the managed listener from ``ssh.socket``."""
        target = self.ws_socket_path
        saved = _read_with_mode(target)
        if saved is None or WS_SOCKET_BEGIN not in saved[0]:
            return SshWsListenerChange(
                "absent",
                port,
                notes=("no DEIZZEN-managed ssh.socket listener was found",),
            )
        candidate = _remove_socket_block(saved[0])
        if candidate is None:
            raise ValidationError(f"the managed block in {target} could not be parsed")
        base = self.config.ssh_port or self._effective_port()
        if self.dry_run:
            return SshWsListenerChange(
                "remove",
                port,
                changed=(target,),
                reloaded_unit="ssh.socket",
                notes=(f"would remove the managed block from {target} and restart ssh.socket",),
                dry_run=True,
            )
        previous: dict[Path, tuple[str, int] | None] = {target: saved}
        backup_dir = self._backup(previous)
        try:
            if candidate.strip():
                _atomic_write(target, candidate, saved[1])
            else:
                target.unlink(missing_ok=True)
            self._systemctl("daemon-reload")
            self._systemctl("restart", "ssh.socket")
            self._verify_ws_listener_removed(port, base)
        except Exception as exc:
            self._restore(previous)
            with contextlib.suppress(BackendError):
                self._systemctl("daemon-reload")
            with contextlib.suppress(BackendError):
                self._systemctl("restart", "ssh.socket")
            if isinstance(exc, (ValidationError, BackendError)):
                raise
            raise BackendError(
                f"removing the SSH-WebSocket socket listener failed and was rolled back: {exc}"
            ) from exc
        return SshWsListenerChange(
            "remove",
            port,
            changed=(target,),
            backup_dir=backup_dir,
            reloaded_unit="ssh.socket",
            notes=("the public SSH socket and every existing session were left alone",),
        )

    def _systemctl(self, *arguments: str) -> None:
        result = self.runner.run(
            Command.of(
                "systemctl",
                *arguments,
                description="systemd " + " ".join(arguments),
                env={"LC_ALL": "C"},
            )
        )
        if not result.ok:
            raise BackendError(
                f"systemctl {' '.join(arguments)} failed: "
                + (result.output() or "no output from systemctl")
            )

    def _verify_ws_listener(self, port: int, base: int) -> None:
        deadline = time.monotonic() + self.timeout
        while True:
            ports = self._listen_ports()
            if port in ports and base in ports:
                bindings = self._bindings(port)
                if bindings and any(
                    host not in {"127.0.0.1", "::1", "localhost"} for host in bindings
                ):
                    raise BackendError(
                        f"the relay listener on port {port} is bound to "
                        f"{', '.join(bindings)} instead of loopback; the previous "
                        "configuration will be restored"
                    )
                return
            if time.monotonic() >= deadline:
                missing = [str(item) for item in (base, port) if item not in ports]
                raise BackendError(
                    "sshd reloaded but listener(s) "
                    + ", ".join(missing)
                    + " did not appear; the previous configuration will be restored"
                )
            time.sleep(0.25)

    def _verify_ws_listener_removed(self, port: int, base: int) -> None:
        deadline = time.monotonic() + self.timeout
        while True:
            ports = self._listen_ports()
            if port not in ports and base in ports:
                return
            if time.monotonic() >= deadline:
                if port in ports:
                    raise BackendError(
                        f"port {port} is still listening after the reload; the previous "
                        "configuration will be restored"
                    )
                raise BackendError(
                    f"the main SSH listener {base} disappeared after the reload; the previous "
                    "configuration will be restored"
                )
            time.sleep(0.25)

    def _effective_port(self, excluded: frozenset[int] = frozenset()) -> int:
        result = self.runner.run(
            Command.of(
                self._sshd(),
                "-T",
                "-f",
                str(self.config_path),
                description="read the effective SSH port",
                env={"LC_ALL": "C"},
            )
        )
        if not result.ok:
            raise BackendError(
                "cannot determine the effective SSH port: " + (result.output() or "sshd -T failed")
            )
        ports: list[int] = []
        for raw in result.stdout.splitlines():
            fields = raw.split()
            if len(fields) == 2 and fields[0].lower() == "port" and fields[1].isdigit():
                value = int(fields[1])
                if value not in ports and value not in excluded:
                    ports.append(value)
        if not ports:
            raise BackendError("sshd -T did not report an effective port")
        if len(ports) > 1:
            raise BackendError(
                "sshd reports more than one effective port ("
                + ", ".join(str(item) for item in ports)
                + "); change them manually"
            )
        return ports[0]

    def effective_port(self, exclude: Iterable[int] = ()) -> int | None:
        """The port sshd itself reports, or ``None`` when it cannot be read.

        Stock Ubuntu has no ``Port`` directive at all, so the configuration
        reader returns nothing even though sshd listens on 22. This fallback
        asks sshd for its effective value; ``exclude`` drops the dedicated
        relay listener so a receipt shows the direct SSH port.
        """
        try:
            return self._effective_port(frozenset(exclude))
        except BackendError:
            return None

    def _validate(self) -> None:
        result = self.runner.run(
            Command.of(
                self._sshd(),
                "-t",
                "-f",
                str(self.config_path),
                description="validate the SSH configuration",
                env={"LC_ALL": "C"},
            )
        )
        if not result.ok:
            raise BackendError(
                "sshd rejected the candidate configuration: "
                + (result.output() or "sshd -t failed")
            )

    def _reload(self, unit: str) -> None:
        result = self.runner.run(
            Command.of(
                "systemctl",
                "reload",
                unit,
                description=f"reload {unit}",
                env={"LC_ALL": "C"},
            )
        )
        if not result.ok:
            raise BackendError(
                f"systemctl reload {unit} failed: "
                + (result.output() or "the service did not reload")
            )

    def _verify_listener(self, port: int, old_port: int) -> None:
        deadline = time.monotonic() + self.timeout
        while True:
            ports = self._listen_ports()
            if port in ports and (old_port == port or old_port not in ports):
                return
            if time.monotonic() >= deadline:
                if port not in ports:
                    raise BackendError(
                        f"sshd reloaded but no listener appeared on port {port}; the "
                        "previous configuration will be restored"
                    )
                raise BackendError(
                    f"port {port} is listening but the old port {old_port} is still open; "
                    "the reload did not take effect and the previous configuration will "
                    "be restored"
                )
            time.sleep(0.25)

    def _read_banner(self, port: int) -> str | None:
        deadline = time.monotonic() + min(self.timeout, 3.0)
        while True:
            try:
                banner = self._banner(port)
            except OSError:
                banner = None
            if banner:
                return banner
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.25)

    def _backup(self, previous: Mapping[Path, tuple[str, int] | None]) -> Path:
        stamp = self.clock().strftime("%Y%m%dT%H%M%SZ")
        root = self.config.paths.state_dir / "backups" / f"sshd-port-{stamp}"
        counter = 1
        while root.exists():
            counter += 1
            root = self.config.paths.state_dir / "backups" / f"sshd-port-{stamp}-{counter}"
        try:
            root.mkdir(parents=True, mode=0o700)
            manifest: list[str] = []
            for index, path in enumerate(sorted(previous, key=str), start=1):
                if not path.is_file():
                    continue
                destination = root / f"{index:02d}-{path.name}"
                shutil.copy2(path, destination)
                os.chmod(destination, 0o600)
                manifest.append(f"{path} -> {destination.name}")
            (root / "manifest.txt").write_text(
                "SSH port change backup\n" + "\n".join(manifest) + "\n", encoding="utf-8"
            )
            os.chmod(root / "manifest.txt", 0o600)
        except OSError as exc:
            shutil.rmtree(root, ignore_errors=True)
            raise BackendError(f"cannot write the SSH port backup in {root}: {exc}") from exc
        return root

    def _restore(self, previous: Mapping[Path, tuple[str, int] | None]) -> None:
        for path, saved in previous.items():
            try:
                if saved is None:
                    path.unlink(missing_ok=True)
                else:
                    _atomic_write(path, saved[0], saved[1])
            except OSError as exc:  # pragma: no cover - rollback is best effort
                log.error("cannot restore %s: %s", path, exc)


def _first_active_match_line(lines: Sequence[str]) -> int | None:
    """Index of the first active ``Match`` line, before which global settings belong."""
    for index, raw in enumerate(lines):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.split(None, 1)[0].lower() == "match":
            return index
    return None


def _parse_port(value: str | int) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("the SSH port must be a number between 1 and 65535") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("the SSH port must be between 1 and 65535")
    return port


def _read_with_mode(path: Path) -> tuple[str, int] | None:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as exc:
        raise BackendError(f"cannot read {path}: it is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise BackendError(f"cannot read {path}: {exc}") from exc
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        mode = 0o644
    return text, mode


def _replace_port_line(line: str, port: int) -> str:
    ending = ""
    body = line
    if body.endswith("\r\n"):
        body, ending = body[:-2], "\r\n"
    elif body.endswith("\n"):
        body, ending = body[:-1], "\n"
    code, separator, comment = body.partition("#")
    indentation = code[: len(code) - len(code.lstrip())]
    trailing = f"  #{comment}" if separator else ""
    return f"{indentation}Port {port}{trailing}{ending}"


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
        groups: Sequence[str] = (),
        shell: str | None = None,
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

        argv = ["useradd", "--create-home", "--shell", shell or self._login_shell]
        if groups:
            argv += ["--groups", ",".join(groups)]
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

    def activate(
        self, username: str, expires_on: date | None = None, shell: str | None = None
    ) -> None:
        """Restore the login shell, unlock the password and apply the expiry."""
        name = self._require(username)
        self._run(
            Command.of(
                "usermod",
                "--shell",
                shell or self._login_shell,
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
        the account is locked. OpenSSH session processes are selected by uid and
        name; a Dropbear connection handler is selected through the managed shell
        child below it, because the handler itself runs as root.
        """
        user = self.get(username)
        if user is None:
            return ()
        processes = session_processes(user.uid, self._proc_root)
        # Dropbear keeps the socket in a root-owned handler, so its pid is not
        # found by uid. The handler is mapped through the account's shell child
        # above; signalling it closes the connection and its child.
        pids = tuple(
            dict.fromkeys(
                [process.pid for process in processes]
                + list(dropbear_session_pids(user.uid, self._proc_root))
            )
        )
        if not pids:
            return ()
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
