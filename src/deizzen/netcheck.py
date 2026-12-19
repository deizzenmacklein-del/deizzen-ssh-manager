"""Read-only network checks: DNS answers and listening ports.

Both are deliberately passive. DEIZZEN never creates or changes a DNS record and
never stops a process that owns a port; it reports what the host sees so the
operator can decide. A resolver failure is reported as *unresolved*, not as a
mismatch, because the two are different problems.
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Answer(str, Enum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class DomainCheck:
    domain: str
    expected: tuple[str, ...]
    resolved: tuple[str, ...]
    answer: Answer
    detail: str = ""

    def summary(self) -> str:
        expected = ", ".join(self.expected) or "unknown"
        resolved = ", ".join(self.resolved) or "none"
        if self.answer is Answer.MATCH:
            return f"{self.domain} resolves to {resolved}, which matches this host."
        if self.answer is Answer.MISMATCH:
            return (
                f"{self.domain} resolves to {resolved}, but this host reports {expected}. "
                "Update the DNS record at your provider; DEIZZEN does not change DNS."
            )
        return (
            f"{self.domain} could not be resolved ({self.detail or 'no answer'}). "
            "Create the A/AAAA record at your provider and try again."
        )

    @property
    def ok(self) -> bool:
        return self.answer is Answer.MATCH


def _system_lookup(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def check_domain(
    domain: str,
    expected: Iterable[str],
    lookup: Callable[[str], list[str]] | None = None,
) -> DomainCheck:
    expected_values = tuple(dict.fromkeys(value for value in expected if value))
    resolver = lookup or _system_lookup
    try:
        resolved = tuple(dict.fromkeys(resolver(domain)))
    except (socket.gaierror, OSError) as exc:
        return DomainCheck(domain, expected_values, (), Answer.UNRESOLVED, str(exc))
    if not resolved:
        return DomainCheck(domain, expected_values, (), Answer.UNRESOLVED, "no address returned")
    if set(resolved) & set(expected_values):
        return DomainCheck(domain, expected_values, resolved, Answer.MATCH)
    return DomainCheck(domain, expected_values, resolved, Answer.MISMATCH)


def listening_ports(paths: Mapping[str, Path] | None = None) -> dict[int, str]:
    """Ports in LISTEN state, read from /proc without running a command."""
    files = paths or {
        "/proc/net/tcp": Path("/proc/net/tcp"),
        "/proc/net/tcp6": Path("/proc/net/tcp6"),
    }
    ports: dict[int, str] = {}
    for label, path in files.items():
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            ports.setdefault(port, label.rsplit("/", 1)[-1])
    return ports


@dataclass(frozen=True)
class PortCheck:
    port: int
    in_use: bool
    source: str = ""

    def summary(self) -> str:
        return f"{self.port}: in use ({self.source})" if self.in_use else f"{self.port}: free"


def udp_listening_ports(paths: Mapping[str, Path] | None = None) -> dict[int, str]:
    """UDP ports with a bound local socket, read from /proc.

    UDP has no LISTEN state; an unconnected bound socket is state ``07`` in
    ``/proc/net/udp`` and ``/proc/net/udp6``. This is what the loopback UDP
    gateway binds, so verifying it with the TCP table would always fail.
    """
    files = paths or {
        "/proc/net/udp": Path("/proc/net/udp"),
        "/proc/net/udp6": Path("/proc/net/udp6"),
    }
    ports: dict[int, str] = {}
    for label, path in files.items():
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "07":
                continue
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            ports.setdefault(port, label.rsplit("/", 1)[-1])
    return ports


def check_ports(
    ports: Iterable[int], listening: Mapping[int, str] | None = None
) -> tuple[PortCheck, ...]:
    in_use = dict(listening) if listening is not None else listening_ports()
    return tuple(
        PortCheck(port=port, in_use=port in in_use, source=in_use.get(port, "")) for port in ports
    )


def conflicts(checks: Iterable[PortCheck]) -> tuple[PortCheck, ...]:
    return tuple(check for check in checks if check.in_use)


def ssh_banner(
    port: int,
    hosts: Iterable[str] = ("127.0.0.1", "::1"),
    timeout: float = 1.0,
) -> str | None:
    """Read the SSH identification banner from one local listener.

    A listening TCP port is not proof that sshd is behind it. This helper opens a
    short-lived connection, reads the first line and returns it only when it
    starts with the SSH protocol marker. It never authenticates and never sends
    data, so it cannot change host state.
    """
    for host in hosts:
        try:
            with socket.create_connection((host, port), timeout=timeout) as connection:
                connection.settimeout(timeout)
                data = connection.recv(255)
        except OSError:
            continue
        if data.startswith(b"SSH-"):
            return data.decode("ascii", errors="replace").strip()
    return None
