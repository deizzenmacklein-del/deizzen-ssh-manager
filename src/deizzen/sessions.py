"""Authenticated login sessions.

A session only exists once a user has authenticated: counting established TCP
connections to port 22 would count port scanners as customers. The source used
here is the login record the host writes for every authenticated login
(``who``), which is why the count is called *sessions* and not *devices* - one
person can hold several sessions, and one session is not proof of one physical
device.

The limitations are part of the contract:

* a login that arrives through the SSH-WebSocket relay is an ordinary SSH login
  and cannot be told apart from a direct one;
* the proxy protocols (Trojan, VLESS, VMess) need their own session source,
  which arrives with those integrations - until then their count is reported as
  not measured instead of as zero;
* if the host has no login records, the reading is marked unavailable with the
  reason, never shown as "0 online".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from .errors import BackendError
from .run import Command, CommandRunner
from .timeutil import to_utc

#: ``who`` in the C locale prints: user, terminal, date, time and optionally the
#: remote address in parentheses.
_WHO_LINE = re.compile(
    r"^\s*(?P<user>\S+)\s+(?P<tty>\S+)\s+"
    r"(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2})"
    r"(?:\s+\((?P<source>[^)]*)\))?\s*$"
)

#: Records ``who`` prints for host events rather than for a logged in user.
_NON_SESSION_USERS = frozenset({"reboot", "shutdown", "runlevel", "LOGIN", "system"})

LOCAL_SOURCE = "local"


@dataclass(frozen=True)
class LoginSession:
    """One authenticated login."""

    user: str
    terminal: str
    source: str = LOCAL_SOURCE
    started: datetime | None = None


@dataclass(frozen=True)
class SessionReading:
    """Sessions found on the host, or why they could not be read."""

    sessions: tuple[LoginSession, ...] = ()
    source: str = "who"
    detail: str = ""
    available: bool = False

    @property
    def count(self) -> int:
        return len(self.sessions)

    def users(self) -> frozenset[str]:
        return frozenset(session.user for session in self.sessions)

    def for_user(self, user: str) -> int:
        return sum(1 for session in self.sessions if session.user == user)


def parse_who(text: str, tz: ZoneInfo) -> tuple[list[LoginSession], int]:
    """Parse ``who`` output. Returns the sessions and the count of odd lines."""
    sessions: list[LoginSession] = []
    skipped = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        match = _WHO_LINE.match(raw.rstrip())
        if match is None:
            skipped += 1
            continue
        if match.group("user") in _NON_SESSION_USERS or match.group("tty").startswith("~"):
            continue
        started: datetime | None = None
        try:
            started = to_utc(
                datetime.strptime(
                    f"{match.group('date')} {match.group('time')}", "%Y-%m-%d %H:%M"
                ).replace(tzinfo=tz)
            )
        except ValueError:  # pragma: no cover - regex already constrains the format
            started = None
        sessions.append(
            LoginSession(
                user=match.group("user"),
                terminal=match.group("tty"),
                source=match.group("source") or LOCAL_SOURCE,
                started=started,
            )
        )
    return sessions, skipped


def read_sessions(runner: CommandRunner, tz: ZoneInfo) -> SessionReading:
    """Ask the host who is logged in right now."""
    command = Command.of("who", description="list logged in sessions", env={"LC_ALL": "C"})
    try:
        result = runner.run(command)
    except BackendError as exc:
        return SessionReading(available=False, detail=str(exc))
    if not result.ok:
        return SessionReading(
            available=False,
            detail=result.output() or "who failed",
        )
    sessions, skipped = parse_who(result.stdout, tz)
    detail = "" if not skipped else f"{skipped} login record(s) could not be parsed"
    return SessionReading(sessions=tuple(sessions), source="who", detail=detail, available=True)
