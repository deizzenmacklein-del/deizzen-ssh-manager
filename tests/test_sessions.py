"""Authenticated login sessions.

The dashboard claims "sessions", not "devices", so these tests pin exactly what
the host reports: real logins only, host events skipped, and an explicit
unavailable reading when the source cannot be read.
"""

from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from deizzen.errors import BackendError
from deizzen.run import Command, CommandResult
from deizzen.sessions import LOCAL_SOURCE, SessionReading, parse_who, read_sessions

UTC = ZoneInfo("UTC")

WHO_OUTPUT = """root     pts/0        2026-01-15 09:30 (203.0.113.10)
alice    pts/1        2026-01-15 09:35
         system boot  2026-01-14 22:10
reboot   ~           2026-01-14 22:10
LOGIN    tty1        2026-01-14 22:10
"""


class StaticRunner:
    def __init__(self, result: CommandResult | None = None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


def test_parse_who_keeps_real_logins_only() -> None:
    sessions, skipped = parse_who(WHO_OUTPUT, UTC)
    assert [session.user for session in sessions] == ["root", "alice"]
    assert skipped == 0


def test_parse_who_reads_terminal_source_and_time() -> None:
    sessions, _ = parse_who(WHO_OUTPUT, UTC)
    remote = sessions[0]
    assert remote.terminal == "pts/0"
    assert remote.source == "203.0.113.10"
    assert remote.started == datetime(2026, 1, 15, 9, 30, tzinfo=timezone.utc)
    local = sessions[1]
    assert local.source == LOCAL_SOURCE
    assert local.started is not None


def test_parse_who_treats_login_time_as_configured_timezone() -> None:
    berlin = ZoneInfo("Europe/Berlin")
    sessions, _ = parse_who("alice    pts/1        2026-01-15 09:35\n", berlin)
    # 09:35 in Berlin (UTC+1 in January) is 08:35 UTC.
    assert sessions[0].started == datetime(2026, 1, 15, 8, 35, tzinfo=timezone.utc)


def test_parse_who_counts_unparsable_records() -> None:
    sessions, skipped = parse_who("something unexpected\n", UTC)
    assert sessions == []
    assert skipped == 1


def test_parse_who_accepts_an_empty_host() -> None:
    sessions, skipped = parse_who("", UTC)
    assert sessions == []
    assert skipped == 0


def test_read_sessions_marks_a_missing_command_as_unavailable() -> None:
    reading = read_sessions(
        StaticRunner(result=CommandResult(Command.of("who"), returncode=127, stderr="not found")),
        UTC,
    )
    assert reading.available is False
    assert "not found" in reading.detail


def test_read_sessions_marks_a_backend_error_as_unavailable() -> None:
    reading = read_sessions(StaticRunner(error=BackendError("who is not installed")), UTC)
    assert reading.available is False
    assert "not installed" in reading.detail


def test_read_sessions_parses_a_successful_run() -> None:
    runner = StaticRunner(result=CommandResult(Command.of("who"), returncode=0, stdout=WHO_OUTPUT))
    reading = read_sessions(runner, UTC)
    assert reading.available is True
    assert reading.count == 2
    assert reading.users() == frozenset({"root", "alice"})
    assert reading.for_user("alice") == 1
    # The command asks for a stable, locale independent format.
    assert runner.commands[0].env == {"LC_ALL": "C"}


def test_session_reading_defaults_to_unavailable() -> None:
    reading = SessionReading()
    assert reading.available is False
    assert reading.count == 0
    assert reading.users() == frozenset()
