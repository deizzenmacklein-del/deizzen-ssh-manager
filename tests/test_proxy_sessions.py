"""Xray online sessions and targeted termination.

These tests never open a socket. They pin the safety rules: a shared source
address is never killed, the engine session count must agree with the kernel
socket count, a dry run changes nothing, and an unreadable engine is reported as
unavailable instead of zero.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import cast

from deizzen.models import Account, AccountStatus, Protocol
from deizzen.proxy_sessions import (
    ProxySessionTerminator,
    online_counts,
    read_proxy_sessions,
)
from deizzen.run import Command, CommandResult
from deizzen.xray import XrayBackend, XrayOnline, XrayOnlineIP, XrayOnlineUsers

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
IP_A = "203.0.113.7"
IP_B = "203.0.113.8"


class FakeEngine:
    def __init__(
        self,
        users: dict[str, tuple[XrayOnlineIP, ...]] | None = None,
        counts: dict[str, int] | None = None,
        available: bool = True,
    ) -> None:
        self.users = users or {}
        self.counts = counts or {}
        self.available = available
        self.on_online: Callable[[str], None] | None = None

    def online_all(self) -> XrayOnlineUsers:
        if not self.available:
            return XrayOnlineUsers(False, detail="connection refused")
        return XrayOnlineUsers(True, self.users)

    def online_count(self, email: str) -> int | None:
        if not self.available:
            return None
        return self.counts.get(email, 0)

    def online(self, email: str) -> XrayOnline:
        if not self.available:
            return XrayOnline(False, email=email, detail="connection refused")
        return XrayOnline(
            True,
            email=email,
            count=self.counts.get(email, 0),
            ips=self.users.get(email, ()),
        )


class FakeRunner:
    """Answers ``ss`` with a fixed socket count and records a kill."""

    def __init__(self, sockets: dict[str, int], engine: FakeEngine | None = None) -> None:
        self.sockets = dict(sockets)
        self.engine = engine
        self.commands: list[Command] = []
        self.fail = False

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if self.fail:
            return CommandResult(command=command, returncode=1, stderr="ss failed")
        argv = list(command.argv)
        address = argv[argv.index("dst") + 1]
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        if "-K" in argv:
            self.sockets[address] = 0
            if self.engine is not None:
                for email, entries in self.engine.users.items():
                    if any(entry.address == address for entry in entries):
                        self.engine.counts[email] = 0
            return CommandResult(command=command, returncode=0, stdout="")
        lines = "\n".join(
            "ESTAB 0 0 10.0.0.5:443 203.0.113.7:50000" for _ in range(self.sockets.get(address, 0))
        )
        return CommandResult(command=command, returncode=0, stdout=lines)


def backend(engine: FakeEngine) -> XrayBackend:
    return cast(XrayBackend, engine)


def terminator(
    engine: FakeEngine, runner: FakeRunner, *, dry_run: bool = False
) -> ProxySessionTerminator:
    return ProxySessionTerminator(backend(engine), runner, dry_run=dry_run)


def entry(address: str, seen: datetime | None = None) -> XrayOnlineIP:
    return XrayOnlineIP(address=address, last_seen=seen or NOW)


def account(username: str, protocol: Protocol = Protocol.VLESS) -> Account:
    return Account(
        id=1,
        username=username,
        protocol=protocol,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
    )


def test_read_sessions_reports_counts_and_addresses() -> None:
    engine = FakeEngine(
        users={"orbit-a": (entry(IP_A),), "orbit-b": (entry(IP_B),)},
        counts={"orbit-a": 2, "orbit-b": 1},
    )
    reading = read_proxy_sessions(
        backend(engine),
        [(account("a"), "orbit-a"), (account("b", Protocol.TROJAN), "orbit-b")],
    )
    assert reading.available
    assert reading.sessions == 3
    assert [item.account.username for item in reading.online_accounts] == ["a", "b"]
    entry_a = reading.for_account(1)
    assert entry_a is not None
    assert entry_a.addresses == (IP_A,)


def test_an_unreadable_engine_is_not_reported_as_zero_sessions() -> None:
    engine = FakeEngine(available=False)
    reading = read_proxy_sessions(backend(engine), [(account("a"), "orbit-a")])
    assert not reading.available
    assert "connection refused" in reading.detail
    assert reading.sessions == 0


def test_online_counts_are_grouped_by_protocol() -> None:
    engine = FakeEngine(
        users={"orbit-a": (entry(IP_A),), "orbit-b": (entry(IP_B),)},
        counts={"orbit-a": 2, "orbit-b": 3},
    )
    counts, errors, detail = online_counts(
        backend(engine), {"orbit-a": Protocol.VLESS, "orbit-b": Protocol.VMESS}
    )
    assert counts == {Protocol.VLESS: 2, Protocol.VMESS: 3}
    assert errors == {}
    assert detail == ""


def test_a_shared_address_is_never_killed() -> None:
    engine = FakeEngine(
        users={"orbit-a": (entry(IP_A),), "orbit-b": (entry(IP_A),)},
        counts={"orbit-a": 1, "orbit-b": 1},
    )
    runner = FakeRunner({IP_A: 1}, engine)
    outcome = terminator(engine, runner).terminate("orbit-a", 443)
    assert outcome.available
    assert outcome.skipped_shared == (IP_A,)
    assert outcome.terminated_sockets == 0
    assert runner.commands == []
    assert "shared" in outcome.detail


def test_a_unique_address_is_killed_and_verified() -> None:
    engine = FakeEngine(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 1})
    runner = FakeRunner({IP_A: 1}, engine)
    outcome = terminator(engine, runner).terminate("orbit-a", 443)
    assert outcome.available
    assert outcome.sockets_before == 1
    assert outcome.sessions_before == 1
    assert outcome.terminated_ips == (IP_A,)
    assert outcome.terminated_sockets == 1
    assert outcome.sessions_after == 0
    kill = [command for command in runner.commands if "-K" in command.argv]
    assert len(kill) == 1
    assert kill[0].argv[kill[0].argv.index("dst") + 1] == IP_A
    assert kill[0].argv[kill[0].argv.index("sport") + 2] == ":443"


def test_more_sockets_than_engine_sessions_is_refused() -> None:
    engine = FakeEngine(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 1})
    runner = FakeRunner({IP_A: 2}, engine)
    outcome = terminator(engine, runner).terminate("orbit-a", 443)
    assert outcome.available
    assert outcome.skipped_ambiguous == (IP_A,)
    assert outcome.terminated_sockets == 0
    assert not any("-K" in command.argv for command in runner.commands)


def test_a_dry_run_counts_but_does_not_kill() -> None:
    engine = FakeEngine(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 1})
    runner = FakeRunner({IP_A: 1}, engine)
    outcome = terminator(engine, runner, dry_run=True).terminate("orbit-a", 443)
    assert outcome.dry_run
    assert outcome.sockets_before == 1
    assert not any("-K" in command.argv for command in runner.commands)


def test_an_unreadable_socket_table_is_not_a_success() -> None:
    engine = FakeEngine(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 1})
    runner = FakeRunner({IP_A: 1}, engine)
    runner.fail = True
    outcome = terminator(engine, runner).terminate("orbit-a", 443)
    assert not outcome.available
    assert "ss" in outcome.detail


def test_captured_state_survives_removal_from_the_engine() -> None:
    """The engine may forget the identity when its client is removed."""
    engine = FakeEngine(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 0})
    runner = FakeRunner({IP_A: 1}, engine)
    outcome = terminator(engine, runner).terminate(
        "orbit-a", 443, ips=(entry(IP_A),), expected_count=1
    )
    assert outcome.available
    assert outcome.sessions_before == 1
    assert outcome.terminated_ips == (IP_A,)
    assert outcome.terminated_sockets == 1


def test_an_unreadable_count_still_marks_the_account_online() -> None:
    class Unreadable(FakeEngine):
        def online_count(self, email: str) -> int | None:
            return None

    engine = Unreadable(users={"orbit-a": (entry(IP_A),)}, counts={"orbit-a": 1})
    reading = read_proxy_sessions(backend(engine), [(account("a"), "orbit-a")])
    assert reading.available
    assert reading.has_unknown_counts
    assert [item.account.username for item in reading.online_accounts] == ["a"]
    assert reading.online_accounts[0].count is None


def test_ipv6_addresses_are_bracketed_for_ss() -> None:
    address = "2001:db8::7"
    engine = FakeEngine(users={"orbit-a": (entry(address),)}, counts={"orbit-a": 1})
    runner = FakeRunner({address: 1}, engine)
    outcome = terminator(engine, runner).terminate("orbit-a", 443)
    assert outcome.terminated_sockets == 1
    filters = [
        command.argv[command.argv.index("dst") + 1]
        for command in runner.commands
        if "dst" in command.argv
    ]
    assert filters == [f"[{address}]"] * 3
