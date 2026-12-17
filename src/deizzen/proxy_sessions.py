"""Online Xray sessions and targeted termination.

The Xray StatsService reports two useful facts about a client identity:

* ``statsonline`` - how many authenticated sessions it has right now;
* ``statsonlineiplist`` - the source addresses of those sessions.

Neither carries a TCP port, and Xray has no API that closes one user's
established connections. DEIZZEN therefore uses the addresses only when they are
unambiguous and asks the kernel to destroy the matching established sockets with
``ss -K``. That command targets an exact peer address and the inbound port, so it
cannot touch another inbound. Before a single socket is destroyed, every other
online identity is checked: if one shares the address, the address is skipped and
reported, because killing it would disconnect an unrelated client.

The limitations are deliberate and reported, never hidden:

* an identity whose only online address is shared is not disconnected; the
  credential removal still stops the next connection;
* an engine client that is not in the StatsService online map cannot be seen, so
  it cannot be ruled out as a sharer of that address;
* the kill is a TCP reset, not a graceful protocol close, and a UDP/QUIC session
  has no established TCP socket for ``ss -K`` to destroy.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from .errors import BackendError
from .logsetup import get_logger
from .models import Account, Protocol
from .run import Command, CommandResult, CommandRunner
from .xray import XrayBackend, XrayOnline, XrayOnlineIP, XrayOnlineUsers

log = get_logger("proxy_sessions")


@dataclass(frozen=True)
class AccountSessions:
    """Online state of one managed proxy account."""

    account: Account
    email: str
    online: XrayOnline | None = None
    detail: str = ""

    @property
    def count(self) -> int | None:
        if self.online is None or not self.online.available:
            return None
        return self.online.count

    @property
    def addresses(self) -> tuple[str, ...]:
        return self.online.addresses if self.online is not None else ()

    @property
    def last_seen(self) -> datetime | None:
        if self.online is None:
            return None
        moments = [entry.last_seen for entry in self.online.ips if entry.last_seen is not None]
        return max(moments) if moments else None


@dataclass(frozen=True)
class ProxySessionsReading:
    """Every managed proxy identity, with the engine's online state."""

    available: bool
    detail: str = ""
    accounts: tuple[AccountSessions, ...] = ()

    @property
    def online_accounts(self) -> tuple[AccountSessions, ...]:
        return tuple(
            entry
            for entry in self.accounts
            if (entry.count or 0) > 0 or (entry.count is None and bool(entry.addresses))
        )

    @property
    def sessions(self) -> int:
        return sum(entry.count or 0 for entry in self.accounts)

    @property
    def has_unknown_counts(self) -> bool:
        return any(entry.count is None and bool(entry.addresses) for entry in self.accounts)

    def for_account(self, account_id: int) -> AccountSessions | None:
        for entry in self.accounts:
            if entry.account.id == account_id:
                return entry
        return None


@dataclass(frozen=True)
class TerminationOutcome:
    """What a targeted disconnect attempt could and could not do."""

    email: str
    available: bool
    dry_run: bool = False
    target_ips: tuple[str, ...] = ()
    terminated_ips: tuple[str, ...] = ()
    skipped_shared: tuple[str, ...] = ()
    skipped_ambiguous: tuple[str, ...] = ()
    sockets_before: int = 0
    sockets_after: int = 0
    sessions_before: int | None = None
    sessions_after: int | None = None
    detail: str = ""

    @property
    def terminated_sockets(self) -> int:
        if not self.terminated_ips:
            return 0
        return max(self.sockets_before - self.sockets_after, 0)

    @property
    def complete(self) -> bool:
        if not self.available:
            return False
        if self.sessions_after is not None:
            return self.sessions_after == 0
        return self.sockets_after == 0 and not self.skipped_shared

    def summary(self) -> str:
        if not self.available:
            return f"session termination unavailable: {self.detail}"
        if self.dry_run:
            return f"would terminate {self.sockets_before} established socket(s) for {self.email}"
        text = (
            f"{self.terminated_sockets} established socket(s) closed for {self.email}"
            f" ({len(self.terminated_ips)} address(es))"
        )
        if self.sessions_after is not None:
            text += f"; engine still reports {self.sessions_after} session(s)"
        if self.skipped_shared:
            text += f"; {len(self.skipped_shared)} shared address(es) left alone: " + ", ".join(
                self.skipped_shared
            )
        if self.skipped_ambiguous:
            text += (
                f"; {len(self.skipped_ambiguous)} address(es) had more sockets than the "
                "engine's session count and were left alone"
            )
        return text


def read_proxy_sessions(
    engine: XrayBackend,
    entries: Sequence[tuple[Account, str]],
) -> ProxySessionsReading:
    """Read every managed identity's online state once, then count the online ones."""
    try:
        users = engine.online_all()
    except BackendError as exc:
        return ProxySessionsReading(False, detail=str(exc))
    if not users.available:
        return ProxySessionsReading(
            False, detail=users.detail or "Xray online state is unavailable"
        )

    accounts: list[AccountSessions] = []
    for account, email in entries:
        ips = users.users.get(email, ())
        if not ips:
            accounts.append(
                AccountSessions(
                    account=account,
                    email=email,
                    online=XrayOnline(available=True, email=email),
                )
            )
            continue
        count = engine.online_count(email)
        if count is None:
            accounts.append(
                AccountSessions(
                    account=account,
                    email=email,
                    online=XrayOnline(False, email=email, ips=ips),
                    detail="the engine reported addresses but not a session count",
                )
            )
            continue
        accounts.append(
            AccountSessions(
                account=account,
                email=email,
                online=XrayOnline(available=True, email=email, count=count, ips=ips),
            )
        )
    return ProxySessionsReading(True, accounts=tuple(accounts))


def online_counts(
    engine: XrayBackend,
    protocols_by_email: dict[str, Protocol],
) -> tuple[dict[Protocol, int], dict[Protocol, str], str]:
    """Session count per proxy protocol for the dashboard.

    Returns the complete counts, the per-protocol errors, and an API-level
    detail. A protocol with no online identity is a measured zero; a protocol
    whose count could not be read is left out so the caller renders ``UNKNOWN``
    instead of inventing a number.
    """
    try:
        users = engine.online_all()
    except BackendError as exc:
        return {}, {}, str(exc)
    if not users.available:
        return {}, {}, users.detail or "Xray online state is unavailable"
    counts: dict[Protocol, int] = {}
    errors: dict[Protocol, str] = {}
    for email, protocol in protocols_by_email.items():
        if email not in users.users:
            continue
        count = engine.online_count(email)
        if count is None:
            errors[protocol] = f"cannot read the online count for {email}"
            continue
        counts[protocol] = counts.get(protocol, 0) + count
    return counts, errors, ""


class ProxySessionTerminator:
    """Close established TCP sockets of one Xray identity, safely."""

    def __init__(
        self, engine: XrayBackend, runner: CommandRunner, *, dry_run: bool = False
    ) -> None:
        self._engine = engine
        self._runner = runner
        self._dry_run = dry_run

    def terminate(
        self,
        email: str,
        port: int,
        *,
        ips: Sequence[XrayOnlineIP] | None = None,
        expected_count: int | None = None,
    ) -> TerminationOutcome:
        """Terminate the identity's established sockets when the address is unambiguous.

        ``ips`` and ``expected_count`` are captured *before* the client is removed
        from the engine, because removal can drop the online map while the
        established connection is still alive.
        """
        if not 1 <= port <= 65535:
            return TerminationOutcome(email, False, detail=f"invalid inbound port {port}")
        try:
            users = self._engine.online_all()
        except BackendError as exc:
            return TerminationOutcome(email, False, detail=str(exc))
        if not users.available:
            return TerminationOutcome(
                email, False, detail=users.detail or "Xray online state is unavailable"
            )
        online = self._engine.online(email)
        if not online.available and ips is None:
            return TerminationOutcome(email, False, detail=online.detail)
        sessions_before = (
            expected_count
            if expected_count is not None
            else (online.count if online.available else None)
        )
        target = tuple(ips) if ips is not None else online.ips
        addresses = _valid_addresses(target)
        if not addresses:
            return TerminationOutcome(
                email,
                True,
                target_ips=(),
                sessions_before=sessions_before,
                detail="the engine reports no online source address",
            )
        if sessions_before is None:
            return TerminationOutcome(
                email,
                False,
                target_ips=addresses,
                detail="cannot verify the engine's session count; refusing to close sockets",
            )

        shared = tuple(address for address in addresses if _address_shared(address, email, users))
        unique = tuple(address for address in addresses if address not in shared)
        invalid = tuple(entry.address for entry in target if not _valid_address(entry.address))
        if not unique:
            return TerminationOutcome(
                email,
                True,
                target_ips=addresses,
                skipped_shared=shared,
                sessions_before=sessions_before,
                detail=(
                    "every online address is shared with another Xray identity; "
                    "refusing to disconnect unrelated clients"
                ),
            )

        before = 0
        per_address: dict[str, int] = {}
        for address in unique:
            count = self._socket_count(address, port)
            if count is None:
                return TerminationOutcome(
                    email,
                    False,
                    target_ips=addresses,
                    skipped_shared=shared,
                    sessions_before=sessions_before,
                    detail="cannot read the kernel socket table with ss",
                )
            per_address[address] = count
            before += count
        if before > sessions_before:
            return TerminationOutcome(
                email,
                True,
                target_ips=addresses,
                skipped_shared=shared,
                skipped_ambiguous=unique,
                sockets_before=before,
                sessions_before=sessions_before,
                detail=(
                    f"{before} established socket(s) match but the engine reports "
                    f"{sessions_before} session(s); refusing to guess which ones are the account's"
                ),
            )
        if self._dry_run:
            return TerminationOutcome(
                email,
                True,
                dry_run=True,
                target_ips=addresses,
                skipped_shared=shared,
                sockets_before=before,
                sessions_before=sessions_before,
                detail="dry run: no socket was closed",
            )

        terminated: list[str] = []
        after = 0
        for address in unique:
            if per_address[address] == 0:
                continue
            if not self._kill_sockets(address, port):
                continue
            remaining = self._socket_count(address, port)
            after += remaining if remaining is not None else per_address[address]
            terminated.append(address)

        verified = self._engine.online(email)
        detail_parts: list[str] = []
        if invalid:
            detail_parts.append(f"ignored {len(invalid)} address(es) that ss cannot filter safely")
        if shared:
            detail_parts.append(
                f"{len(shared)} address(es) are shared with another identity and were left alone"
            )
        if after:
            detail_parts.append(f"{after} matching socket(s) remain")
        if verified.available and verified.count:
            detail_parts.append(
                f"the engine still reports {verified.count} session(s); "
                "a UDP/QUIC session or a shared address may be involved"
            )
        if not verified.available:
            detail_parts.append(f"cannot re-read the engine: {verified.detail}")
        return TerminationOutcome(
            email,
            True,
            target_ips=addresses,
            terminated_ips=tuple(terminated),
            skipped_shared=shared,
            sockets_before=before,
            sockets_after=after,
            sessions_before=sessions_before,
            sessions_after=verified.count if verified.available else None,
            detail="; ".join(detail_parts),
        )

    def _socket_count(self, address: str, port: int) -> int | None:
        result = self._run_ss(address, port, kill=False)
        if result is None or not result.ok:
            return None
        return sum(1 for line in result.stdout.splitlines() if line.strip())

    def _kill_sockets(self, address: str, port: int) -> bool:
        result = self._run_ss(address, port, kill=True)
        if result is None or not result.ok:
            if result is not None:
                log.error("ss -K failed for %s: %s", address, result.output())
            return False
        return True

    def _run_ss(self, address: str, port: int, *, kill: bool) -> CommandResult | None:
        # ss needs an IPv6 address in brackets in a dst/src filter.
        filter_address = f"[{address}]" if ":" in address else address
        arguments = ["ss"]
        if kill:
            arguments.append("-K")
        arguments += [
            "-H",
            "-t",
            "-n",
            "state",
            "established",
            "dst",
            filter_address,
            "sport",
            "=",
            f":{port}",
        ]
        try:
            return self._runner.run(
                Command.of(
                    *arguments,
                    description=(
                        "close established Xray sockets for one source address"
                        if kill
                        else "count established Xray sockets for one source address"
                    ),
                    env={"LC_ALL": "C"},
                )
            )
        except BackendError as exc:
            log.error("cannot run ss: %s", exc)
            return None


def _valid_address(entry: str) -> bool:
    try:
        ipaddress.ip_address(entry)
    except ValueError:
        return False
    return True


def _valid_addresses(entries: Sequence[XrayOnlineIP]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(entry.address for entry in entries if _valid_address(entry.address)))


def _address_shared(address: str, email: str, users: XrayOnlineUsers) -> bool:
    for other, entries in users.users.items():
        if other != email and any(entry.address == address for entry in entries):
            return True
    return False


__all__ = [
    "AccountSessions",
    "ProxySessionTerminator",
    "ProxySessionsReading",
    "TerminationOutcome",
    "online_counts",
    "read_proxy_sessions",
]
