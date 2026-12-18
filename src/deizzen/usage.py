"""Per-account traffic measurement.

Where the numbers come from
--------------------------
The Linux kernel keeps byte counters on every TCP connection (``struct
tcp_info``): ``bytes_acked`` is what this end sent and had acknowledged,
``bytes_received`` is what it received. ``ss`` from iproute2 prints both, so one
read-only command yields the volume of every live connection on the host. No
packet capture, no extra daemon and no ``iptables`` rule is involved.

Attribution
-----------
An SSH login is one TCP connection to sshd. sshd forks a session process that
drops to the account's uid and keeps the connection socket, so ``ss -p`` lists
two processes for the same socket: the privileged monitor (uid 0) and the
session process (the account's uid). DEIZZEN reads the uid of every listed
process from ``/proc/<pid>/status`` and matches it against the uid recorded when
the account was created. The score is therefore a kernel fact, not a guess from
a username in a log line.

Only connections whose *local* port is the SSH service port are counted, and
only when the owning process is an SSH session process. Traffic of a connection
the account opens outwards (``ssh`` *from* the server, a download run by the
account) is deliberately not counted as usage of the hosted account.

What is included, and what is not
---------------------------------
* Included: every byte of the SSH connection in both directions - shell
  traffic, SFTP/SCP, and everything inside ``-L``/``-R``/``-D`` tunnels, because
  all of it crosses that one connection. The counters measure TCP payload, so
  SSH framing and retransmissions make them a few percent higher than the file
  size a client reports.
* Lost: the part of a connection that ends between two samples. The counters die
  with the connection, so the final interval of a closing session is never seen.
  A short sampling interval narrows this loss; DEIZZEN never fills it in.
* Not available at all: protocols without a measurement source. Trojan, VLESS
  and VMess need their own counters (the Xray statistics API), which is a later
  phase; their usage is reported as *not measured*, never as zero.

Repeatability
-------------
``usage_sockets`` stores the counters of the previous sample per connection, so
a sample only adds the increase. Recording the same snapshot twice adds nothing
a second time: the sample key is a primary key, and the byte baselines move in
the same transaction. A counter that went backwards means the 4-tuple was reused
by a new connection, and the new connection's traffic is counted from zero.
"""

from __future__ import annotations

import re
import sqlite3
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .accounts import AccountRepository, SshAccountMapRepository
from .errors import BackendError
from .logsetup import get_logger
from .models import Account, AccountStatus, Protocol, SshUidEntry, Transport
from .run import Command, CommandRunner
from .ssh_manager import PROC_ROOT, SSH_SESSION_PROCESS_NAMES, read_session_process
from .timeutil import format_timestamp, parse_timestamp
from .traffic import TrafficTotals, local_day

log = get_logger("usage")

#: One read-only command. ``-H`` drops the header, ``-t`` selects TCP, ``-i``
#: asks for the tcp_info counters and ``-p`` for the owning processes.
SS_COMMAND = ("ss", "-H", "-t", "-n", "-p", "-i")

#: A baseline is only needed while its connection can still be seen. Rows for
#: connections that have not been observed for this long are dropped, which
#: keeps the table small without ever recounting a live connection.
BASELINE_RETENTION = timedelta(days=7)

#: How long a collection run is remembered. The row is what rejects a replayed
#: sample and what says when the last measurement happened; the traffic itself
#: lives in ``usage_daily`` and is never pruned.
SAMPLE_RETENTION = timedelta(days=90)

_SS_RECORD = re.compile(
    r"^(?P<state>[A-Z-]+)\s+(?P<recvq>\d+)\s+(?P<sendq>\d+)\s+"
    r"(?P<local>\S+)\s+(?P<peer>\S+)(?P<rest>.*)$"
)
_SS_PROCESS = re.compile(r'\("(?P<name>[^"]*)",pid=(?P<pid>\d+),fd=\d+\)')
_SS_COUNTER = re.compile(r"\b(?P<key>bytes_acked|bytes_received):(?P<value>\d+)")


# --------------------------------------------------------------------------- #
# Reading the kernel
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Endpoint:
    """One side of a connection."""

    address: str
    port: int

    def label(self) -> str:
        if ":" in self.address:
            return f"[{self.address}]:{self.port}"
        return f"{self.address}:{self.port}"


@dataclass(frozen=True)
class ProcessRef:
    """A process ``ss`` listed as the owner of a socket."""

    pid: int
    name: str


@dataclass(frozen=True)
class SocketTraffic:
    """One TCP connection with the bytes the kernel has accounted for it."""

    state: str
    local: Endpoint
    peer: Endpoint
    down_bytes: int | None = None
    up_bytes: int | None = None
    processes: tuple[ProcessRef, ...] = ()

    @property
    def connection(self) -> str:
        """Stable identity of the connection, used as the baseline key."""
        return f"{self.local.label()}>{self.peer.label()}"

    @property
    def measured(self) -> bool:
        """False when the kernel did not report counters for this socket."""
        return self.down_bytes is not None and self.up_bytes is not None


@dataclass(frozen=True)
class SsSnapshot:
    """Result of parsing one ``ss`` run."""

    sockets: tuple[SocketTraffic, ...] = ()
    skipped: int = 0
    source: str = "ss"


@dataclass(frozen=True)
class SocketReading:
    """The snapshot, or why it could not be taken."""

    snapshot: SsSnapshot | None = None
    available: bool = False
    detail: str = ""

    @property
    def sockets(self) -> tuple[SocketTraffic, ...]:
        return self.snapshot.sockets if self.snapshot else ()


def _endpoint(text: str) -> Endpoint | None:
    """Parse ``address:port``, including the bracketed form ``[::1]:22``."""
    if text.startswith("["):
        address, _, remainder = text.partition("]")
        address = address[1:]
        if not remainder.startswith(":"):
            return None
        port_text = remainder[1:]
    else:
        address, _, port_text = text.rpartition(":")
    if not address or not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return Endpoint(address=address, port=port)


def parse_ss(text: str, source: str = "ss") -> SsSnapshot:
    """Parse ``ss -H -t -n -p -i`` output.

    iproute2 prints the tcp_info counters on a continuation line that starts
    with whitespace, so a record is accumulated until the next non-indented
    line. Lines that do not match the expected shape are counted, never guessed.
    """
    sockets: list[SocketTraffic] = []
    skipped = 0
    pending: dict[str, object] | None = None
    info: list[str] = []

    def flush() -> None:
        nonlocal pending, info
        if pending is None:
            return
        counters = {
            match.group("key"): int(match.group("value"))
            for match in _SS_COUNTER.finditer(" ".join(info))
        }
        sockets.append(
            SocketTraffic(
                state=str(pending["state"]),
                local=pending["local"],  # type: ignore[arg-type]
                peer=pending["peer"],  # type: ignore[arg-type]
                down_bytes=counters.get("bytes_acked"),
                up_bytes=counters.get("bytes_received"),
                processes=pending["processes"],  # type: ignore[arg-type]
            )
        )
        pending = None
        info = []

    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw[0].isspace():
            if pending is not None:
                info.append(raw)
            continue
        flush()
        match = _SS_RECORD.match(raw)
        if match is None:
            skipped += 1
            continue
        local = _endpoint(match.group("local"))
        peer = _endpoint(match.group("peer"))
        if local is None or peer is None:
            skipped += 1
            continue
        processes = tuple(
            ProcessRef(pid=int(item.group("pid")), name=item.group("name"))
            for item in _SS_PROCESS.finditer(match.group("rest"))
        )
        pending = {
            "state": match.group("state"),
            "local": local,
            "peer": peer,
            "processes": processes,
        }
    flush()
    return SsSnapshot(sockets=tuple(sockets), skipped=skipped, source=source)


def read_sockets(runner: CommandRunner) -> SocketReading:
    """Ask the kernel for the live TCP connections and their counters."""
    command = Command.of(
        *SS_COMMAND,
        description="read per-connection traffic counters",
        env={"LC_ALL": "C"},
    )
    try:
        result = runner.run(command)
    except BackendError as exc:
        return SocketReading(available=False, detail=str(exc))
    if not result.ok:
        return SocketReading(
            available=False,
            detail=result.output() or "ss failed",
        )
    return SocketReading(snapshot=parse_ss(result.stdout), available=True)


# --------------------------------------------------------------------------- #
# Attribution
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AttributedSocket:
    """One connection that belongs to a managed account."""

    socket: SocketTraffic
    account_id: int
    username: str
    uid: int
    #: ``SSH`` for a direct OpenSSH login, ``SSH_WS`` when the connection arrived
    #: on the dedicated relay-to-sshd listener, ``DROPBEAR`` when it arrived on
    #: the managed Dropbear port. The account and quota are shared.
    transport: Transport = Transport.SSH


@dataclass(frozen=True)
class Attribution:
    """What one snapshot could and could not be attributed to an account."""

    sockets: tuple[AttributedSocket, ...] = ()
    #: Connections the kernel reported no counters for.
    unmeasured: int = 0
    #: Measured connections that belong to no managed account.
    foreign: int = 0
    #: True when ``ss`` ran without root, so process owners of other users'
    #: sockets were hidden and attribution was impossible.
    blind: bool = False
    #: Dropbear connections whose handler had no managed shell child (for
    #: example a forwarding-only session). They are not invented into an account.
    unmapped_dropbear: int = 0
    detail: str = ""

    @property
    def attributed(self) -> int:
        return len(self.sockets)


def _transport_for(
    local_port: int,
    ssh_port: int | None,
    ssh_ws_listener_port: int | None,
    dropbear_port: int | None = None,
) -> Transport | None:
    """Classify one login by the local port its SSH daemon accepted it on.

    The relay's public WebSocket socket is never counted: its owner is the relay
    process, not a session. Only the relay-to-sshd connection has a session
    owner, and it is the one connection that carries the bytes. Dropbear has its
    own listener, so it is a third, separate channel for the same account.
    """
    if dropbear_port is not None and local_port == dropbear_port:
        return Transport.DROPBEAR
    if ssh_ws_listener_port is not None and local_port == ssh_ws_listener_port:
        return Transport.SSH_WS
    if ssh_port is None or local_port == ssh_port:
        return Transport.SSH
    return None


def attribute(
    snapshot: SsSnapshot,
    accounts_by_uid: Mapping[int, SshUidEntry],
    ssh_port: int | None,
    owner: Callable[[int], object | None] = read_session_process,
    ssh_ws_listener_port: int | None = None,
    dropbear_port: int | None = None,
    dropbear_owners: Mapping[int, int] | None = None,
) -> Attribution:
    """Match each measured connection to the account that owns it.

    ``owner`` returns anything with ``uid`` and ``name`` attributes (a
    :class:`~deizzen.ssh_manager.SessionProcess` in production) or ``None`` when
    the process is gone. ``ssh_ws_listener_port`` is the dedicated sshd port the
    relay forwards to; when it is not configured, both transports are counted as
    SSH and the caller reports that the split is unavailable.

    ``dropbear_owners`` maps a root-owned Dropbear connection handler to the
    account its shell child runs as. A handler without a managed child (a
    forwarding-only session, or one that has not spawned its shell yet) stays
    unattributed: it is never guessed from the listening daemon.
    """
    dropbear_map = dict(dropbear_owners or {})
    attributed: list[AttributedSocket] = []
    unmeasured = 0
    foreign = 0
    unmapped_dropbear = 0
    for socket in snapshot.sockets:
        if not socket.measured:
            unmeasured += 1
            continue
        transport = _transport_for(socket.local.port, ssh_port, ssh_ws_listener_port, dropbear_port)
        if transport is None:
            # A connection on another port is not usage of a hosted account even
            # when the process belongs to one.
            foreign += 1
            continue
        match: AttributedSocket | None = None
        for reference in socket.processes:
            uid: int | None = None
            if transport is Transport.DROPBEAR:
                # The root handler is the authoritative owner of the socket. If
                # a Dropbear build leaves the socket with the user shell, the
                # ordinary uid read below still works; either way the local port
                # already proves this is a Dropbear login.
                uid = dropbear_map.get(reference.pid)
                if uid is None:
                    process = owner(reference.pid)
                    uid = getattr(process, "uid", None)
            else:
                if reference.name not in SSH_SESSION_PROCESS_NAMES:
                    continue
                process = owner(reference.pid)
                uid = getattr(process, "uid", None)
            if uid is None:
                continue
            entry = accounts_by_uid.get(int(uid))
            if entry is None:
                continue
            match = AttributedSocket(
                socket=socket,
                account_id=entry.account_id,
                username=entry.username,
                uid=int(uid),
                transport=transport,
            )
            break
        if match is None:
            if transport is Transport.DROPBEAR:
                unmapped_dropbear += 1
            foreign += 1
            continue
        attributed.append(match)
    blind = (
        bool(snapshot.sockets) and not attributed and not any(s.processes for s in snapshot.sockets)
    )
    detail = ""
    if blind:
        detail = "ss reported no owning processes; reading the sockets of other users requires root"
    if unmapped_dropbear:
        detail = (
            f"{unmapped_dropbear} Dropbear connection(s) had no managed shell child and "
            "were left unattributed (forwarding-only or not yet authenticated)"
        )
    return Attribution(
        sockets=tuple(attributed),
        unmeasured=unmeasured,
        foreign=foreign,
        blind=blind,
        unmapped_dropbear=unmapped_dropbear,
        detail=detail,
    )


def read_boot_id(path: Path = Path("/proc/sys/kernel/random/boot_id")) -> str:
    """Identity of the current boot, part of the baseline key.

    After a reboot the connection table is empty, so old baselines can never be
    matched again; including the boot id makes that explicit.
    """
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    return value or "unknown"


# --------------------------------------------------------------------------- #
# The ledger
# --------------------------------------------------------------------------- #


@dataclass
class _Accumulator:
    """Mutable per-account running total while one sample is applied."""

    username: str
    down_bytes: int = 0
    up_bytes: int = 0
    connections: int = 0
    by_transport: dict[Transport, list[int]] = field(default_factory=dict)


@dataclass(frozen=True)
class TransportDelta:
    """Traffic one account moved on one transport in a sample."""

    transport: Transport
    down_bytes: int
    up_bytes: int

    @property
    def total_bytes(self) -> int:
        return self.down_bytes + self.up_bytes


@dataclass(frozen=True)
class UsageDelta:
    """Traffic added for one account by one sample.

    ``down_bytes`` and ``up_bytes`` are the account total across transports, so
    quota and account summaries never double count. ``transports`` carries the
    split for the SSH, SSH-WebSocket and Xray ledger rows.
    """

    account_id: int
    username: str
    down_bytes: int
    up_bytes: int
    #: Connections seen for this account in the sample.
    connections: int = 0
    transports: tuple[TransportDelta, ...] = ()

    @property
    def total_bytes(self) -> int:
        return self.down_bytes + self.up_bytes


@dataclass(frozen=True)
class SampleOutcome:
    """What one collection run recorded."""

    sampled_at: datetime
    duplicate: bool = False
    deltas: tuple[UsageDelta, ...] = ()
    connections: int = 0
    new_connections: int = 0
    reused_connections: int = 0
    detail: str = ""

    @property
    def total_down(self) -> int:
        return sum(delta.down_bytes for delta in self.deltas)

    @property
    def total_up(self) -> int:
        return sum(delta.up_bytes for delta in self.deltas)

    @property
    def total_bytes(self) -> int:
        return self.total_down + self.total_up

    @property
    def accounts(self) -> tuple[str, ...]:
        return tuple(sorted(delta.username for delta in self.deltas))


def new_sample_key() -> str:
    """A unique key for one collection run, so a replay is detectable."""
    return uuid.uuid4().hex


def record_sample(
    connection: sqlite3.Connection,
    attributed: Iterable[AttributedSocket],
    *,
    sampled_at: datetime,
    tz: ZoneInfo,
    boot_id: str,
    sample_key: str | None = None,
    source: str = "ss",
    protocol: Protocol = Protocol.SSH,
    seen_connections: Iterable[str] = (),
) -> SampleOutcome:
    """Add the increase since the previous sample to the ledger.

    ``seen_connections`` are the identities of every measured socket in the
    snapshot, including ones that could not be attributed. They are only used to
    keep their baseline fresh, so a baseline is never dropped while its
    connection still exists.
    """
    key = sample_key or new_sample_key()
    stamp = format_timestamp(sampled_at)
    inserted = connection.execute(
        """
        INSERT INTO usage_samples (
            sample_key, sampled_at, source, connections, down_bytes, up_bytes
        )
        VALUES (?, ?, ?, 0, 0, 0)
        ON CONFLICT (sample_key) DO NOTHING
        """,
        (key, stamp, source),
    )
    if inserted.rowcount == 0:
        return SampleOutcome(
            sampled_at=sampled_at, duplicate=True, detail="sample already recorded"
        )

    previous = {
        str(row["connection"]): (int(row["down_bytes"]), int(row["up_bytes"]))
        for row in connection.execute(
            "SELECT connection, down_bytes, up_bytes FROM usage_sockets "
            "WHERE protocol = ? AND boot_id = ?",
            (protocol.value, boot_id),
        )
    }

    accumulated: dict[int, _Accumulator] = {}
    new_connections = 0
    reused = 0
    counted = 0
    for item in attributed:
        counted += 1
        down = item.socket.down_bytes or 0
        up = item.socket.up_bytes or 0
        seen = previous.get(item.socket.connection)
        if seen is None:
            delta_down, delta_up = down, up
            new_connections += 1
        else:
            delta_down, delta_up = down - seen[0], up - seen[1]
            if delta_down < 0 or delta_up < 0:
                # The 4-tuple was closed and reused: the counters start again at
                # zero, so everything they now hold is new traffic.
                delta_down, delta_up = down, up
                reused += 1
        account_totals = accumulated.setdefault(
            item.account_id, _Accumulator(username=item.username)
        )
        account_totals.down_bytes += delta_down
        account_totals.up_bytes += delta_up
        account_totals.connections += 1
        transport = account_totals.by_transport.setdefault(item.transport, [0, 0])
        transport[0] += delta_down
        transport[1] += delta_up
        connection.execute(
            """
            INSERT INTO usage_sockets (
                protocol, boot_id, connection, account_id, username,
                down_bytes, up_bytes, first_sampled_at, sampled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (protocol, boot_id, connection) DO UPDATE SET
                account_id = excluded.account_id,
                username = excluded.username,
                down_bytes = excluded.down_bytes,
                up_bytes = excluded.up_bytes,
                sampled_at = excluded.sampled_at
            """,
            (
                protocol.value,
                boot_id,
                item.socket.connection,
                item.account_id,
                item.username,
                down,
                up,
                stamp,
                stamp,
            ),
        )

    # Keep the baseline of connections that are still open but could not be
    # attributed in this run, so they are never counted from zero again.
    for identity in seen_connections:
        connection.execute(
            "UPDATE usage_sockets SET sampled_at = ? "
            "WHERE protocol = ? AND boot_id = ? AND connection = ?",
            (stamp, protocol.value, boot_id, identity),
        )

    day = local_day(sampled_at, tz)
    repository = AccountRepository(connection)
    deltas: list[UsageDelta] = []
    for account_id, totals in accumulated.items():
        username, down, up, connections = (
            totals.username,
            totals.down_bytes,
            totals.up_bytes,
            totals.connections,
        )
        repository.add_usage(account_id, down, up, sampled_at)
        transports: list[TransportDelta] = []
        for transport_name, (transport_down, transport_up) in totals.by_transport.items():
            connection.execute(
                """
                INSERT INTO usage_daily
                    (day, protocol, transport, account_id, username, down_bytes, up_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (day, protocol, transport, account_id) DO UPDATE SET
                    username = excluded.username,
                    down_bytes = usage_daily.down_bytes + excluded.down_bytes,
                    up_bytes = usage_daily.up_bytes + excluded.up_bytes
                """,
                (
                    day,
                    protocol.value,
                    transport_name.value,
                    account_id,
                    username,
                    transport_down,
                    transport_up,
                ),
            )
            transports.append(
                TransportDelta(
                    transport=transport_name,
                    down_bytes=transport_down,
                    up_bytes=transport_up,
                )
            )
        deltas.append(
            UsageDelta(
                account_id=account_id,
                username=username,
                down_bytes=down,
                up_bytes=up,
                connections=connections,
                transports=tuple(transports),
            )
        )

    connection.execute(
        "UPDATE usage_samples SET connections = ?, down_bytes = ?, up_bytes = ? "
        "WHERE sample_key = ?",
        (
            counted,
            sum(delta.down_bytes for delta in deltas),
            sum(delta.up_bytes for delta in deltas),
            key,
        ),
    )
    _prune(connection, sampled_at, protocol)
    return SampleOutcome(
        sampled_at=sampled_at,
        deltas=tuple(deltas),
        connections=counted,
        new_connections=new_connections,
        reused_connections=reused,
    )


def _prune(connection: sqlite3.Connection, sampled_at: datetime, protocol: Protocol) -> None:
    """Drop baselines of connections that are gone, and old run records.

    A baseline is only needed while its connection can still be seen; pruning it
    after ``BASELINE_RETENTION`` keeps a long-lived connection from being counted
    from zero again because it is refreshed on every sample it appears in.
    """
    connection.execute(
        "DELETE FROM usage_sockets WHERE protocol = ? AND sampled_at < ?",
        (protocol.value, format_timestamp(sampled_at - BASELINE_RETENTION)),
    )
    connection.execute(
        "DELETE FROM usage_samples WHERE sampled_at < ?",
        (format_timestamp(sampled_at - SAMPLE_RETENTION),),
    )


# --------------------------------------------------------------------------- #
# Reading the ledger
# --------------------------------------------------------------------------- #


def _totals(
    connection: sqlite3.Connection, where: str, params: tuple[object, ...]
) -> TrafficTotals:
    row = connection.execute(
        "SELECT COALESCE(SUM(down_bytes), 0) AS down, COALESCE(SUM(up_bytes), 0) AS up "
        f"FROM usage_daily WHERE {where}",
        params,
    ).fetchone()
    return TrafficTotals(down_bytes=int(row["down"]), up_bytes=int(row["up"]))


def _totals_by_transport(
    connection: sqlite3.Connection, where: str, params: tuple[object, ...]
) -> dict[Transport, TrafficTotals]:
    rows = connection.execute(
        "SELECT transport, COALESCE(SUM(down_bytes), 0) AS down, "
        "COALESCE(SUM(up_bytes), 0) AS up "
        f"FROM usage_daily WHERE {where} GROUP BY transport",
        params,
    ).fetchall()
    return {
        Transport(row["transport"]): TrafficTotals(
            down_bytes=int(row["down"]), up_bytes=int(row["up"])
        )
        for row in rows
    }


@dataclass(frozen=True)
class DayUsage:
    """One calendar day of measured traffic for one account."""

    day: str
    totals: TrafficTotals


@dataclass(frozen=True)
class AccountUsage:
    """Everything DEIZZEN measured for one account."""

    account_id: int
    username: str
    today: TrafficTotals
    month: TrafficTotals
    lifetime: TrafficTotals
    #: Traffic counted against the current quota period; ``reset usage`` zeroes
    #: it while the daily ledger keeps the history.
    quota_used: TrafficTotals
    last_sampled_at: datetime | None = None
    history: tuple[DayUsage, ...] = ()
    #: Today's and lifetime bytes split by the channel they crossed on. A
    #: missing key is "never measured on that transport", not zero.
    today_by_transport: Mapping[Transport, TrafficTotals] = field(default_factory=dict)
    lifetime_by_transport: Mapping[Transport, TrafficTotals] = field(default_factory=dict)

    @property
    def measured(self) -> bool:
        """True once a sample has seen a connection of this account."""
        return self.last_sampled_at is not None


@dataclass(frozen=True)
class UsageOverview:
    """Per-account usage plus the state of the collector itself."""

    usages: tuple[AccountUsage, ...] = ()
    #: True when the last collection run could attribute traffic at all.
    collector_available: bool = False
    collector_detail: str = ""
    last_sample_at: datetime | None = None
    samples: int = 0
    source: str = "ss tcp_info + xray stats"
    #: When each protocol's collector last ran. Empty means the caller did not
    #: provide per-protocol state and the old global rule applies.
    protocol_samples: Mapping[Protocol, datetime | None] = field(default_factory=dict)
    #: True when a dedicated sshd listener for the SSH-WS relay is configured,
    #: so direct and WebSocket logins can be told apart by the local port.
    ssh_ws_available: bool = False
    ssh_ws_detail: str = ""
    #: Account-day ledger rows recorded on the SSH-WS transport. Zero means no
    #: WebSocket bytes have been recorded yet, not that the transport is idle.
    ssh_ws_rows: int = 0
    #: True when a managed Dropbear unit exists, so its separate ledger rows can
    #: be shown. A missing row is "not measured", not zero.
    dropbear_available: bool = False
    dropbear_detail: str = ""

    def for_account(self, account_id: int) -> AccountUsage | None:
        for usage in self.usages:
            if usage.account_id == account_id:
                return usage
        return None

    @property
    def measured_accounts(self) -> int:
        return sum(1 for usage in self.usages if usage.measured)

    def protocol_measured(self, protocol: Protocol) -> bool:
        """Whether this protocol's traffic is a real measurement.

        A protocol collector that has never run is not the same fact as zero
        bytes, so it stays ``UNKNOWN`` instead of looking like an idle account.
        """
        if self.protocol_samples:
            return self.protocol_samples.get(protocol) is not None
        return self.has_measurements

    @property
    def has_measurements(self) -> bool:
        """True once usage was measured at least once.

        This is what a quota reading depends on: stored totals stay a real
        measurement even when the *latest* sample could not run, and they stay
        real when old run records have been pruned.
        """
        return self.samples > 0 or any(usage.last_sampled_at is not None for usage in self.usages)

    @property
    def ssh_ws_measured(self) -> bool:
        """True once an SSH-WS connection has actually been recorded."""
        return self.ssh_ws_rows > 0

    @property
    def lifetime(self) -> TrafficTotals:
        down = sum(usage.lifetime.down_bytes for usage in self.usages)
        up = sum(usage.lifetime.up_bytes for usage in self.usages)
        return TrafficTotals(down_bytes=down, up_bytes=up)


def account_usage(
    connection: sqlite3.Connection,
    account: Account,
    now: datetime,
    tz: ZoneInfo,
    history_days: int = 0,
) -> AccountUsage:
    """Read one account's day, month, lifetime and quota figures."""
    day = local_day(now, tz)
    month = day[:7]
    history: tuple[DayUsage, ...] = ()
    if history_days > 0:
        rows = connection.execute(
            "SELECT day, COALESCE(SUM(down_bytes), 0) AS down_bytes, "
            "COALESCE(SUM(up_bytes), 0) AS up_bytes "
            "FROM usage_daily WHERE account_id = ? GROUP BY day "
            "ORDER BY day DESC LIMIT ?",
            (account.id, history_days),
        ).fetchall()
        history = tuple(
            DayUsage(
                day=str(row["day"]),
                totals=TrafficTotals(
                    down_bytes=int(row["down_bytes"]), up_bytes=int(row["up_bytes"])
                ),
            )
            for row in rows
        )
    return AccountUsage(
        account_id=account.id,
        username=account.username,
        today=_totals(connection, "account_id = ? AND day = ?", (account.id, day)),
        month=_totals(connection, "account_id = ? AND substr(day, 1, 7) = ?", (account.id, month)),
        lifetime=_totals(connection, "account_id = ?", (account.id,)),
        quota_used=TrafficTotals(
            down_bytes=account.used_down_bytes, up_bytes=account.used_up_bytes
        ),
        last_sampled_at=account.usage_sampled_at,
        history=history,
        today_by_transport=_totals_by_transport(
            connection, "account_id = ? AND day = ?", (account.id, day)
        ),
        lifetime_by_transport=_totals_by_transport(connection, "account_id = ?", (account.id,)),
    )


def last_sample(connection: sqlite3.Connection, source: str | None = None) -> datetime | None:
    """When the most recent collection run was recorded, optionally by source."""
    if source is None:
        row = connection.execute("SELECT MAX(sampled_at) AS last FROM usage_samples").fetchone()
    else:
        row = connection.execute(
            "SELECT MAX(sampled_at) AS last FROM usage_samples WHERE source = ?", (source,)
        ).fetchone()
    return parse_timestamp(row["last"] if row else None)


def overview(
    connection: sqlite3.Connection,
    accounts: Iterable[Account],
    now: datetime,
    tz: ZoneInfo,
    collector_available: bool | None = None,
    collector_detail: str = "",
    ssh_ws_available: bool = False,
    ssh_ws_detail: str = "",
    dropbear_available: bool = False,
    dropbear_detail: str = "",
) -> UsageOverview:
    """Per-account usage for the list screens and the dashboard.

    ``collector_available=None`` means "judge by what has been recorded": once a
    sample exists, usage for a measurable protocol is a real measurement rather
    than an unknown.
    """
    usages = tuple(account_usage(connection, account, now, tz) for account in accounts)
    last = connection.execute(
        "SELECT MAX(sampled_at) AS last, COUNT(*) AS total FROM usage_samples"
    ).fetchone()
    samples = int(last["total"]) if last else 0
    available = samples > 0 if collector_available is None else collector_available
    protocol_samples: dict[Protocol, datetime | None] = {}
    for row in connection.execute(
        "SELECT source, MAX(sampled_at) AS last FROM usage_samples GROUP BY source"
    ).fetchall():
        source = str(row["source"])
        when = parse_timestamp(row["last"])
        if source == "ss":
            protocol_samples[Protocol.SSH] = when
        elif source == "xray":
            for protocol in (Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS):
                protocol_samples[protocol] = when
    ws = connection.execute(
        "SELECT COUNT(*) AS total FROM usage_daily WHERE transport = ?",
        (Transport.SSH_WS.value,),
    ).fetchone()
    return UsageOverview(
        usages=usages,
        collector_available=available,
        collector_detail=collector_detail,
        last_sample_at=parse_timestamp(last["last"] if last else None),
        samples=samples,
        protocol_samples=protocol_samples,
        ssh_ws_available=ssh_ws_available,
        ssh_ws_detail=ssh_ws_detail,
        ssh_ws_rows=int(ws["total"]) if ws else 0,
        dropbear_available=dropbear_available,
        dropbear_detail=dropbear_detail,
    )


def accounts_by_uid(connection: sqlite3.Connection) -> dict[int, SshUidEntry]:
    """The uid of every managed SSH account, for attribution."""
    return SshAccountMapRepository(connection).by_uid()


# --------------------------------------------------------------------------- #
# Which protocols can be measured
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class UsageSource:
    """How (or whether) traffic can be attributed to an account family."""

    protocol: Protocol
    measured: bool
    source: str
    detail: str


USAGE_SOURCES: dict[Protocol, UsageSource] = {
    Protocol.SSH: UsageSource(
        protocol=Protocol.SSH,
        measured=True,
        source="ss tcp_info",
        detail=(
            "Kernel per-connection byte counters, attributed through the uid of the "
            "SSH session process. Direct SSH, SSH-WebSocket and Dropbear are "
            "separated by the local listener port. SSH-WebSocket needs a dedicated "
            "ssh_ws_listener_port; Dropbear's root handler is mapped through the "
            "managed shell child below it."
        ),
    ),
    Protocol.TROJAN: UsageSource(
        protocol=Protocol.TROJAN,
        measured=True,
        source="xray StatsService",
        detail=(
            "Upload and download counters from the loopback Xray StatsService, "
            "matched to the account through the stable engine email."
        ),
    ),
    Protocol.VLESS: UsageSource(
        protocol=Protocol.VLESS,
        measured=True,
        source="xray StatsService",
        detail=(
            "Upload and download counters from the loopback Xray StatsService, "
            "matched to the account through the stable engine email."
        ),
    ),
    Protocol.VMESS: UsageSource(
        protocol=Protocol.VMESS,
        measured=True,
        source="xray StatsService",
        detail=(
            "Upload and download counters from the loopback Xray StatsService, "
            "matched to the account through the stable engine email."
        ),
    ),
}


def source_for(protocol: Protocol | None) -> UsageSource | None:
    """Measurement source of an account family, if it has one."""
    if protocol is None:
        return None
    return USAGE_SOURCES.get(protocol)


def measurable_protocols() -> frozenset[Protocol]:
    return frozenset(protocol for protocol, source in USAGE_SOURCES.items() if source.measured)


def managed_usage_accounts(accounts: Iterable[Account]) -> list[Account]:
    """Accounts whose usage DEIZZEN can actually attribute."""
    measurable = measurable_protocols()
    return [
        account
        for account in accounts
        if account.protocol in measurable and account.status is not AccountStatus.DELETED
    ]


# Re-exported for callers that build attribution from a snapshot: keeps the
# production process reader and the test seam in one place.
__all__ = [
    "AccountUsage",
    "Attribution",
    "AttributedSocket",
    "BASELINE_RETENTION",
    "DayUsage",
    "Endpoint",
    "PROC_ROOT",
    "ProcessRef",
    "SAMPLE_RETENTION",
    "SS_COMMAND",
    "SampleOutcome",
    "SocketReading",
    "TransportDelta",
    "SocketTraffic",
    "SsSnapshot",
    "USAGE_SOURCES",
    "UsageDelta",
    "UsageOverview",
    "UsageSource",
    "account_usage",
    "accounts_by_uid",
    "attribute",
    "last_sample",
    "managed_usage_accounts",
    "measurable_protocols",
    "new_sample_key",
    "overview",
    "parse_ss",
    "read_boot_id",
    "read_sockets",
    "record_sample",
    "source_for",
]
