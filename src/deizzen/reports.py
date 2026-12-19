"""Read-only report screens.

These functions take data that has already been collected (database rows,
measured sessions, the traffic ledger) and render it. They never touch the host,
which keeps them cheap to test and impossible to mistake for an operation.

The rule for every number here is that it comes from a stored record or a
measurement. Where this release has no source - per-account traffic, for
instance - the screen says so instead of printing a zero.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import console
from .accounts import AccountRepository
from .console import PLAIN, Theme
from .models import Account, AccountStatus, Protocol, Transport
from .protocols import ProtocolKey, ProtocolStatus
from .proxy_sessions import ProxySessionsReading
from .quotas import QuotaReading, QuotaState
from .sessions import SessionReading
from .timeutil import format_local, format_timestamp
from .traffic import TrafficSummary
from .usage import AccountUsage, UsageOverview, source_for
from .validation import format_bytes

NOT_MEASURED = "not measured"
UNKNOWN = "UNKNOWN"
NO_SAMPLE = "not measured yet"


@dataclass(frozen=True)
class Engagement:
    """How the managed account estate is being used."""

    by_status: dict[AccountStatus, int]
    by_protocol: dict[Protocol, int]
    managed: int
    online_accounts: int
    created_7d: int
    created_30d: int
    renewals_30d: int
    expiring_7d: int

    @property
    def active(self) -> int:
        return self.by_status.get(AccountStatus.ACTIVE, 0)

    @property
    def suspended(self) -> int:
        return self.by_status.get(AccountStatus.SUSPENDED, 0)

    @property
    def expired(self) -> int:
        return self.by_status.get(AccountStatus.EXPIRED, 0)

    @property
    def deleted(self) -> int:
        return self.by_status.get(AccountStatus.DELETED, 0)


def _created_since(connection: sqlite3.Connection, moment: datetime) -> int:
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM accounts WHERE created_at >= ?",
        (format_timestamp(moment),),
    ).fetchone()
    return int(row["total"])


def engagement_summary(
    connection: sqlite3.Connection,
    accounts: Sequence[Account],
    sessions: SessionReading,
    now: datetime,
    tz: ZoneInfo,
    online_accounts_source: Sequence[Account] | None = None,
) -> Engagement:
    """Aggregate the account records and the sessions that are logged in now."""
    repository = AccountRepository(connection)
    online_users = sessions.users() if sessions.available else frozenset()
    online_source = accounts if online_accounts_source is None else online_accounts_source
    today = now.astimezone(tz).date()
    horizon = today + timedelta(days=7)
    expiring = sum(
        1
        for account in accounts
        if account.expires_on is not None
        and today <= account.expires_on <= horizon
        and account.status in {AccountStatus.ACTIVE, AccountStatus.SUSPENDED}
    )
    renewals = connection.execute(
        "SELECT COUNT(*) AS total FROM operations "
        "WHERE action = 'renew' AND result = 'succeeded' AND started_at >= ?",
        (format_timestamp(now - timedelta(days=30)),),
    ).fetchone()
    return Engagement(
        by_status=repository.count_by_status(),
        by_protocol=repository.count_by_protocol(),
        managed=len(accounts),
        online_accounts=sum(1 for account in online_source if account.username in online_users),
        created_7d=_created_since(connection, now - timedelta(days=7)),
        created_30d=_created_since(connection, now - timedelta(days=30)),
        renewals_30d=int(renewals["total"]),
        expiring_7d=expiring,
    )


def render_engagement(
    engagement: Engagement, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> str:
    blocks = [
        "\n".join(
            console.panel(
                "ACCOUNT ENGAGEMENT SUMMARY",
                [
                    ("Managed accounts", theme.value(str(engagement.managed))),
                    ("Active", theme.value(str(engagement.active))),
                    ("Suspended", theme.value(str(engagement.suspended))),
                    ("Expired", theme.value(str(engagement.expired))),
                    ("Online right now", theme.value(str(engagement.online_accounts))),
                    ("Expiring within 7 days", theme.value(str(engagement.expiring_7d))),
                    ("Deleted (kept as history)", str(engagement.deleted)),
                ],
                theme,
                width,
            )
        )
    ]
    distribution = [
        [protocol.label, str(engagement.by_protocol.get(protocol, 0))] for protocol in Protocol
    ]
    blocks.append(
        "\n".join(
            console.table(
                ["Protocol", "Accounts"],
                distribution,
                theme,
                width,
                title="PROTOCOL DISTRIBUTION",
                notes=[theme.dim("Counts exclude deleted accounts; those exist only as history.")],
            )
        )
    )
    blocks.append(
        "\n".join(
            console.panel(
                "ACTIVITY (FROM STORED RECORDS)",
                [
                    ("Accounts created, 7 days", theme.value(str(engagement.created_7d))),
                    ("Accounts created, 30 days", theme.value(str(engagement.created_30d))),
                    ("Successful renewals, 30 days", theme.value(str(engagement.renewals_30d))),
                ],
                theme,
                width,
            )
        )
    )
    blocks.append(
        "\n".join(
            console.wrap(
                theme.dim(
                    "'Online right now' counts authenticated login sessions that belong to a "
                    "managed account; it is not a count of physical devices."
                ),
                width,
            )
        )
    )
    return "\n\n".join(blocks)


def render_sessions(
    sessions: SessionReading,
    accounts: Sequence[Account],
    tz: ZoneInfo,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
    proxy: ProxySessionsReading | None = None,
) -> str:
    """List SSH logins and, when provided, the Xray proxy sessions."""
    blocks: list[str] = []
    if not sessions.available:
        blocks.append(
            "\n".join(
                console.boxed(
                    "SSH SESSIONS",
                    [
                        theme.yellow("Login sessions could not be read from this host."),
                        "",
                        f"Source  : {sessions.source}",
                        f"Reason  : {sessions.detail or 'unknown'}",
                        "",
                        theme.dim(
                            "DEIZZEN reports sessions from the host login records; it never "
                            "guesses a device count from open TCP connections."
                        ),
                    ],
                    theme,
                    width,
                )
            )
        )
    else:
        known = {account.username for account in accounts}
        rows: list[list[str]] = []
        for session in sessions.sessions:
            rows.append(
                [
                    session.user,
                    session.terminal,
                    format_local(session.started, tz) if session.started else "unknown",
                    session.source,
                    "managed" if session.user in known else "not a managed account",
                ]
            )
        blocks.append(
            "\n".join(
                console.table(
                    ["User", "Terminal", "Since", "Source", "Account"],
                    rows,
                    theme,
                    width,
                    title="SSH SESSIONS",
                    notes=[
                        theme.dim(
                            f"{sessions.count} authenticated session(s) reported by "
                            f"'{sessions.source}'."
                        ),
                        theme.dim(
                            "A session is an authenticated login, not a physical device; "
                            "SSH-WS uses the same Linux account and is split in the "
                            "bandwidth ledger only with a dedicated listener."
                        ),
                    ],
                )
            )
        )
        if sessions.detail:
            blocks.append(theme.yellow(sessions.detail))

    if proxy is not None:
        if not proxy.available:
            blocks.append(
                "\n".join(
                    console.boxed(
                        "PROXY SESSIONS (XRAY)",
                        [
                            theme.yellow("Xray sessions could not be read."),
                            f"Reason  : {proxy.detail or 'unknown'}",
                            "",
                            theme.dim(
                                "No proxy session count is shown until the StatsService "
                                "answers; an unreadable source is never displayed as zero."
                            ),
                        ],
                        theme,
                        width,
                    )
                )
            )
        else:
            online = proxy.online_accounts
            rows = [
                [
                    entry.account.protocol.label,
                    entry.account.username,
                    "unknown" if entry.count is None else str(entry.count),
                    ", ".join(entry.addresses) or "-",
                    format_local(entry.last_seen, tz) if entry.last_seen else "unknown",
                ]
                for entry in online
            ]
            notes = [
                theme.dim(
                    f"{proxy.sessions} authenticated Xray session(s) across "
                    f"{len(online)} online account(s)"
                    + ("; at least one count is unreadable." if proxy.has_unknown_counts else ".")
                ),
                theme.dim(
                    "Source: the loopback Xray StatsService online map. An address is "
                    "reported by the engine, not inferred from a TCP connection."
                ),
            ]
            if not rows:
                notes.append(theme.dim("No managed proxy client is online right now."))
            blocks.append(
                "\n".join(
                    console.table(
                        ["Protocol", "Account", "Sessions", "Source IP", "Last seen"],
                        rows,
                        theme,
                        width,
                        title="PROXY SESSIONS (XRAY)",
                        notes=notes,
                    )
                )
            )
    return "\n\n".join(blocks)


def render_bandwidth(
    traffic: TrafficSummary,
    accounts: Sequence[Account],
    usages: UsageOverview,
    readings: Mapping[int, QuotaReading],
    tz: ZoneInfo,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
) -> str:
    """Server-wide traffic from the interface ledger, then per-account usage.

    The two are deliberately separate panels: the server total is measured from
    network interfaces and is never divided between accounts.
    """
    if traffic.available:
        interface = ", ".join(traffic.interfaces) or "baseline only"
        server_rows = [
            ("Daily download", theme.value(format_bytes(traffic.today.down_bytes))),
            ("Daily upload", theme.value(format_bytes(traffic.today.up_bytes))),
            ("Daily total", theme.value(format_bytes(traffic.today.total_bytes))),
            ("Monthly total", theme.value(format_bytes(traffic.month.total_bytes))),
            ("Lifetime total", theme.value(format_bytes(traffic.lifetime.total_bytes))),
            ("Interface", theme.value(interface)),
            (
                "Last sample",
                theme.value(format_local(traffic.last_sample, tz)),
            ),
        ]
    else:
        server_rows = [
            ("Daily download", NO_SAMPLE),
            ("Daily upload", NO_SAMPLE),
            ("Daily total", NO_SAMPLE),
            ("Monthly total", NO_SAMPLE),
            ("Lifetime total", NO_SAMPLE),
            ("Interface", "no sample yet"),
            ("Last sample", "no sample yet"),
        ]
    blocks = [
        "\n".join(console.panel("SERVER BANDWIDTH (INTERFACE COUNTERS)", server_rows, theme, width))
    ]

    if usages.samples:
        collector = theme.value(f"{usages.samples} sample(s), last {_when(usages, tz)}")
    else:
        collector = NO_SAMPLE
    if not usages.collector_available and usages.collector_detail:
        collector = theme.yellow(f"unavailable ({usages.collector_detail})")
    account_rows = []
    for account in accounts:
        reading = readings.get(account.id)
        usage = usages.for_account(account.id)
        source = source_for(account.protocol)
        measured = (
            source is not None and source.measured and usages.protocol_measured(account.protocol)
        )
        account_rows.append(
            [
                account.username,
                account.quota_label,
                (
                    format_bytes(usage.quota_used.total_bytes)
                    if measured and usage is not None
                    else NOT_MEASURED
                ),
                reading.remaining_label() if reading is not None else "-",
                reading.percent_label() if reading is not None else "-",
                _quota_state(reading, theme),
            ]
        )
    notes = [
        theme.dim(
            "Used counts measured traffic since the quota was last reset; the "
            "daily history is never reset."
        ),
        theme.dim(
            "Source: SSH from kernel per-connection counters via ss; proxy "
            "accounts from the Xray StatsService. Sampling: "
            f"{collector}."
        ),
        theme.dim(
            "Server bandwidth is measured from interface counters and is never "
            "divided between accounts. Proxy usage comes from the Xray "
            "StatsService and stays 'not measured' until that collector runs."
        ),
    ]
    if not usages.ssh_ws_available:
        notes.append(
            theme.dim(
                "SSH-WebSocket is counted as SSH: no dedicated ssh_ws_listener_port is "
                "configured, so the two transports cannot be separated (ORB-002)."
            )
        )
    blocks.append(
        "\n".join(
            console.table(
                ["Account", "Quota", "Used", "Remaining", "Used %", "Quota state"],
                account_rows,
                theme,
                width,
                title="ACCOUNT BANDWIDTH",
                notes=notes,
            )
        )
    )
    if usages.ssh_ws_available or usages.dropbear_available:
        ssh_accounts = [account for account in accounts if account.protocol is Protocol.SSH]
        transport_rows: list[list[str]] = []
        headers = ["Account", "SSH direct today"]
        if usages.ssh_ws_available:
            headers.append("SSH-WS today")
        if usages.dropbear_available:
            headers.append("Dropbear today")
        headers.append("Today total")
        for account in ssh_accounts:
            usage = usages.for_account(account.id)
            direct = usage.today_by_transport.get(Transport.SSH) if usage else None
            websocket = usage.today_by_transport.get(Transport.SSH_WS) if usage else None
            dropbear_bytes = usage.today_by_transport.get(Transport.DROPBEAR) if usage else None
            row = [
                account.username,
                format_bytes(direct.total_bytes) if direct is not None else NO_SAMPLE,
            ]
            if usages.ssh_ws_available:
                row.append(
                    format_bytes(websocket.total_bytes) if websocket is not None else NO_SAMPLE
                )
            if usages.dropbear_available:
                row.append(
                    format_bytes(dropbear_bytes.total_bytes)
                    if dropbear_bytes is not None
                    else NO_SAMPLE
                )
            known = [item for item in (direct, websocket, dropbear_bytes) if item is not None]
            row.append(
                format_bytes(sum(item.total_bytes for item in known)) if known else NO_SAMPLE
            )
            transport_rows.append(row)
        notes = [
            theme.dim(
                "SSH transports are separated by the local listener. Both belong to the "
                "same account and the same quota; only the recorded channel differs."
            )
        ]
        if usages.ssh_ws_available:
            notes.append(theme.dim(f"SSH-WebSocket: {usages.ssh_ws_detail}."))
        if usages.dropbear_available:
            notes.append(theme.dim(f"Dropbear: {usages.dropbear_detail}."))
        notes.append(
            theme.dim(
                "'not measured yet' means no login on that transport has been sampled; "
                "it is not a zero."
            )
        )
        blocks.append(
            "\n".join(
                console.table(
                    headers,
                    transport_rows,
                    theme,
                    width,
                    title="SSH TRANSPORT SPLIT (MEASURED)",
                    notes=notes,
                )
            )
        )
    return "\n\n".join(blocks)


def _when(usages: UsageOverview, tz: ZoneInfo) -> str:
    if usages.last_sample_at is None:
        return "never"
    return format_local(usages.last_sample_at, tz)


def _quota_state(reading: QuotaReading | None, theme: Theme) -> str:
    if reading is None:
        return UNKNOWN
    state = reading.state
    if state is QuotaState.EXHAUSTED:
        return theme.red(state.label)
    if state is QuotaState.WARNING:
        return theme.yellow(state.label)
    if state is QuotaState.UNKNOWN:
        return theme.yellow(state.label)
    return theme.green(state.label)


def render_account_usage(
    account: Account,
    usage: AccountUsage,
    reading: QuotaReading,
    tz: ZoneInfo,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
    measurement_available: bool = True,
    ssh_ws_available: bool = False,
    dropbear_available: bool = False,
) -> str:
    """One account's measured usage: quota period, day, month, lifetime, history."""
    source = source_for(account.protocol)
    measured = source is not None and source.measured and measurement_available
    rows: list[tuple[str, str]] = [
        ("Account", account.username),
        ("Protocol", account.protocol.label),
        ("Status", account.status.value),
        ("Usage source", source.source if source else "no source for this protocol"),
        ("Quota", account.quota_label),
    ]
    if measured:
        rows += [
            ("Used against quota", format_bytes(reading.used_bytes)),
            ("Remaining", reading.remaining_label()),
            ("Used of quota", reading.percent_label()),
            ("Quota state", _quota_state(reading, theme)),
            ("Download (all time)", format_bytes(usage.lifetime.down_bytes)),
            ("Upload (all time)", format_bytes(usage.lifetime.up_bytes)),
            ("Today", format_bytes(usage.today.total_bytes)),
            ("This month", format_bytes(usage.month.total_bytes)),
            (
                "Last measured",
                format_local(usage.last_sampled_at, tz)
                if usage.last_sampled_at
                else "no session measured yet",
            ),
            (
                "Quota counters reset",
                format_local(account.usage_reset_at, tz) if account.usage_reset_at else "never",
            ),
        ]
    else:
        rows.append(("Measured usage", "not measured for this protocol"))
    if account.protocol is Protocol.SSH:
        if ssh_ws_available:
            direct = usage.today_by_transport.get(Transport.SSH)
            websocket = usage.today_by_transport.get(Transport.SSH_WS)
            rows.append(
                (
                    "SSH direct today",
                    format_bytes(direct.total_bytes) if direct is not None else NO_SAMPLE,
                )
            )
            rows.append(
                (
                    "SSH-WS today",
                    format_bytes(websocket.total_bytes) if websocket is not None else NO_SAMPLE,
                )
            )
        else:
            rows.append(
                (
                    "SSH-WS usage",
                    "not separable: no dedicated ssh_ws_listener_port is configured",
                )
            )
        if dropbear_available:
            direct = usage.today_by_transport.get(Transport.SSH)
            dropbear_bytes = usage.today_by_transport.get(Transport.DROPBEAR)
            rows.append(
                (
                    "SSH direct today",
                    format_bytes(direct.total_bytes) if direct is not None else NO_SAMPLE,
                )
            )
            rows.append(
                (
                    "Dropbear today",
                    format_bytes(dropbear_bytes.total_bytes)
                    if dropbear_bytes is not None
                    else NO_SAMPLE,
                )
            )
    blocks = ["\n".join(console.panel(f"USAGE - {account.username.upper()}", rows, theme, width))]
    if measured and usage.history:
        blocks.append(
            "\n".join(
                console.table(
                    ["Day", "Download", "Upload", "Total"],
                    [
                        [
                            entry.day,
                            format_bytes(entry.totals.down_bytes),
                            format_bytes(entry.totals.up_bytes),
                            format_bytes(entry.totals.total_bytes),
                        ]
                        for entry in usage.history
                    ],
                    theme,
                    width,
                    title="DAILY USAGE HISTORY",
                    notes=[
                        theme.dim(
                            "One row per measured day, newest first. 'Reset usage' clears "
                            "the quota counters, never this history."
                        )
                    ],
                )
            )
        )
    if source is not None and not source.measured:
        blocks.append(
            "\n".join(
                console.boxed(
                    "NOT MEASURED",
                    [theme.yellow(source.detail)],
                    theme,
                    width,
                )
            )
        )
    return "\n\n".join(blocks)


def _state_text(status: ProtocolStatus, theme: Theme) -> str:
    """The dashboard vocabulary, so a screen cannot contradict the table."""
    label = status.state_label
    if status.active:
        return theme.green(label)
    if label == "UNKNOWN":
        return theme.yellow(label)
    return theme.red(label)


def render_protocol_detail(
    status: ProtocolStatus,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
) -> str:
    """One protocol screen: what is running, and what this release can do."""
    rows = [
        ("Protocol", status.title),
        ("Status", _state_text(status, theme)),
        ("Service", f"{status.service.state.value} ({status.service.detail or 'no detail'})"),
        ("Service port", status.port.label()),
        ("Accounts", theme.value(str(status.accounts))),
        (
            "Online sessions",
            NOT_MEASURED if status.sessions is None else theme.value(str(status.sessions)),
        ),
        ("Session source", status.spec.session_source),
    ]
    if not status.active:
        rows.append(("Reason", status.reason))
    if status.spec.manages_accounts:
        if status.spec.account_protocol is Protocol.SSH:
            capability = (
                "Create, renew, suspend, activate, delete and expire accounts are "
                "available through the SSH ACCOUNT MANAGEMENT menu."
            )
        else:
            capability = (
                f"Create, renew, suspend, activate, delete, quota and usage actions are "
                f"available through the {status.title.upper()} MANAGEMENT menu. An "
                "account needs a managed inbound and a reachable Xray API."
            )
    elif status.spec.account_protocol is None:
        commands = {
            ProtocolKey.SSH_WS: "deizzen relay",
            ProtocolKey.UDPGW: "deizzen setup --all",
            ProtocolKey.DROPBEAR: "deizzen dropbear",
        }
        command = commands.get(status.spec.key, "deizzen setup")
        capability = (
            f"{status.title} is a transport for the SSH account family, not a separate "
            "account type. Create, renew, suspend, activate and delete the Linux users "
            f"through SSH ACCOUNT MANAGEMENT; manage this listener with '{command}'."
        )
    else:
        capability = (
            f"Account lifecycle management for {status.title} is NOT implemented in this "
            "release. No account can be created, and no account is claimed to exist."
        )
    return "\n".join(
        console.panel(
            f"{status.title.upper()} MANAGEMENT",
            rows,
            theme,
            width,
        )
        + [""]
        + console.boxed(
            "CAPABILITY",
            [capability, "", theme.dim(status.spec.note)],
            theme,
            width,
        )
    )
