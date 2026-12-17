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
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import console
from .accounts import AccountRepository
from .console import PLAIN, Theme
from .models import Account, AccountStatus, Protocol
from .protocols import ProtocolStatus
from .sessions import SessionReading
from .timeutil import format_local, format_timestamp
from .traffic import TrafficSummary
from .validation import format_bytes

NOT_MEASURED = "not measured"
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
) -> Engagement:
    """Aggregate the account records and the sessions that are logged in now."""
    repository = AccountRepository(connection)
    online_users = sessions.users() if sessions.available else frozenset()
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
        online_accounts=sum(1 for account in accounts if account.username in online_users),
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
) -> str:
    """List the logins the host reports right now."""
    if not sessions.available:
        return "\n".join(
            console.boxed(
                "ONLINE DEVICES / CONNECTIONS",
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
    blocks = [
        "\n".join(
            console.table(
                ["User", "Terminal", "Since", "Source", "Account"],
                rows,
                theme,
                width,
                title="ONLINE DEVICES / CONNECTIONS",
                notes=[
                    theme.dim(
                        f"{sessions.count} authenticated session(s) reported by "
                        f"'{sessions.source}'."
                    ),
                    theme.dim(
                        "Proxy protocol sessions (Trojan, VLESS, VMess) have no source in "
                        "this release and are not listed."
                    ),
                ],
            )
        )
    ]
    if sessions.detail:
        blocks.append(theme.yellow(sessions.detail))
    return "\n\n".join(blocks)


def render_bandwidth(
    traffic: TrafficSummary,
    accounts: Sequence[Account],
    tz: ZoneInfo,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
) -> str:
    """Server-wide traffic from the ledger, plus the stored account quotas."""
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
    blocks = ["\n".join(console.panel("SERVER BANDWIDTH (MEASURED)", server_rows, theme, width))]
    account_rows = [
        [
            account.username,
            account.quota_label,
            "not measured",
            account.status.value,
        ]
        for account in accounts
    ]
    blocks.append(
        "\n".join(
            console.table(
                ["Account", "Quota", "Used", "Status"],
                account_rows,
                theme,
                width,
                title="ACCOUNT QUOTA",
                notes=[
                    theme.dim(
                        "Quotas are stored and shown; per-account traffic is not measured in "
                        "this release, so 'Used' is never guessed."
                    ),
                    theme.dim(
                        "Server bandwidth is measured from interface counters. It is not "
                        "divided between accounts."
                    ),
                ],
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
        capability = (
            "Create, renew, suspend, activate, delete and expire accounts are available "
            "through the SSH ACCOUNT MANAGEMENT menu."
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
