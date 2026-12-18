"""Read-only screens behind the menu.

Each screen answers one question and never changes the host. Operations that do
change something live in :mod:`deizzen.commands`; the menu calls both, so a
screen can never hide a mutation and an operation can never be mistaken for a
report.

Where this release has no implementation for a topic, the screen says so in
plain words and shows whatever real facts it can gather, instead of presenting a
placeholder that looks finished.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import __version__, console, dashboard, quotas, reports, scheduler, usage
from .accounts import AccountRepository
from .audit import AuditLog, OperationLog
from .commands import (
    AppContext,
    automation_report,
    backup_manager,
    dashboard_data,
    database_info,
    managed_accounts,
    migration_status,
    port_report,
    proxy_sessions,
    relay_status_text,
    resolved_ssh_port,
    scan_sessions,
    traffic_summary,
    usage_overview,
    welcome_status_text,
)
from .console import PLAIN, Theme
from .diagnostics import CheckStatus, check_timezone, read_host_timezone
from .errors import ValidationError
from .models import Account, AccountStatus, Protocol
from .protocols import ProtocolKey
from .timeutil import format_local, parse_timestamp
from .validation import format_bytes

WIDTH = console.DEFAULT_WIDTH
#: Rows per page in the account list. Small enough to stay readable on a phone
#: sized terminal, large enough that a normal estate fits on one page.
ACCOUNT_PAGE_SIZE = 10

#: Where an installed DEIZZEN keeps the message of the day. Nothing here is
#: written by this release; the paths are only inspected.
MOTD_FILES = (Path("/etc/motd"), Path("/etc/issue"), Path("/etc/issue.net"))


def _theme(theme: Theme | None) -> Theme:
    return theme or PLAIN


def _width(width: int | None) -> int:
    return width or WIDTH


def _expiry_text(account: Account) -> str:
    return account.expires_on.isoformat() if account.expires_on else "never"


def _files_present(paths: tuple[Path, ...]) -> str:
    present = [str(path) for path in paths if path.exists()]
    return ", ".join(present) if present else "none of " + ", ".join(str(p) for p in paths)


# --------------------------------------------------------------------------- #
# Account and connection screens
# --------------------------------------------------------------------------- #


def engagement_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Totals, distribution and activity from the account records."""
    context.migrate()
    sessions = scan_sessions(context)
    accounts = managed_accounts(context)
    with context.database.session() as connection:
        engagement = reports.engagement_summary(
            connection,
            accounts,
            sessions,
            context.now,
            context.config.tz,
            online_accounts_source=managed_accounts(context, Protocol.SSH),
        )
    return reports.render_engagement(engagement, _theme(theme), _width(width))


def sessions_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Who is logged in right now, from the host login records."""
    context.migrate()
    sessions = scan_sessions(context)
    accounts = managed_accounts(context, Protocol.SSH)
    proxy = proxy_sessions(context)
    return reports.render_sessions(
        sessions, accounts, context.config.tz, _theme(theme), _width(width), proxy=proxy
    )


def bandwidth_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Server traffic and measured per-account usage in two separate panels."""
    context.migrate()
    traffic = traffic_summary(context)
    accounts = managed_accounts(context)
    overview = usage_overview(context, accounts=accounts)
    readings = quotas.readings(
        accounts,
        overview,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
    )
    return reports.render_bandwidth(
        traffic, accounts, overview, readings, context.config.tz, _theme(theme), _width(width)
    )


def protocol_bandwidth_screen(
    context: AppContext,
    protocol: Protocol,
    theme: Theme | None = None,
    width: int | None = None,
) -> str:
    """Server traffic plus the measured usage of one protocol family."""
    context.migrate()
    traffic = traffic_summary(context)
    accounts = managed_accounts(context, protocol)
    overview = usage_overview(context, accounts=accounts)
    readings = quotas.readings(
        accounts,
        overview,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
    )
    return reports.render_bandwidth(
        traffic, accounts, overview, readings, context.config.tz, _theme(theme), _width(width)
    )


def account_usage_screen(
    context: AppContext,
    username: str,
    history_days: int = 14,
    theme: Theme | None = None,
    width: int | None = None,
    protocol: Protocol = Protocol.SSH,
) -> str:
    """One account's measured usage: quota, day, month, lifetime and history."""
    context.migrate()
    if protocol is Protocol.SSH:
        account = context.service().get_account(username)
    else:
        account = context.proxy_service().get_account(username, protocol)
    overview = usage_overview(context, record=False, accounts=[account])
    with context.database.session() as connection:
        account_usage = usage.account_usage(
            connection, account, context.now, context.config.tz, history_days=history_days
        )
    reading = quotas.reading_for(
        account,
        account_usage,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
        measurable=overview.has_measurements,
    )
    return reports.render_account_usage(
        account,
        account_usage,
        reading,
        context.config.tz,
        _theme(theme),
        _width(width),
        measurement_available=overview.protocol_measured(account.protocol),
        ssh_ws_available=overview.ssh_ws_available,
        dropbear_available=overview.dropbear_available,
    )


def protocol_screen(
    context: AppContext,
    key: str,
    theme: Theme | None = None,
    width: int | None = None,
) -> str:
    """Status of one protocol, and what this release can do with it."""
    try:
        wanted = ProtocolKey(key)
    except ValueError as exc:
        raise ValidationError(f"unknown protocol {key!r}") from exc
    for status in dashboard_data(context).protocols:
        if status.spec.key is wanted:
            return reports.render_protocol_detail(status, _theme(theme), _width(width))
    raise ValidationError(f"protocol {key!r} is not reported by this installation")


@dataclass(frozen=True)
class AccountListPage:
    """One page of the account list, plus the numbers the menu needs to page."""

    text: str
    page: int
    pages: int
    total: int

    @property
    def has_previous(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages


def account_list_page(
    context: AppContext,
    statuses: list[AccountStatus] | None = None,
    page: int = 1,
    page_size: int = ACCOUNT_PAGE_SIZE,
    theme: Theme | None = None,
    width: int | None = None,
    protocol: Protocol = Protocol.SSH,
) -> AccountListPage:
    """The account list for one protocol, with the specified columns."""
    stream = _theme(theme)
    accounts = managed_accounts(context, protocol)
    if statuses is not None:
        wanted = set(statuses)
        accounts = [account for account in accounts if account.status in wanted]
    total = len(accounts)
    if total == 0:
        return AccountListPage(
            text="\n".join(
                console.boxed(
                    "ACCOUNT LIST",
                    [stream.dim("No account matches this listing.")],
                    stream,
                    _width(width),
                )
            ),
            page=1,
            pages=1,
            total=0,
        )
    pages = max(1, -(-total // page_size))
    current = min(max(page, 1), pages)
    start = (current - 1) * page_size
    sessions = scan_sessions(context) if protocol is Protocol.SSH else None
    accounts_page = accounts[start : start + page_size]
    overview = usage_overview(context, record=False, accounts=accounts)
    readings = quotas.readings(
        accounts,
        overview,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
    )
    rows = []
    for account in accounts_page:
        if sessions is None:
            online = "not measured"
        elif sessions.for_user(account.username):
            online = "online"
        elif sessions.available:
            online = "offline"
        else:
            online = "unknown"
        created = format_local(account.created_at, context.config.tz).split(" ")[0]
        status = account.status.value
        if account.suspended_for_quota:
            status += " (quota)"
        reading = readings.get(account.id)
        source = usage.source_for(account.protocol)
        if source is not None and source.measured and overview.protocol_measured(account.protocol):
            account_usage = overview.for_account(account.id)
            used_bytes = account_usage.quota_used.total_bytes if account_usage else 0
            percent = reading.percent_label() if reading is not None else "-"
            used = f"{format_bytes(used_bytes)} ({percent})"
        else:
            used = "not measured"
        rows.append(
            [
                account.username,
                created,
                account.expires_on.isoformat() if account.expires_on else "never",
                status,
                account.quota_label,
                used,
                account.connections_label,
                online,
            ]
        )
    label = "ACCOUNT LIST" if protocol is Protocol.SSH else f"{protocol.label} ACCOUNT LIST"
    title = label if pages == 1 else f"{label} (PAGE {current} OF {pages})"
    if protocol is Protocol.SSH:
        notes = [
            stream.dim(
                "Used: measured traffic on this account's SSH connections since its quota "
                "counters were last reset, with the share of the quota. Protocols without a "
                "measurement source stay 'not measured', never estimated."
            ),
            stream.dim(
                "Max: simultaneous login sessions enforced by PAM maxlogins; "
                "'unlimited' means no PAM entry."
            ),
            stream.dim(
                "Online: a logged-in session for that user right now, not a device count. "
                "'unknown' means the host login records could not be read."
            ),
        ]
    else:
        notes = [
            stream.dim(
                "Used: Xray StatsService counters for this engine identity, with the share of "
                "the quota. It stays 'not measured' until the proxy collector runs."
            ),
            stream.dim(
                "Max: Xray has no per-account simultaneous connection limit; DEIZZEN refuses "
                "to store one rather than display protection that does not exist."
            ),
            stream.dim(
                "Online: this release has no per-account proxy session source, so it prints "
                "'not measured' instead of guessing from open sockets."
            ),
        ]
    if pages > 1:
        notes.append(stream.dim(f"Showing {start + 1}-{start + len(rows)} of {total} accounts."))
    return AccountListPage(
        text="\n".join(
            console.table(
                [
                    "Username",
                    "Created",
                    "Expires",
                    "Status",
                    "Quota",
                    "Used",
                    "Max conn",
                    "Online",
                ],
                rows,
                stream,
                _width(width),
                title=title,
                notes=notes,
            )
        ),
        page=current,
        pages=pages,
        total=total,
    )


def account_list_screen(
    context: AppContext,
    statuses: list[AccountStatus] | None = None,
    theme: Theme | None = None,
    width: int | None = None,
    protocol: Protocol = Protocol.SSH,
) -> str:
    """First page of the account list, for callers that do not need paging."""
    return account_list_page(context, statuses, theme=theme, width=width, protocol=protocol).text


def limits_screen(context: AppContext, theme: Theme | None = None, width: int | None = None) -> str:
    """Stored connection limits next to the entries that actually enforce them."""
    stream = _theme(theme)
    accounts = managed_accounts(context, Protocol.SSH)
    limits = context.service().connection_limits()
    support = context.service().limit_support()
    rows: list[list[str]] = []
    known: set[str] = set()
    for account in accounts:
        known.add(account.username)
        host_limit = limits.get(account.username)
        stored = account.max_connections
        if stored == host_limit:
            state = "in sync"
        elif host_limit is None:
            state = "stored, not enforced"
        elif stored is None:
            state = "host only (not in record)"
        else:
            state = "mismatch"
        rows.append(
            [
                account.username,
                account.connections_label,
                "unlimited" if host_limit is None else f"{host_limit}",
                state,
            ]
        )
    blocks = [
        "\n".join(
            console.panel(
                "CONNECTION LIMITS (PAM maxlogins)",
                [
                    (
                        "PAM enforcement",
                        stream.green("confirmed")
                        if support.enforced
                        else stream.yellow("not confirmed"),
                    ),
                    ("Detail", support.detail),
                    ("Limits file", str(context.config.paths.limits_file)),
                    (
                        "Counted",
                        stream.dim(
                            "login sessions with a terminal; a command run without one "
                            "is not counted by pam_limits"
                        ),
                    ),
                    (
                        "Accounts with a limit",
                        stream.value(str(sum(1 for row in rows if row[1] != "unlimited"))),
                    ),
                ],
                stream,
                _width(width),
            )
        )
    ]
    if rows:
        blocks.append(
            "\n".join(
                console.table(
                    ["Account", "Stored limit", "Host limit (DEIZZEN)", "State"],
                    rows,
                    stream,
                    _width(width),
                    title="PER-ACCOUNT LIMITS",
                    notes=[
                        stream.dim(
                            "A limit is enforced when a login session starts. Lowering a "
                            "limit does not disconnect sessions that are already open, and "
                            "it counts login sessions rather than physical devices."
                        )
                    ],
                )
            )
        )
    stale = sorted(set(limits) - known)
    if stale:
        blocks.append(
            "\n".join(
                console.table(
                    ["Account", "Host limit (DEIZZEN)"],
                    [[name, str(limits[name])] for name in stale],
                    stream,
                    _width(width),
                    title="HOST ENTRIES WITHOUT A MANAGED ACCOUNT",
                    notes=[
                        stream.dim(
                            "These entries belong to no managed account; remove the line "
                            "by hand after checking it."
                        )
                    ],
                )
            )
        )
    if not support.enforced:
        blocks.append(
            "\n".join(
                console.boxed(
                    "WHAT THIS MEANS",
                    [
                        stream.yellow(
                            "DEIZZEN will refuse to create or change a connection limit "
                            "until this host can enforce one."
                        ),
                        *([f"{support.remedy}."] if support.remedy else []),
                        "Then re-run this screen (or 'deizzen diagnose').",
                        stream.dim(
                            "Writing a limit that no service reads would look like "
                            "protection without providing any. DEIZZEN does not edit PAM "
                            "configuration itself."
                        ),
                    ],
                    stream,
                    _width(width),
                )
            )
        )
    return "\n\n".join(blocks)


# --------------------------------------------------------------------------- #
# Server and configuration screens
# --------------------------------------------------------------------------- #


def server_screen(context: AppContext, theme: Theme | None = None, width: int | None = None) -> str:
    """Host details, performance and service state in one place."""
    stream = _theme(theme)
    wide = _width(width)
    data = dashboard_data(context)
    blocks = [
        "\n".join(dashboard.server_panel(data, context.config, stream, wide)),
        "\n".join(dashboard.performance_panel(data, stream, wide)),
        "\n".join(dashboard.network_panel(data, stream, wide)),
        "\n".join(dashboard.protocol_table(data, stream, wide)),
    ]
    port, source = resolved_ssh_port(context)
    database = database_info(context)
    blocks.append(
        "\n".join(
            console.panel(
                "APPLICATION STATE",
                [
                    ("SSH port", f"{port}" if port else "unknown"),
                    ("Port source", source or "not detected"),
                    ("Database", str(database.path)),
                    ("Database schema", database.label()),
                    ("Timezone", context.config.timezone),
                    ("Environment", context.config.environment),
                ],
                stream,
                wide,
            )
        )
    )
    return "\n\n".join(blocks)


def settings_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """The stored configuration, without any secret."""
    stream = _theme(theme)
    config = context.config
    rows = [
        (key, str(value) if value is not None else "not set")
        for key, value in config.to_mapping().items()
    ]
    blocks = [
        "\n".join(
            console.panel(
                "SETTINGS",
                [(key, stream.value(value)) for key, value in rows],
                stream,
                _width(width),
            )
        ),
        "\n".join(
            console.boxed(
                "HOW TO CHANGE A SETTING",
                [
                    "Primary domain : use [01] CHANGE SERVER DOMAIN in More Actions, or",
                    "                 'deizzen domain set <domain>'.",
                    f"Other settings  : edit {config.paths.config_file} and re-run the command;",
                    "                  DEIZZEN validates the file and refuses unknown keys.",
                    "",
                    stream.dim(
                        "deizzen.yaml is written with owner-only permissions and never "
                        "contains credentials."
                    ),
                ],
                stream,
                _width(width),
            )
        ),
    ]
    if config.warnings:
        blocks.append(
            "\n".join(console.boxed("WARNINGS", list(config.warnings), stream, _width(width)))
        )
    return "\n\n".join(blocks)


def protocol_config_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Which protocol engine is installed and which port each protocol uses."""
    stream = _theme(theme)
    data = dashboard_data(context)
    rows = [
        [
            status.title,
            status.state_label,
            status.port.label(),
            status.spec.session_source,
            "yes" if status.spec.manages_accounts else "no",
        ]
        for status in data.protocols
    ]
    blocks = [
        "\n".join(
            console.table(
                ["Protocol", "Status", "Port", "Session source", "Managed"],
                rows,
                stream,
                _width(width),
                title="PROTOCOL & PORT CONFIGURATION",
                notes=[
                    stream.dim(
                        "Ports come from sshd_config for SSH and from deizzen.yaml for "
                        "SSH-WS. 'default' means nothing is configured yet."
                    ),
                    stream.dim(
                        "DEIZZEN does not install protocol services on its own; a protocol "
                        "engine must be installed and running before it can be managed."
                    ),
                ],
            )
        ),
        "\n".join(
            console.boxed(
                "PORT STATE (READ ONLY)",
                port_report(context).splitlines(),
                stream,
                _width(width),
                notes=[
                    stream.dim(
                        "The relay port can be changed from its own menu with rollback. "
                        "Changing sshd's port is not implemented: a mistaken change can "
                        "lock the administrator out of the server."
                    )
                ],
            )
        ),
    ]
    return "\n\n".join(blocks)


def relay_screen(context: AppContext, theme: Theme | None = None, width: int | None = None) -> str:
    """Relay state as a rectangular panel, using the same facts as the CLI."""
    lines = relay_status_text(context).splitlines()
    return "\n".join(
        console.boxed(
            "SSH-WEBSOCKET RELAY",
            lines,
            _theme(theme),
            _width(width),
            notes=[
                _theme(theme).dim(
                    "The relay forwards WebSocket frames to one dedicated local sshd "
                    "listener. It is not a general proxy."
                )
            ],
        )
    )


def welcome_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Configured and effective SSH banner, plus the files DEIZZEN does not touch."""
    stream = _theme(theme)
    return "\n".join(
        console.boxed(
            "WELCOME MESSAGE MANAGEMENT",
            [
                *welcome_status_text(context).splitlines(),
                f"Other files: {_files_present(MOTD_FILES)}",
                "",
                stream.dim(
                    "DEIZZEN manages one marked sshd drop-in and its banner file. It "
                    "does not rewrite /etc/motd, /etc/issue or unrelated sshd settings."
                ),
            ],
            stream,
            _width(width),
        )
    )


def maintenance_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Scheduled automation, the expiry queue and the last recorded runs.

    This is the same content as :func:`automation_screen`; the old name is kept
    because the More Actions menu has always opened it.
    """
    return automation_screen(context, theme, width)


def automation_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Automatic sampling and expiry: configuration, timers and real run records."""
    stream = _theme(theme)
    report = automation_report(context)
    schedule = report.schedule
    host_zone = read_host_timezone()
    timezone_check = check_timezone(context.config, host_zone)
    collector_state = schedule.collector_timer.state.value
    expiry_state = schedule.expiry_timer.state.value
    health_state = schedule.health_timer.state.value
    next_sampling = schedule.collector_clock.next_run or "not scheduled"
    last_trigger = schedule.collector_clock.last_trigger or "never"
    next_expiry = schedule.expiry_clock.next_run or "not scheduled"
    last_expiry_trigger = schedule.expiry_clock.last_trigger or "never"
    next_health = schedule.health_clock.next_run or "not scheduled"

    sampling_rows = [
        (
            "Automatic sampling",
            stream.value("enabled" if context.config.sampling_enabled else "disabled"),
        ),
        ("Interval", scheduler.interval_label(context.config.sampling_interval_seconds)),
        ("Unit directory", str(schedule.unit_dir)),
        (
            "Launcher",
            f"{schedule.executable} "
            f"({'present' if Path(schedule.executable).is_file() else 'missing'})",
        ),
        (
            "Unit files",
            "installed" if schedule.collector_files else "not installed",
        ),
        (
            "Service",
            f"{schedule.collector_service.state.value} "
            f"({_first_line(schedule.collector_service.detail)})",
        ),
        ("Timer", collector_state),
        ("Next run", next_sampling),
        ("Timer last triggered", last_trigger),
        ("Last successful sample", _moment(report.last_usage_success, context)),
        ("Last failed sample", _moment(report.last_usage_failure, context)),
        ("Last ledger sample", _moment(report.last_usage_sample, context)),
        ("Samples recorded", str(report.usage_sample_count)),
    ]
    expiry_rows = [
        ("Daily sweep time", f"{context.config.maintenance_time} host local time"),
        ("Configured timezone", context.config.timezone),
        (
            "Host timezone",
            f"{host_zone.label} ({host_zone.source})",
        ),
        (
            "Unit files",
            "installed" if schedule.expiry_files else "not installed",
        ),
        (
            "Service",
            f"{schedule.expiry_service.state.value} "
            f"({_first_line(schedule.expiry_service.detail)})",
        ),
        ("Timer", expiry_state),
        ("Next run", next_expiry),
        ("Timer last triggered", last_expiry_trigger),
        ("Last successful sweep", _moment(report.last_expiry_success, context)),
        ("Last failed sweep", _moment(report.last_expiry_failure, context)),
    ]
    health_rows = [
        (
            "Unit files",
            "installed" if schedule.health_files else "not installed",
        ),
        (
            "Service",
            f"{schedule.health_service.state.value} "
            f"({_first_line(schedule.health_service.detail)})",
        ),
        ("Timer", health_state),
        ("Next run", next_health),
        ("Last successful health", _moment(report.last_health_success, context)),
        ("Last failed health", _moment(report.last_health_failure, context)),
    ]
    blocks = [
        "\n".join(console.panel("AUTOMATIC SAMPLING", sampling_rows, stream, _width(width))),
        "\n".join(console.panel("SCHEDULED EXPIRY", expiry_rows, stream, _width(width))),
        "\n".join(console.panel("SCHEDULED HEALTH", health_rows, stream, _width(width))),
    ]
    if timezone_check.status is CheckStatus.WARN:
        blocks.append(
            "\n".join(
                console.boxed(
                    "TIMEZONE MISMATCH",
                    [
                        stream.yellow(timezone_check.detail),
                        "",
                        stream.dim(
                            "The daily expiry timer uses the host clock. Align the host "
                            "timezone with 'timezone' (for example with "
                            "'timedatectl set-timezone <name>') or move the daily run."
                        ),
                    ],
                    stream,
                    _width(width),
                )
            )
        )

    accounts = managed_accounts(context)
    due = [
        account
        for account in accounts
        if account.is_expired(context.now, context.config.tz)
        and account.status in {AccountStatus.ACTIVE, AccountStatus.SUSPENDED}
    ]
    today = context.now.astimezone(context.config.tz).date()
    soon = sorted(
        (
            account
            for account in accounts
            if account.expires_on is not None and account.expires_on >= today
        ),
        key=lambda account: account.expires_on or today,
    )[:5]
    if due:
        blocks.append(
            "\n".join(
                console.table(
                    ["Account", "Status", "Expired on"],
                    [
                        [account.username, account.status.value, _expiry_text(account)]
                        for account in due
                    ],
                    stream,
                    _width(width),
                    title="DUE FOR REVOCATION NOW",
                )
            )
        )
    else:
        blocks.append(
            "\n".join(
                console.boxed(
                    "DUE FOR REVOCATION NOW",
                    [stream.green("Nothing is due; every expired account is already revoked.")],
                    stream,
                    _width(width),
                )
            )
        )
    if soon:
        blocks.append(
            "\n".join(
                console.table(
                    ["Account", "Status", "Expires on"],
                    [
                        [account.username, account.status.value, _expiry_text(account)]
                        for account in soon
                    ],
                    stream,
                    _width(width),
                    title="NEXT EXPIRIES",
                )
            )
        )

    runs = sorted(
        (*report.usage_runs, *report.expiry_runs, *report.health_runs),
        key=lambda run: (run.started_at, run.id),
        reverse=True,
    )[:12]
    blocks.append(
        "\n".join(
            console.table(
                ["Started", "Job", "Source", "Result", "Detail"],
                [
                    [
                        format_local(run.started_at, context.config.tz),
                        run.job,
                        run.source,
                        run.outcome,
                        run.detail.replace("\n", " ")[:80],
                    ]
                    for run in runs
                ],
                stream,
                _width(width),
                title="RECENT SCHEDULED RUNS",
                notes=[
                    stream.dim(
                        "One row per maintenance run. A run with no measurement is recorded "
                        "as failed or skipped instead of being shown as a zero."
                    )
                ],
            )
        )
    )
    blocks.append(
        "\n".join(
            console.boxed(
                "SCHEDULING CONTROLS",
                [
                    "Install or refresh the timers : More Actions -> SCHEDULED MAINTENANCE -> "
                    "INSTALL / UPDATE TIMERS, or 'deizzen schedule install'.",
                    "Enable or disable sampling    : 'deizzen schedule enable' / 'disable'.",
                    "Change the interval           : 'deizzen schedule interval 5m'.",
                    "Run a sample now              : 'deizzen usage sample'.",
                    "Run the expiry sweep now      : 'deizzen expire'.",
                    "",
                    stream.dim(
                        "Persistent=true means a missed calendar run is caught up after the "
                        "host was off. A replayed sample adds nothing because the byte "
                        "baselines are stored; an interrupted run is marked failed on the "
                        "next start."
                    ),
                    stream.dim(
                        "The service is a oneshot, so 'stopped' between runs is normal; the "
                        "timer is the component that must be running."
                    ),
                    stream.dim(
                        "The timer is the only automatic scheduler DEIZZEN installs. Do not "
                        "also add a cron entry for the same command."
                    ),
                ],
                stream,
                _width(width),
            )
        )
    )
    return "\n\n".join(blocks)


def sampling_history_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Recorded sampling runs, including runs that measured nothing."""
    stream = _theme(theme)
    report = automation_report(context)
    rows = [
        [
            format_local(run.started_at, context.config.tz),
            run.source,
            run.outcome,
            run.detail.replace("\n", " ")[:120],
        ]
        for run in report.usage_runs
    ]
    blocks = [
        "\n".join(
            console.panel(
                "SAMPLING HISTORY",
                [
                    ("Runs retained", str(len(report.usage_runs))),
                    ("Last successful sample", _moment(report.last_usage_success, context)),
                    ("Last failed sample", _moment(report.last_usage_failure, context)),
                    ("Last ledger sample", _moment(report.last_usage_sample, context)),
                    ("Ledger samples recorded", str(report.usage_sample_count)),
                    (
                        "Interval",
                        scheduler.interval_label(context.config.sampling_interval_seconds),
                    ),
                ],
                stream,
                _width(width),
            )
        )
    ]
    blocks.append(
        "\n".join(
            console.table(
                ["Started", "Source", "Result", "Detail"],
                rows,
                stream,
                _width(width),
                title="RECENT USAGE SAMPLING RUNS",
                notes=[
                    stream.dim(
                        "A timer run has source 'timer'; a menu or command run has 'manual'. "
                        "The detail keeps the measurement or failure reason."
                    )
                ],
            )
        )
    )
    return "\n\n".join(blocks)


def _first_line(value: str) -> str:
    return value.splitlines()[0] if value.strip() else "no detail"


def _moment(value: datetime | None, context: AppContext) -> str:
    return format_local(value, context.config.tz) if value else "never"


def database_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Database location, schema version and integrity."""
    stream = _theme(theme)
    info = database_info(context)
    with context.database.session() as connection:
        counts = dict.fromkeys(AccountStatus, 0)
        counts.update(AccountRepository(connection).count_by_status())
    return "\n".join(
        console.panel(
            "DATABASE MANAGEMENT",
            [
                ("Path", str(info.path)),
                ("Size", format_bytes(context.database.size_bytes())),
                ("Schema", f"{info.schema_version} of {info.latest_version}"),
                ("Integrity", "ok" if info.healthy else "problem reported"),
                ("Accounts, active", stream.value(str(counts[AccountStatus.ACTIVE]))),
                ("Accounts, suspended", stream.value(str(counts[AccountStatus.SUSPENDED]))),
                ("Accounts, expired", stream.value(str(counts[AccountStatus.EXPIRED]))),
                ("Accounts, deleted", str(counts[AccountStatus.DELETED])),
                ("Migration", migration_status(context)),
            ],
            stream,
            _width(width),
        )
    )


def backup_screen(context: AppContext, theme: Theme | None = None, width: int | None = None) -> str:
    """Backup and restore state, from the real archive directory."""
    stream = _theme(theme)
    info = database_info(context)
    manager = backup_manager(context)
    entries = manager.list_entries()
    latest = entries[0] if entries else None
    lines = console.boxed(
        "BACKUP & RESTORE",
        [
            f"Database : {info.path}",
            f"Size     : {format_bytes(context.database.size_bytes())}",
            f"Integrity: {'ok' if info.healthy else 'problem reported'}",
            f"Directory: {manager.directory} "
            f"({'exists' if manager.directory.is_dir() else 'not created yet'})",
            f"Archives : {len(entries)}",
            f"Latest   : {latest.path.name if latest else 'none'}",
        ],
        stream,
        _width(width),
    )
    if entries:
        rows = [
            [
                entry.path.name,
                format_local(entry.created_at, context.config.tz) if entry.created_at else "-",
                format_bytes(entry.size_bytes),
                str(entry.schema_version),
                "yes" if entry.includes_secrets else "no",
                entry.problem or "valid",
            ]
            for entry in entries[:5]
        ]
        lines.extend(
            console.table(
                ["ARCHIVE", "CREATED", "SIZE", "SCHEMA", "SECRETS", "STATE"],
                rows,
                stream,
                _width(width),
                title="AVAILABLE BACKUPS",
                notes=(
                    "A backup contains the database, configuration, Xray configuration and, "
                    "when selected, the root-only protocol credential store.",
                    "Archives are 0600 but not encrypted by DEIZZEN; protect or encrypt the "
                    "backup directory according to host policy.",
                ),
            )
        )
    else:
        lines.extend(
            console.boxed(
                "NO BACKUPS",
                ["No archive has been created by DEIZZEN on this host."],
                stream,
                _width(width),
            )
        )
    return "\n".join(lines)


def audit_rows(context: AppContext, limit: int = 10) -> list[list[str]]:
    """Audit events in table form, from the same records `deizzen audit` prints."""
    with context.database.session() as connection:
        events = AuditLog(connection, context.config.environment).recent(limit)
    return [
        [
            format_local(event.occurred_at, context.config.tz),
            event.actor,
            event.action,
            event.target or "-",
            event.outcome,
        ]
        for event in events
    ]


def operation_rows(context: AppContext, limit: int = 10) -> list[list[str]]:
    """Account operations in table form, including the dry-run marker."""
    with context.database.session() as connection:
        rows = OperationLog(connection).recent(limit)
    table: list[list[str]] = []
    for row in rows:
        started = parse_timestamp(str(row["started_at"]))
        marker = " (dry-run)" if row["dry_run"] else ""
        table.append(
            [
                format_local(started, context.config.tz),
                str(row["username"]),
                str(row["action"]),
                str(row["result"]),
                f"{marker}{row['detail']}".strip() or "-",
            ]
        )
    return table


def logs_screen(context: AppContext, theme: Theme | None = None, width: int | None = None) -> str:
    """Where the logs are, and the most recent audit and operation rows."""
    stream = _theme(theme)
    paths = context.config.paths
    blocks = [
        "\n".join(
            console.panel(
                "LOG FILES",
                [
                    ("Application log", str(paths.application_log)),
                    ("Audit log", str(paths.audit_log)),
                    (
                        "Application log present",
                        "yes" if paths.application_log.exists() else "not written yet",
                    ),
                    (
                        "Audit log present",
                        "yes" if paths.audit_log.exists() else "not written yet",
                    ),
                ],
                stream,
                _width(width),
            )
        ),
        "\n".join(
            console.table(
                ["When", "Actor", "Action", "Target", "Result"],
                audit_rows(context),
                stream,
                _width(width),
                title="RECENT AUDIT EVENTS",
                notes=[stream.dim("Every administrative action, newest first.")],
            )
        ),
        "\n".join(
            console.table(
                ["When", "Account", "Action", "Result", "Detail"],
                operation_rows(context),
                stream,
                _width(width),
                title="RECENT ACCOUNT OPERATIONS",
                notes=[stream.dim("One row per attempt, including dry runs and failures.")],
            )
        ),
    ]
    return "\n\n".join(blocks)


def version_screen(
    context: AppContext, theme: Theme | None = None, width: int | None = None
) -> str:
    """Version, interpreter and update state."""
    stream = _theme(theme)
    return "\n".join(
        console.panel(
            "VERSION INFORMATION",
            [
                ("DEIZZEN ORBIT", stream.value(__version__)),
                (
                    "Release phase",
                    "Phase 6 - automatic sampling, systemd timers and recovery",
                ),
                (
                    "Python",
                    f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                ),
                ("Interpreter", sys.executable),
                ("Package", str(Path(__file__).resolve().parent)),
                ("Platform", f"{os.uname().sysname} {os.uname().release}"),
                ("Update management", "not implemented in this release"),
            ],
            stream,
            _width(width),
        )
        + [""]
        + console.boxed(
            "UPDATES",
            [
                "DEIZZEN does not download or install updates. An update is a deliberate "
                "operator action:",
                "  1. install the new version into the virtual environment,",
                "  2. run 'deizzen db migrate',",
                "  3. run 'deizzen diagnose' and check the dashboard.",
                stream.dim(
                    "No update is applied automatically and none is downloaded in the background."
                ),
            ],
            stream,
            _width(width),
        )
    )
