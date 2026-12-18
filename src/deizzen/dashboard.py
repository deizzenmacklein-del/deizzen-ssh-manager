"""The DEIZZEN ORBIT terminal dashboard.

The reference concept is a dark navy console with cyan frames and green live
values, organised into rectangular panels: server information, system
performance, network performance, protocol and service status, and the main
menu.

Every panel is built from measured data. A collector that cannot read its
source produces ``unavailable`` (with the reason), never a zero, and the
dashboard states plainly what this release does not measure.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import console, navigation
from .config import Config
from .console import PLAIN, Theme
from .protocols import ProtocolStatus
from .quotas import QuotaSummary
from .sessions import SessionReading
from .system_monitor import SystemSnapshot
from .timeutil import human_duration
from .traffic import TrafficSummary
from .usage import UsageOverview
from .validation import format_bytes

UNAVAILABLE = "unavailable"
NOT_MEASURED = "not measured yet"


@dataclass(frozen=True)
class DatabaseInfo:
    path: Path
    schema_version: int
    latest_version: int
    healthy: bool

    @property
    def up_to_date(self) -> bool:
        return self.schema_version == self.latest_version

    def label(self) -> str:
        state = "ok" if self.healthy else "integrity problem"
        schema = "up to date" if self.up_to_date else f"migrate needed ({self.schema_version})"
        return f"{state}, schema {schema}"


@dataclass(frozen=True)
class DashboardData:
    """Everything the dashboard shows, collected before rendering."""

    snapshot: SystemSnapshot
    protocols: tuple[ProtocolStatus, ...]
    sessions: SessionReading
    traffic: TrafficSummary
    database: DatabaseInfo
    now: datetime
    #: Measured per-account usage; separate from the server-wide traffic above.
    usage: UsageOverview = UsageOverview()
    quota: QuotaSummary = QuotaSummary()


def _percent(ratio: float | None) -> str:
    return "0%" if ratio is None else f"{ratio * 100:.0f}%"


def _uptime(seconds: float | None) -> str:
    if seconds is None:
        return UNAVAILABLE
    return human_duration(dt.timedelta(seconds=seconds))


def _load(load: tuple[float, float, float] | None) -> str:
    if load is None:
        return UNAVAILABLE
    return "  ".join(f"{value:.2f}" for value in load)


def _sessions_text(sessions: SessionReading) -> str:
    if not sessions.available:
        return f"{UNAVAILABLE} ({sessions.detail or 'no login records'})"
    if sessions.count == 0:
        return "0 session(s) - nobody is logged in"
    return f"{sessions.count} session(s) online"


def _measured(value: str | None, theme: Theme, fallback: str = UNAVAILABLE) -> str:
    """Green for a value that was measured, dim for a value that was not.

    Green means "live value", so it must never be used for a gap.
    """
    return theme.value(value) if value else theme.dim(fallback)


def _server_rows(data: DashboardData, config: Config, theme: Theme) -> list[tuple[str, str]]:
    snapshot = data.snapshot
    host = snapshot.host
    return [
        ("OS", host.os_release_name),
        ("Kernel", host.kernel),
        ("CPU Model", host.cpu_model),
        ("CPU Cores", theme.value(f"{host.cpu_cores} core(s)")),
        ("Domain", _measured(config.primary_domain, theme, "not configured")),
        ("IPv4 Address", _measured(snapshot.primary_address(), theme)),
        ("IPv6 Address", _measured(snapshot.ipv6.value, theme, "not available")),
        ("Uptime", theme.value(_uptime(snapshot.uptime_seconds))),
        ("Load Average", _load(snapshot.load_average)),
        ("Virtualisation", snapshot.virtualization.value or UNAVAILABLE),
    ]


def _performance_rows(data: DashboardData, theme: Theme) -> list[tuple[str, str]]:
    snapshot = data.snapshot
    cores = snapshot.host.cpu_cores or 1
    cpu = snapshot.cpu_usage
    if cpu.available and cpu.value is not None:
        used_cores = cpu.value / 100.0 * cores
        cpu_cell = (
            f"{console.coloured_bar(theme, cpu.value / 100.0)} "
            f"{theme.value(f'{cpu.value:.0f}%')} ({used_cores:.1f} / {cores} Cores)"
        )
    else:
        cpu_cell = f"{console.coloured_bar(theme, None)} unavailable ({cpu.detail})"

    memory = snapshot.memory
    if memory is not None:
        memory_cell = (
            f"{console.coloured_bar(theme, memory.used_ratio)} "
            f"{theme.value(_percent(memory.used_ratio))} "
            f"({format_bytes(memory.used_kib * 1024)} / {format_bytes(memory.total_kib * 1024)})"
        )
    else:
        memory_cell = f"{console.coloured_bar(theme, None)} unavailable"

    disk = snapshot.disk
    if disk is not None:
        disk_cell = (
            f"{console.coloured_bar(theme, disk.used_ratio)} "
            f"{theme.value(_percent(disk.used_ratio))} "
            f"({format_bytes(disk.used_bytes)} / {format_bytes(disk.total_bytes)})"
        )
    else:
        disk_cell = f"{console.coloured_bar(theme, None)} unavailable"

    sessions = data.sessions
    devices = (
        theme.value(_sessions_text(sessions))
        if sessions.available
        else theme.yellow(_sessions_text(sessions))
    )
    return [
        ("CPU", cpu_cell),
        ("RAM", memory_cell),
        ("STORAGE", disk_cell),
        ("ACTIVE DEVICES", devices),
    ]


def _network_rows(data: DashboardData, theme: Theme) -> list[tuple[str, str]]:
    traffic = data.traffic
    if not traffic.available:
        server_rows = [
            ("Daily Download", NOT_MEASURED),
            ("Daily Upload", NOT_MEASURED),
            ("Daily Total", NOT_MEASURED),
            ("Monthly Total", NOT_MEASURED),
            ("Lifetime Total", NOT_MEASURED),
            ("Interface", f"{UNAVAILABLE} ({traffic.detail or 'no sample taken yet'})"),
        ]
    else:
        interface = ", ".join(traffic.interfaces) if traffic.interfaces else "baseline only"
        server_rows = [
            ("Daily Download", theme.value(format_bytes(traffic.today.down_bytes))),
            ("Daily Upload", theme.value(format_bytes(traffic.today.up_bytes))),
            ("Daily Total", theme.value(format_bytes(traffic.today.total_bytes))),
            ("Monthly Total", theme.value(format_bytes(traffic.month.total_bytes))),
            ("Lifetime Total", theme.value(format_bytes(traffic.lifetime.total_bytes))),
            ("Interface", theme.value(interface)),
        ]
    return [*server_rows, *_account_rows(data, theme)]


def _account_rows(data: DashboardData, theme: Theme) -> list[tuple[str, str]]:
    """Per-account figures, kept visibly apart from the server-wide ones."""
    usage = data.usage
    if not usage.samples:
        measured = NOT_MEASURED
    else:
        measured = theme.value(f"{usage.measured_accounts} account(s) measured")
    near = data.quota.warning
    over = data.quota.exhausted
    over_cell = theme.red(f"{len(over)} over quota") if over else theme.value("0 over quota")
    return [
        ("Accounts Measured", measured),
        ("Near Quota", theme.yellow(f"{len(near)} near quota") if near else "0 near quota"),
        ("Over Quota", over_cell),
    ]


def _protocol_rows(data: DashboardData, theme: Theme) -> list[list[str]]:
    rows: list[list[str]] = []
    for status in data.protocols:
        state = status.state_label
        if status.active:
            coloured = theme.green(state)
        elif state == "UNKNOWN":
            coloured = theme.yellow(state)
        else:
            coloured = theme.red(state)
        online = "-" if status.sessions is None else str(status.sessions)
        rows.append(
            [
                status.title,
                coloured,
                str(status.accounts),
                status.port.label(),
                online,
            ]
        )
    return rows


def _protocol_notes(data: DashboardData) -> list[str]:
    notes: list[str] = [
        "Server traffic is measured from interface counters; account figures come from "
        "SSH connections and the Xray StatsService and are never derived from the server total."
    ]
    if any(status.spec.account_protocol is None for status in data.protocols):
        notes.append(
            "SSH-WS and Dropbear share the SSH account list: they are additional "
            "transports for the same Linux credentials, not separate accounts."
        )
    unavailable = [status for status in data.protocols if status.sessions is None]
    if unavailable:
        notes.append(
            "Online: authenticated sessions per protocol. '-' means the source could "
            "not be read (or no source exists); see ONLINE DEVICES / CONNECTIONS."
        )
    inactive = [status for status in data.protocols if not status.active]
    if inactive:
        notes.append(
            "INACTIVE means the service is not running on this host, not that the "
            "protocol is unavailable in DEIZZEN; UNKNOWN means the service state "
            "could not be read and is not a claim either way."
        )
    return notes


def server_panel(
    data: DashboardData, config: Config, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("SERVER INFORMATION", _server_rows(data, config, theme), theme, width)


def performance_panel(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("SYSTEM PERFORMANCE", _performance_rows(data, theme), theme, width)


def network_panel(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("NETWORK PERFORMANCE", _network_rows(data, theme), theme, width)


def protocol_table(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.table(
        ["Protocol", "Status", "Total Accounts", "Port", "Online"],
        _protocol_rows(data, theme),
        theme,
        width,
        title="PROTOCOL & SERVICE STATUS",
        notes=[theme.dim(note) for note in _protocol_notes(data)],
    )


def menu_panel(theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH) -> list[str]:
    lines = console.columns(
        navigation.labels(navigation.MAIN_MENU), theme=theme, width=width - 4, count=2
    )
    lines.append("")
    lines.append(theme.cyan(navigation.MORE_ACTIONS.render()))
    return console.boxed("MAIN MENU", lines, theme, width)


def _problems(data: DashboardData, config: Config) -> list[str]:
    issues = list(data.snapshot.problems())
    if not data.sessions.available:
        issues.append(f"login sessions unavailable ({data.sessions.detail or 'unknown reason'})")
    if not data.traffic.available:
        issues.append("traffic ledger has no sample yet")
    if data.quota.exhausted:
        if config.quota_enforcement:
            issues.append(
                f"{len(data.quota.exhausted)} account(s) over their quota; "
                "run 'deizzen usage sample' to lock them"
            )
        else:
            issues.append(
                f"{len(data.quota.exhausted)} account(s) over their quota; "
                "quota enforcement is disabled in deizzen.yaml"
            )
    if not data.database.healthy:
        issues.append(f"database integrity check reported {data.database.label()}")
    return issues


def render_dashboard(
    data: DashboardData,
    config: Config,
    theme: Theme = PLAIN,
    width: int = console.DEFAULT_WIDTH,
) -> str:
    """Render the whole dashboard as text, ready to print."""
    blocks: list[str] = []

    clock = data.now.astimezone(config.tz).strftime("%H:%M:%S")
    blocks.append(
        "\n".join(
            console.banner(
                "DEIZZEN ORBIT",
                "VPS MANAGEMENT CONSOLE",
                "Online",
                theme,
                width,
                left=f"◷ {clock}",
            )
        )
    )

    blocks.append("\n".join(server_panel(data, config, theme, width)))
    blocks.append("\n".join(performance_panel(data, theme, width)))
    blocks.append("\n".join(network_panel(data, theme, width)))
    blocks.append("\n".join(protocol_table(data, theme, width)))

    problems = _problems(data, config)
    if problems:
        blocks.append(
            "\n".join(
                console.boxed(
                    "COLLECTION PROBLEMS",
                    [theme.yellow(f"- {issue}") for issue in problems],
                    theme,
                    width,
                )
            )
        )

    blocks.append("\n".join(menu_panel(theme, width)))
    status = "  |  ".join(
        [
            theme.dim(f"DB {data.database.label()}"),
            theme.dim(f"TZ {config.timezone}"),
            theme.dim(config.environment),
        ]
    )
    if config.dry_run:
        status += "  |  " + theme.yellow("DRY RUN - no host change will be made")
    blocks.append(
        "\n".join(
            console.boxed(
                "",
                [
                    theme.cyan("★ Powered by DEIZZEN")
                    + "   |   "
                    + theme.cyan("♛ Prepared by DEIZZEN"),
                    status,
                ],
                theme,
                width,
            )
        )
    )
    return "\n\n".join(blocks)
