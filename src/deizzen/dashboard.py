"""The DEIZZEN ORBIT terminal dashboard.

The look is Cyber-Blue: electric-blue frames, sky-cyan titles, mint live values
and one emoji label per fact. It is phone-first: every panel fills the width of
the terminal and long values wrap inside the frame instead of being cut.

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
from . import theme as palette
from .config import Config
from .console import PLAIN, Theme
from .models import Account, AccountStatus
from .protocols import ProtocolStatus
from .quotas import QuotaSummary
from .receipt import ReceiptContext, build_http_custom_payload, build_nginx_payload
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
    #: The newest SSH accounts, for the compact recent-accounts card.
    recent_accounts: tuple[Account, ...] = ()
    #: The connection facts the ready-payload card needs; ``None`` hides the card.
    receipt: ReceiptContext | None = None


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
    """Mint for a value that was measured, dim for a value that was not.

    Mint means "live value", so it must never be used for a gap.
    """
    return theme.value(value) if value else theme.dim(fallback)


def _server_rows(data: DashboardData, config: Config, theme: Theme) -> list[tuple[str, str]]:
    snapshot = data.snapshot
    host = snapshot.host
    return [
        ("🐧 OS", host.os_release_name),
        ("🔩 Kernel", host.kernel),
        ("🧠 CPU", f"{host.cpu_model} ({theme.value(f'{host.cpu_cores} core(s)')})"),
        ("🌍 Domain", _measured(config.primary_domain, theme, "not configured")),
        ("📍 Public IPv4", _measured(snapshot.primary_address(), theme)),
        ("📍 Public IPv6", _measured(snapshot.ipv6.value, theme, "not available")),
        ("🕒 Uptime", theme.value(_uptime(snapshot.uptime_seconds))),
        ("⚖ Load Average", _load(snapshot.load_average)),
        ("🧱 Virtualisation", snapshot.virtualization.value or UNAVAILABLE),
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
        ("🔥 CPU", cpu_cell),
        ("💾 RAM", memory_cell),
        ("💽 STORAGE", disk_cell),
        ("📱 ACTIVE DEVICES", devices),
    ]


def _network_rows(data: DashboardData, theme: Theme) -> list[tuple[str, str]]:
    traffic = data.traffic
    if not traffic.available:
        server_rows = [
            ("📥 Daily Download", NOT_MEASURED),
            ("📤 Daily Upload", NOT_MEASURED),
            ("📊 Daily Total", NOT_MEASURED),
            ("📊 Monthly Total", NOT_MEASURED),
            ("📊 Lifetime Total", NOT_MEASURED),
            ("🔌 Interface", f"{UNAVAILABLE} ({traffic.detail or 'no sample taken yet'})"),
        ]
    else:
        interface = ", ".join(traffic.interfaces) if traffic.interfaces else "baseline only"
        server_rows = [
            ("📥 Daily Download", theme.value(format_bytes(traffic.today.down_bytes))),
            ("📤 Daily Upload", theme.value(format_bytes(traffic.today.up_bytes))),
            ("📊 Daily Total", theme.value(format_bytes(traffic.today.total_bytes))),
            ("📊 Monthly Total", theme.value(format_bytes(traffic.month.total_bytes))),
            ("📊 Lifetime Total", theme.value(format_bytes(traffic.lifetime.total_bytes))),
            ("🔌 Interface", theme.value(interface)),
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
        ("📈 Accounts Measured", measured),
        ("⚠ Near Quota", theme.yellow(f"{len(near)} near quota") if near else "0 near quota"),
        ("🛑 Over Quota", over_cell),
    ]


def _protocol_rows(data: DashboardData, theme: Theme) -> list[list[str]]:
    rows: list[list[str]] = []
    for status in data.protocols:
        state = status.state_label
        badge = palette.status_badge(state)
        if status.active:
            coloured = theme.green(badge)
        elif state == "UNKNOWN":
            coloured = theme.yellow(badge)
        else:
            coloured = theme.red(badge)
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


def server_panel(
    data: DashboardData, config: Config, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("🌐 SERVER INFORMATION", _server_rows(data, config, theme), theme, width)


def performance_panel(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("💻 SYSTEM PERFORMANCE", _performance_rows(data, theme), theme, width)


def network_panel(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.panel("📡 NETWORK PERFORMANCE", _network_rows(data, theme), theme, width)


def protocol_table(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    return console.table(
        ["Protocol", "Status", "Total Accounts", "Port", "Online"],
        _protocol_rows(data, theme),
        theme,
        width,
        title="📊 PROTOCOL & SERVICE STATUS",
    )


def recent_accounts_panel(
    data: DashboardData, config: Config, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    """A compact card: newest accounts, their status badge and expiry date."""
    if not data.recent_accounts:
        rows = [theme.dim("No SSH account recorded yet.")]
    else:
        rows = []
        for account in data.recent_accounts[:5]:
            state = account.status.value.upper()
            badge = palette.status_badge(state)
            coloured = (
                theme.green(badge)
                if account.status is AccountStatus.ACTIVE
                else theme.yellow(badge)
                if account.status is not AccountStatus.EXPIRED
                else theme.red(badge)
            )
            expiry = account.expires_on.isoformat() if account.expires_on else "never"
            rows.append(f"👤 {account.username}  {coloured}  📅 {expiry}")
    return console.boxed("🔑 RECENT SSH ACCOUNTS", rows, theme, width)


def payload_card(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    """Copy-ready payloads between clean rules, with no side bars.

    The payload must stay on one line so a phone terminal can copy it whole;
    that is why this card is not drawn as a side-barred frame.
    """
    context = data.receipt
    rule = theme.border(palette.divider(width))
    header = theme.heading("🔗 READY PAYLOADS")
    if context is None or context.ssh_ws_port is None:
        reason = (
            "No relay payload yet: set an SSH-WS port first."
            if context is not None
            else "Payloads are shown once the relay port is configured."
        )
        wrapped = [theme.dim(piece) for piece in console.wrap(reason, width)]
        return ["", header, rule, *wrapped, rule]
    return [
        "",
        header,
        rule,
        build_http_custom_payload(context.ssh_ws_path),
        rule,
        build_nginx_payload(),
        rule,
    ]


def menu_panel(theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH) -> list[str]:
    labels = navigation.labels(navigation.MAIN_MENU)
    count = 2 if width >= palette.WIDE_COLUMNS or width >= 78 else 1
    lines = console.columns(labels, theme=theme, width=width - 4, count=count)
    lines.append(console.menu_entry(navigation.MORE_ACTIONS.labelled(), theme))
    return console.boxed("🧭 MAIN MENU", lines, theme, width)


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


def footer_panel(
    data: DashboardData, config: Config, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    parts = [
        f"DB: {data.database.label()}",
        f"TZ: {config.timezone}",
        config.environment,
    ]
    rule = " " + theme.divider("│") + " "
    line = (
        theme.cyan("👑 Powered by DEIZZEN") + rule + rule.join(theme.value(part) for part in parts)
    )
    visible = console.strip_ansi(line)
    # The crown emoji is two columns wide, so wrap one cell early.
    rows = (
        [line]
        if console.visible_len(line) <= width
        else [theme.dim(piece) for piece in console.wrap(visible, max(8, width - 2))]
    )
    if config.dry_run:
        rows.extend(
            theme.yellow(piece)
            for piece in console.wrap("DRY RUN - no host change will be made", width)
        )
    return rows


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
                "🚀 DEIZZEN ORBIT │ VPS CONSOLE",
                "",
                "🟢 ONLINE",
                theme,
                width,
                left=f"🕒 {clock}",
            )
        )
    )

    blocks.append("\n".join(server_panel(data, config, theme, width)))
    blocks.append("\n".join(performance_panel(data, theme, width)))
    blocks.append("\n".join(network_panel(data, theme, width)))
    blocks.append("\n".join(protocol_table(data, theme, width)))
    blocks.append("\n".join(recent_accounts_panel(data, config, theme, width)))

    problems = _problems(data, config)
    if problems:
        blocks.append(
            "\n".join(
                console.boxed(
                    "⚠ COLLECTION PROBLEMS",
                    [theme.yellow(f"- {issue}") for issue in problems],
                    theme,
                    width,
                )
            )
        )

    blocks.append("\n".join(menu_panel(theme, width)))
    payloads = payload_card(data, theme, width)
    if payloads:
        blocks.append("\n".join(payloads))
    blocks.append("\n".join(footer_panel(data, config, theme, width)))
    return "\n\n".join(blocks)
