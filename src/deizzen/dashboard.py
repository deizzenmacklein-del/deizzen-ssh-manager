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
from .models import Account, AccountStatus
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
    #: Newest SSH accounts, shown on the compact dashboard card.
    recent_accounts: tuple[Account, ...] = ()
    #: Host used in the copy-ready payloads. ``None`` means use the configured
    #: domain/payload host; the collector sets the public address when the
    #: configured name does not resolve to this host.
    payload_host: str | None = None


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
        ("🐧 OS", host.os_release_name),
        ("🔩 Kernel", host.kernel),
        ("🧠 CPU", host.cpu_model),
        ("🛠 Cores", theme.value(f"{host.cpu_cores} core(s)")),
        ("🌍 Domain", _measured(config.primary_domain, theme, "not configured")),
        ("📍 Public IPv4", _measured(snapshot.primary_address(), theme)),
        ("📍 Public IPv6", _measured(snapshot.ipv6.value, theme, "not available")),
        ("🕒 Uptime", theme.value(_uptime(snapshot.uptime_seconds))),
        ("📈 Load", _load(snapshot.load_average)),
        ("🖥 Virtualisation", snapshot.virtualization.value or UNAVAILABLE),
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
            ("📥 Download Today", NOT_MEASURED),
            ("📤 Upload Today", NOT_MEASURED),
            ("📊 Daily Total", NOT_MEASURED),
            ("🗓 Monthly Total", NOT_MEASURED),
            ("🔁 Lifetime Total", NOT_MEASURED),
            ("🔌 Interface", f"{UNAVAILABLE} ({traffic.detail or 'no sample taken yet'})"),
        ]
    else:
        interface = ", ".join(traffic.interfaces) if traffic.interfaces else "baseline only"
        server_rows = [
            ("📥 Download Today", theme.value(format_bytes(traffic.today.down_bytes))),
            ("📤 Upload Today", theme.value(format_bytes(traffic.today.up_bytes))),
            ("📊 Daily Total", theme.value(format_bytes(traffic.today.total_bytes))),
            ("🗓 Monthly Total", theme.value(format_bytes(traffic.month.total_bytes))),
            ("🔁 Lifetime Total", theme.value(format_bytes(traffic.lifetime.total_bytes))),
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
        ("👥 Accounts Measured", measured),
        ("🚨 Near Quota", theme.yellow(f"{len(near)} near quota") if near else "0 near quota"),
        ("🚫 Over Quota", over_cell),
    ]


def _protocol_rows(data: DashboardData, theme: Theme) -> list[list[str]]:
    rows: list[list[str]] = []
    for status in data.protocols:
        state = status.state_label
        if status.active:
            coloured = theme.green(f"🟢 {state}")
        elif state == "UNKNOWN":
            coloured = theme.yellow(f"🟡 {state}")
        else:
            coloured = theme.red(f"🔴 {state}")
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


def _account_badge(account: Account, theme: Theme) -> str:
    if account.status is AccountStatus.ACTIVE:
        return theme.green("🟢 active")
    if account.status is AccountStatus.SUSPENDED:
        return theme.yellow("🟡 suspended")
    if account.status is AccountStatus.EXPIRED:
        return theme.red("🔴 expired")
    if account.status is AccountStatus.PENDING:
        return theme.yellow("🟡 pending")
    return theme.dim(account.status.value)


def recent_accounts_panel(
    data: DashboardData, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    """The newest SSH accounts as a compact, phone-readable card."""
    accounts = data.recent_accounts[:5]
    if not accounts:
        return console.boxed(
            "🔑 RECENT SSH ACCOUNTS",
            ["No SSH accounts yet. Create one from the SSH ACCOUNT MANAGEMENT menu."],
            theme,
            width,
        )
    rows: list[list[str]] = []
    for account in accounts:
        expiry = account.expires_on.isoformat() if account.expires_on else "never"
        rows.append([account.username, _account_badge(account, theme), expiry])
    return console.table(
        ["Username", "Status", "Expires"],
        rows,
        theme,
        width,
        title="🔑 RECENT SSH ACCOUNTS",
    )


def _payload_host(data: DashboardData, config: Config) -> str | None:
    if data.payload_host:
        return data.payload_host
    return config.effective_payload_host or config.primary_domain or data.snapshot.primary_address()


def ready_payloads_block(
    data: DashboardData, config: Config, theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH
) -> list[str]:
    """Both copy-ready payloads, outside a frame so Termux can copy them cleanly."""
    from .receipt import build_http_custom_payload, build_nginx_payload

    host = _payload_host(data, config)
    relay_port = config.ssh_ws_port or config.nginx_port or 80
    ws_port = config.nginx_port if config.nginx_enabled else relay_port
    rule = theme.dim("─" * max(20, width))
    lines = [theme.cyan("🔗 READY PAYLOADS")]
    if not host:
        lines.append(theme.yellow("unavailable: no primary domain or public address is configured"))
        return lines
    payloads = (
        (
            "📥 Payload 1 — GET WebSocket",
            ws_port,
            build_http_custom_payload(host, config.ssh_ws_path),
        ),
        (
            "🔁 Payload 2 — CONNECT :GET",
            relay_port,
            # Nginx's standard HTTP module does not proxy CONNECT; this payload
            # must target the relay listener itself.
            build_nginx_payload(host, relay_port),
        ),
    )
    clipped = False
    for label, port, payload in payloads:
        if console.visible_len(payload) > width:
            payload = payload[: max(0, width - 1)] + "…"
            clipped = True
        lines.append(rule)
        lines.extend(console.wrap(theme.label(label), width))
        lines.append(theme.dim(f"port {port}"))
        lines.append(payload)
    lines.append(rule)
    if clipped:
        note = "Compact view; the full copy-ready payload is printed on the account receipt."
        lines.extend(theme.dim(piece) for piece in console.wrap(note, width))
    return lines


_MENU_ICONS: dict[str, str] = {
    "ssh": "🔐",
    "protocol:trojan": "🔷",
    "protocol:vless": "🚀",
    "protocol:vmess": "💎",
    "engagement": "📈",
    "server": "🌐",
    "bandwidth": "📊",
    "online": "👥",
    "diagnostics": "🔧",
    "backup": "📦",
    "settings": "🔒",
    "exit": "🚪",
    "more": "🌟",
}


def menu_lines(theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH) -> list[str]:
    """The unchanged main menu, with the reference icons and two columns."""
    labels = []
    for option in navigation.MAIN_MENU:
        prefix = f"[{int(option.key):02d}]"
        labels.append(option.render().replace(prefix, f"{prefix} {_MENU_ICONS[option.action]}", 1))
    lines = console.columns(tuple(labels), theme=theme, width=width - 4, count=2)
    lines.append("")
    lines.append(theme.cyan(navigation.MORE_ACTIONS.render().replace("[L]", "[L] 🌟", 1)))
    return lines


def menu_panel(theme: Theme = PLAIN, width: int = console.DEFAULT_WIDTH) -> list[str]:
    return console.boxed("🧭 MAIN MENU", menu_lines(theme, width), theme, width)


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
        title="📊 PROTOCOL & SERVICE STATUS",
    )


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
                "🚀 DEIZZEN ORBIT │ VPS CONSOLE",
                "",
                "ONLINE",
                theme,
                width,
                left=f"◷ {clock}",
            )
        )
    )

    blocks.append("\n".join(server_panel(data, config, theme, width)))
    blocks.append("\n".join(performance_panel(data, theme, width)))
    blocks.append("\n".join(network_panel(data, theme, width)))
    blocks.append(
        "\n".join(
            console.wrap(
                theme.dim(
                    "Server traffic is measured from interface counters; account figures "
                    "come from SSH and Xray and are never derived from the server total."
                ),
                width,
            )
        )
    )
    blocks.append("\n".join(protocol_table(data, theme, width)))
    blocks.append("\n".join(recent_accounts_panel(data, theme, width)))
    blocks.append("\n".join(ready_payloads_block(data, config, theme, width)))

    problems = _problems(data, config)
    if problems:
        blocks.append(
            "\n".join(
                console.boxed(
                    "🩺 COLLECTION PROBLEMS",
                    [theme.yellow(f"- {issue}") for issue in problems],
                    theme,
                    width,
                )
            )
        )

    blocks.append("\n".join(menu_panel(theme, width)))
    db_state = "OK" if data.database.healthy else "PROBLEM"
    status = "  │  ".join(
        [
            theme.cyan("👑 Powered by DEIZZEN"),
            theme.dim(f"DB: {db_state}"),
            theme.dim(f"TZ: {config.timezone}"),
        ]
    )
    if config.dry_run:
        status += "  │  " + theme.yellow("DRY RUN - no host change will be made")
    blocks.append("\n".join(console.boxed("", [status], theme, width)))
    return "\n\n".join(blocks)
