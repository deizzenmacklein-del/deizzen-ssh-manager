"""Terminal dashboard.

The renderer is a pure function over collected data, so the layout can be tested
without a host. It prints only values that were measured, and marks anything it
does not collect as "not collected in this phase" rather than showing zero.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .config import Config
from .models import AccountStatus
from .services import ServiceStatus
from .system_monitor import SystemSnapshot
from .timeutil import format_local, human_duration
from .validation import format_bytes

BAR_WIDTH = 22
PANEL_GAP = "\n\n"
UNAVAILABLE = "unavailable"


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
    snapshot: SystemSnapshot
    counts: dict[AccountStatus, int]
    services: tuple[ServiceStatus, ...]
    database: DatabaseInfo
    now: datetime


def usage_bar(ratio: float | None, width: int = BAR_WIDTH) -> str:
    """ASCII progress bar; safe in any terminal and any font."""
    if ratio is None:
        return "[" + "-" * width + "]"
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    return "[" + "=" * filled + "-" * (width - filled) + "]"


def _panel(title: str, rows: list[tuple[str, str]]) -> str:
    width = max((len(label) for label, _ in rows), default=0)
    lines = [title]
    lines.extend(f"  {label:<{width}}  {value}" for label, value in rows)
    return "\n".join(lines)


def _uptime(seconds: float | None) -> str:
    if seconds is None:
        return UNAVAILABLE
    return human_duration(dt.timedelta(seconds=seconds))


def _load(load: tuple[float, float, float] | None) -> str:
    if load is None:
        return UNAVAILABLE
    return "  ".join(f"{value:.2f}" for value in load)


def render_dashboard(data: DashboardData, config: Config) -> str:
    snapshot = data.snapshot
    host = snapshot.host
    blocks: list[str] = []

    header = f"DEIZZEN VPS MANAGEMENT   {config.environment}   {format_local(data.now, config.tz)}"
    if config.dry_run:
        header += "   [DRY RUN]"
    blocks.append(header)

    blocks.append(
        _panel(
            "SERVER INFORMATION",
            [
                ("Operating system", host.os_release_name),
                ("Kernel", host.kernel),
                ("Architecture", host.architecture),
                ("Hostname", host.hostname),
                ("Primary domain", config.primary_domain or "not configured"),
                ("Primary address", snapshot.primary_address() or UNAVAILABLE),
                ("Virtualisation", snapshot.virtualization.value or UNAVAILABLE),
                ("Uptime", _uptime(snapshot.uptime_seconds)),
                ("Load average", _load(snapshot.load_average)),
            ],
        )
    )

    cpu_usage = snapshot.cpu_usage
    cpu_value = (
        f"{usage_bar(cpu_usage.value / 100.0)} {cpu_usage.value:5.1f}%   {cpu_usage.detail}"
        if cpu_usage.available and cpu_usage.value is not None
        else f"{usage_bar(None)} {UNAVAILABLE}   {cpu_usage.detail}"
    )
    memory = snapshot.memory
    memory_value = (
        f"{usage_bar(memory.used_ratio)} "
        f"{format_bytes(memory.used_kib * 1024)} / {format_bytes(memory.total_kib * 1024)}"
        if memory is not None
        else f"{usage_bar(None)} {UNAVAILABLE}"
    )
    disk = snapshot.disk
    disk_value = (
        f"{usage_bar(disk.used_ratio)} {format_bytes(disk.used_bytes)} / "
        f"{format_bytes(disk.total_bytes)} on {disk.mount}"
        if disk is not None
        else f"{usage_bar(None)} {UNAVAILABLE}"
    )
    blocks.append(
        _panel(
            "SYSTEM PERFORMANCE",
            [
                ("CPU", f"{host.cpu_model} ({host.cpu_cores} core(s))"),
                ("CPU usage", cpu_value),
                ("Memory", memory_value),
                ("Storage", disk_value),
            ],
        )
    )

    if snapshot.interfaces:
        interface_rows = [
            (
                entry.name,
                f"RX {format_bytes(entry.rx_bytes)}   TX {format_bytes(entry.tx_bytes)}",
            )
            for entry in snapshot.interfaces
        ]
    else:
        interface_rows = [("interfaces", UNAVAILABLE)]
    blocks.append(_panel("NETWORK INTERFACES (totals since boot)", interface_rows))

    counts = data.counts
    account_rows = [
        (
            "SSH",
            "   ".join(
                f"{counts.get(status, 0)} {status.value}"
                for status in (
                    AccountStatus.ACTIVE,
                    AccountStatus.SUSPENDED,
                    AccountStatus.EXPIRED,
                )
            ),
        )
    ]
    deleted = counts.get(AccountStatus.DELETED, 0)
    if deleted:
        account_rows.append(("Records", f"{deleted} deleted (kept for history)"))
    blocks.append(_panel("ACCOUNT OVERVIEW", account_rows))

    service_rows = [
        (
            status.display_name,
            f"{status.state.value}" + (f"  ({status.detail})" if status.detail else ""),
        )
        for status in data.services
    ]
    service_rows.append(("Database", data.database.label()))
    blocks.append(_panel("SERVICE STATUS", service_rows))

    problems = snapshot.problems()
    if problems:
        blocks.append(_panel("COLLECTION PROBLEMS", [("warning", p) for p in problems]))

    blocks.append(
        "Not collected in this phase: per-account traffic, online sessions, "
        "tunnel and proxy protocols (HTTP Custom, VLESS, VMess, Trojan).\n"
        "Run 'deizzen diagnose' for detailed checks."
    )
    return PANEL_GAP.join(blocks)
