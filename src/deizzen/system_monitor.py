"""Read-only host monitoring.

Every value the dashboard shows comes from here, and every field is either a
real measurement or explicitly unavailable. There is no sample data and no
guessed value: a collector that cannot read its source returns a
:class:`Reading` with ``value=None`` and a reason, and the dashboard prints
"unavailable" instead of a number.

Parsers are kept separate from the file reads so they can be tested against
fixed inputs, including the malformed and empty cases that broke earlier
implementations.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .errors import BackendError
from .run import Command, CommandRunner

PROC_STAT = Path("/proc/stat")
PROC_MEMINFO = Path("/proc/meminfo")
PROC_UPTIME = Path("/proc/uptime")
PROC_LOADAVG = Path("/proc/loadavg")
PROC_CPUINFO = Path("/proc/cpuinfo")
PROC_NET_DEV = Path("/proc/net/dev")
OS_RELEASE = Path("/etc/os-release")


@dataclass(frozen=True)
class Reading:
    """A measurement together with where it came from."""

    value: float | None
    source: str
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.value is not None

    @classmethod
    def of(cls, value: float, source: str, detail: str = "") -> Reading:
        return cls(value=value, source=source, detail=detail)

    @classmethod
    def unavailable(cls, source: str, detail: str) -> Reading:
        return cls(value=None, source=source, detail=detail)


@dataclass(frozen=True)
class TextReading:
    """A textual measurement (an address, a virtualisation type) with its source."""

    value: str | None
    source: str
    detail: str = ""

    @property
    def available(self) -> bool:
        return bool(self.value)

    @classmethod
    def of(cls, value: str, source: str, detail: str = "") -> TextReading:
        return cls(value=value, source=source, detail=detail)

    @classmethod
    def unavailable(cls, source: str, detail: str) -> TextReading:
        return cls(value=None, source=source, detail=detail)


# --------------------------------------------------------------------------- #
# CPU
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CpuTimes:
    busy: int
    idle: int

    @property
    def total(self) -> int:
        return self.busy + self.idle


def parse_proc_stat(text: str) -> CpuTimes | None:
    """Parse the aggregate ``cpu`` line of /proc/stat.

    Returns ``None`` for empty, truncated or unexpected content instead of
    raising: an unreadable /proc entry must never crash the dashboard.
    """
    for raw in text.splitlines():
        parts = raw.split()
        if not parts or parts[0] != "cpu":
            continue
        try:
            values = [int(part) for part in parts[1:8]]
        except ValueError:
            return None
        if len(values) < 4:
            return None
        user, nice, system, idle = values[0], values[1], values[2], values[3]
        iowait = values[4] if len(values) > 4 else 0
        irq = values[5] if len(values) > 5 else 0
        softirq = values[6] if len(values) > 6 else 0
        busy = user + nice + system + irq + softirq
        return CpuTimes(busy=busy, idle=idle + iowait)
    return None


def cpu_busy_ratio(before: CpuTimes, after: CpuTimes) -> float | None:
    """Share of non-idle time between two samples, as 0.0-1.0."""
    total_delta = after.total - before.total
    if total_delta <= 0:
        return None
    busy_delta = after.busy - before.busy
    if busy_delta < 0:
        return None
    return max(0.0, min(1.0, busy_delta / total_delta))


def read_cpu_usage(path: Path = PROC_STAT, interval: float = 0.2) -> Reading:
    """Sample /proc/stat twice and report busy CPU percentage."""
    try:
        first = parse_proc_stat(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        return Reading.unavailable(str(path), f"cannot read: {exc}")
    if first is None:
        return Reading.unavailable(str(path), "unexpected /proc/stat content")
    time.sleep(interval)
    try:
        second = parse_proc_stat(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        return Reading.unavailable(str(path), f"cannot read: {exc}")
    if second is None:
        return Reading.unavailable(str(path), "unexpected /proc/stat content")
    ratio = cpu_busy_ratio(first, second)
    if ratio is None:
        return Reading.unavailable(str(path), "no CPU time elapsed between samples")
    return Reading.of(ratio * 100.0, str(path), f"sampled over {interval:.2f}s")


# --------------------------------------------------------------------------- #
# Memory, disk, uptime, load
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class MemoryInfo:
    total_kib: int
    available_kib: int

    @property
    def used_kib(self) -> int:
        return max(0, self.total_kib - self.available_kib)

    @property
    def used_ratio(self) -> float:
        return self.used_kib / self.total_kib if self.total_kib else 0.0


def parse_meminfo(text: str) -> MemoryInfo | None:
    values: dict[str, int] = {}
    for raw in text.splitlines():
        key, _, rest = raw.partition(":")
        field_name = key.strip()
        if not field_name:
            continue
        parts = rest.split()
        if not parts:
            continue
        try:
            values[field_name] = int(parts[0])
        except ValueError:
            continue
    total = values.get("MemTotal")
    available = values.get("MemAvailable")
    if available is None and "MemFree" in values:
        available = values["MemFree"] + values.get("Buffers", 0) + values.get("Cached", 0)
    if not total or available is None:
        return None
    return MemoryInfo(total_kib=total, available_kib=available)


def read_memory(path: Path = PROC_MEMINFO) -> MemoryInfo | None:
    try:
        return parse_meminfo(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


@dataclass(frozen=True)
class DiskInfo:
    mount: str
    total_bytes: int
    used_bytes: int
    free_bytes: int

    @property
    def used_ratio(self) -> float:
        return self.used_bytes / self.total_bytes if self.total_bytes else 0.0


def read_disk(mount: str = "/") -> DiskInfo | None:
    try:
        usage = shutil.disk_usage(mount)
    except OSError:
        return None
    return DiskInfo(
        mount=mount,
        total_bytes=usage.total,
        used_bytes=usage.used,
        free_bytes=usage.free,
    )


def read_uptime_seconds(path: Path = PROC_UPTIME) -> float | None:
    try:
        first = path.read_text(encoding="utf-8", errors="replace").split()
    except OSError:
        return None
    if not first:
        return None
    try:
        return float(first[0])
    except ValueError:
        return None


def read_load_average(path: Path = PROC_LOADAVG) -> tuple[float, float, float] | None:
    try:
        parts = path.read_text(encoding="utf-8", errors="replace").split()
    except OSError:
        return None
    if len(parts) < 3:
        return None
    try:
        return (float(parts[0]), float(parts[1]), float(parts[2]))
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Host identity
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class HostInfo:
    os_name: str
    os_version: str
    os_id: str
    kernel: str
    architecture: str
    hostname: str
    cpu_model: str
    cpu_cores: int

    @property
    def os_release_name(self) -> str:
        """PRETTY_NAME when the host provides one, otherwise name and release."""
        return self.os_name or f"{self.os_id} {self.os_version}".strip()


def parse_os_release(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def parse_cpu_model(text: str) -> str:
    for raw in text.splitlines():
        key, _, value = raw.partition(":")
        if key.strip().lower() in {"model name", "hardware", "processor"} and value.strip():
            candidate = value.strip()
            if candidate.lower().startswith("arm") or not candidate.isdigit():
                return candidate
    return "unknown"


def read_host_info(
    os_release: Path = OS_RELEASE,
    cpuinfo: Path = PROC_CPUINFO,
) -> HostInfo:
    release: dict[str, str] = {}
    try:
        release = parse_os_release(os_release.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        release = {}
    cpu_model = "unknown"
    with contextlib.suppress(OSError):
        cpu_model = parse_cpu_model(cpuinfo.read_text(encoding="utf-8", errors="replace"))
    uname = os.uname()
    return HostInfo(
        os_name=release.get("PRETTY_NAME") or release.get("NAME") or "unknown",
        os_version=release.get("VERSION_ID", "unknown"),
        os_id=release.get("ID", "unknown"),
        kernel=uname.release,
        architecture=uname.machine,
        hostname=uname.nodename,
        cpu_model=cpu_model,
        cpu_cores=os.cpu_count() or 1,
    )


# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class InterfaceCounters:
    name: str
    rx_bytes: int
    tx_bytes: int


def parse_net_dev(text: str) -> list[InterfaceCounters]:
    counters: list[InterfaceCounters] = []
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        name, _, rest = raw.partition(":")
        fields = rest.split()
        if len(fields) < 9:
            continue
        try:
            counters.append(
                InterfaceCounters(
                    name=name.strip(), rx_bytes=int(fields[0]), tx_bytes=int(fields[8])
                )
            )
        except ValueError:
            continue
    return counters


def read_interfaces(path: Path = PROC_NET_DEV) -> list[InterfaceCounters]:
    try:
        return parse_net_dev(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


LOOPBACK = "lo"


def external_interfaces(path: Path = PROC_NET_DEV) -> list[InterfaceCounters]:
    return [entry for entry in read_interfaces(path) if entry.name != LOOPBACK]


def primary_ip(runner: CommandRunner) -> TextReading:
    """Local address of the default route.

    Labelled as a local address, not a verified public address: DEIZZEN does not
    call an external service to confirm it.
    """
    try:
        result = runner.run(
            Command.of("ip", "-4", "route", "get", "1.1.1.1", description="resolve primary address")
        )
    except BackendError as exc:
        return TextReading.unavailable("ip route", str(exc))
    if not result.ok:
        return TextReading.unavailable("ip route", result.output() or "ip route failed")
    parts = result.stdout.split()
    for index, part in enumerate(parts):
        if part == "src" and index + 1 < len(parts):
            return TextReading.of(parts[index + 1], "ip route")
    return TextReading.unavailable("ip route", "no source address in default route")


def primary_ipv6(runner: CommandRunner) -> TextReading:
    """The first global IPv6 address the host has bound, if any.

    Read from the host's own addressing, not from an external service, so it is
    the address this machine believes it owns. ``fe80::`` link-local addresses
    are skipped because they are not reachable from the internet.
    """
    try:
        result = runner.run(
            Command.of(
                "ip",
                "-6",
                "addr",
                "show",
                "scope",
                "global",
                description="resolve IPv6 address",
            )
        )
    except BackendError as exc:
        return TextReading.unavailable("ip -6 addr", str(exc))
    if not result.ok:
        return TextReading.unavailable("ip -6 addr", result.output() or "ip -6 addr failed")
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line.startswith("inet6 "):
            continue
        candidate = line.split()[1].split("/")[0]
        if candidate and not candidate.lower().startswith("fe80"):
            return TextReading.of(candidate, "ip -6 addr")
    return TextReading.unavailable("ip -6 addr", "no global IPv6 address configured")


def virtualization(runner: CommandRunner) -> TextReading:
    if shutil.which("systemd-detect-virt") is None:
        return TextReading.unavailable("systemd-detect-virt", "not installed")
    try:
        result = runner.run(Command.of("systemd-detect-virt", description="detect virtualisation"))
    except BackendError as exc:
        return TextReading.unavailable("systemd-detect-virt", str(exc))
    value = result.stdout.strip()
    if not result.ok or not value or value == "none":
        return TextReading.unavailable("systemd-detect-virt", value or "not detected")
    return TextReading.of(value, "systemd-detect-virt")


# --------------------------------------------------------------------------- #
# Snapshot
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SystemSnapshot:
    host: HostInfo
    cpu_usage: Reading
    memory: MemoryInfo | None
    disk: DiskInfo | None
    uptime_seconds: float | None
    load_average: tuple[float, float, float] | None
    addresses: TextReading = field(
        default_factory=lambda: TextReading.unavailable("ip route", "skipped")
    )
    virtualization: TextReading = field(
        default_factory=lambda: TextReading.unavailable("systemd-detect-virt", "skipped")
    )
    ipv6: TextReading = field(
        default_factory=lambda: TextReading.unavailable("ip -6 addr", "skipped")
    )
    interfaces: tuple[InterfaceCounters, ...] = ()

    def problems(self) -> list[str]:
        issues: list[str] = []
        if not self.cpu_usage.available:
            issues.append(f"CPU usage unavailable ({self.cpu_usage.detail})")
        if self.memory is None:
            issues.append("memory information unavailable")
        if self.disk is None:
            issues.append("disk information unavailable")
        if self.uptime_seconds is None:
            issues.append("uptime unavailable")
        if not self.addresses.available:
            issues.append(f"primary address unavailable ({self.addresses.detail})")
        return issues

    def primary_address(self) -> str | None:
        return self.addresses.value


def collect_snapshot(
    runner: CommandRunner,
    mounts: Iterable[str] = ("/",),
    cpu_interval: float = 0.2,
    include_host_commands: bool = True,
) -> SystemSnapshot:
    """Gather everything the dashboard needs from the local host."""
    mount = next(iter(mounts), "/")
    addresses = (
        primary_ip(runner)
        if include_host_commands
        else TextReading.unavailable("ip route", "skipped in this mode")
    )
    virt = (
        virtualization(runner)
        if include_host_commands
        else TextReading.unavailable("systemd-detect-virt", "skipped in this mode")
    )
    ipv6 = (
        primary_ipv6(runner)
        if include_host_commands
        else TextReading.unavailable("ip -6 addr", "skipped in this mode")
    )
    return SystemSnapshot(
        host=read_host_info(),
        cpu_usage=read_cpu_usage(interval=cpu_interval),
        memory=read_memory(),
        disk=read_disk(mount),
        uptime_seconds=read_uptime_seconds(),
        load_average=read_load_average(),
        addresses=addresses,
        virtualization=virt,
        ipv6=ipv6,
        interfaces=tuple(external_interfaces()),
    )
