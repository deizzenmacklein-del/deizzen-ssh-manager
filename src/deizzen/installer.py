"""Installer and upgrade workflow for Ubuntu 22.04 and 24.04.

The shell entry point (``scripts/install.sh``) only bootstraps this module and,
when the operator allows it, installs distribution packages. Everything that
decides whether the host is supported, writes files or initialises the database
lives here so it can be tested without a booted VPS.

Supported platforms are Ubuntu 22.04 LTS and 24.04 LTS only. This module owns
the core tree (directories, virtual environment, configuration, database and
launcher). The optional runtime components are installed by ``deizzen setup``,
which the shell wrapper calls only for the components the administrator chose.
The installer never overwrites an existing configuration file, never deletes the
database and never touches an unrelated service.

The module deliberately imports only the standard library and small DEIZZEN
modules that do not need PyYAML: it runs on the distribution Python before the
virtual environment (and PyYAML) exists.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path

from . import __version__, migrations
from .database import Database
from .errors import DeizzenError, ValidationError
from .netcheck import Answer, DomainCheck, check_domain
from .run import Command, CommandResult, CommandRunner, SubprocessRunner
from .system_monitor import primary_ip, primary_ipv6
from .timeutil import utcnow
from .validation import validate_domain

SUPPORTED_OS = {"22.04": "Ubuntu 22.04 LTS", "24.04": "Ubuntu 24.04 LTS"}
SUPPORTED_ARCH = frozenset({"x86_64", "aarch64"})
MIN_DISK_BYTES = 512 * 1024 * 1024
MIN_MEMORY_KB = 256 * 1024
REQUIRED_COMMANDS = (
    "useradd",
    "usermod",
    "userdel",
    "chpasswd",
    "chage",
    "ss",
    "systemctl",
    "sshd",
)
#: Only reported, never changed. A listener on one of these ports is a conflict
#: the operator must resolve; the installer does not stop the process.
WATCHED_PORTS = (22, 80, 443)

#: The default 60-second command deadline is right for an account operation but
#: too short for ``python -m venv`` and pip on a slow VPS or mirror. Those two
#: steps get this longer deadline; every other installer command keeps the
#: short one so a hung ``ss`` or ``systemctl`` cannot stall the run.
INSTALL_COMMAND_TIMEOUT = 900.0

#: Defaults and safe fallbacks for the listeners ORBIT owns. The first item is
#: the preferred port; the rest are tried in order when it is already occupied.
#: 80 is skipped when an HTTP-01 certificate is planned, because the challenge
#: (or the web server that serves it) needs port 80 and later renewals repeat it.
SSH_WS_CANDIDATES = (80, 8080, 2082, 8880, 8081)
SSH_WS_LISTENER_CANDIDATES = (10022, 10023, 10024, 10025)
DROPBEAR_CANDIDATES = (2222, 2223, 2022, 4022, 22222)
NGINX_CANDIDATES = (443, 8446, 8447, 8448, 9443)
XRAY_CANDIDATES = {
    "trojan": (8443, 9443, 10443),
    "vless": (8444, 9444, 10444),
    "vmess": (8445, 9445, 10445),
}
XRAY_API_CANDIDATES = tuple(range(10085, 10096))


class CheckStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class Check:
    name: str
    status: CheckStatus
    detail: str

    def line(self) -> str:
        return f"{self.status.value:<5} {self.name:<26} {self.detail}"


@dataclass(frozen=True)
class PreflightReport:
    checks: tuple[Check, ...]

    @property
    def failed(self) -> bool:
        return any(check.status is CheckStatus.FAIL for check in self.checks)

    @property
    def warnings(self) -> tuple[Check, ...]:
        return tuple(check for check in self.checks if check.status is CheckStatus.WARN)

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT installation preflight", ""]
        lines.extend(check.line() for check in self.checks)
        failures = sum(1 for check in self.checks if check.status is CheckStatus.FAIL)
        warnings = len(self.warnings)
        lines.append("")
        lines.append(f"Summary: {failures} failed, {warnings} warning(s)")
        return "\n".join(lines)


@dataclass(frozen=True)
class InstallPaths:
    app_dir: Path = Path("/opt/deizzen")
    config_dir: Path = Path("/etc/deizzen")
    state_dir: Path = Path("/var/lib/deizzen")
    log_dir: Path = Path("/var/log/deizzen")
    secrets_dir: Path = Path("/etc/deizzen/secrets")
    bin_dir: Path = Path("/usr/local/bin")
    systemd_dir: Path = Path("/etc/systemd/system")

    @property
    def config_file(self) -> Path:
        return self.config_dir / "deizzen.yaml"

    @property
    def database_file(self) -> Path:
        return self.state_dir / "database" / "deizzen.db"

    @property
    def launcher(self) -> Path:
        return self.bin_dir / "deizzen"

    def under(self, root: Path) -> InstallPaths:
        """Redirect every absolute path below a test prefix."""
        return InstallPaths(
            app_dir=root / self.app_dir.relative_to("/"),
            config_dir=root / self.config_dir.relative_to("/"),
            state_dir=root / self.state_dir.relative_to("/"),
            log_dir=root / self.log_dir.relative_to("/"),
            secrets_dir=root / self.secrets_dir.relative_to("/"),
            bin_dir=root / self.bin_dir.relative_to("/"),
            systemd_dir=root / self.systemd_dir.relative_to("/"),
        )


@dataclass(frozen=True)
class RequestedPorts:
    """Ports the administrator asked for; ``None`` means choose a free default."""

    ssh_ws: int | None = None
    ssh_ws_listener: int | None = None
    trojan: int | None = None
    vless: int | None = None
    vmess: int | None = None
    xray_api: int | None = None
    dropbear: int | None = None
    nginx: int | None = None


@dataclass(frozen=True)
class InstallPorts:
    """The listeners the installer writes into ``deizzen.yaml``."""

    ssh_ws: int = 80
    ssh_ws_listener: int = 10022
    xray_trojan: int = 8443
    xray_vless: int = 8444
    xray_vmess: int = 8445
    xray_api: int = 10085
    dropbear: int = 2222
    warnings: tuple[str, ...] = ()
    nginx: int = 443

    def rows(self) -> tuple[tuple[str, str], ...]:
        return (
            ("SSH-WS public", str(self.ssh_ws)),
            ("SSH-WS sshd", f"127.0.0.1:{self.ssh_ws_listener}"),
            ("Dropbear", str(self.dropbear)),
            ("Nginx TLS", str(self.nginx)),
            ("Trojan", str(self.xray_trojan)),
            ("VLESS", str(self.xray_vless)),
            ("VMess", str(self.xray_vmess)),
            ("Xray API", f"127.0.0.1:{self.xray_api}"),
        )

    def line(self) -> str:
        return ", ".join(f"{role} {port}" for role, port in self.rows())


@dataclass(frozen=True)
class InstallOptions:
    source: Path
    paths: InstallPaths = field(default_factory=InstallPaths)
    domain: str | None = None
    timezone: str = "UTC"
    upgrade: bool = False
    dry_run: bool = False
    force_config: bool = False
    requested_ports: RequestedPorts = field(default_factory=RequestedPorts)
    #: Use 8080 rather than 80 for SSH-WS so an HTTP-01 certificate (webroot or
    #: standalone) can keep port 80 for its challenge and renewal runs.
    http_challenge: bool = False


@dataclass(frozen=True)
class InstallReport:
    version: str
    paths: InstallPaths
    domain: str | None = None
    created: tuple[Path, ...] = ()
    preserved: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    schema: int = 0
    safety_copy: Path | None = None
    warnings: tuple[str, ...] = ()
    dry_run: bool = False
    ports: InstallPorts = field(default_factory=InstallPorts)
    dns: DomainCheck | None = None

    def render(self) -> str:
        lines = [
            "DEIZZEN ORBIT installation",
            f"  version : {self.version}",
            f"  config  : {self.paths.config_file}",
            f"  data    : {self.paths.state_dir}",
            f"  launcher: {self.paths.launcher}",
            f"  schema  : {self.schema}",
            "  domain  : " + (self.domain or "not configured (use 'deizzen domain set <name>')"),
            f"  ports   : {self.ports.line()}",
        ]
        if self.dns is not None:
            lines.append(f"  dns     : {self.dns.summary()}")
        if self.dry_run:
            lines.append("DRY RUN: no file was written and no database was changed.")
        for path in self.created:
            lines.append(f"  created : {path}")
        for path in self.preserved:
            lines.append(f"  kept    : {path}")
        if self.safety_copy is not None:
            lines.append(f"  safety  : {self.safety_copy}")
        for command in self.commands:
            lines.append(f"  run     : {command}")
        for warning in self.warnings:
            lines.append(f"  warning : {warning}")
        lines.append("")
        lines.append("Next steps:")
        lines.append(
            "  1. deizzen setup --xray --relay --dropbear --schedule   (runtime components)"
        )
        lines.append("  2. deizzen diagnose                          (read-only health checks)")
        lines.append("  3. deizzen admin add <name> --role owner")
        lines.append("  4. deizzen login")
        lines.append("  5. deizzen                                   (open the dashboard)")
        return "\n".join(lines)


class InstallError(DeizzenError):
    """The host is not suitable, or a required installation step failed."""


def parse_os_release(text: str) -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line or line.strip().startswith("#"):
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values.get("ID", ""), values.get("VERSION_ID", "")


def read_os_release(path: Path = Path("/etc/os-release")) -> tuple[str, str]:
    try:
        return parse_os_release(path.read_text(encoding="utf-8"))
    except OSError:
        return "", ""


def _python_ok(version: tuple[int, int]) -> bool:
    return version in {(3, 10), (3, 11), (3, 12)}


def _disk_free(path: Path) -> int:
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        return shutil.disk_usage(probe).free
    except OSError:
        return 0


def _memory_kb(path: Path = Path("/proc/meminfo")) -> int:
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return 0


def _listening_ports() -> dict[int, str]:
    """Read /proc/net/tcp{,6} without running a command or needing root."""
    ports: dict[int, str] = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":  # 0A == LISTEN
                continue
            local = fields[1]
            try:
                port = int(local.rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            ports.setdefault(port, "listening")
    return ports


def _port_owner(occupied: Mapping[int, str], port: int) -> str:
    owner = occupied.get(port, "")
    return owner if owner and owner != "listening" else "another process"


def _pick_port(
    label: str,
    candidates: Sequence[int],
    occupied: Mapping[int, str],
    chosen: set[int],
    requested: int | None,
) -> tuple[int, str | None]:
    """Return one free port and a warning when the preferred one was taken."""
    if requested is not None:
        if not 1 <= requested <= 65535:
            raise InstallError(f"{label}: port {requested} is not between 1 and 65535")
        if requested in occupied:
            raise InstallError(
                f"{label}: port {requested} is already in use by "
                f"{_port_owner(occupied, requested)}; choose another port"
            )
        if requested in chosen:
            raise InstallError(f"{label}: port {requested} is already assigned to another role")
        return requested, None
    for port in candidates:
        if port not in occupied and port not in chosen:
            if port != candidates[0]:
                return port, (
                    f"{label}: port {candidates[0]} is already in use by "
                    f"{_port_owner(occupied, candidates[0])}; using {port}"
                )
            return port, None
    raise InstallError(
        f"{label}: none of the candidate ports ({', '.join(str(p) for p in candidates)}) is free"
    )


def select_installation_ports(
    occupied: Mapping[int, str],
    requested: RequestedPorts | None = None,
    *,
    http_challenge: bool = False,
) -> InstallPorts:
    """Choose one free listener for every ORBIT role.

    Preferred ports are kept when they are free. An occupied preferred port is
    replaced by the next candidate with a warning; an explicitly requested busy
    port is a hard error, because the operator named it deliberately.
    """
    wanted = requested or RequestedPorts()
    ws_candidates: Sequence[int] = SSH_WS_CANDIDATES
    if http_challenge:
        if wanted.ssh_ws == 80:
            raise InstallError(
                "SSH-WS: port 80 must stay free for the HTTP-01 certificate; "
                "choose another --ssh-ws-port"
            )
        ws_candidates = tuple(port for port in SSH_WS_CANDIDATES if port != 80)
        if not ws_candidates:
            raise InstallError("SSH-WS: no candidate port outside 80 is configured")
    chosen: set[int] = set()
    warnings: list[str] = []
    ssh_ws, warning = _pick_port("SSH-WS", ws_candidates, occupied, chosen, wanted.ssh_ws)
    chosen.add(ssh_ws)
    if warning:
        warnings.append(warning)
    if http_challenge and ssh_ws == 80:  # pragma: no cover - guarded above
        raise InstallError("SSH-WS: port 80 is reserved for the HTTP-01 certificate")
    listener, warning = _pick_port(
        "SSH-WS sshd listener",
        SSH_WS_LISTENER_CANDIDATES,
        occupied,
        chosen,
        wanted.ssh_ws_listener,
    )
    chosen.add(listener)
    if warning:
        warnings.append(warning)
    dropbear, warning = _pick_port(
        "Dropbear", DROPBEAR_CANDIDATES, occupied, chosen, wanted.dropbear
    )
    chosen.add(dropbear)
    if warning:
        warnings.append(warning)
    nginx_port, warning = _pick_port("Nginx TLS", NGINX_CANDIDATES, occupied, chosen, wanted.nginx)
    chosen.add(nginx_port)
    if warning:
        warnings.append(warning)
    proxies: dict[str, int] = {}
    for protocol, field_name in (
        ("trojan", "trojan"),
        ("vless", "vless"),
        ("vmess", "vmess"),
    ):
        port, warning = _pick_port(
            f"Xray {protocol}",
            XRAY_CANDIDATES[protocol],
            occupied,
            chosen,
            getattr(wanted, field_name),
        )
        chosen.add(port)
        proxies[protocol] = port
        if warning:
            warnings.append(warning)
    api, warning = _pick_port(
        "Xray API",
        XRAY_API_CANDIDATES,
        occupied,
        chosen,
        wanted.xray_api,
    )
    chosen.add(api)
    if warning:
        warnings.append(warning)
    return InstallPorts(
        ssh_ws=ssh_ws,
        ssh_ws_listener=listener,
        xray_trojan=proxies["trojan"],
        xray_vless=proxies["vless"],
        xray_vmess=proxies["vmess"],
        xray_api=api,
        dropbear=dropbear,
        nginx=nginx_port,
        warnings=tuple(warnings),
    )


def _listening_ports_with_owners(runner: CommandRunner) -> dict[int, str]:
    """Read owners from ``ss`` when possible, falling back to ``/proc``.

    The installer runs as root, so ``ss -p`` can name the process that owns a
    busy port. The owner is used only in a refusal/warning message; a missing
    owner is reported as "another process" rather than guessed.
    """
    try:
        result = runner.run(
            Command.of(
                "ss",
                "-H",
                "-ltnp",
                description="list listeners before choosing ORBIT ports",
                env={"LC_ALL": "C"},
            )
        )
    except DeizzenError:
        return _listening_ports()
    if not result.ok:
        return _listening_ports()
    owners: dict[int, str] = {}
    for raw in result.stdout.splitlines():
        fields = raw.split()
        if len(fields) < 4 or fields[0] != "LISTEN":
            continue
        local = fields[3]
        port_text = local.rsplit(":", 1)[-1]
        if not port_text.isdigit():
            continue
        port = int(port_text)
        process = ""
        match = re.search(r'users:\(\("(?P<name>[^"]+)"', raw)
        if match:
            process = match.group("name")
        owners[port] = process or "another process"
    return owners or _listening_ports()


def _config_settings(path: Path) -> dict[str, str]:
    """Read the simple scalar settings the installer needs, without PyYAML."""
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        value = value.split("#", 1)[0].strip().strip('"').strip("'")
        if value:
            values[key.strip()] = value
    return values


def _ports_from_config(path: Path) -> InstallPorts:
    values = _config_settings(path)
    defaults = InstallPorts()
    api_port = defaults.xray_api
    api_text = values.get("xray_api", "")
    if ":" in api_text and api_text.rsplit(":", 1)[1].isdigit():
        api_port = int(api_text.rsplit(":", 1)[1])

    def number(key: str, fallback: int) -> int:
        value = values.get(key, "")
        return int(value) if value.isdigit() else fallback

    return InstallPorts(
        ssh_ws=number("ssh_ws_port", defaults.ssh_ws),
        ssh_ws_listener=number("ssh_ws_listener_port", defaults.ssh_ws_listener),
        xray_trojan=number("xray_trojan_port", defaults.xray_trojan),
        xray_vless=number("xray_vless_port", defaults.xray_vless),
        xray_vmess=number("xray_vmess_port", defaults.xray_vmess),
        xray_api=api_port,
        nginx=number("nginx_port", defaults.nginx),
    )


def _set_yaml_scalar(text: str, key: str, value: int | str) -> str:
    """Replace one top-level scalar without parsing the rest of the file.

    The installer runs on the distribution Python before PyYAML exists, so it
    cannot use the application config writer here. Only the exact top-level key
    is replaced (a commented ``# key:`` line does not match) and every other
    line, comment and setting is preserved.
    """
    pattern = re.compile(rf"^{re.escape(key)}\s*:.*$", re.MULTILINE)
    line = f"{key}: {value}"
    if pattern.search(text):
        return pattern.sub(line, text, count=1)
    suffix = "" if text.endswith("\n") else "\n"
    return text + suffix + line + "\n"


def _ensure_relay_settings(
    path: Path,
    occupied: Mapping[int, str],
    requested: RequestedPorts,
    *,
    write: bool,
) -> tuple[dict[str, int | str], tuple[str, ...]]:
    """Add missing component ports to a configuration from an older release.

    A preserved configuration must not be rewritten, but leaving relay or Xray
    keys absent makes ``deizzen setup`` fail with a message the operator can
    only fix by editing YAML. Only genuinely missing keys are added; existing
    ports, comments and every other setting stay exactly as they were.
    """
    values = _config_settings(path)

    def configured(key: str) -> int | None:
        text = values.get(key, "")
        return int(text) if text.isdigit() else None

    chosen = {
        int(value)
        for key, value in values.items()
        if key
        in {
            "ssh_port",
            "ssh_ws_port",
            "ssh_ws_listener_port",
            "ssh_ws_relay_port",
            "dropbear_port",
            "xray_trojan_port",
            "xray_vless_port",
            "xray_vmess_port",
            "nginx_port",
        }
        and value.isdigit()
    }
    assignments: dict[str, int | str] = {}
    warnings: list[str] = []

    public = configured("ssh_ws_port")
    if public is None:
        public, warning = _pick_port(
            "SSH-WS", SSH_WS_CANDIDATES, occupied, chosen, requested.ssh_ws
        )
        assignments["ssh_ws_port"] = public
        chosen.add(public)
        if warning:
            warnings.append(warning)
    listener = configured("ssh_ws_listener_port")
    if listener is None:
        listener, warning = _pick_port(
            "SSH-WS sshd listener",
            SSH_WS_LISTENER_CANDIDATES,
            occupied,
            chosen,
            requested.ssh_ws_listener,
        )
        assignments["ssh_ws_listener_port"] = listener
        chosen.add(listener)
        if warning:
            warnings.append(warning)

    for protocol, candidates in XRAY_CANDIDATES.items():
        key = f"xray_{protocol}_port"
        port = configured(key)
        if port is not None:
            continue
        requested_port = getattr(requested, protocol)
        port, warning = _pick_port(f"Xray {protocol}", candidates, occupied, chosen, requested_port)
        assignments[key] = port
        chosen.add(port)
        if warning:
            warnings.append(warning)

    api_text = values.get("xray_api", "")
    api_configured = bool(":" in api_text and api_text.rsplit(":", 1)[1].isdigit())
    if not api_configured:
        api_port, warning = _pick_port(
            "Xray API", XRAY_API_CANDIDATES, occupied, chosen, requested.xray_api
        )
        assignments["xray_api"] = f"127.0.0.1:{api_port}"
        chosen.add(api_port)
        if warning:
            warnings.append(warning)

    if configured("nginx_port") is None:
        nginx_port, warning = _pick_port(
            "Nginx TLS", NGINX_CANDIDATES, occupied, chosen, requested.nginx
        )
        assignments["nginx_port"] = nginx_port
        chosen.add(nginx_port)
        if warning:
            warnings.append(warning)
    if "nginx_enabled" not in values:
        # An older configuration without the key would otherwise silently keep
        # Nginx off after an upgrade. Enable it only when a validated pair is
        # already recorded; otherwise setup enables it after publishing one.
        has_pair = bool(values.get("nginx_tls_cert") and values.get("nginx_tls_key"))
        assignments["nginx_enabled"] = "true" if has_pair else "false"

    if assignments:
        names = ", ".join(assignments)
        detail = ", ".join(f"{key} {value}" for key, value in assignments.items())
        verb = "added" if write else "would add"
        warnings.append(
            f"existing configuration was missing {names}; {verb} {detail} (nothing was started)"
        )
    if write and assignments:
        text = path.read_text(encoding="utf-8")
        for key, value in assignments.items():
            text = _set_yaml_scalar(text, key, value)
        _write_file(path, text, 0o600)
    return assignments, tuple(warnings)


def ensure_component_settings(
    path: Path,
    occupied: Mapping[int, str],
    requested: RequestedPorts | None = None,
    *,
    write: bool = True,
) -> tuple[dict[str, int | str], tuple[str, ...]]:
    """Public wrapper used by ``deizzen setup`` on an existing configuration."""
    return _ensure_relay_settings(path, occupied, requested or RequestedPorts(), write=write)


def listening_ports_with_owners(runner: CommandRunner) -> dict[int, str]:
    """Public wrapper so setup can choose ports from real listeners."""
    return _listening_ports_with_owners(runner)


def _host_addresses(runner: CommandRunner) -> tuple[str, ...]:
    addresses: list[str] = []
    for reading in (primary_ip(runner), primary_ipv6(runner)):
        if reading.value and reading.value not in addresses:
            addresses.append(reading.value)
    return tuple(addresses)


def _internet_reachable(timeout: float = 2.0) -> bool:
    """A short outbound TCP check; no data is sent."""
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=timeout):
            return True
    except OSError:
        return False


def _firewall_state() -> str:
    """Report a host firewall without changing or trusting it."""
    ufw = Path("/etc/ufw/ufw.conf")
    try:
        text = ufw.read_text(encoding="utf-8")
    except OSError:
        text = ""
    if any(line.strip().upper() == "ENABLED=YES" for line in text.splitlines()):
        return "ufw active"
    if Path("/etc/nftables.conf").is_file():
        return "nftables configured"
    return "no host firewall detected"


def run_preflight(
    paths: InstallPaths,
    *,
    source: Path,
    os_release: tuple[str, str] | None = None,
    architecture: str | None = None,
    python_version: tuple[int, int] | None = None,
    euid: int | None = None,
    commands: Iterable[str] | None = None,
    disk_free: int | None = None,
    memory_kb: int | None = None,
    ports: Mapping[int, str] | None = None,
    internet: bool | None = None,
    firewall: str | None = None,
) -> PreflightReport:
    """Read-only host checks. Every input has a seam so this is testable."""
    checks: list[Check] = []
    os_id, version = os_release if os_release is not None else read_os_release()
    if os_id == "ubuntu" and version in SUPPORTED_OS:
        checks.append(Check("operating system", CheckStatus.PASS, SUPPORTED_OS[version]))
    elif os_id == "ubuntu":
        checks.append(
            Check(
                "operating system",
                CheckStatus.FAIL,
                f"Ubuntu {version or 'unknown'} is not supported; use 22.04 or 24.04 LTS",
            )
        )
    else:
        checks.append(
            Check(
                "operating system",
                CheckStatus.FAIL,
                f"{os_id or 'unknown'} {version or ''}".strip()
                + " is not supported; use Ubuntu 22.04 or 24.04 LTS",
            )
        )

    arch = architecture or platform.machine()
    checks.append(
        Check(
            "architecture",
            CheckStatus.PASS if arch in SUPPORTED_ARCH else CheckStatus.FAIL,
            f"{arch} (supported: {', '.join(sorted(SUPPORTED_ARCH))})",
        )
    )

    version_tuple = python_version or sys.version_info[:2]
    checks.append(
        Check(
            "python",
            CheckStatus.PASS if _python_ok(version_tuple) else CheckStatus.FAIL,
            f"{version_tuple[0]}.{version_tuple[1]} (supported: 3.10, 3.11, 3.12)",
        )
    )
    checks.append(
        Check(
            "venv module",
            CheckStatus.PASS if _venv_available() else CheckStatus.FAIL,
            "python3-venv is importable" if _venv_available() else "install python3-venv",
        )
    )
    checks.append(
        Check(
            "timezone data",
            CheckStatus.PASS if _timezone_available() else CheckStatus.FAIL,
            "zoneinfo is available" if _timezone_available() else "install tzdata",
        )
    )

    effective_euid = os.geteuid() if euid is None else euid
    checks.append(
        Check(
            "privileges",
            CheckStatus.PASS if effective_euid == 0 else CheckStatus.FAIL,
            "root" if effective_euid == 0 else "run the installer with sudo",
        )
    )

    if commands is not None:
        available = set(commands)
    else:
        available = {path for name in REQUIRED_COMMANDS if (path := shutil.which(name))}
    missing = [name for name in REQUIRED_COMMANDS if not _command_present(name, available)]
    checks.append(
        Check(
            "host commands",
            CheckStatus.PASS if not missing else CheckStatus.FAIL,
            "all present" if not missing else "missing: " + ", ".join(missing),
        )
    )

    free = _disk_free(paths.app_dir) if disk_free is None else disk_free
    checks.append(
        Check(
            "disk space",
            CheckStatus.PASS if free >= MIN_DISK_BYTES else CheckStatus.FAIL,
            f"{free / (1024 * 1024):.0f} MiB free (minimum 512 MiB)",
        )
    )
    memory = _memory_kb() if memory_kb is None else memory_kb
    checks.append(
        Check(
            "memory",
            CheckStatus.PASS if memory >= MIN_MEMORY_KB else CheckStatus.WARN,
            f"{memory // 1024} MiB total (minimum 256 MiB)",
        )
    )

    if source.is_dir() and (source / "src" / "deizzen" / "__init__.py").is_file():
        checks.append(Check("application source", CheckStatus.PASS, str(source)))
    else:
        checks.append(
            Check("application source", CheckStatus.FAIL, f"{source} does not contain src/deizzen")
        )

    connected = _internet_reachable() if internet is None else internet
    checks.append(
        Check(
            "internet access",
            CheckStatus.PASS if connected else CheckStatus.WARN,
            "outbound TCP is reachable"
            if connected
            else "no outbound TCP; apt and the pinned Xray download will not work",
        )
    )
    firewall_text = _firewall_state() if firewall is None else firewall
    firewall_active = firewall_text not in {"", "no host firewall detected"}
    checks.append(
        Check(
            "firewall",
            CheckStatus.WARN if firewall_active else CheckStatus.PASS,
            (
                f"{firewall_text}; open the selected ports there and in the provider firewall"
                if firewall_active
                else "none detected; the provider firewall is outside DEIZZEN"
            ),
        )
    )

    in_use = dict(ports) if ports is not None else _listening_ports()
    conflicts = [port for port in WATCHED_PORTS if port in in_use]
    detail = (
        "in use: "
        + ", ".join(f"{port} ({_port_owner(in_use, port)})" for port in conflicts)
        + " (not changed by the installer)"
        if conflicts
        else "22, 80 and 443 are free"
    )
    checks.append(
        Check(
            "watched ports",
            CheckStatus.WARN if conflicts else CheckStatus.PASS,
            detail,
        )
    )
    return PreflightReport(checks=tuple(checks))


def _command_present(name: str, available: set[str]) -> bool:
    if not available:
        return False
    if name in available:
        return True
    return any(Path(item).name == name for item in available if item)


def _venv_available() -> bool:
    try:
        import venv  # noqa: F401
    except ImportError:  # pragma: no cover - Ubuntu ships it in python3-venv
        return False
    return True


def _timezone_available() -> bool:
    try:
        from zoneinfo import ZoneInfo

        ZoneInfo("UTC")
    except (ImportError, KeyError, ValueError):
        return False
    return True


CONFIG_TEMPLATE = """\
# DEIZZEN ORBIT configuration. Written by the installer; owner-only (0600).
# Change settings with 'deizzen domain set' where a command exists, otherwise
# edit this file and run 'deizzen diagnose'.
primary_domain: {domain}
timezone: {timezone}
environment: {environment}
dry_run: false

# Quotas are enforced when a sample finds an account at its limit.
quota_warn_percent: 80
quota_alert_percent: 90
quota_enforcement: true

# Automatic sampling; install the timers with 'deizzen schedule install'.
sampling_enabled: true
sampling_interval_seconds: 60
maintenance_time: "00:15"

# The SSH port is detected from sshd_config unless it is set here.
# ssh_port: 22
# payload_host: <your-domain>
ssh_ws_port: {ssh_ws_port}
ssh_ws_listener_port: {ssh_ws_listener_port}

# New SSH accounts are tunnel-only: the group drop-in disables the interactive
# shell but keeps TCP forwarding. Existing accounts are never changed.
tunnel_only_accounts: true
tunnel_group: deizzen-tunnel
udpgw_port: 7300

# Nginx terminates TLS on this port and proxies the relay plus Xray WebSockets.
nginx_enabled: false
nginx_port: {nginx_port}

# Dropbear is a second SSH daemon on its own port. It shares the Linux accounts
# with OpenSSH and is installed only by 'deizzen setup --dropbear'.
dropbear_port: {dropbear_port}

# Xray is configured by 'deizzen setup --xray'. Each protocol has its own
# listener; the API stays on loopback.
xray_binary: /usr/local/bin/xray
xray_config: /usr/local/etc/xray/config.json
xray_api: 127.0.0.1:{xray_api}
xray_unit: deizzen-xray
xray_trojan_port: {xray_trojan_port}
xray_vless_port: {xray_vless_port}
xray_vmess_port: {xray_vmess_port}
xray_vless_path: /vless
xray_vmess_path: /vmess
xray_trojan_path: /trojan
# UseIPv4 keeps an outbound working when the host has no usable IPv6 route.
xray_domain_strategy: UseIPv4
"""


def render_config(
    domain: str | None,
    timezone: str,
    environment: str = "lab",
    ports: InstallPorts | None = None,
) -> str:
    selected = ports or InstallPorts()
    return CONFIG_TEMPLATE.format(
        domain=json.dumps(domain) if domain else "null",
        timezone=json.dumps(timezone),
        environment=json.dumps(environment),
        ssh_ws_port=selected.ssh_ws,
        ssh_ws_listener_port=selected.ssh_ws_listener,
        dropbear_port=selected.dropbear,
        nginx_port=selected.nginx,
        xray_api=selected.xray_api,
        xray_trojan_port=selected.xray_trojan,
        xray_vless_port=selected.xray_vless,
        xray_vmess_port=selected.xray_vmess,
    )


def _shell_quote(value: object) -> str:
    """Quote one value for the generated bash launcher."""
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    text = text.replace("$", "\\$").replace("`", "\\`")
    return f'"{text}"'


def launcher_script(paths: InstallPaths) -> str:
    return f"""#!/usr/bin/env bash
# Generated by the DEIZZEN installer. Do not edit: re-run the installer instead.
set -euo pipefail
export DEIZZEN_CONFIG={_shell_quote(paths.config_file)}
export DEIZZEN_STATE_DIR={_shell_quote(paths.state_dir)}
export DEIZZEN_LOG_DIR={_shell_quote(paths.log_dir)}
export DEIZZEN_SECRETS_DIR={_shell_quote(paths.secrets_dir)}
export DEIZZEN_SYSTEMD_DIR={_shell_quote(paths.systemd_dir)}
exec {_shell_quote(paths.app_dir / "venv" / "bin" / "python")} -m deizzen "$@"
"""


def _config_domain(path: Path) -> str | None:
    value = _config_settings(path).get("primary_domain", "")
    return None if value in {"", "null", "~"} else value


def _write_file(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def _database_safety_copy(database: Database, backup_dir: Path) -> Path | None:
    if not database.path.exists():
        return None
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    target = backup_dir / f"pre-upgrade-{stamp}.db"
    source = database.connect()
    destination = sqlite3.connect(str(target))
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    os.chmod(target, 0o600)
    return target


def _dns_reading(
    domain: str | None,
    runner: CommandRunner,
    *,
    lookup: Callable[[str], list[str]] | None,
    host_addresses: Iterable[str] | None,
) -> DomainCheck | None:
    if not domain:
        return None
    expected = tuple(host_addresses) if host_addresses is not None else _host_addresses(runner)
    if not expected:
        return None
    return check_domain(domain, expected, lookup)


def install(
    options: InstallOptions,
    runner: CommandRunner | None = None,
    report: PreflightReport | None = None,
    *,
    listeners: Mapping[int, str] | None = None,
    dns_lookup: Callable[[str], list[str]] | None = None,
    host_addresses: Iterable[str] | None = None,
) -> InstallReport:
    """Create directories, install the package, write configuration and migrate."""
    preflight = report or run_preflight(options.paths, source=options.source)
    if preflight.failed:
        raise InstallError(
            "the host failed the preflight checks:\n"
            + "\n".join(check.line() for check in preflight.checks)
        )
    domain = options.domain
    if domain:
        try:
            domain = validate_domain(domain)
        except ValidationError as exc:
            raise InstallError(f"invalid primary domain: {exc}") from exc
    paths = options.paths
    database = Database(paths.database_file)
    effective_runner: CommandRunner = runner or SubprocessRunner()
    existing_config = paths.config_file.is_file()
    if options.upgrade and not existing_config:
        raise InstallError(
            f"{paths.config_file} does not exist; run the installer without --upgrade first"
        )
    if existing_config and not options.upgrade and database.path.exists():
        raise InstallError("an installation already exists; re-run with --upgrade to keep its data")
    if options.dry_run:
        report_domain = domain
        ports = _ports_from_config(paths.config_file)
        if not existing_config or options.force_config:
            ports = select_installation_ports(
                dict(listeners)
                if listeners is not None
                else _listening_ports_with_owners(effective_runner),
                options.requested_ports,
                http_challenge=options.http_challenge,
            )
        if existing_config and not options.force_config:
            report_domain = _config_domain(paths.config_file) or domain
            assignments, relay_warnings = _ensure_relay_settings(
                paths.config_file,
                dict(listeners)
                if listeners is not None
                else _listening_ports_with_owners(effective_runner),
                options.requested_ports,
                write=False,
            )
            if assignments:
                ports = replace(
                    ports,
                    ssh_ws=int(assignments.get("ssh_ws_port", ports.ssh_ws)),
                    ssh_ws_listener=int(
                        assignments.get("ssh_ws_listener_port", ports.ssh_ws_listener)
                    ),
                )
            dry_relay_warnings = list(relay_warnings)
        else:
            dry_relay_warnings = []
        dns = _dns_reading(
            report_domain,
            effective_runner,
            lookup=dns_lookup,
            host_addresses=host_addresses,
        )
        dry_warnings = [check.detail for check in preflight.warnings]
        dry_warnings.extend(dry_relay_warnings)
        dry_warnings.extend(ports.warnings)
        if dns is not None and dns.answer is not Answer.MATCH:
            dry_warnings.append(dns.summary())
        return InstallReport(
            version=__version__,
            paths=paths,
            domain=report_domain,
            warnings=tuple(dry_warnings),
            dry_run=True,
            ports=ports,
            dns=dns,
        )

    created: list[Path] = []
    preserved: list[Path] = []
    commands: list[str] = []
    warnings: list[str] = [check.detail for check in preflight.warnings]
    for directory, mode in (
        (paths.app_dir, 0o755),
        (paths.config_dir, 0o750),
        (paths.state_dir, 0o750),
        (paths.log_dir, 0o750),
        (paths.secrets_dir, 0o700),
        (paths.bin_dir, 0o755),
    ):
        if not directory.exists():
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, mode)
            created.append(directory)
        elif directory == paths.secrets_dir:
            os.chmod(directory, 0o700)

    if existing_config and not options.force_config:
        ports = _ports_from_config(paths.config_file)
    else:
        ports = select_installation_ports(
            dict(listeners)
            if listeners is not None
            else _listening_ports_with_owners(effective_runner),
            options.requested_ports,
            http_challenge=options.http_challenge,
        )
    warnings.extend(ports.warnings)
    effective_domain = domain
    if existing_config and not options.force_config:
        preserved.append(paths.config_file)
        effective_domain = _config_domain(paths.config_file) or domain
        warnings.append("existing configuration was preserved")
        assignments, relay_warnings = _ensure_relay_settings(
            paths.config_file,
            dict(listeners)
            if listeners is not None
            else _listening_ports_with_owners(effective_runner),
            options.requested_ports,
            write=True,
        )
        warnings.extend(relay_warnings)
        if assignments:
            ports = _ports_from_config(paths.config_file)
        kept = _config_domain(paths.config_file)
        if domain and kept != domain:
            text = paths.config_file.read_text(encoding="utf-8")
            text = _set_yaml_scalar(text, "primary_domain", f'"{domain}"')
            _write_file(paths.config_file, text, 0o600)
            effective_domain = domain
            warnings.append(
                f"primary domain changed from {kept or 'none'} to {domain} at your explicit "
                "request; run 'deizzen domain check' after the DNS record is updated"
            )
        elif not kept and not domain:
            warnings.append(
                "the existing configuration has no primary domain; set it with "
                "'deizzen domain set <name>'"
            )
    else:
        _write_file(
            paths.config_file,
            render_config(domain, options.timezone, ports=ports),
            0o600,
        )
        created.append(paths.config_file)
        if not domain:
            warnings.append(
                "no primary domain was supplied; set it with 'deizzen domain set <name>' "
                "before creating connection receipts"
            )

    safety = (
        _database_safety_copy(database, paths.state_dir / "backups") if options.upgrade else None
    )
    if safety is not None:
        commands.append(f"database safety copy: {safety}")

    source_token = _source_token(options.source)
    base_venv = paths.app_dir / f"venv-{__version__}"
    venv = base_venv
    base_marker = base_venv / ".deizzen-installed"
    base_text = base_marker.read_text(encoding="utf-8") if base_marker.is_file() else ""
    if (source_token not in base_text or not _package_imports(base_venv)) and base_venv.exists():
        # Build in a fresh directory when the source changed or the previous
        # environment is incomplete, and swap the symlink only after the package
        # is importable. The old environment stays on disk for recovery.
        venv = paths.app_dir / f"venv-{__version__}-{source_token[:8]}"
    marker = venv / ".deizzen-installed"
    if not (venv / "bin" / "python").exists():
        _run(
            effective_runner,
            (sys.executable or "python3", "-m", "venv", str(venv)),
            commands,
            timeout=INSTALL_COMMAND_TIMEOUT,
        )
    marker_text = marker.read_text(encoding="utf-8") if marker.is_file() else ""
    if source_token not in marker_text or not _package_imports(venv):
        _run(
            effective_runner,
            (
                str(venv / "bin" / "python"),
                "-m",
                "pip",
                "install",
                "--no-input",
                str(options.source),
            ),
            commands,
            timeout=INSTALL_COMMAND_TIMEOUT,
        )
        marker.write_text(f"{__version__}\n{options.source}\n{source_token}\n", encoding="utf-8")
        os.chmod(marker, 0o600)
    else:
        preserved.append(venv)
    current = paths.app_dir / "venv"
    if not current.is_symlink() or current.resolve() != venv.resolve():
        temporary = paths.app_dir / ".venv-link"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(venv, target_is_directory=True)
        os.replace(temporary, current)
        created.append(current)

    _write_file(paths.launcher, launcher_script(paths), 0o755)
    created.append(paths.launcher)
    report_migration = database.migrate()
    dns = _dns_reading(
        effective_domain,
        effective_runner,
        lookup=dns_lookup,
        host_addresses=host_addresses,
    )
    if dns is not None and dns.answer is not Answer.MATCH:
        warnings.append(dns.summary())
    elif effective_domain and dns is None:
        warnings.append(
            "the domain resolves nowhere yet, or this host's public address could not be "
            "read; run 'deizzen domain check' after the DNS record is in place"
        )
    return InstallReport(
        version=__version__,
        paths=paths,
        domain=effective_domain,
        created=tuple(created),
        preserved=tuple(preserved),
        commands=tuple(commands),
        schema=report_migration.version,
        safety_copy=safety,
        warnings=tuple(warnings),
        ports=ports,
        dns=dns,
    )


def _source_token(source: Path) -> str:
    """Fingerprint the package source so an edited checkout reinstalls."""
    digest = hashlib.sha256()
    root = source / "src" / "deizzen"
    for path in sorted(root.rglob("*.py")):
        digest.update(path.relative_to(source).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _package_imports(venv: Path) -> bool:
    python = venv / "bin" / "python"
    if not python.is_file():
        return False
    import subprocess

    try:
        result = subprocess.run(
            [str(python), "-I", "-c", "import deizzen"],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _run(
    runner: CommandRunner,
    argv: Sequence[str],
    transcript: list[str],
    *,
    timeout: float | None = None,
) -> None:
    command = Command.of(*argv, description="installer step", timeout=timeout)
    result: CommandResult = runner.run(command)
    transcript.append(" ".join(argv))
    if not result.ok:
        raise InstallError(result.output() or f"command failed: {' '.join(argv)}")


def verify(paths: InstallPaths) -> PreflightReport:
    """Check an installed tree without changing it."""
    checks: list[Check] = []
    checks.append(
        Check(
            "configuration",
            CheckStatus.PASS if paths.config_file.is_file() else CheckStatus.FAIL,
            str(paths.config_file),
        )
    )
    launcher_ok = paths.launcher.is_file() and os.access(paths.launcher, os.X_OK)
    checks.append(
        Check(
            "launcher",
            CheckStatus.PASS if launcher_ok else CheckStatus.FAIL,
            str(paths.launcher),
        )
    )
    python = paths.app_dir / "venv" / "bin" / "python"
    checks.append(
        Check(
            "virtual environment",
            CheckStatus.PASS if python.exists() else CheckStatus.FAIL,
            str(python),
        )
    )
    database = Database(paths.database_file)
    if database.path.exists():
        version = database.version()
        checks.append(
            Check(
                "database schema",
                CheckStatus.PASS if version == migrations.latest_version() else CheckStatus.FAIL,
                f"{version}/{migrations.latest_version()}",
            )
        )
    else:
        checks.append(Check("database schema", CheckStatus.FAIL, "database does not exist"))
    return PreflightReport(checks=tuple(checks))


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m deizzen.installer")
    parser.add_argument("action", choices=["preflight", "apply", "verify", "paths"])
    parser.add_argument("--source", type=Path, default=Path.cwd())
    parser.add_argument("--domain")
    parser.add_argument("--timezone", default="UTC")
    parser.add_argument("--upgrade", action="store_true")
    parser.add_argument("--force-config", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--ssh-ws-port", type=int)
    parser.add_argument("--ssh-ws-listener-port", type=int)
    parser.add_argument("--trojan-port", type=int)
    parser.add_argument("--vless-port", type=int)
    parser.add_argument("--vmess-port", type=int)
    parser.add_argument("--xray-api-port", type=int)
    parser.add_argument("--dropbear-port", type=int)
    parser.add_argument(
        "--http-challenge",
        action="store_true",
        help="keep port 80 free for an HTTP-01 certificate (webroot or standalone)",
    )
    args = parser.parse_args(argv)
    paths = InstallPaths()
    if args.action == "preflight":
        report = run_preflight(paths, source=args.source)
        if args.json:
            print(json.dumps([check.__dict__ for check in report.checks], default=str))
        else:
            print(report.render())
        return 1 if report.failed else 0
    if args.action == "verify":
        report = verify(paths)
        print(report.render())
        return 1 if report.failed else 0
    if args.action == "paths":
        print(json.dumps(paths.__dict__, default=str, indent=2))
        return 0
    try:
        installed = install(
            InstallOptions(
                source=args.source,
                paths=paths,
                domain=args.domain,
                timezone=args.timezone,
                upgrade=args.upgrade,
                dry_run=args.dry_run,
                force_config=args.force_config,
                requested_ports=RequestedPorts(
                    ssh_ws=args.ssh_ws_port,
                    ssh_ws_listener=args.ssh_ws_listener_port,
                    trojan=args.trojan_port,
                    vless=args.vless_port,
                    vmess=args.vmess_port,
                    xray_api=args.xray_api_port,
                    dropbear=args.dropbear_port,
                ),
                http_challenge=args.http_challenge,
            )
        )
    except InstallError as exc:
        print(f"installer: {exc}", file=sys.stderr)
        return 1
    print(installed.render())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
