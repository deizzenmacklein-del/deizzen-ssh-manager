"""Read-only health checks.

``deizzen diagnose`` runs the checks an administrator needs before trusting the
system: is this a supported Ubuntu release, can DEIZZEN reach its database, does
the host have the tools it needs, and is SSH actually configured.

Every check reports ``ok``, ``warn``, ``fail`` or ``unknown``. ``unknown`` is a
first class result: it means the check could not be performed, which is
different from passing.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import migrations, netcheck, scheduler
from .config import Config
from .database import Database
from .errors import DeizzenError, LimitError
from .login_limits import LoginLimitStore
from .run import Command, CommandRunner, SubprocessRunner
from .services import ServiceProbe, ServiceSpec, ServiceState
from .ssh_manager import (
    effective_ssh_port,
    forwarding_policy,
    resolve_ssh_port,
    sshd_effective_settings,
)
from .system_monitor import SystemSnapshot
from .timeutil import format_local, utcnow


class CheckStatus(str, Enum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Check:
    name: str
    status: CheckStatus
    detail: str


#: Ubuntu releases DEIZZEN is developed and tested against.
SUPPORTED_UBUNTU_RELEASES = ("22.04", "24.04")

#: Host commands a provisioning operation needs.
REQUIRED_COMMANDS = ("useradd", "usermod", "userdel", "chage", "chpasswd")

#: Command that reports the per-connection byte counters used for account usage.
USAGE_COMMAND = "ss"

MIN_FREE_DISK_RATIO = 0.10

#: Oldest interpreter DEIZZEN supports (Ubuntu 22.04 ships 3.10).
MINIMUM_PYTHON = (3, 10)

#: Files that identify the timezone the host clock and the daily timer use.
#: ``/etc/localtime`` is what libc actually reads; ``/etc/timezone`` is the
#: Debian/Ubuntu name file and is the fallback when localtime is a copied file.
TIMEZONE_FILE = Path("/etc/timezone")
LOCALTIME_FILE = Path("/etc/localtime")
ZONEINFO_ROOT = Path("/usr/share/zoneinfo")

#: Names that all mean UTC. A host reporting ``Etc/UTC`` is not a mismatch when
#: DEIZZEN is configured for ``UTC``; the aliases describe the same zone.
UTC_ALIASES = frozenset(
    {"UTC", "Etc/UTC", "GMT", "Etc/GMT", "Universal", "Etc/Universal", "Zulu", "Etc/Zulu"}
)


@dataclass(frozen=True)
class HostTimezone:
    """The host timezone as far as it can be read, with its source.

    ``name`` is an IANA name only when one was actually found. A host whose
    ``/etc/localtime`` is a copied file cannot be named without guessing, so the
    reading falls back to the current offset and says that the name is unknown.
    """

    name: str | None
    source: str
    offset: timedelta | None = None

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        if self.offset is not None:
            return offset_label(self.offset)
        return "unknown"


def offset_label(value: timedelta) -> str:
    """Format a UTC offset as ``UTC+02:00`` or ``UTC-05:30``."""
    total = int(value.total_seconds())
    sign = "+" if total >= 0 else "-"
    hours, remainder = divmod(abs(total), 3600)
    minutes = remainder // 60
    return f"UTC{sign}{hours:02d}:{minutes:02d}"


def _zone_offset(name: str) -> timedelta | None:
    try:
        return datetime.now(tz=ZoneInfo(name)).utcoffset()
    except (OSError, ZoneInfoNotFoundError, ValueError):
        return None


def _local_offset() -> timedelta | None:
    try:
        return datetime.now().astimezone().utcoffset()
    except (OSError, ValueError):
        return None


def _name_from_timezone_file(path: Path) -> str | None:
    """Read Debian/Ubuntu's ``/etc/timezone``, accepting only a valid zone name."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    for raw in text.splitlines():
        candidate = raw.strip()
        if not candidate or candidate.startswith("#") or any(char.isspace() for char in candidate):
            continue
        try:
            ZoneInfo(candidate)
        except (OSError, ZoneInfoNotFoundError, ValueError):
            return None
        return candidate
    return None


def _name_from_localtime_symlink(path: Path, zoneinfo_root: Path) -> str | None:
    """Read the IANA name from the ``/etc/localtime`` symlink, when it has one."""
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    try:
        relative = resolved.relative_to(zoneinfo_root)
    except ValueError:
        return None
    name = relative.as_posix()
    # Some distributions symlink through the posix/ or right/ trees; the zone
    # name itself is the part after that directory.
    if name.startswith(("posix/", "right/")):
        name = name.split("/", 1)[1]
    try:
        ZoneInfo(name)
    except (OSError, ZoneInfoNotFoundError, ValueError):
        return None
    return name


def _localtime_confirms(localtime_file: Path, zoneinfo_root: Path, name: str) -> bool:
    """Whether the copied ``/etc/localtime`` agrees with a zone name.

    A missing localtime (including a dangling symlink) does not confirm any name:
    libc uses UTC in that state, so a name file left behind must not be reported
    as the clock's zone. A copied file is compared byte for byte.
    """
    try:
        return localtime_file.read_bytes() == (zoneinfo_root / name).read_bytes()
    except OSError:
        return False


def read_host_timezone(
    timezone_file: Path = TIMEZONE_FILE,
    localtime_file: Path = LOCALTIME_FILE,
    zoneinfo_root: Path = ZONEINFO_ROOT,
) -> HostTimezone:
    """Identify the host timezone without changing it.

    The ``/etc/localtime`` symlink names the zone libc actually reads, so it is
    checked first. When localtime is a copied file, the name from ``/etc/timezone``
    is accepted only if the two files match. A missing localtime is never named
    from ``/etc/timezone``, because libc then uses UTC; the zone is reported as
    unknown so a stale name file cannot produce a false all-clear. The current
    fixed offset is the last resort.
    """
    name = _name_from_localtime_symlink(localtime_file, zoneinfo_root)
    if name is not None:
        return HostTimezone(name, f"{localtime_file} symlink", _zone_offset(name))
    name = _name_from_timezone_file(timezone_file)
    if name is not None:
        if _localtime_confirms(localtime_file, zoneinfo_root, name):
            return HostTimezone(name, f"{localtime_file} copy", _zone_offset(name))
        offset = _local_offset()
        return HostTimezone(
            None,
            f"{localtime_file} does not confirm {timezone_file}",
            offset,
        )
    offset = _local_offset()
    return HostTimezone(None, "current local offset", offset)


def _same_timezone(configured: str, host: str | None) -> bool:
    if host is None:
        return False
    if configured in UTC_ALIASES and host in UTC_ALIASES:
        return True
    return configured == host


def check_timezone(config: Config, host: HostTimezone | None = None) -> Check:
    """Compare DEIZZEN's configured timezone with the host clock.

    The daily expiry timer fires at ``maintenance_time`` on the host clock, while
    the sweep decides whether an account expired in ``config.timezone``. If the
    two differ, the run happens at a different local time than the operator set,
    so this is reported as a warning with both values rather than hidden.
    """
    reading = host if host is not None else read_host_timezone()
    configured = config.timezone
    if _same_timezone(configured, reading.name):
        return Check(
            "Timezone",
            CheckStatus.OK,
            f"configured {configured}; host {reading.label} ({reading.source})",
        )
    if reading.name is None:
        return Check(
            "Timezone",
            CheckStatus.WARN,
            f"configured {configured}; host {reading.label} ({reading.source}); the host "
            "zone name could not be read, so its daylight-saving rules cannot be compared",
        )
    return Check(
        "Timezone",
        CheckStatus.WARN,
        f"configured {configured} but host is {reading.label} ({reading.source}); the daily "
        "expiry timer fires at host-local time - set the host timezone to match or change "
        "'timezone'",
    )


def check_operating_system(snapshot: SystemSnapshot) -> Check:
    host = snapshot.host
    if host.os_id == "ubuntu" and host.os_version in SUPPORTED_UBUNTU_RELEASES:
        return Check(
            "Operating system",
            CheckStatus.OK,
            f"{host.os_release_name} ({host.architecture})",
        )
    return Check(
        "Operating system",
        CheckStatus.WARN,
        f"{host.os_release_name} (release {host.os_version}) is not a supported release "
        f"(Ubuntu {' / '.join(SUPPORTED_UBUNTU_RELEASES)}); behaviour on this host is unverified",
    )


def check_python_version() -> Check:
    """Report the interpreter in use, and refuse anything below the supported floor."""
    version = ".".join(str(part) for part in sys.version_info[:3])
    if tuple(sys.version_info[:2]) < MINIMUM_PYTHON:
        return Check(
            "Python runtime",
            CheckStatus.FAIL,
            f"{version} is older than the required {'.'.join(map(str, MINIMUM_PYTHON))}",
        )
    return Check("Python runtime", CheckStatus.OK, version)


def check_privileges() -> Check:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Check("Privileges", CheckStatus.OK, "running as root")
    return Check(
        "Privileges",
        CheckStatus.WARN,
        "not running as root; account changes are refused unless dry-run is enabled",
    )


def check_config(config: Config) -> list[Check]:
    checks: list[Check] = []
    if config.paths.config_file.is_file():
        checks.append(Check("Configuration file", CheckStatus.OK, str(config.paths.config_file)))
    else:
        checks.append(
            Check(
                "Configuration file",
                CheckStatus.WARN,
                f"{config.paths.config_file} is missing; defaults are in use",
            )
        )
    if config.primary_domain:
        checks.append(Check("Primary domain", CheckStatus.OK, config.primary_domain))
    else:
        checks.append(
            Check(
                "Primary domain",
                CheckStatus.WARN,
                "no primary domain configured; receipts will not include a host name",
            )
        )
    if config.dry_run:
        checks.append(
            Check("Dry-run mode", CheckStatus.OK, "enabled: no host changes will be made")
        )
    return checks


def check_database(database: Database) -> list[Check]:
    checks: list[Check] = []
    if not database.path.exists():
        checks.append(
            Check(
                "Database",
                CheckStatus.WARN,
                f"{database.path} does not exist yet; run 'deizzen db migrate'",
            )
        )
        return checks
    result = database.quick_check()
    status = CheckStatus.OK if result == "ok" else CheckStatus.FAIL
    checks.append(Check("Database integrity", status, result))
    try:
        version = database.version()
    except Exception as exc:  # pragma: no cover - corrupt file
        checks.append(Check("Schema version", CheckStatus.FAIL, str(exc)))
        return checks
    latest = migrations.latest_version()
    if version == latest:
        checks.append(Check("Schema version", CheckStatus.OK, f"version {version}"))
    else:
        checks.append(
            Check(
                "Schema version",
                CheckStatus.WARN,
                f"version {version}, expected {latest}; run 'deizzen db migrate'",
            )
        )
    return checks


def check_ssh_configuration(config: Config, runner: CommandRunner | None = None) -> list[Check]:
    excluded = (config.ssh_ws_listener_port,) if config.ssh_ws_listener_port else ()
    reading = resolve_ssh_port(config.paths.sshd_config, exclude=excluded)
    if reading.available:
        return [
            Check("SSH configuration", CheckStatus.OK, f"port {reading.port} from {reading.source}")
        ]
    # Ubuntu ships no active Port line; the daemon still listens on 22. Ask it
    # for the effective value instead of reporting the port as unknown.
    if runner is not None:
        port = effective_ssh_port(config.paths.sshd_config, runner, exclude=excluded)
        if port is not None:
            return [
                Check(
                    "SSH configuration",
                    CheckStatus.OK,
                    f"port {port} from sshd -T ({reading.detail})",
                )
            ]
    return [
        Check(
            "SSH configuration",
            CheckStatus.WARN,
            f"port could not be determined ({reading.detail}); receipts will omit it",
        )
    ]


def check_ssh_forwarding(config: Config, runner: CommandRunner | None = None) -> Check:
    """Internet tunneling needs sshd to allow TCP forwarding.

    A successful login is not proof that a tunnel works: ``AllowTcpForwarding no``
    and ``DisableForwarding yes`` both accept the password and then refuse the
    forwarded channel. The merged ``sshd -T`` view is the only reliable source
    on a host whose configuration is split across Include files.
    """
    if runner is None:
        return Check(
            "SSH forwarding",
            CheckStatus.UNKNOWN,
            "sshd -T was not run; forwarding policy is unverified",
        )
    settings = sshd_effective_settings(config.paths.sshd_config, runner)
    allowed, detail = forwarding_policy(settings)
    if allowed is None:
        return Check("SSH forwarding", CheckStatus.UNKNOWN, detail)
    if not allowed:
        return Check(
            "SSH forwarding",
            CheckStatus.FAIL,
            f"TCP forwarding is disabled ({detail}); SSH logins work but internet "
            "tunneling through SSH/SSH-WS will fail. Set AllowTcpForwarding yes and "
            "DisableForwarding no in sshd_config, then reload sshd.",
        )
    return Check("SSH forwarding", CheckStatus.OK, f"enabled ({detail})")


def check_firewall(config: Config, runner: CommandRunner | None = None) -> Check:
    """Report a host firewall and the exact ports that must be open.

    DEIZZEN never edits firewall rules; provider firewalls and NAT are outside
    the host, so the check only names what the operator has to allow.
    """
    active_runner = runner or SubprocessRunner()
    labels: list[str] = []
    ufw_active = False
    nft_active = False
    try:
        result = active_runner.run(
            Command.of("ufw", "status", description="read the host firewall state")
        )
    except DeizzenError:
        result = None
    if result is not None and result.ok and "status: active" in result.stdout.lower():
        ufw_active = True
        labels.append("ufw active")
    else:
        try:
            if "ENABLED=YES" in Path("/etc/ufw/ufw.conf").read_text(encoding="utf-8").upper():
                ufw_active = True
                labels.append("ufw enabled")
        except OSError:
            pass
    try:
        result = active_runner.run(
            Command.of("nft", "list", "ruleset", description="read the nftables ruleset")
        )
    except DeizzenError:
        result = None
    if result is not None and result.ok and "table" in result.stdout:
        nft_active = True
        labels.append("nftables rules present")
    elif not nft_active and Path("/etc/nftables.conf").is_file():
        labels.append("nftables configured")
        nft_active = True
    ports = _firewall_ports(config, _effective_ssh_port(config, active_runner))
    port_text = ", ".join(str(port) for port in ports)
    if ufw_active or nft_active:
        return Check(
            "Firewall",
            CheckStatus.WARN,
            f"{'; '.join(labels)}; TCP {port_text} must be open. Setup opens ufw or "
            "firewalld rules for these ports; nftables and the provider firewall must "
            "be changed by the operator.",
        )
    return Check(
        "Firewall",
        CheckStatus.OK,
        f"no active host firewall detected; the provider firewall is outside DEIZZEN. "
        f"Ports in use: TCP {port_text}",
    )


def _effective_ssh_port(config: Config, runner: CommandRunner) -> int:
    if config.ssh_port is not None:
        return config.ssh_port
    excluded = (config.ssh_ws_listener_port,) if config.ssh_ws_listener_port else ()
    reading = resolve_ssh_port(config.paths.sshd_config, exclude=excluded)
    if reading.port is not None:
        return reading.port
    return effective_ssh_port(config.paths.sshd_config, runner, exclude=excluded) or 22


def _firewall_ports(config: Config, ssh_port: int) -> tuple[int, ...]:
    ports: set[int] = set()
    ports.add(ssh_port)
    for value in (
        config.ssh_ws_port,
        config.dropbear_port,
        config.nginx_port if config.nginx_enabled else None,
        config.xray_trojan_port,
        config.xray_vless_port,
        config.xray_vmess_port,
    ):
        if value is not None:
            ports.add(value)
    return tuple(sorted(ports))


def check_ssh_service(probe: ServiceProbe) -> Check:
    status = probe.status(ServiceSpec("ssh", "SSH server"))
    mapping = {
        ServiceState.RUNNING: CheckStatus.OK,
        ServiceState.STOPPED: CheckStatus.FAIL,
        ServiceState.FAILED: CheckStatus.FAIL,
        ServiceState.NOT_INSTALLED: CheckStatus.FAIL,
        ServiceState.NOT_CONFIGURED: CheckStatus.WARN,
        ServiceState.UNKNOWN: CheckStatus.UNKNOWN,
    }
    return Check(
        "SSH service",
        mapping[status.state],
        f"{status.state.value} ({status.detail or 'no detail'})",
    )


def check_dropbear(config: Config, probe: ServiceProbe) -> list[Check]:
    """Is the optional second SSH daemon installed, listening and identifiable?

    A configured unit is not enough. The check distinguishes a stopped unit, a
    missing listener and a listener that answers as some other SSH server. It
    also states the one limit Dropbear cannot provide: per-account maxlogins.
    """
    unit_path = config.paths.systemd_dir / f"{config.dropbear_unit}.service"
    if not unit_path.is_file():
        return [Check("Dropbear SSH", CheckStatus.OK, "not configured (optional transport)")]
    if not config.dropbear_binary.is_file():
        return [
            Check("Dropbear SSH", CheckStatus.FAIL, f"binary missing at {config.dropbear_binary}")
        ]
    key_path = config.dropbear_key_dir / "dropbear_ed25519_host_key"
    if not key_path.is_file():
        return [Check("Dropbear SSH", CheckStatus.FAIL, f"host key missing at {key_path}")]
    service = probe.status(ServiceSpec(config.dropbear_unit, "Dropbear SSH server"))
    mapping = {
        ServiceState.RUNNING: CheckStatus.OK,
        ServiceState.STOPPED: CheckStatus.FAIL,
        ServiceState.FAILED: CheckStatus.FAIL,
        ServiceState.NOT_INSTALLED: CheckStatus.FAIL,
        ServiceState.NOT_CONFIGURED: CheckStatus.WARN,
        ServiceState.UNKNOWN: CheckStatus.UNKNOWN,
    }
    checks: list[Check] = []
    if service.state is ServiceState.RUNNING:
        listening = netcheck.listening_ports()
        if config.dropbear_port not in listening:
            checks.append(
                Check(
                    "Dropbear SSH",
                    CheckStatus.FAIL,
                    f"unit is running but nothing is listening on port {config.dropbear_port}",
                )
            )
        else:
            hosts: tuple[str, ...] = ("127.0.0.1", "::1")
            if config.dropbear_bind not in {"0.0.0.0", "::"}:
                hosts = (config.dropbear_bind,)
            banner = netcheck.ssh_banner(config.dropbear_port, hosts=hosts)
            if banner is None:
                checks.append(
                    Check(
                        "Dropbear SSH",
                        CheckStatus.WARN,
                        f"port {config.dropbear_port} is listening but no SSH banner was read",
                    )
                )
            elif "dropbear" not in banner.lower():
                checks.append(
                    Check(
                        "Dropbear SSH",
                        CheckStatus.FAIL,
                        f"port {config.dropbear_port} answered as {banner!r}, not Dropbear",
                    )
                )
            else:
                checks.append(
                    Check(
                        "Dropbear SSH",
                        CheckStatus.OK,
                        f"active on port {config.dropbear_port} ({banner})",
                    )
                )
    else:
        checks.append(
            Check(
                "Dropbear SSH",
                mapping[service.state],
                f"{service.state.value} ({service.detail or 'no detail'})",
            )
        )
    checks.append(
        Check(
            "Dropbear login limits",
            CheckStatus.WARN,
            "max_connections applies to OpenSSH only; Dropbear has no per-account "
            "simultaneous-session limit",
        )
    )
    return checks


def check_managed_services(config: Config, probe: ServiceProbe) -> list[Check]:
    """Check the optional listeners that make the tunnel usable.

    A missing relay, Nginx or UDP gateway is a warning rather than a failure:
    a host may deliberately run only direct SSH. A unit that exists but is
    stopped or failed *is* a failure, because the dashboard would otherwise show
    a configured component that cannot accept a connection.
    """
    checks: list[Check] = []
    for unit, label in (
        ("deizzen-ssh-ws.service", "SSH-WebSocket relay"),
        ("deizzen-udpgw.service", "UDP gateway"),
        ("nginx", "Nginx TLS front end"),
    ):
        status = probe.status(ServiceSpec(unit, label, required=False))
        if (
            status.state is ServiceState.NOT_CONFIGURED
            or status.state is ServiceState.NOT_INSTALLED
        ):
            checks.append(Check(label, CheckStatus.WARN, "not configured (optional component)"))
        elif status.state is ServiceState.RUNNING:
            checks.append(
                Check(label, CheckStatus.OK, f"running on port {_managed_port(config, unit)}")
            )
        elif status.state is ServiceState.UNKNOWN:
            checks.append(Check(label, CheckStatus.UNKNOWN, status.detail or "state unreadable"))
        else:
            checks.append(Check(label, CheckStatus.FAIL, f"{status.state.value} ({status.detail})"))
    if config.nginx_enabled and (config.nginx_tls_cert is None or config.nginx_tls_key is None):
        checks.append(
            Check(
                "Nginx TLS certificate", CheckStatus.FAIL, "nginx_enabled has no certificate pair"
            )
        )
    return checks


def _managed_port(config: Config, unit: str) -> int:
    if unit.startswith("deizzen-ssh-ws"):
        return config.ssh_ws_port or 0
    if unit.startswith("deizzen-udpgw"):
        return config.udpgw_port
    return config.nginx_port


def check_login_limits(config: Config) -> list[Check]:
    """Is a stored simultaneous-login limit actually enforceable here?"""
    try:
        store = LoginLimitStore(
            config.paths.limits_file, config.paths.pam_dir, utmp_file=config.paths.utmp_file
        )
        support = store.support()
        managed = store.managed()
    except LimitError as exc:
        return [
            Check("PAM login limits", CheckStatus.WARN, "login-limit configuration unreadable"),
            Check("Login limits file", CheckStatus.FAIL, str(exc)),
        ]
    hint = f"; {support.remedy}" if support.remedy else ""
    checks = [
        Check(
            "PAM login limits",
            CheckStatus.OK if support.enforced else CheckStatus.WARN,
            f"{support.detail}{hint}",
        )
    ]
    if managed and not support.enforced:
        checks.append(
            Check(
                "Login limits file",
                CheckStatus.FAIL,
                f"{len(managed)} limit(s) are stored in {config.paths.limits_file} but PAM "
                "cannot enforce them on this host",
            )
        )
    elif managed:
        checks.append(
            Check(
                "Login limits file",
                CheckStatus.OK,
                f"{len(managed)} managed limit(s) in {config.paths.limits_file}",
            )
        )
    else:
        checks.append(
            Check(
                "Login limits file",
                CheckStatus.OK,
                f"no managed limits yet in {config.paths.limits_file}",
            )
        )
    return checks


def check_required_commands() -> Check:
    missing = [name for name in REQUIRED_COMMANDS if shutil.which(name) is None]
    if not missing:
        return Check(
            "Host commands", CheckStatus.OK, "useradd, usermod, userdel, chage, chpasswd found"
        )
    return Check("Host commands", CheckStatus.FAIL, f"missing: {', '.join(missing)}")


def check_bandwidth_measurement() -> Check:
    """Whether per-account traffic can be read here, and with which limitation.

    ``ss -p`` only lists the processes of other users when it runs as root, so a
    non-root run can measure nothing at all. Both cases are reported as a
    limitation rather than left for the operator to discover in an empty report.
    """
    if shutil.which(USAGE_COMMAND) is None:
        return Check(
            "Bandwidth measurement",
            CheckStatus.WARN,
            f"{USAGE_COMMAND} (iproute2) is not installed; per-account usage cannot be "
            "measured and quotas stay UNKNOWN",
        )
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return Check(
            "Bandwidth measurement",
            CheckStatus.WARN,
            "not running as root: other users' sockets are hidden, so per-account usage "
            "is unavailable",
        )
    return Check(
        "Bandwidth measurement",
        CheckStatus.OK,
        f"{USAGE_COMMAND} found; per-connection counters readable as root",
    )


def check_sampling_schedule(config: Config, database: Database, probe: ServiceProbe) -> Check:
    """Is the automatic sampler installed, active and actually recording runs?"""
    if not config.sampling_enabled:
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            "disabled in the configuration; quotas only change when 'deizzen usage sample' runs",
        )
    timer_file = config.paths.systemd_dir / scheduler.COLLECTOR_TIMER
    if not timer_file.is_file():
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            f"{timer_file} is not installed; run 'deizzen schedule install'",
        )
    status = probe.status(ServiceSpec(scheduler.COLLECTOR_TIMER, "automatic usage sampler timer"))
    if status.state is ServiceState.FAILED:
        return Check("Automatic sampling", CheckStatus.FAIL, status.detail or "timer failed")
    if status.state is ServiceState.UNKNOWN:
        return Check(
            "Automatic sampling",
            CheckStatus.UNKNOWN,
            f"systemd could not be asked about {scheduler.COLLECTOR_TIMER}: {status.detail}",
        )
    if status.state is not ServiceState.RUNNING:
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            f"{scheduler.COLLECTOR_TIMER} is {status.state.value}; "
            "automatic sampling is not running",
        )
    if not database.path.exists():
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            "the timer is active but the database does not exist yet",
        )
    try:
        if database.version() < migrations.latest_version():
            return Check(
                "Automatic sampling",
                CheckStatus.WARN,
                "the timer is active but the database schema is not migrated",
            )
        with database.session() as connection:
            success = scheduler.last_run(
                connection, scheduler.JOB_USAGE, scheduler.RUN_SUCCESS, source="timer"
            )
            failure = scheduler.last_run(
                connection, scheduler.JOB_USAGE, scheduler.RUN_FAILED, source="timer"
            )
    except Exception as exc:  # pragma: no cover - corrupt database path
        return Check("Automatic sampling", CheckStatus.UNKNOWN, f"run history unreadable: {exc}")
    if failure is not None and (success is None or failure.started_at > success.started_at):
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            f"the last run failed at {format_local(failure.started_at, config.tz)}: "
            f"{failure.detail or 'no detail'}",
        )
    if success is None:
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            f"{scheduler.COLLECTOR_TIMER} is active but no successful run is recorded yet",
        )
    age = (utcnow() - success.started_at).total_seconds()
    stale_after = config.sampling_interval_seconds * 3 + 300
    if age > stale_after:
        return Check(
            "Automatic sampling",
            CheckStatus.WARN,
            f"last successful run was {format_local(success.started_at, config.tz)} "
            f"(more than {stale_after // 60} minutes ago)",
        )
    return Check(
        "Automatic sampling",
        CheckStatus.OK,
        f"{scheduler.COLLECTOR_TIMER} active; last success "
        f"{format_local(success.started_at, config.tz)}",
    )


def check_disk_space(snapshot: SystemSnapshot) -> Check:
    disk = snapshot.disk
    if disk is None:
        return Check("Disk space", CheckStatus.UNKNOWN, "filesystem usage could not be read")
    free_ratio = disk.free_bytes / disk.total_bytes if disk.total_bytes else 0.0
    from .validation import format_bytes

    detail = f"{format_bytes(disk.free_bytes)} free on {disk.mount} ({free_ratio:.0%})"
    if free_ratio < MIN_FREE_DISK_RATIO:
        return Check("Disk space", CheckStatus.WARN, detail + " - below 10% free")
    return Check("Disk space", CheckStatus.OK, detail)


def check_state_directory(config: Config) -> Check:
    directory = Path(config.db_file).parent
    if not directory.exists():
        return Check("State directory", CheckStatus.WARN, f"{directory} does not exist yet")
    if not os.access(directory, os.W_OK):
        return Check("State directory", CheckStatus.FAIL, f"{directory} is not writable")
    return Check("State directory", CheckStatus.OK, str(directory))


def run_diagnostics(
    config: Config,
    database: Database,
    snapshot: SystemSnapshot,
    probe: ServiceProbe,
    runner: CommandRunner | None = None,
) -> list[Check]:
    """Run every read-only check and return them in display order."""
    checks: list[Check] = [
        check_operating_system(snapshot),
        check_python_version(),
        check_privileges(),
    ]
    checks.extend(check_config(config))
    checks.append(check_timezone(config))
    checks.extend(check_database(database))
    checks.append(check_state_directory(config))
    checks.extend(check_ssh_configuration(config, runner))
    checks.append(check_ssh_forwarding(config, runner))
    checks.append(check_firewall(config, runner))
    checks.append(check_ssh_service(probe))
    checks.extend(check_managed_services(config, probe))
    checks.extend(check_dropbear(config, probe))
    checks.extend(check_login_limits(config))
    checks.append(check_required_commands())
    checks.append(check_bandwidth_measurement())
    checks.append(check_sampling_schedule(config, database, probe))
    checks.append(check_disk_space(snapshot))
    return checks


_STATUS_LABEL = {
    CheckStatus.OK: "OK",
    CheckStatus.WARN: "WARN",
    CheckStatus.FAIL: "FAIL",
    CheckStatus.UNKNOWN: "UNKNOWN",
}


def summarise(checks: list[Check]) -> str:
    counts = dict.fromkeys(CheckStatus, 0)
    for check in checks:
        counts[check.status] += 1
    return ", ".join(
        f"{counts[status]} {_STATUS_LABEL[status].lower()}"
        for status in CheckStatus
        if counts[status]
    )


def has_failures(checks: list[Check]) -> bool:
    return any(check.status is CheckStatus.FAIL for check in checks)


def format_checks(checks: list[Check]) -> str:
    width = max((len(check.name) for check in checks), default=0)
    lines = [f"🩺 {'CHECK':<{width}}  {'STATUS':<7}  DETAIL"]
    for check in checks:
        lines.append(f"{check.name:<{width}}  {_STATUS_LABEL[check.status]:<7}  {check.detail}")
    return "\n".join(lines)
