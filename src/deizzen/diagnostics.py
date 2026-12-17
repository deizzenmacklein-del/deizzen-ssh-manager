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
from enum import Enum
from pathlib import Path

from . import migrations, scheduler
from .config import Config
from .database import Database
from .errors import LimitError
from .login_limits import LoginLimitStore
from .services import ServiceProbe, ServiceSpec, ServiceState
from .ssh_manager import resolve_ssh_port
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


def check_ssh_configuration(config: Config) -> list[Check]:
    reading = resolve_ssh_port(config.paths.sshd_config)
    if reading.available:
        return [
            Check("SSH configuration", CheckStatus.OK, f"port {reading.port} from {reading.source}")
        ]
    return [
        Check(
            "SSH configuration",
            CheckStatus.WARN,
            f"port could not be determined ({reading.detail}); receipts will omit it",
        )
    ]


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
) -> list[Check]:
    """Run every read-only check and return them in display order."""
    checks: list[Check] = [
        check_operating_system(snapshot),
        check_python_version(),
        check_privileges(),
    ]
    checks.extend(check_config(config))
    checks.extend(check_database(database))
    checks.append(check_state_directory(config))
    checks.extend(check_ssh_configuration(config))
    checks.append(check_ssh_service(probe))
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
    lines = [f"{'CHECK':<{width}}  {'STATUS':<7}  DETAIL"]
    for check in checks:
        lines.append(f"{check.name:<{width}}  {_STATUS_LABEL[check.status]:<7}  {check.detail}")
    return "\n".join(lines)
