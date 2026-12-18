"""Installer and upgrade workflow for Ubuntu 22.04 and 24.04.

The shell entry point (``scripts/install.sh``) only bootstraps this module and,
when the operator allows it, installs distribution packages. Everything that
decides whether the host is supported, writes files or initialises the database
lives here so it can be tested without a booted VPS.

Supported platforms are Ubuntu 22.04 LTS and 24.04 LTS only. The installer does
not install Xray, Nginx, a relay or any other protocol service: those are
separate, explicit administrator actions. It never overwrites an existing
configuration file, never deletes the database and never touches an unrelated
service.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sqlite3
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import yaml

from . import __version__, migrations
from .database import Database
from .errors import DeizzenError, ValidationError
from .run import Command, CommandResult, CommandRunner, SubprocessRunner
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
class InstallOptions:
    source: Path
    paths: InstallPaths = field(default_factory=InstallPaths)
    domain: str | None = None
    timezone: str = "UTC"
    upgrade: bool = False
    dry_run: bool = False
    force_config: bool = False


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

    def render(self) -> str:
        lines = [
            "DEIZZEN ORBIT installation",
            f"  version : {self.version}",
            f"  config  : {self.paths.config_file}",
            f"  data    : {self.paths.state_dir}",
            f"  launcher: {self.paths.launcher}",
            f"  schema  : {self.schema}",
            "  domain  : " + (self.domain or "not configured (use 'deizzen domain set <name>')"),
        ]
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
        lines.append("  1. deizzen diagnose")
        lines.append("  2. deizzen provision plan    (components, ports and certificates)")
        lines.append(
            "  3. deizzen provision xray --archive ... --sha256 ...  (optional proxy engine)"
        )
        lines.append("  4. deizzen admin add <name> --role owner")
        lines.append("  5. deizzen login")
        lines.append("  6. deizzen schedule install  (automatic sampling and expiry)")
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

    in_use = dict(ports) if ports is not None else _listening_ports()
    conflicts = [port for port in WATCHED_PORTS if port in in_use]
    checks.append(
        Check(
            "watched ports",
            CheckStatus.WARN if conflicts else CheckStatus.PASS,
            (
                "in use by another service: "
                + ", ".join(str(port) for port in conflicts)
                + " (not changed by the installer)"
            )
            if conflicts
            else "22, 80 and 443 are free",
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
# ssh_ws_port: 80
# ssh_ws_listener_port: 10022
# payload_host: panel.example.com

# Xray is a separate, explicit installation. These are its defaults.
xray_binary: /usr/local/bin/xray
xray_config: /usr/local/etc/xray/config.json
xray_api: 127.0.0.1:10085
xray_unit: deizzen-xray
"""


def render_config(domain: str | None, timezone: str, environment: str = "lab") -> str:
    return CONFIG_TEMPLATE.format(
        domain=json.dumps(domain) if domain else "null",
        timezone=json.dumps(timezone),
        environment=json.dumps(environment),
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
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return None
    if not isinstance(data, dict):
        return None
    value = data.get("primary_domain")
    return str(value) if value else None


def _config_has_domain(path: Path) -> bool:
    """Read the one setting the installer needs without importing PyYAML."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        if line.strip().startswith("primary_domain:"):
            value = line.split(":", 1)[1].strip().strip('"').strip("'")
            return bool(value and value not in {"null", "~"})
    return False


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


def install(
    options: InstallOptions,
    runner: CommandRunner | None = None,
    report: PreflightReport | None = None,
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
    existing_config = paths.config_file.is_file()
    if options.upgrade and not existing_config:
        raise InstallError(
            f"{paths.config_file} does not exist; run the installer without --upgrade first"
        )
    if existing_config and not options.upgrade and database.path.exists():
        raise InstallError("an installation already exists; re-run with --upgrade to keep its data")
    if options.dry_run:
        report_domain = domain
        if existing_config and not options.force_config:
            report_domain = _config_domain(paths.config_file) or domain
        return InstallReport(
            version=__version__,
            paths=paths,
            domain=report_domain,
            warnings=tuple(check.detail for check in preflight.warnings),
            dry_run=True,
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

    effective_domain = domain
    if existing_config and not options.force_config:
        preserved.append(paths.config_file)
        effective_domain = _config_domain(paths.config_file) or domain
        warnings.append("existing configuration was preserved")
        if domain:
            warnings.append(
                "the supplied domain was not written to the existing configuration; "
                "use 'deizzen domain set <name>' to change it deliberately"
            )
        elif not _config_has_domain(paths.config_file):
            warnings.append(
                "the existing configuration has no primary domain; set it with "
                "'deizzen domain set <name>'"
            )
    else:
        _write_file(
            paths.config_file,
            render_config(domain, options.timezone),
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

    effective_runner = runner or SubprocessRunner()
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


def _run(runner: CommandRunner, argv: Sequence[str], transcript: list[str]) -> None:
    command = Command.of(*argv, description="installer step")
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
            )
        )
    except InstallError as exc:
        print(f"installer: {exc}", file=sys.stderr)
        return 1
    print(installed.render())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
