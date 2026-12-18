"""Scheduled sampling, timed expiry and the records of their runs.

DEIZZEN does not keep a daemon for periodic work. Two systemd oneshot services
run the existing commands, and two calendar timers start them:

* ``deizzen-collector.timer`` runs ``deizzen usage sample --scheduled`` on a
  fixed interval. It measures SSH and Xray in one run, records the ledger and
  enforces exhausted quotas exactly as a manual run does.
* ``deizzen-expiry.timer`` runs ``deizzen expire --scheduled`` daily at
  ``maintenance_time`` on the host clock. The sweep itself applies the configured
  ``timezone`` when deciding whether an account has expired; keep the host
  timezone aligned with it.
* ``deizzen-health.timer`` runs the read-only diagnostics at the same daily time
  and records the result, so a failed health run is visible in the run history
  instead of only being found when an operator happens to look.

Both timers use ``Persistent=true``, so a run missed while the host was off is
caught up when the timer starts again. That is safe because the byte baselines in
the usage ledger make a replayed sample add nothing, and the expiry sweep only
considers accounts that are still active.

The units are generated from the configuration instead of being hand-edited, so
the interval and the service environment cannot drift from ``deizzen.yaml``.
Installing them is an explicit administrator action: nothing here installs a
protocol engine or changes an existing unit that DEIZZEN does not own.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import BackendError, ValidationError
from .logsetup import get_logger
from .run import Command, CommandResult, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus
from .timeutil import format_timestamp, parse_timestamp

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .config import Config

log = get_logger("scheduler")

COLLECTOR_UNIT = "deizzen-collector"
EXPIRY_UNIT = "deizzen-expiry"
HEALTH_UNIT = "deizzen-health"
COLLECTOR_SERVICE = f"{COLLECTOR_UNIT}.service"
COLLECTOR_TIMER = f"{COLLECTOR_UNIT}.timer"
EXPIRY_SERVICE = f"{EXPIRY_UNIT}.service"
EXPIRY_TIMER = f"{EXPIRY_UNIT}.timer"
HEALTH_SERVICE = f"{HEALTH_UNIT}.service"
HEALTH_TIMER = f"{HEALTH_UNIT}.timer"
UNIT_NAMES = (
    COLLECTOR_SERVICE,
    COLLECTOR_TIMER,
    EXPIRY_SERVICE,
    EXPIRY_TIMER,
    HEALTH_SERVICE,
    HEALTH_TIMER,
)

#: Intervals that map to an exact systemd calendar expression. A timer that
#: fires at a stable period is what makes the documented quota overshoot bound
#: meaningful, so arbitrary values are refused instead of being rounded.
SUPPORTED_INTERVALS: tuple[int, ...] = (15, 30, 60, 120, 300, 600, 900, 1800, 3600)
DEFAULT_SAMPLING_INTERVAL = 60
DEFAULT_MAINTENANCE_TIME = "00:15"

MAINTENANCE_TIME_PATTERN = re.compile(r"^(?P<hour>[01]?\d|2[0-3]):(?P<minute>[0-5]\d)$")

JOB_USAGE = "usage"
JOB_EXPIRY = "expiry"
JOB_HEALTH = "health"
RUN_RUNNING = "running"
RUN_SUCCESS = "success"
RUN_FAILED = "failed"
RUN_SKIPPED = "skipped"
RUN_OUTCOMES = (RUN_RUNNING, RUN_SUCCESS, RUN_FAILED, RUN_SKIPPED)
#: A run left in ``running`` for longer than this was interrupted. The command
#: has a much shorter timeout, so a surviving row cannot be a live run.
INTERRUPTED_AFTER = timedelta(minutes=15)
RUN_RETENTION = timedelta(days=90)


# --------------------------------------------------------------------------- #
# Configuration helpers (pure, shared with config.py)
# --------------------------------------------------------------------------- #


def interval_label(seconds: int) -> str:
    """Human readable interval, e.g. ``60 seconds`` or ``15 minutes``."""
    if seconds < 60:
        return f"{seconds} seconds"
    minutes, remainder = divmod(seconds, 60)
    if remainder:
        return f"{minutes} minutes {remainder} seconds"
    if minutes < 60:
        return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"
    hours, minutes = divmod(minutes, 60)
    if minutes:
        return f"{hours} hours {minutes} minutes"
    return f"{hours} hour" if hours == 1 else f"{hours} hours"


def parse_interval(value: str | int) -> int:
    """Parse ``60``, ``60s``, ``5m`` or ``1h`` and require a supported value."""
    if isinstance(value, bool):
        raise ValidationError("the sampling interval must be a number of seconds")
    if isinstance(value, int):
        seconds = value
    else:
        match = re.fullmatch(r"\s*(\d+)\s*([smhSMH]?)\s*", value)
        if match is None:
            raise ValidationError("use an interval such as 60, 60s, 5m or 1h")
        seconds = int(match.group(1))
        unit = match.group(2).lower()
        if unit == "m":
            seconds *= 60
        elif unit == "h":
            seconds *= 3600
    if seconds not in SUPPORTED_INTERVALS:
        allowed = ", ".join(interval_label(item) for item in SUPPORTED_INTERVALS)
        raise ValidationError(f"the sampling interval must be one of: {allowed}")
    return seconds


def sampling_calendar(seconds: int) -> str:
    """Exact systemd calendar expression for a supported interval."""
    if seconds not in SUPPORTED_INTERVALS:
        raise ValueError(f"unsupported sampling interval: {seconds}")
    if seconds < 60:
        return f"*-*-* *:*:0/{seconds}"
    if seconds == 60:
        return "*-*-* *:*:00"
    minutes = seconds // 60
    if minutes < 60:
        return f"*-*-* *:0/{minutes}:00"
    return "*-*-* *:00:00"


def parse_maintenance_time(value: str) -> tuple[int, int]:
    """Parse ``HH:MM`` for the daily expiry run."""
    match = MAINTENANCE_TIME_PATTERN.fullmatch(value.strip())
    if match is None:
        raise ValidationError("maintenance_time must use the 24-hour HH:MM form, e.g. 00:15")
    return int(match.group("hour")), int(match.group("minute"))


def maintenance_calendar(time_text: str) -> str:
    """Daily calendar expression at the host's local time.

    systemd 249 (Ubuntu 22.04) rejects a named timezone in ``OnCalendar``, so the
    daily timer uses the host clock. The sweep itself still decides whether an
    account has expired in DEIZZEN's configured timezone; keep the host timezone
    aligned with it, as the screen and documentation state.
    """
    hour, minute = parse_maintenance_time(time_text)
    return f"*-*-* {hour:02d}:{minute:02d}:00"


def default_executable() -> str:
    """The installed launcher, not the interpreter that happens to run now."""
    return shutil.which("deizzen") or "/usr/local/bin/deizzen"


# --------------------------------------------------------------------------- #
# Generated units
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class UnitFile:
    name: str
    content: str


def unit_files(config: Config, executable: str | None = None) -> tuple[UnitFile, ...]:
    """Every unit DEIZZEN owns, generated from one configuration."""
    binary = executable or default_executable()
    return (
        UnitFile(
            COLLECTOR_SERVICE,
            _service_text(
                config,
                binary,
                description="DEIZZEN ORBIT automatic usage sampling",
                arguments="usage sample --scheduled",
                timeout=300,
            ),
        ),
        UnitFile(
            COLLECTOR_TIMER,
            _timer_text(
                description="DEIZZEN ORBIT usage sampling schedule",
                calendar=sampling_calendar(config.sampling_interval_seconds),
                accuracy="1s",
                service=COLLECTOR_SERVICE,
            ),
        ),
        UnitFile(
            EXPIRY_SERVICE,
            _service_text(
                config,
                binary,
                description="DEIZZEN ORBIT daily expiry sweep",
                arguments="expire --scheduled",
                timeout=600,
            ),
        ),
        UnitFile(
            EXPIRY_TIMER,
            _timer_text(
                description="DEIZZEN ORBIT daily expiry schedule",
                calendar=maintenance_calendar(config.maintenance_time),
                accuracy="1min",
                service=EXPIRY_SERVICE,
            ),
        ),
        UnitFile(
            HEALTH_SERVICE,
            _service_text(
                config,
                binary,
                description="DEIZZEN ORBIT daily health check",
                arguments="health --scheduled",
                timeout=300,
            ),
        ),
        UnitFile(
            HEALTH_TIMER,
            _timer_text(
                description="DEIZZEN ORBIT daily health schedule",
                calendar=maintenance_calendar(config.maintenance_time),
                accuracy="1min",
                service=HEALTH_SERVICE,
            ),
        ),
    )


def _service_text(
    config: Config,
    executable: str,
    *,
    description: str,
    arguments: str,
    timeout: int,
) -> str:
    environment = [
        "Environment=PYTHONUNBUFFERED=1",
        "Environment=DEIZZEN_SERVICE=1",
        f"Environment={_quote_systemd(f'DEIZZEN_CONFIG={config.paths.config_file}')}",
        f"Environment={_quote_systemd(f'DEIZZEN_STATE_DIR={config.paths.state_dir}')}",
        f"Environment={_quote_systemd(f'DEIZZEN_LOG_DIR={config.paths.log_dir}')}",
        f"Environment={_quote_systemd(f'DEIZZEN_SECRETS_DIR={config.paths.secrets_dir}')}",
        f"Environment={_quote_systemd(f'DEIZZEN_DB={config.db_file}')}",
    ]
    unit_lines = [
        "[Unit]",
        f"Description={description}",
        "After=local-fs.target",
        "",
        "[Service]",
        "Type=oneshot",
        "User=root",
        "Group=root",
        *environment,
        f"ExecStart={_quote_systemd(executable)} {arguments}",
        f"TimeoutStartSec={timeout}",
        "Nice=10",
        "IOSchedulingClass=idle",
        "UMask=0077",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "ProtectControlGroups=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "RestrictRealtime=yes",
        "LockPersonality=yes",
        "",
    ]
    return "\n".join(unit_lines)


def _timer_text(*, description: str, calendar: str, accuracy: str, service: str) -> str:
    return "\n".join(
        [
            "[Unit]",
            f"Description={description}",
            "",
            "[Timer]",
            f"OnCalendar={calendar}",
            "Persistent=true",
            f"AccuracySec={accuracy}",
            f"Unit={service}",
            "",
            "[Install]",
            "WantedBy=timers.target",
            "",
        ]
    )


def _quote_systemd(value: str) -> str:
    """Quote one systemd argument or environment assignment.

    systemd is not a shell, but it does expand ``%`` specifiers and ``$``
    environment references inside quoted values, so both are escaped. Backslash
    and the quote itself are escaped as usual.
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


# --------------------------------------------------------------------------- #
# Installation and status
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class InstallResult:
    files: tuple[Path, ...] = ()
    removed: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        if self.dry_run:
            lines = ["DRY RUN: no unit file was written and systemd was not changed."]
            lines.extend(f"  would write {path}" for path in self.files)
            lines.extend(f"  would remove {path}" for path in self.removed)
            lines.extend(f"  would run: {command}" for command in self.commands)
            return "\n".join(lines)
        result_lines: list[str] = []
        if self.files:
            result_lines.append("Installed unit files:")
            result_lines.extend(f"  {path}" for path in self.files)
        if self.removed:
            result_lines.append("Removed unit files:")
            result_lines.extend(f"  {path}" for path in self.removed)
        if self.commands:
            result_lines.append("systemd actions:")
            result_lines.extend(f"  {command}" for command in self.commands)
        result_lines.extend(f"note: {note}" for note in self.notes)
        return "\n".join(result_lines) or "Nothing to do."


@dataclass(frozen=True)
class TimerProperties:
    next_run: str = ""
    last_trigger: str = ""
    detail: str = ""


@dataclass(frozen=True)
class ScheduleStatus:
    unit_dir: Path
    executable: str
    collector_files: bool
    expiry_files: bool
    health_files: bool
    collector_service: ServiceStatus
    collector_timer: ServiceStatus
    expiry_service: ServiceStatus
    expiry_timer: ServiceStatus
    health_service: ServiceStatus
    health_timer: ServiceStatus
    collector_clock: TimerProperties
    expiry_clock: TimerProperties
    health_clock: TimerProperties

    @property
    def installed(self) -> bool:
        return self.collector_files and self.expiry_files and self.health_files


class ScheduleInstaller:
    """Writes the six owned units and asks systemd to load them."""

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        executable: str | None = None,
        unit_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self.executable = executable or default_executable()
        self.unit_dir = unit_dir or config.paths.systemd_dir
        self._probe = ServiceProbe(runner)

    # -- files ------------------------------------------------------------- #

    def path_for(self, name: str) -> Path:
        return self.unit_dir / name

    def planned_files(self) -> tuple[Path, ...]:
        return tuple(self.path_for(unit.name) for unit in self._units())

    def _units(self) -> tuple[UnitFile, ...]:
        return unit_files(self.config, self.executable)

    # -- operations -------------------------------------------------------- #

    def install(self, *, restart: bool = False) -> InstallResult:
        """Write all units, reload systemd and enable the configured timers."""
        units = self._units()
        previous = {
            self.path_for(unit.name): _read_optional(self.path_for(unit.name)) for unit in units
        }
        fresh_install = not any(text is not None for text in previous.values())
        commands: list[str] = []
        if self.dry_run:
            for command in self._install_commands(restart=restart):
                commands.append(" ".join(command))
            return InstallResult(
                files=tuple(self.path_for(unit.name) for unit in units),
                commands=tuple(commands),
                dry_run=True,
            )
        health_was_active = False
        if self.path_for(HEALTH_TIMER).is_file():
            try:
                health_was_active = (
                    self._systemctl(("is-active", HEALTH_TIMER)).stdout.strip() == "active"
                )
            except Exception:  # pragma: no cover - systemctl unavailable
                health_was_active = False
        try:
            for unit in units:
                _write_atomic(self.path_for(unit.name), unit.content, mode=0o644)
            self._run_checked(("daemon-reload",), commands)
            if self.config.sampling_enabled:
                self._run_checked(("enable", "--now", COLLECTOR_TIMER), commands)
            else:
                self._run_checked(("disable", "--now", COLLECTOR_TIMER), commands)
            self._run_checked(("enable", "--now", EXPIRY_TIMER), commands)
            self._run_checked(("enable", "--now", HEALTH_TIMER), commands)
            if restart:
                if self.config.sampling_enabled:
                    self._run_checked(("restart", COLLECTOR_TIMER), commands)
                self._run_checked(("restart", EXPIRY_TIMER), commands)
                self._run_checked(("restart", HEALTH_TIMER), commands)
        except Exception:
            try:
                self._rollback(
                    previous,
                    stop_timers=fresh_install,
                    stop_health=not health_was_active,
                )
            except Exception as rollback_exc:  # pragma: no cover - disk/systemd failure
                log.error("cannot roll back the unit files: %s", rollback_exc)
            raise
        return InstallResult(
            files=tuple(self.path_for(unit.name) for unit in units),
            commands=tuple(commands),
        )

    def set_sampling_enabled(self, enabled: bool) -> InstallResult:
        """Enable or stop the collector timer without touching the expiry timer."""
        commands: list[str] = []
        if self.dry_run:
            action = "enable --now" if enabled else "disable --now"
            return InstallResult(commands=(f"systemctl {action} {COLLECTOR_TIMER}",), dry_run=True)
        if enabled:
            if not self.path_for(COLLECTOR_TIMER).is_file():
                return self.install(restart=True)
            self._run_checked(("enable", "--now", COLLECTOR_TIMER), commands)
        else:
            if self.path_for(COLLECTOR_TIMER).is_file():
                self._run_checked(("disable", "--now", COLLECTOR_TIMER), commands)
        return InstallResult(commands=tuple(commands))

    def remove(self) -> InstallResult:
        """Stop and delete DEIZZEN's own units; account data is never touched."""
        paths = self.planned_files()
        commands: list[str] = []
        notes: list[str] = []
        if self.dry_run:
            for timer in (COLLECTOR_TIMER, EXPIRY_TIMER, HEALTH_TIMER):
                commands.append(f"systemctl disable --now {timer}")
            commands.append("systemctl daemon-reload")
            return InstallResult(removed=paths, commands=tuple(commands), dry_run=True)
        for timer in (COLLECTOR_TIMER, EXPIRY_TIMER, HEALTH_TIMER):
            if not self.path_for(timer).is_file():
                continue
            try:
                result = self._systemctl(("disable", "--now", timer))
            except BackendError as exc:
                notes.append(f"{timer} could not be disabled: {exc}")
                continue
            commands.append(f"systemctl disable --now {timer}")
            if not result.ok:
                notes.append(
                    f"{timer} could not be disabled: {result.output() or 'systemctl failed'}"
                )
        for path in paths:
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                raise BackendError(f"cannot remove {path}: {exc}") from exc
        try:
            reload_result = self._systemctl(("daemon-reload",))
        except BackendError as exc:
            notes.append(f"systemd reload failed: {exc}")
        else:
            commands.append("systemctl daemon-reload")
            if not reload_result.ok:
                notes.append(
                    f"systemd reload failed: {reload_result.output() or 'systemctl failed'}"
                )
        return InstallResult(removed=paths, commands=tuple(commands), notes=tuple(notes))

    def status(self) -> ScheduleStatus:
        collector_files = self.path_for(COLLECTOR_TIMER).is_file()
        expiry_files = self.path_for(EXPIRY_TIMER).is_file()
        health_files = self.path_for(HEALTH_TIMER).is_file()
        collector_service = self._service_status(
            COLLECTOR_SERVICE, "usage sampler", installed=collector_files
        )
        collector_timer = self._service_status(
            COLLECTOR_TIMER, "usage sampler timer", installed=collector_files
        )
        expiry_service = self._service_status(
            EXPIRY_SERVICE, "expiry sweep", installed=expiry_files
        )
        expiry_timer = self._service_status(EXPIRY_TIMER, "expiry timer", installed=expiry_files)
        health_service = self._service_status(
            HEALTH_SERVICE, "health check", installed=health_files
        )
        health_timer = self._service_status(HEALTH_TIMER, "health timer", installed=health_files)
        collector_clock = (
            self._timer_properties(COLLECTOR_TIMER) if collector_files else TimerProperties()
        )
        expiry_clock = self._timer_properties(EXPIRY_TIMER) if expiry_files else TimerProperties()
        health_clock = self._timer_properties(HEALTH_TIMER) if health_files else TimerProperties()
        return ScheduleStatus(
            unit_dir=self.unit_dir,
            executable=self.executable,
            collector_files=collector_files,
            expiry_files=expiry_files,
            health_files=health_files,
            collector_service=collector_service,
            collector_timer=collector_timer,
            expiry_service=expiry_service,
            expiry_timer=expiry_timer,
            health_service=health_service,
            health_timer=health_timer,
            collector_clock=collector_clock,
            expiry_clock=expiry_clock,
            health_clock=health_clock,
        )

    # -- internals --------------------------------------------------------- #

    def _install_commands(self, *, restart: bool) -> tuple[tuple[str, ...], ...]:
        commands: list[tuple[str, ...]] = [("daemon-reload",)]
        if self.config.sampling_enabled:
            commands.append(("enable", "--now", COLLECTOR_TIMER))
        else:
            commands.append(("disable", "--now", COLLECTOR_TIMER))
        commands.append(("enable", "--now", EXPIRY_TIMER))
        commands.append(("enable", "--now", HEALTH_TIMER))
        if restart:
            if self.config.sampling_enabled:
                commands.append(("restart", COLLECTOR_TIMER))
            commands.append(("restart", EXPIRY_TIMER))
            commands.append(("restart", HEALTH_TIMER))
        return tuple(commands)

    def _service_status(self, unit: str, label: str, *, installed: bool) -> ServiceStatus:
        if not installed:
            return ServiceStatus(unit, label, ServiceState.NOT_INSTALLED, "no unit file")
        return self._probe.status(ServiceSpec(unit, label))

    def _timer_properties(self, unit: str) -> TimerProperties:
        try:
            result = self._systemctl(
                (
                    "show",
                    unit,
                    "--property=NextElapseUSecRealtime",
                    "--property=LastTriggerUSec",
                    "--no-pager",
                )
            )
        except BackendError as exc:
            return TimerProperties(detail=str(exc))
        if not result.ok:
            return TimerProperties(detail=result.output() or "systemctl show failed")
        values: dict[str, str] = {}
        for line in result.stdout.splitlines():
            key, separator, value = line.partition("=")
            if separator:
                values[key.strip()] = value.strip()
        return TimerProperties(
            next_run=_usable_time(values.get("NextElapseUSecRealtime", "")),
            last_trigger=_usable_time(values.get("LastTriggerUSec", "")),
        )

    def _run_checked(self, arguments: tuple[str, ...], transcript: list[str]) -> None:
        result = self._systemctl(arguments)
        transcript.append(" ".join(("systemctl", *arguments)))
        if not result.ok:
            raise BackendError(
                f"systemctl {' '.join(arguments)} failed: {result.output() or 'no output'}"
            )

    def _systemctl(self, arguments: tuple[str, ...]) -> CommandResult:
        return self.runner.run(
            Command.of(
                "systemctl",
                *arguments,
                description="manage the DEIZZEN schedule",
                env={"LC_ALL": "C"},
            )
        )

    def _rollback(
        self,
        previous: dict[Path, str | None],
        *,
        stop_timers: bool,
        stop_health: bool = False,
    ) -> None:
        # A fresh install enables all three timers. On an existing install the
        # health timer is disabled again only when it was not active before the
        # attempt; otherwise a failed upgrade would switch working automation off.
        timers = [HEALTH_TIMER] if stop_health and not stop_timers else []
        if stop_timers:
            timers = [COLLECTOR_TIMER, EXPIRY_TIMER, HEALTH_TIMER]
        for timer in timers:
            try:
                self._systemctl(("disable", "--now", timer))
            except Exception as exc:  # pragma: no cover - missing systemctl
                log.error("cannot stop %s during rollback: %s", timer, exc)
        for path, text in previous.items():
            try:
                if text is None:
                    path.unlink(missing_ok=True)
                else:
                    _write_atomic(path, text, mode=0o644)
            except OSError as exc:  # pragma: no cover - disk failure path
                log.error("cannot roll back %s: %s", path, exc)
        self._systemctl(("daemon-reload",))


def _read_optional(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BackendError(f"cannot read {path}: {exc}") from exc


def _write_atomic(path: Path, text: str, *, mode: int) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".deizzen-", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(temporary, mode)
            os.replace(temporary, path)
        except Exception:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise BackendError(f"cannot write {path}: {exc}") from exc


def _usable_time(value: str) -> str:
    text = value.strip()
    if text in {"", "n/a", "0", "never"}:
        return ""
    return text


# --------------------------------------------------------------------------- #
# Serialising sampling runs
# --------------------------------------------------------------------------- #


class SamplingLock:
    """A process lock that stops two samplers recording the same bytes.

    systemd never starts a second copy of an active oneshot service, but a
    manual run can overlap the timer. The lock is advisory and released by the
    kernel if the process dies, so it cannot go stale.
    """

    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / "run" / "sampling.lock"

    @contextmanager
    def hold(self, blocking: bool = False) -> Iterator[bool]:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as exc:
            raise BackendError(f"cannot open the sampling lock {self.path}: {exc}") from exc
        acquired = False
        try:
            operation = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
            try:
                fcntl.flock(descriptor, operation)
                acquired = True
            except BlockingIOError:
                acquired = False
            except OSError as exc:
                raise BackendError(f"cannot lock {self.path}: {exc}") from exc
            yield acquired
        finally:
            if acquired:
                # Closing the descriptor releases the lock too; unlocking first
                # keeps the intent explicit.
                with contextlib.suppress(OSError):  # pragma: no cover - close releases it
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)


# --------------------------------------------------------------------------- #
# Run records
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ScheduleRun:
    id: int
    job: str
    source: str
    started_at: datetime
    finished_at: datetime | None
    outcome: str
    detail: str


def start_run(
    connection: sqlite3.Connection,
    job: str,
    when: datetime,
    source: str = "manual",
) -> int:
    """Open a run record and recover any run that was interrupted earlier."""
    if job not in (JOB_USAGE, JOB_EXPIRY, JOB_HEALTH):
        raise ValueError(f"unknown scheduled job: {job}")
    _recover_interrupted(connection, when)
    _prune_runs(connection, when)
    cursor = connection.execute(
        "INSERT INTO maintenance_runs (job, source, started_at, outcome, detail) "
        "VALUES (?, ?, ?, ?, '')",
        (job, source, format_timestamp(when), RUN_RUNNING),
    )
    return int(cursor.lastrowid or 0)


def finish_run(
    connection: sqlite3.Connection,
    run_id: int,
    outcome: str,
    detail: str,
    when: datetime,
) -> None:
    if outcome not in RUN_OUTCOMES:
        raise ValueError(f"unknown run outcome: {outcome}")
    connection.execute(
        "UPDATE maintenance_runs SET finished_at = ?, outcome = ?, detail = ? WHERE id = ?",
        (format_timestamp(when), outcome, detail, run_id),
    )


def recent_runs(
    connection: sqlite3.Connection, job: str | None = None, limit: int = 20
) -> tuple[ScheduleRun, ...]:
    if job is None:
        rows = connection.execute(
            "SELECT id, job, source, started_at, finished_at, outcome, detail "
            "FROM maintenance_runs ORDER BY started_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    else:
        rows = connection.execute(
            "SELECT id, job, source, started_at, finished_at, outcome, detail "
            "FROM maintenance_runs WHERE job = ? ORDER BY started_at DESC, id DESC LIMIT ?",
            (job, limit),
        ).fetchall()
    return tuple(_run_from_row(row) for row in rows)


def last_run(
    connection: sqlite3.Connection,
    job: str,
    outcome: str | None = None,
    source: str | None = None,
) -> ScheduleRun | None:
    conditions = ["job = ?"]
    params: list[object] = [job]
    if outcome is not None:
        conditions.append("outcome = ?")
        params.append(outcome)
    if source is not None:
        conditions.append("source = ?")
        params.append(source)
    row = connection.execute(
        "SELECT id, job, source, started_at, finished_at, outcome, detail "
        f"FROM maintenance_runs WHERE {' AND '.join(conditions)} "
        "ORDER BY started_at DESC, id DESC LIMIT 1",
        tuple(params),
    ).fetchone()
    return _run_from_row(row) if row is not None else None


def _run_from_row(row: sqlite3.Row) -> ScheduleRun:
    return ScheduleRun(
        id=int(row["id"]),
        job=str(row["job"]),
        source=str(row["source"]),
        started_at=parse_timestamp(str(row["started_at"]))
        or datetime.min.replace(tzinfo=timezone.utc),
        finished_at=parse_timestamp(str(row["finished_at"] or "")),
        outcome=str(row["outcome"]),
        detail=str(row["detail"]),
    )


def _recover_interrupted(connection: sqlite3.Connection, when: datetime) -> None:
    """Mark a run that was killed mid-flight instead of leaving it running forever."""
    cutoff = format_timestamp(when - INTERRUPTED_AFTER)
    connection.execute(
        "UPDATE maintenance_runs SET finished_at = ?, outcome = ?, "
        "detail = CASE WHEN detail = '' THEN ? ELSE detail || '; ' || ? END "
        "WHERE outcome = ? AND started_at < ?",
        (
            format_timestamp(when),
            RUN_FAILED,
            "interrupted before it reported a result; the ledger transaction is all-or-nothing",
            "interrupted before it reported a result",
            RUN_RUNNING,
            cutoff,
        ),
    )


def _prune_runs(connection: sqlite3.Connection, when: datetime) -> None:
    connection.execute(
        "DELETE FROM maintenance_runs WHERE started_at < ? AND outcome != ?",
        (format_timestamp(when - RUN_RETENTION), RUN_RUNNING),
    )
