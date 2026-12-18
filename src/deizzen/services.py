"""systemd service inspection.

DEIZZEN never claims a service is healthy because a unit file exists. The probe
distinguishes six states, and any unit it cannot inspect is reported as
``unknown`` with the reason, never as broken.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .errors import BackendError
from .run import Command, CommandRunner


class ServiceState(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"
    NOT_INSTALLED = "not installed"
    NOT_CONFIGURED = "not configured"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ServiceStatus:
    unit: str
    display_name: str
    state: ServiceState
    detail: str = ""
    required: bool = True

    def is_healthy(self) -> bool:
        return self.state is ServiceState.RUNNING


@dataclass(frozen=True)
class ServiceSpec:
    unit: str
    display_name: str
    required: bool = True


#: Units DEIZZEN inspects on the dashboard. Only units that exist as part of this
#: phase are listed; protocol engines are added in their own phase.
DEFAULT_SERVICES: tuple[ServiceSpec, ...] = (ServiceSpec("ssh", "SSH server"),)


def parse_active_state(output: str) -> ServiceState:
    """Map ``systemctl is-active`` output to a state."""
    value = output.strip().splitlines()[0].strip() if output.strip() else ""
    mapping = {
        "active": ServiceState.RUNNING,
        "reloading": ServiceState.RUNNING,
        "activating": ServiceState.RUNNING,
        "inactive": ServiceState.STOPPED,
        "deactivating": ServiceState.STOPPED,
        "failed": ServiceState.FAILED,
    }
    return mapping.get(value, ServiceState.UNKNOWN)


UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target", ".mount", ".path", ".slice")


def parse_unit_file_state(output: str) -> bool:
    """Whether ``systemctl list-unit-files`` lists at least one unit file.

    The header and the "N unit files listed." footer are ignored, so an empty
    result really means the unit is not installed.
    """
    for raw in output.splitlines():
        fields = raw.split()
        if fields and fields[0].endswith(UNIT_SUFFIXES):
            return True
    return False


class ServiceProbe:
    """Asks systemd about a unit without changing anything."""

    def __init__(self, runner: CommandRunner) -> None:
        self._runner = runner

    def status(self, spec: ServiceSpec) -> ServiceStatus:
        try:
            installed = self._runner.run(
                Command.of(
                    "systemctl",
                    "list-unit-files",
                    spec.unit,
                    description=f"check whether {spec.unit} is installed",
                )
            )
        except BackendError as exc:
            return ServiceStatus(
                spec.unit, spec.display_name, ServiceState.UNKNOWN, str(exc), spec.required
            )
        if installed.ok and not parse_unit_file_state(installed.stdout):
            state = ServiceState.NOT_INSTALLED if spec.required else ServiceState.NOT_CONFIGURED
            return ServiceStatus(spec.unit, spec.display_name, state, "no unit file", spec.required)

        try:
            active = self._runner.run(
                Command.of("systemctl", "is-active", spec.unit, description=f"check {spec.unit}")
            )
            failed = self._runner.run(
                Command.of("systemctl", "is-failed", spec.unit, description=f"check {spec.unit}")
            )
        except BackendError as exc:
            return ServiceStatus(
                spec.unit, spec.display_name, ServiceState.UNKNOWN, str(exc), spec.required
            )

        if failed.stdout.strip() == "failed":
            return ServiceStatus(
                spec.unit, spec.display_name, ServiceState.FAILED, "unit failed", spec.required
            )
        state = parse_active_state(active.stdout)
        detail = active.stdout.strip() or active.stderr.strip()
        return ServiceStatus(spec.unit, spec.display_name, state, detail, spec.required)

    def statuses(self, specs: tuple[ServiceSpec, ...] = DEFAULT_SERVICES) -> list[ServiceStatus]:
        return [self.status(spec) for spec in specs]
