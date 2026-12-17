"""systemd probing: distinguish installed, running, failed and unknown."""

from __future__ import annotations

import pytest

from deizzen.run import Command, CommandResult
from deizzen.services import (
    DEFAULT_SERVICES,
    ServiceProbe,
    ServiceSpec,
    ServiceState,
    parse_active_state,
    parse_unit_file_state,
)


class FakeSystemd:
    """Minimal systemd stand-in driven by an explicit table."""

    def __init__(self, units: dict[str, str]) -> None:
        self.units = units
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        unit = command.argv[-1]
        if unit not in self.units:
            if command.argv[1] == "list-unit-files":
                return CommandResult(command, 0, stdout="0 unit files listed.\n")
            return CommandResult(command, 4, stdout="inactive\n", stderr="not found")
        state = self.units[unit]
        if command.argv[1] == "list-unit-files":
            listing = (
                "UNIT FILE    STATE    PRESET\n"
                f"{unit}.service  enabled   enabled\n\n"
                "1 unit files listed.\n"
            )
            return CommandResult(command, 0, stdout=listing)
        if command.argv[1] == "is-active":
            return CommandResult(command, 0 if state == "active" else 3, stdout=f"{state}\n")
        if command.argv[1] == "is-failed":
            return CommandResult(command, 0 if state == "failed" else 1, stdout=f"{state}\n")
        return CommandResult(command, 0)


class BrokenRunner:
    def run(self, command: Command) -> CommandResult:
        raise __import__("deizzen.errors", fromlist=["BackendError"]).BackendError("no systemd")


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("active\n", ServiceState.RUNNING),
        ("reloading\n", ServiceState.RUNNING),
        ("inactive\n", ServiceState.STOPPED),
        ("failed\n", ServiceState.FAILED),
        ("", ServiceState.UNKNOWN),
        ("something new\n", ServiceState.UNKNOWN),
    ],
)
def test_parse_active_state(output: str, expected: ServiceState) -> None:
    assert parse_active_state(output) is expected


def test_unit_file_detection() -> None:
    assert parse_unit_file_state("ssh.service loaded\n1 unit files listed.\n") is True
    assert parse_unit_file_state("0 unit files listed.\n") is False
    assert parse_unit_file_state("") is False


def test_running_service() -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    status = probe.status(ServiceSpec("ssh", "SSH server"))
    assert status.state is ServiceState.RUNNING
    assert status.is_healthy() is True


def test_failed_service() -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "failed"}))
    assert probe.status(ServiceSpec("ssh", "SSH")).state is ServiceState.FAILED


def test_stopped_service() -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "inactive"}))
    assert probe.status(ServiceSpec("ssh", "SSH")).state is ServiceState.STOPPED


def test_missing_required_service() -> None:
    probe = ServiceProbe(FakeSystemd({}))
    status = probe.status(ServiceSpec("ssh", "SSH"))
    assert status.state is ServiceState.NOT_INSTALLED


def test_missing_optional_service() -> None:
    probe = ServiceProbe(FakeSystemd({}))
    status = probe.status(ServiceSpec("nginx", "Nginx", required=False))
    assert status.state is ServiceState.NOT_CONFIGURED


def test_missing_systemd_is_unknown_not_failed() -> None:
    status = ServiceProbe(BrokenRunner()).status(ServiceSpec("ssh", "SSH"))
    assert status.state is ServiceState.UNKNOWN
    assert "no systemd" in status.detail


def test_default_service_list_targets_ssh() -> None:
    assert [spec.unit for spec in DEFAULT_SERVICES] == ["ssh"]


def test_statuses_returns_one_entry_per_spec() -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    statuses = probe.statuses((ServiceSpec("ssh", "SSH"), ServiceSpec("xray", "Xray", False)))
    assert [status.state for status in statuses] == [
        ServiceState.RUNNING,
        ServiceState.NOT_CONFIGURED,
    ]
