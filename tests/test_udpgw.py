"""The managed badvpn UDP gateway unit and installation path."""

from __future__ import annotations

from pathlib import Path

import pytest

from deizzen import udpgw
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult


class FakeRunner:
    def __init__(self) -> None:
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        return CommandResult(command=command, returncode=0, stdout="")


def config_for(tmp_path: Path) -> Config:
    return Config(paths=Paths(state_dir=tmp_path / "state", systemd_dir=tmp_path / "systemd"))


def test_unit_binds_the_udp_gateway_to_loopback_only() -> None:
    text = udpgw.unit_text()
    assert '"127.0.0.1:7300"' in text
    assert "0.0.0.0" not in text
    assert "DynamicUser=yes" in text
    assert "NoNewPrivileges=yes" in text
    assert udpgw.UNIT == "deizzen-udpgw.service"


def test_an_existing_binary_is_kept_and_the_unit_is_enabled(tmp_path: Path) -> None:
    binary = tmp_path / "bin" / "badvpn-udpgw"
    binary.parent.mkdir()
    binary.write_bytes(b"binary")
    binary.chmod(0o755)
    runner = FakeRunner()
    result = udpgw.provision_udpgw(
        config_for(tmp_path),
        runner,
        binary=binary,
        unit_dir=tmp_path / "systemd",
        listener_in_use=lambda port: port == 7300,
    )
    assert result.binary == binary
    assert binary.read_bytes() == b"binary"
    assert result.unit.is_file()
    assert "127.0.0.1:7300" in result.unit.read_text(encoding="utf-8")
    assert any("kept the existing binary" in warning for warning in result.warnings)
    argv = [command.argv for command in runner.commands]
    assert ("systemctl", "daemon-reload") in argv
    assert ("systemctl", "enable", "--now", "deizzen-udpgw.service") in argv


def test_a_missing_listener_fails_the_install_and_stops_the_unit(tmp_path: Path) -> None:
    binary = tmp_path / "bin" / "badvpn-udpgw"
    binary.parent.mkdir()
    binary.write_bytes(b"binary")
    binary.chmod(0o755)
    runner = FakeRunner()
    with pytest.raises(BackendError, match="no listener appeared on 127.0.0.1:7300"):
        udpgw.provision_udpgw(
            config_for(tmp_path),
            runner,
            binary=binary,
            unit_dir=tmp_path / "systemd",
            listener_in_use=lambda port: False,
            listener_attempts=2,
            listener_delay=0.0,
        )
    argv = [command.argv for command in runner.commands]
    assert ("systemctl", "disable", "--now", "deizzen-udpgw.service") in argv


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    binary = tmp_path / "bin" / "badvpn-udpgw"
    runner = FakeRunner()
    result = udpgw.provision_udpgw(
        config_for(tmp_path),
        runner,
        binary=binary,
        unit_dir=tmp_path / "systemd",
        dry_run=True,
    )
    assert result.dry_run is True
    assert not binary.exists()
    assert not result.unit.exists()
    assert runner.commands == []


def test_build_copies_the_udpgw_binary_from_the_build_tree(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "CMakeLists.txt").write_text("project(badvpn)\n", encoding="utf-8")
    build = tmp_path / "build"

    class BuildRunner(FakeRunner):
        def run(self, command: Command) -> CommandResult:
            result = super().run(command)
            if "--build" in command.argv:
                output = build / "udpgw" / "badvpn-udpgw"
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(b"built-binary")
            return result

    runner = BuildRunner()
    payload = udpgw.build_binary(source, build, runner)
    assert payload == b"built-binary"
    assert any("--target" in command.argv for command in runner.commands)
    assert any("-DBUILD_UDPGW=1" in command.argv for command in runner.commands)
    assert any("-DCMAKE_POLICY_VERSION_MINIMUM=3.5" in command.argv for command in runner.commands)


def test_an_existing_unmanaged_unit_is_not_replaced(tmp_path: Path) -> None:
    binary = tmp_path / "bin" / "badvpn-udpgw"
    binary.parent.mkdir()
    binary.write_bytes(b"binary")
    binary.chmod(0o755)
    unit_dir = tmp_path / "systemd"
    unit_dir.mkdir()
    target = unit_dir / udpgw.UNIT
    target.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="not managed by DEIZZEN"):
        udpgw.provision_udpgw(
            config_for(tmp_path),
            FakeRunner(),
            binary=binary,
            unit_dir=unit_dir,
            listener_in_use=lambda port: True,
        )
    assert "ExecStart=/bin/true" in target.read_text(encoding="utf-8")
