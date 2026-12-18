"""The explicit Xray setup command: live activation, verification and rollback."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen import commands
from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import BackendError, VerificationError
from deizzen.models import Protocol
from deizzen.netcheck import PortCheck
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult
from deizzen.services import ServiceState
from deizzen.xray import ConfigTransaction, Inbound

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class SetupRunner:
    def __init__(self) -> None:
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        return CommandResult(command=command, returncode=0, stdout="active\n")


class FakeEngine:
    def __init__(self) -> None:
        self.inbound_exists = False
        self.port = 8443
        self.live_added = False
        self.live_removed = False
        self.restored = False
        self.fail_live = False
        self.unchanged = False

    def tag_for(self, protocol: Protocol) -> str:
        return f"deizzen-{protocol.value}"

    def port_for(self, protocol: Protocol) -> int:
        return self.port

    def inbound(self, protocol: Protocol) -> Inbound:
        if not self.inbound_exists:
            raise BackendError("not configured")
        return Inbound(
            tag=self.tag_for(protocol),
            protocol=protocol,
            listen="0.0.0.0",
            port=self.port,
            security="tls",
            network="tcp",
            path="",
            clients=0,
        )

    def stage_setup(self, protocol: Protocol, port: int | None = None) -> ConfigTransaction:
        if port is not None:
            self.port = port
        self.inbound_exists = True
        return ConfigTransaction(
            path=Path("/tmp/xray-config.json"),
            previous_text="{}" if self.unchanged else "",
            new_text="{}",
            backup_path=Path("/tmp/xray-config.backup"),
        )

    def commit(self, transaction: ConfigTransaction) -> None:
        return None

    def restore(self, transaction: ConfigTransaction) -> None:
        self.restored = True
        self.inbound_exists = False

    def add_inbound_live(self, protocol: Protocol) -> None:
        if self.fail_live:
            raise BackendError("adi failed")
        self.live_added = True

    def remove_inbound_live(self, protocol: Protocol) -> None:
        self.live_removed = True


@pytest.fixture
def setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[commands.AppContext, FakeEngine, SetupRunner]:
    config_file = tmp_path / "deizzen.yaml"
    config_file.write_text(
        "primary_domain: panel.example.com\n"
        "timezone: UTC\n"
        "environment: lab\n"
        "xray_trojan_port: 8443\n"
        "xray_vless_port: 8444\n"
        "xray_vmess_port: 8445\n",
        encoding="utf-8",
    )
    paths = Paths(
        config_file=config_file,
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
    )
    config = Config(
        paths=paths, primary_domain="panel.example.com", timezone="UTC", environment="lab"
    )
    runner = SetupRunner()
    engine = FakeEngine()
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(commands, "_xray_unit_state", lambda context: ServiceState.RUNNING)
    monkeypatch.setattr(commands, "_wait_for_listener", lambda port, attempts=10: True)
    monkeypatch.setattr(
        commands,
        "check_ports",
        lambda ports: tuple(PortCheck(port=port, in_use=False) for port in ports),
    )
    context = commands.AppContext(
        config=config,
        database=Database(config.db_file),
        runner=runner,
        actor="tester",
        now=NOW,
        fixed_time=True,
    )
    context._engine = engine  # type: ignore[assignment]
    return context, engine, runner


def test_a_new_inbound_is_added_live_without_a_restart(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
) -> None:
    context, engine, runner = setup
    text = commands.xray_setup(context, Protocol.VLESS)
    assert engine.live_added is True
    assert "API" in text
    assert not any("restart" in command.argv for command in runner.commands)


def test_a_failed_live_add_falls_back_to_a_restart(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
) -> None:
    context, engine, runner = setup
    engine.fail_live = True
    text = commands.xray_setup(context, Protocol.VLESS)
    assert "restarting" in text
    assert any("restart" in command.argv for command in runner.commands)


def test_a_missing_listener_rolls_back_the_configuration(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context, engine, _runner = setup
    monkeypatch.setattr(commands, "_wait_for_listener", lambda port, attempts=10: False)
    with pytest.raises(VerificationError, match="nothing is listening"):
        commands.xray_setup(context, Protocol.VLESS)
    assert engine.live_removed is True
    assert engine.restored is True


def test_a_download_dry_run_names_the_release_without_using_the_network(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
) -> None:
    context, _engine, _runner = setup
    context.dry_run_override = True
    text = commands.provision_xray_download(context)
    assert "DRY RUN" in text
    assert "Xray-linux" in text
    assert "would download" in text


def test_an_unchanged_live_inbound_is_not_restarted(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context, engine, runner = setup
    engine.inbound_exists = True
    engine.unchanged = True
    monkeypatch.setattr(
        commands,
        "check_ports",
        lambda ports: tuple(PortCheck(port=port, in_use=True) for port in ports),
    )
    text = commands.xray_setup(context, Protocol.VLESS)
    assert "already configured" in text
    assert not any("restart" in command.argv for command in runner.commands)


def test_rollback_restarts_a_unit_that_the_command_itself_started(
    setup: tuple[commands.AppContext, FakeEngine, SetupRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context, _engine, runner = setup
    states = iter(
        [
            ServiceState.STOPPED,
            ServiceState.RUNNING,
            ServiceState.RUNNING,
        ]
    )
    monkeypatch.setattr(commands, "_xray_unit_state", lambda context: next(states))
    monkeypatch.setattr(commands, "_wait_for_listener", lambda port, attempts=10: False)
    with pytest.raises(VerificationError, match="nothing is listening"):
        commands.xray_setup(context, Protocol.VLESS, restart=True)
    assert sum(1 for command in runner.commands if "restart" in command.argv) == 2
