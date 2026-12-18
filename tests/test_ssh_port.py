"""Safe SSH listener port changes.

The runner and the listener map are seams: the tests prove the file edits,
validation order, rollback and refusal paths without changing this host's sshd.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen import ssh_manager
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult
from deizzen.services import ServiceProbe, ServiceState

NOW = datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)


@dataclass
class PortRunner:
    """A host that validates, reloads and updates the listening map."""

    ports: dict[int, str] = field(default_factory=dict)
    new_port: int | None = None
    fail_validate: bool = False
    fail_reload: bool = False
    keep_old_listener: bool = False
    remove_port: int | None = None
    loopback_ports: set[int] = field(default_factory=lambda: {10022})
    socket_activation: bool = False
    ssh_active: bool = True
    commands: list[Command] = field(default_factory=list)

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        binary = command.argv[0]
        if binary == "sshd":
            if "-T" in command.argv:
                return CommandResult(command=command, returncode=0, stdout="port 22\n")
            if self.fail_validate:
                return CommandResult(command=command, returncode=1, stderr="bad configuration")
            return CommandResult(command=command, returncode=0)
        if binary == "ss":
            lines = []
            for port in sorted(self.ports):
                address = "127.0.0.1" if port in self.loopback_ports else "0.0.0.0"
                lines.append(f"LISTEN 0 128 {address}:{port} 0.0.0.0:*")
            return CommandResult(command=command, returncode=0, stdout="\n".join(lines) + "\n")
        if binary == "systemctl":
            action = command.argv[1] if len(command.argv) > 1 else ""
            if action == "list-unit-files":
                unit = command.argv[-1]
                if unit == "ssh" or (unit == "ssh.socket" and self.socket_activation):
                    name = "ssh.service" if unit == "ssh" else "ssh.socket"
                    return CommandResult(
                        command=command,
                        returncode=0,
                        stdout=f"UNIT FILE STATE\n{name} enabled\n\n1 unit files listed.\n",
                    )
                return CommandResult(command=command, returncode=0, stdout="0 unit files listed.\n")
            if action == "is-active":
                active = (command.argv[-1] == "ssh" and self.ssh_active) or (
                    command.argv[-1] == "ssh.socket" and self.socket_activation
                )
                state = "active" if active else "inactive"
                return CommandResult(
                    command=command,
                    returncode=0 if state == "active" else 3,
                    stdout=f"{state}\n",
                )
            if action == "is-failed":
                return CommandResult(command=command, returncode=1, stdout="inactive\n")
            unit = command.argv[-1] if len(command.argv) > 1 else ""
            if action == "reload" or (action == "restart" and unit == "ssh.socket"):
                if self.fail_reload:
                    return CommandResult(command=command, returncode=1, stderr="reload failed")
                if self.new_port is not None:
                    if not self.keep_old_listener:
                        self.ports.clear()
                    self.ports[self.new_port] = "tcp"
                if self.remove_port is not None:
                    self.ports.pop(self.remove_port, None)
                return CommandResult(command=command, returncode=0)
        return CommandResult(command=command, returncode=0)

    def transcripts(self) -> list[str]:
        return [command.label() for command in self.commands]


def make_config(tmp_path: Path, text: str) -> Config:
    sshd = tmp_path / "sshd_config"
    sshd.write_text(text, encoding="utf-8")
    paths = Paths(
        config_file=tmp_path / "deizzen.yaml",
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        systemd_dir=tmp_path / "systemd",
        sshd_config=sshd,
    )
    return Config(paths=paths, timezone="UTC", environment="lab")


def manager(
    config: Config,
    runner: PortRunner,
    *,
    dry_run: bool = False,
) -> ssh_manager.SshdPortManager:
    return ssh_manager.SshdPortManager(
        config,
        runner,
        dry_run=dry_run,
        probe=ServiceProbe(runner),
        listen_ports=lambda: runner.ports,
        banner=lambda port: "SSH-2.0-OpenSSH_test",
        binary="sshd",
        clock=lambda: NOW,
        timeout=0.05,
    )


def test_change_replaces_the_active_port_and_keeps_a_backup(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\nPermitRootLogin no\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=2222)
    change = manager(config, runner).change(2222)
    assert change.old_port == 22
    assert change.new_port == 2222
    assert change.backup_dir is not None and change.backup_dir.is_dir()
    assert "Port 2222" in config.paths.sshd_config.read_text(encoding="utf-8")
    assert any(change.backup_dir.glob("*-sshd_config"))
    assert any("systemctl reload ssh" in item for item in runner.transcripts())
    assert change.banner == "SSH-2.0-OpenSSH_test"
    assert "Port 22" in (change.backup_dir / "01-sshd_config").read_text()


def test_dry_run_does_not_write_or_reload(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"})
    change = manager(config, runner, dry_run=True).change(2222)
    assert change.dry_run is True
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original
    assert not any("reload" in item for item in runner.transcripts())


def test_a_rejected_configuration_is_restored_without_a_reload(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"}, fail_validate=True)
    with pytest.raises(BackendError, match="rejected"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original
    assert not any("reload" in item for item in runner.transcripts())


def test_a_failed_reload_restores_the_previous_file(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"}, fail_reload=True)
    with pytest.raises(BackendError, match="reload"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_a_port_that_another_service_owns_is_refused_before_writing(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp", 2222: "nginx"})
    with pytest.raises(ValidationError, match="already listening"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_more_than_one_active_port_is_refused(tmp_path: Path) -> None:
    original = "Port 22\nPort 2223\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp", 2223: "tcp"})
    with pytest.raises(ValidationError, match="more than one"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_a_dedicated_dropin_is_used_when_the_include_is_present(tmp_path: Path) -> None:
    include = tmp_path / "sshd_config.d" / "*.conf"
    config = make_config(tmp_path, f"Include {include}\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=2222)
    change = manager(config, runner).change(2222)
    drop_in = tmp_path / "sshd_config.d" / "99-deizzen-port.conf"
    assert drop_in.is_file()
    assert "Port 2222" in drop_in.read_text(encoding="utf-8")
    assert change.changed == (drop_in,)


def test_an_appended_block_is_used_when_no_include_or_port_exists(tmp_path: Path) -> None:
    config = make_config(tmp_path, "PermitRootLogin no\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=2222)
    manager(config, runner).change(2222)
    text = config.paths.sshd_config.read_text(encoding="utf-8")
    assert "# BEGIN DEIZZEN ORBIT managed SSH port" in text
    assert "Port 2222" in text


def test_an_old_listener_that_stays_open_is_rolled_back(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"}, new_port=2222, keep_old_listener=True)
    with pytest.raises(BackendError, match="old port 22 is still open"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_status_reports_the_port_and_the_running_service(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 2222\n")
    runner = PortRunner(ports={2222: "tcp"})
    status = manager(config, runner).status()
    assert status.port == 2222
    assert status.service_unit == "ssh"
    assert status.service_state is ServiceState.RUNNING
    assert status.listening is True
    assert status.state_label == "ACTIVE"


def test_add_ws_listener_keeps_the_direct_ssh_port(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\nPermitRootLogin no\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=10022, keep_old_listener=True)
    change = manager(config, runner).add_ws_listener(10022)
    assert change.action == "add"
    assert change.port == 10022
    assert "ListenAddress 127.0.0.1:10022" in config.paths.sshd_config.read_text(encoding="utf-8")
    assert ssh_manager.WS_LISTENER_BEGIN in config.paths.sshd_config.read_text(encoding="utf-8")
    assert change.backup_dir is not None
    assert 22 in runner.ports and 10022 in runner.ports


def test_add_ws_listener_uses_the_sshd_dropin_when_included(tmp_path: Path) -> None:
    include = tmp_path / "sshd_config.d" / "*.conf"
    config = make_config(tmp_path, f"Include {include}\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=10022, keep_old_listener=True)
    change = manager(config, runner).add_ws_listener(10022)
    drop_in = tmp_path / "sshd_config.d" / ssh_manager.WS_LISTENER_FILE
    assert drop_in.is_file()
    assert "ListenAddress 127.0.0.1:10022" in drop_in.read_text(encoding="utf-8")
    assert change.changed == (drop_in,)


def test_add_ws_listener_is_idempotent(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=10022, keep_old_listener=True)
    manager_obj = manager(config, runner)
    manager_obj.add_ws_listener(10022)
    before = config.paths.sshd_config.read_text(encoding="utf-8")
    again = manager_obj.add_ws_listener(10022)
    assert again.action == "already present"
    assert again.changed == ()
    assert config.paths.sshd_config.read_text(encoding="utf-8") == before


def test_remove_ws_listener_is_idempotent_when_absent(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    runner = PortRunner(ports={22: "tcp"})
    change = manager(config, runner).remove_ws_listener(10022)
    assert change.action == "absent"
    assert change.changed == ()
    assert config.paths.sshd_config.read_text(encoding="utf-8") == "Port 22\n"


def test_add_ws_listener_refuses_when_main_addresses_are_unknown(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={})  # sshd is down; ss reports no main binding
    with pytest.raises(ValidationError, match="could not be read"):
        manager(config, runner).add_ws_listener(10022)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_a_public_ws_listener_is_rolled_back(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(
        ports={22: "tcp"},
        new_port=10022,
        keep_old_listener=True,
        loopback_ports=set(),
    )
    with pytest.raises(BackendError, match="instead of loopback"):
        manager(config, runner).add_ws_listener(10022)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_remove_ws_listener_leaves_the_main_port(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    runner = PortRunner(ports={22: "tcp"}, new_port=10022, keep_old_listener=True)
    manager(config, runner).add_ws_listener(10022)
    runner.remove_port = 10022
    change = manager(config, runner).remove_ws_listener(10022)
    assert change.action == "remove"
    assert "ListenAddress 127.0.0.1:10022" not in config.paths.sshd_config.read_text(
        encoding="utf-8"
    )
    assert "Port 22" in config.paths.sshd_config.read_text(encoding="utf-8")
    assert 22 in runner.ports and 10022 not in runner.ports


def test_ws_listener_is_refused_when_the_port_is_already_used(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp", 10022: "nginx"})
    with pytest.raises(ValidationError, match="already listening"):
        manager(config, runner).add_ws_listener(10022)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_ws_listener_is_refused_when_it_equals_the_main_port(tmp_path: Path) -> None:
    original = "Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"})
    with pytest.raises(ValidationError, match="main SSH listener"):
        manager(config, runner).add_ws_listener(22)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_the_effective_port_is_read_when_no_port_directive_exists(tmp_path: Path) -> None:
    """Stock Ubuntu comments out "Port"; sshd still reports its default."""
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(ports={22: "tcp"})
    assert manager(config, runner).effective_port() == 22


def test_status_reports_the_daemon_port_when_the_file_has_no_port(tmp_path: Path) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(ports={22: "tcp"})
    status = manager(config, runner).status()
    assert status.port == 22
    assert status.source == "sshd -T"
    assert status.listening is True


def test_add_ws_listener_uses_ssh_socket_when_socket_activation_is_active(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(
        ports={22: "tcp"},
        socket_activation=True,
        ssh_active=False,
        new_port=10022,
        keep_old_listener=True,
    )
    change = manager(config, runner).add_ws_listener(10022)
    drop_in = config.paths.systemd_dir / "ssh.socket.d" / ssh_manager.WS_SOCKET_FILE
    assert drop_in.is_file()
    assert "ListenStream=127.0.0.1:10022" in drop_in.read_text(encoding="utf-8")
    assert change.action == "add"
    assert change.reloaded_unit == "ssh.socket"
    assert 22 in runner.ports and 10022 in runner.ports
    assert any(command.argv[:2] == ("systemctl", "restart") for command in runner.commands)
    assert any(command.argv[:2] == ("systemctl", "daemon-reload") for command in runner.commands)
    assert "Port 10022" not in config.paths.sshd_config.read_text(encoding="utf-8")


def test_remove_ws_listener_removes_the_ssh_socket_dropin(tmp_path: Path) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(
        ports={22: "tcp"},
        socket_activation=True,
        ssh_active=False,
        new_port=10022,
        keep_old_listener=True,
    )
    manager(config, runner).add_ws_listener(10022)
    drop_in = config.paths.systemd_dir / "ssh.socket.d" / ssh_manager.WS_SOCKET_FILE
    runner.new_port = None
    runner.remove_port = 10022
    change = manager(config, runner).remove_ws_listener(10022)
    assert change.action == "remove"
    assert not drop_in.exists()
    assert 22 in runner.ports and 10022 not in runner.ports


def test_an_unmanaged_ssh_socket_dropin_is_not_overwritten(tmp_path: Path) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    drop_in = config.paths.systemd_dir / "ssh.socket.d" / ssh_manager.WS_SOCKET_FILE
    drop_in.parent.mkdir(parents=True)
    drop_in.write_text("[Socket]\nListenStream=0.0.0.0:2222\n", encoding="utf-8")
    runner = PortRunner(ports={22: "tcp"}, socket_activation=True, ssh_active=False)
    with pytest.raises(ValidationError, match="not managed"):
        manager(config, runner).add_ws_listener(10022)
    assert "0.0.0.0:2222" in drop_in.read_text(encoding="utf-8")


def test_a_socket_listener_on_a_busy_port_is_refused(tmp_path: Path) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(ports={22: "tcp", 10022: "nginx"}, socket_activation=True, ssh_active=False)
    with pytest.raises(ValidationError, match="already listening"):
        manager(config, runner).add_ws_listener(10022)
    drop_in = config.paths.systemd_dir / "ssh.socket.d" / ssh_manager.WS_SOCKET_FILE
    assert not drop_in.exists()


def test_a_failed_ssh_socket_restart_rolls_the_dropin_back(tmp_path: Path) -> None:
    config = make_config(tmp_path, "#Port 22\n")
    runner = PortRunner(
        ports={22: "tcp"},
        socket_activation=True,
        ssh_active=False,
        new_port=10022,
        keep_old_listener=True,
        fail_reload=True,
    )
    with pytest.raises(BackendError, match="restart ssh.socket"):
        manager(config, runner).add_ws_listener(10022)
    drop_in = config.paths.systemd_dir / "ssh.socket.d" / ssh_manager.WS_SOCKET_FILE
    assert not drop_in.exists()


def test_socket_activation_is_refused_with_an_explanation(tmp_path: Path) -> None:
    original = "#Port 22\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"}, socket_activation=True, ssh_active=False)
    status = manager(config, runner).status()
    assert "ssh.socket" in status.detail
    assert "no Port directive" in status.detail
    with pytest.raises(ValidationError, match="socket activation"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == original


def test_a_trailing_match_block_gets_the_port_before_it(tmp_path: Path) -> None:
    original = "#Port 22\nMatch Group sftponly\n    ChrootDirectory /srv/%u\n"
    config = make_config(tmp_path, original)
    runner = PortRunner(ports={22: "tcp"}, new_port=2222)
    manager(config, runner).change(2222)
    text = config.paths.sshd_config.read_text(encoding="utf-8")
    assert text.index("Port 2222") < text.index("Match Group sftponly")
    assert "\nPort 22\n" not in text.split("Match", 1)[0]


def test_a_missing_configuration_is_a_backend_error_not_a_traceback(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    config.paths.sshd_config.unlink()
    runner = PortRunner(ports={22: "tcp"})
    with pytest.raises(BackendError, match="file disappeared"):
        manager(config, runner).change(2222)


def test_a_non_utf8_configuration_is_a_backend_error(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    config.paths.sshd_config.write_bytes(b"Port 22\n\xff\n")
    runner = PortRunner(ports={22: "tcp"})
    with pytest.raises(BackendError, match="not valid UTF-8"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_bytes() == b"Port 22\n\xff\n"


def test_an_unwritable_backup_directory_is_a_backend_error(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    config.paths.state_dir.write_text("not a directory", encoding="utf-8")
    runner = PortRunner(ports={22: "tcp"})
    with pytest.raises(BackendError, match="SSH port backup"):
        manager(config, runner).change(2222)
    assert config.paths.sshd_config.read_text(encoding="utf-8") == "Port 22\n"


def test_a_port_used_by_the_websocket_listener_is_refused(tmp_path: Path) -> None:
    config = make_config(tmp_path, "Port 22\n")
    config = Config(
        paths=config.paths,
        timezone="UTC",
        environment="lab",
        ssh_ws_port=80,
        ssh_ws_listener_port=2222,
    )
    runner = PortRunner(ports={22: "tcp"})
    with pytest.raises(ValidationError, match="dedicated SSH-WebSocket"):
        manager(config, runner).change(2222)
