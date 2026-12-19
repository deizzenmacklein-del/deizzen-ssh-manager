"""The tunnel-only SSH policy and its validate-before-reload rule."""

from __future__ import annotations

from pathlib import Path

import pytest

from deizzen import tunnel
from deizzen.errors import BackendError
from deizzen.run import Command, CommandResult


class Runner:
    def __init__(self, validation: bool = True) -> None:
        self.validation = validation
        self.commands: list[list[str]] = []

    def run(self, command: Command) -> CommandResult:
        argv = list(command.argv)
        self.commands.append(argv)
        if argv[0] == "getent":
            return CommandResult(command=command, returncode=0, stdout="deizzen-tunnel:x:1:\n")
        if argv[0].endswith("sshd") and "-t" in argv:
            return CommandResult(command=command, returncode=0 if self.validation else 1, stderr="")
        return CommandResult(command=command, returncode=0)


def policy(tmp_path: Path) -> tunnel.TunnelPolicy:
    binary = tmp_path / "sshd"
    binary.write_text("", encoding="utf-8")
    (tmp_path / "sshd_config").write_text(
        "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
    )
    shells = tmp_path / "shells"
    shells.write_text("/bin/sh\n", encoding="utf-8")
    return tunnel.TunnelPolicy(
        group="deizzen-tunnel",
        drop_in=tmp_path / "sshd_config.d" / tunnel.DROP_IN_NAME,
        sshd_config=tmp_path / "sshd_config",
        sshd_binary=binary,
        shell=tmp_path / "deizzen-tunnel-shell",
        shells=shells,
    )


def test_the_drop_in_allows_forwarding_but_not_a_shell() -> None:
    text = tunnel.drop_in_text("deizzen-tunnel")
    assert "Match Group deizzen-tunnel" in text
    assert "DisableForwarding no" in text
    assert "AllowTcpForwarding yes" in text
    assert "PermitTTY no" in text
    assert "X11Forwarding no" in text
    assert "AllowAgentForwarding no" in text
    # A sleeping forced command keeps a client's session channel open without
    # granting a shell; nologin exits and can tear the tunnel down with it.
    assert f"ForceCommand {tunnel.TUNNEL_SHELL}" in text
    assert "ForceCommand /usr/sbin/nologin" not in text


def test_apply_writes_validates_and_reloads_ssh(tmp_path: Path) -> None:
    runner = Runner()
    target = policy(tmp_path)
    result = tunnel.apply(target, runner)
    assert target.drop_in.is_file()
    assert target.shell.is_file()
    assert target.shell.read_text(encoding="utf-8") == tunnel.SHELL_SCRIPT
    assert str(target.shell) in target.shells.read_text(encoding="utf-8")
    assert "installed" in result
    assert any(argv[0].endswith("sshd") and "-t" in argv for argv in runner.commands)
    assert ["systemctl", "reload", "ssh"] in runner.commands


def test_a_rejected_policy_is_removed_again(tmp_path: Path) -> None:
    runner = Runner(validation=False)
    target = policy(tmp_path)
    with pytest.raises(BackendError, match="rejected"):
        tunnel.apply(target, runner)
    assert not target.drop_in.exists()


def test_an_existing_policy_is_restored_after_a_failed_validation(tmp_path: Path) -> None:
    runner = Runner(validation=False)
    target = policy(tmp_path)
    target.sshd_config.write_text("", encoding="utf-8")
    target.drop_in.parent.mkdir(parents=True)
    target.drop_in.write_text("old policy\n", encoding="utf-8")
    with pytest.raises(BackendError):
        tunnel.apply(target, runner)
    assert target.drop_in.read_text(encoding="utf-8") == "old policy\n"
