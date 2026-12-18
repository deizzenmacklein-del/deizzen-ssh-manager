"""SSH welcome banner management.

The daemon is simulated: the tests verify the file set, the validation order and
the rollback path. A real `sshd -t`/`reload` check belongs on a booted SSH host
and is recorded in docs/VERIFICATION.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from deizzen import welcome
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.run import Command, CommandResult


@dataclass
class SshdHost:
    config: Config
    paths: welcome.WelcomePaths
    commands: list[Command] = field(default_factory=list)
    reject: bool = False
    effective_override: str | None = None

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if command.argv[0].endswith("sshd"):
            if "-t" in command.argv:
                if self.reject:
                    return CommandResult(command=command, returncode=255, stderr="bad config")
                return CommandResult(command=command, returncode=0)
            if "-T" in command.argv:
                if self.effective_override is not None:
                    return CommandResult(
                        command=command, returncode=0, stdout=f"banner {self.effective_override}\n"
                    )
                if self.paths.drop_in.is_file():
                    banner = self.paths.banner
                    return CommandResult(command=command, returncode=0, stdout=f"banner {banner}\n")
                return CommandResult(command=command, returncode=0, stdout="banner none\n")
        if command.argv[0] == "systemctl" and command.argv[1] == "reload":
            return CommandResult(command=command, returncode=0)
        return CommandResult(command=command, returncode=127, stderr="not found")


def make_host(config: Config, tmp_path: Path) -> SshdHost:
    paths = welcome.WelcomePaths(
        banner=tmp_path / "config" / "welcome.txt",
        drop_in=tmp_path / "ssh" / "sshd_config.d" / welcome.DROP_IN_NAME,
        sshd_config=tmp_path / "ssh" / "sshd_config",
        sshd_binary=Path("/usr/sbin/sshd"),
    )
    paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
    paths.sshd_config.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")
    configured = replace(
        config,
        primary_domain="panel.example.com",
        paths=replace(config.paths, config_file=tmp_path / "config" / "deizzen.yaml"),
    )
    return SshdHost(configured, paths)


def test_preview_replaces_only_known_placeholders(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths, hostname="vps1")
    text = manager.preview("Server {server}, domain {domain}, support {support}")
    assert "Server vps1" in text
    assert "domain panel.example.com" in text
    assert "{support}" in text


def test_apply_writes_the_banner_and_drop_in_and_reloads(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths, hostname="vps1")
    change = manager.apply("DEIZZEN ORBIT\nServer: {server}\n")
    assert change.changed == (host.paths.banner, host.paths.drop_in)
    assert host.paths.banner.read_text(encoding="utf-8") == "DEIZZEN ORBIT\nServer: vps1\n"
    assert f"Banner {host.paths.banner}" in host.paths.drop_in.read_text(encoding="utf-8")
    assert any("reloaded ssh" in note for note in change.notes)
    assert manager.status().active is True


def test_an_invalid_sshd_config_restores_the_previous_files(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    host.paths.banner.parent.mkdir(parents=True, exist_ok=True)
    host.paths.banner.write_text("old banner\n", encoding="utf-8")
    host.paths.drop_in.parent.mkdir(parents=True, exist_ok=True)
    host.paths.drop_in.write_text("old drop-in\n", encoding="utf-8")
    host.reject = True
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths)
    with pytest.raises(BackendError, match="sshd rejected"):
        manager.apply("new banner")
    assert host.paths.banner.read_text(encoding="utf-8") == "old banner\n"
    assert host.paths.drop_in.read_text(encoding="utf-8") == "old drop-in\n"


def test_a_config_that_does_not_use_the_drop_in_is_refused(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    host.effective_override = "/etc/issue"
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths)
    with pytest.raises(BackendError, match="effective banner"):
        manager.apply("new banner")
    assert not host.paths.banner.exists()
    assert not host.paths.drop_in.exists()


def test_disable_removes_only_the_managed_files(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths)
    manager.apply("banner")
    change = manager.disable()
    assert change.changed == (host.paths.drop_in, host.paths.banner)
    assert not host.paths.banner.exists()
    assert not host.paths.drop_in.exists()


def test_empty_or_unsafe_messages_are_refused(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths)
    with pytest.raises(ValidationError):
        manager.apply("   \n")
    with pytest.raises(ValidationError):
        manager.apply("x" * 4097)


def test_dry_run_does_not_touch_the_files(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths, dry_run=True)
    change = manager.apply("banner")
    assert change.dry_run is True
    assert not host.paths.banner.exists()
    assert host.commands == []


def test_status_reports_an_unreadable_sshd_as_unknown(config: Config, tmp_path: Path) -> None:
    host = make_host(config, tmp_path)

    def missing(command: Command) -> CommandResult:
        raise BackendError("sshd is not installed")

    host.run = missing  # type: ignore[method-assign]
    manager = welcome.WelcomeManager(host.config, host, paths=host.paths)
    status = manager.status()
    assert status.effective_banner is None
    assert "sshd is not installed" in status.detail
