"""Firewall inspection and opening only the requested ports."""

from __future__ import annotations

from deizzen import firewall
from deizzen.run import Command, CommandResult


class Runner:
    def __init__(self, active: str = "ufw", status: str = "") -> None:
        self.active = active
        self.status = status
        self.commands: list[list[str]] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(list(command.argv))
        if list(command.argv)[:2] == ["ufw", "status"]:
            return CommandResult(command=command, returncode=0, stdout=self.status)
        if list(command.argv)[:2] == ["firewall-cmd", "--state"]:
            return CommandResult(command=command, returncode=0, stdout="running")
        if list(command.argv)[:2] == ["firewall-cmd", "--query-port"]:
            return CommandResult(command=command, returncode=1)
        return CommandResult(command=command, returncode=0)


def test_no_firewall_is_reported_instead_of_inventing_one() -> None:
    report = firewall.open_ports(Runner(active=""), [80])
    assert not report.active
    assert "no active" in report.render()


def test_ufw_opens_only_the_missing_ports() -> None:
    runner = Runner(status="80/tcp ALLOW Anywhere\n")
    report = firewall.open_ports(runner, [80, 443], backend="ufw")
    assert report.active and report.backend == "ufw"
    assert report.skipped == (80,)
    assert ["ufw", "allow", "443/tcp"] in runner.commands
    assert ["ufw", "allow", "80/tcp"] not in runner.commands


def test_firewalld_uses_permanent_rules_and_reloads() -> None:
    runner = Runner(active="firewalld")
    report = firewall.open_ports(runner, [8443], backend="firewalld")
    assert report.opened == (8443,)
    assert ["firewall-cmd", "--permanent", "--add-port=8443/tcp"] in runner.commands
    assert ["firewall-cmd", "--reload"] in runner.commands
