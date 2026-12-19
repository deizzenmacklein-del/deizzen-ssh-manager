"""Inspect and open the host firewall for the ports DEIZZEN owns.

Opening a port is a production change, so this module never guesses: it reads
``ufw`` or ``firewalld`` state first, opens only the ports the caller passed, and
reports a missing firewall instead of installing one. It never disables a
firewall and never changes an unrelated rule.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass

from .errors import DeizzenError
from .logsetup import get_logger
from .run import Command, CommandRunner

log = get_logger("firewall")


@dataclass(frozen=True)
class FirewallReport:
    backend: str
    active: bool
    opened: tuple[int, ...] = ()
    skipped: tuple[int, ...] = ()
    detail: str = ""

    def render(self) -> str:
        if not self.active:
            return f"firewall: {self.backend or 'none detected'} ({self.detail or 'inactive'})"
        opened = ", ".join(str(port) for port in self.opened) or "none"
        skipped = ", ".join(str(port) for port in self.skipped) or "none"
        return (
            f"firewall: {self.backend} active; opened {opened}; already present or "
            f"not applicable {skipped}"
        )


def _run(runner: CommandRunner, *arguments: str) -> tuple[bool, str]:
    try:
        result = runner.run(Command.of(*arguments, description="inspect firewall"))
    except DeizzenError as exc:
        return False, str(exc)
    return result.ok, (result.stdout or result.stderr or "").strip()


def detect(runner: CommandRunner) -> str:
    if shutil.which("ufw") and _run(runner, "ufw", "status")[0]:
        return "ufw"
    if shutil.which("firewall-cmd") and _run(runner, "firewall-cmd", "--state")[0]:
        return "firewalld"
    return ""


def open_ports(
    runner: CommandRunner,
    ports: list[int],
    *,
    dry_run: bool = False,
    backend: str | None = None,
) -> FirewallReport:
    """Open TCP ports in the active host firewall, leaving everything else alone."""
    selected = backend if backend is not None else detect(runner)
    wanted = tuple(dict.fromkeys(port for port in ports if 1 <= port <= 65535))
    if not selected:
        return FirewallReport("", False, detail="no active ufw or firewalld was detected")
    opened: list[int] = []
    skipped: list[int] = []
    for port in wanted:
        if selected == "ufw":
            ok, output = _run(runner, "ufw", "status")
            if str(port) in output:
                skipped.append(port)
                continue
            if dry_run:
                opened.append(port)
                continue
            ok, output = _run(runner, "ufw", "allow", f"{port}/tcp")
        else:
            ok, output = _run(runner, "firewall-cmd", "--query-port", f"{port}/tcp")
            if ok:
                skipped.append(port)
                continue
            if dry_run:
                opened.append(port)
                continue
            ok, output = _run(runner, "firewall-cmd", "--permanent", f"--add-port={port}/tcp")
            if ok:
                ok, output = _run(runner, "firewall-cmd", "--reload")
        if ok:
            opened.append(port)
        else:
            log.warning(
                "firewall port was not opened",
                extra={"context": {"port": port, "backend": selected, "error": output}},
            )
            skipped.append(port)
    return FirewallReport(selected, True, tuple(opened), tuple(skipped))
