"""Safe, auditable command execution.

Every privileged operation in DEIZZEN is expressed as an argv list and executed
through this module. No other module runs ``subprocess`` directly, so command
construction stays in one auditable place and user supplied values can never be
interpreted by a shell.
"""

from __future__ import annotations

import logging
import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .errors import BackendError

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 60.0


@dataclass(frozen=True)
class Command:
    """A single host command to execute.

    ``stdin`` carries secrets such as account passwords. When ``sensitive`` is
    set the payload is never written to a log line or a dry-run transcript.
    """

    argv: tuple[str, ...]
    stdin: str | None = None
    description: str = ""
    sensitive: bool = False
    env: Mapping[str, str] | None = None
    #: Overrides the runner deadline for this command only. Package installs
    #: and virtual environments routinely exceed the short default.
    timeout: float | None = None

    def __post_init__(self) -> None:
        if not self.argv:
            raise ValueError("a command needs at least one argument")

    @classmethod
    def of(
        cls,
        *argv: str,
        stdin: str | None = None,
        description: str = "",
        sensitive: bool = False,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Command:
        return cls(
            argv=tuple(argv),
            stdin=stdin,
            description=description,
            sensitive=sensitive,
            env=env,
            timeout=timeout,
        )

    def label(self) -> str:
        """Human readable, secret free rendering of the command."""
        rendered = " ".join(self.argv)
        return f"{rendered} [{self.description}]" if self.description else rendered


@dataclass(frozen=True)
class CommandResult:
    command: Command
    returncode: int
    stdout: str = ""
    stderr: str = ""
    simulated: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def output(self) -> str:
        """Combined output, trimmed. Never contains a redacted payload."""
        return "\n".join(part.strip() for part in (self.stdout, self.stderr) if part.strip())

    def raise_for_failure(self) -> None:
        if self.ok:
            return
        detail = self.output() or "no output"
        raise BackendError(f"command failed ({self.returncode}): {self.command.label()}: {detail}")


class CommandRunner(Protocol):
    """Anything able to execute a :class:`Command`."""

    def run(self, command: Command) -> CommandResult: ...


class SubprocessRunner:
    """Runs commands on the local host without a shell."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        self._timeout = timeout

    def run(self, command: Command) -> CommandResult:
        log.info("exec: %s", command.label())
        try:
            completed = subprocess.run(  # noqa: S603 - argv list, no shell
                command.argv,
                input=command.stdin,
                capture_output=True,
                text=True,
                timeout=command.timeout if command.timeout is not None else self._timeout,
                check=False,
                env={**os.environ, **command.env} if command.env else None,
            )
        except FileNotFoundError as exc:
            raise BackendError(f"{command.argv[0]!r} is not installed on this host") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackendError(f"command timed out: {command.label()}") from exc
        except OSError as exc:  # pragma: no cover - host specific
            raise BackendError(f"cannot execute {command.argv[0]!r}: {exc}") from exc
        return CommandResult(
            command=command,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )


@dataclass
class DryRunRunner:
    """Records commands instead of executing them.

    Used by ``--dry-run`` and by the test suite so no real host account is ever
    created during development.
    """

    commands: list[Command] = field(default_factory=list)

    def run(self, command: Command) -> CommandResult:
        log.info("dry-run: %s", command.label())
        self.commands.append(command)
        return CommandResult(command=command, returncode=0, stdout="", simulated=True)

    def transcript(self) -> list[str]:
        return [command.label() for command in self.commands]


@dataclass
class RecordingRunner:
    """Wraps another runner and keeps the commands it executed.

    Provisioning uses this to report exactly which host commands an operation
    issued, so a receipt or a failure message can be audited after the fact.
    """

    inner: CommandRunner
    commands: list[Command] = field(default_factory=list)

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        return self.inner.run(command)

    def transcript(self) -> tuple[str, ...]:
        return tuple(command.label() for command in self.commands)
