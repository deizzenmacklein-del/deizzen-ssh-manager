"""Command execution contracts: argv only, secrets on stdin, bounded waits."""

from __future__ import annotations

import sys
import time

import pytest

from deizzen.errors import BackendError
from deizzen.run import Command, SubprocessRunner


def test_a_command_can_extend_the_runner_deadline() -> None:
    """A slow step such as pip must not inherit the short command default."""
    runner = SubprocessRunner(timeout=0.01)
    command = Command.of(
        sys.executable,
        "-c",
        "import time; time.sleep(0.1)",
        timeout=30.0,
    )
    assert runner.run(command).returncode == 0


def test_the_runner_deadline_still_applies_without_an_override() -> None:
    runner = SubprocessRunner(timeout=0.05)
    started = time.monotonic()
    with pytest.raises(BackendError, match="timed out"):
        runner.run(Command.of(sys.executable, "-c", "import time; time.sleep(2)"))
    assert time.monotonic() - started < 2.0
