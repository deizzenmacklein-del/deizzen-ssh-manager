"""Tunnel-only SSH policy for customer accounts.

DEIZZEN accounts are sold for tunnelling, not for an interactive shell on the
VPS. New accounts can join a dedicated group whose ``sshd`` match block keeps
TCP forwarding enabled but disables TTYs, agent forwarding and interactive
commands. ``ForceCommand`` runs ``nologin`` only when the client actually asks
for a session; ``ssh -N`` never asks, so its forwarded channels keep working.

The policy is applied with the same validate-then-reload rule as every other
sshd change: the previous drop-in is restored if ``sshd -t`` rejects the new
one, and an unrelated sshd configuration is never rewritten.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .errors import BackendError, ValidationError
from .logsetup import get_logger
from .run import Command, CommandRunner

log = get_logger("tunnel")

DROP_IN_NAME = "zz-deizzen-tunnel.conf"
NOLOGIN = "/usr/sbin/nologin"


@dataclass(frozen=True)
class TunnelPolicy:
    group: str
    drop_in: Path
    sshd_config: Path
    sshd_binary: Path = Path("/usr/sbin/sshd")

    @classmethod
    def from_config(cls, config: object) -> TunnelPolicy:
        group = str(getattr(config, "tunnel_group", "deizzen-tunnel"))
        sshd = Path(getattr(getattr(config, "paths", None), "sshd_config", "/etc/ssh/sshd_config"))
        return cls(
            group=group,
            drop_in=sshd.parent / "sshd_config.d" / DROP_IN_NAME,
            sshd_config=sshd,
        )


def drop_in_text(group: str) -> str:
    return "\n".join(
        [
            "# Managed by DEIZZEN ORBIT.",
            "# Tunnel-only accounts: forwarding is allowed, an interactive shell is not.",
            f"Match Group {group}",
            "    AllowTcpForwarding yes",
            "    PermitTTY no",
            "    X11Forwarding no",
            "    AllowAgentForwarding no",
            f"    ForceCommand {NOLOGIN}",
            "",
        ]
    )


def ensure_group(runner: CommandRunner, group: str) -> None:
    """Create the managed group once, without touching an existing group."""
    if not group:
        raise ValidationError("the tunnel group must not be empty")
    result = runner.run(Command.of("getent", "group", group, description="read the tunnel group"))
    if result.ok:
        return
    runner.run(
        Command.of("groupadd", "--system", group, description="create the tunnel group")
    ).raise_for_failure()


def _ensure_shell(runner: CommandRunner) -> None:
    """List ``nologin`` in /etc/shells when pam_shells is in use."""
    shells = Path("/etc/shells")
    try:
        text = shells.read_text(encoding="utf-8")
    except OSError:
        return
    if NOLOGIN in {line.strip() for line in text.splitlines()}:
        return
    backup = shells.with_name(shells.name + ".deizzen-backup")
    if not backup.exists():
        shutil.copy2(shells, backup)
        os.chmod(backup, 0o644)
    with shells.open("a", encoding="utf-8") as handle:
        if text and not text.endswith("\n"):
            handle.write("\n")
        handle.write(NOLOGIN + "\n")


def _reload_sshd(runner: CommandRunner) -> None:
    for unit in ("ssh", "sshd"):
        result = runner.run(
            Command.of("systemctl", "reload", unit, description="reload the SSH service")
        )
        if result.ok:
            return
    raise BackendError("the SSH service could not be reloaded; check 'systemctl status ssh'")


def apply(
    policy: TunnelPolicy,
    runner: CommandRunner,
    *,
    dry_run: bool = False,
    binary_present: bool = True,
) -> str:
    """Install the drop-in and reload sshd only after it validates."""
    if dry_run:
        return f"DRY RUN: would write {policy.drop_in} for group {policy.group}"
    if not policy.sshd_binary.is_file():
        raise BackendError(f"{policy.sshd_binary} is missing; cannot validate the SSH policy")
    try:
        included = policy.sshd_config.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackendError(f"cannot read {policy.sshd_config}: {exc}") from exc
    if "sshd_config.d" not in included:
        raise BackendError(
            f"{policy.sshd_config} does not include sshd_config.d; add "
            "'Include /etc/ssh/sshd_config.d/*.conf' before installing the tunnel policy"
        )
    ensure_group(runner, policy.group)
    _ensure_shell(runner)
    policy.drop_in.parent.mkdir(parents=True, exist_ok=True)
    previous = policy.drop_in.read_text(encoding="utf-8") if policy.drop_in.is_file() else None
    descriptor, temporary = tempfile.mkstemp(
        dir=str(policy.drop_in.parent), prefix=".deizzen-tunnel-", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(drop_in_text(policy.group))
        os.chmod(temporary, 0o644)
        os.replace(temporary, policy.drop_in)
        result = runner.run(
            Command.of(
                str(policy.sshd_binary),
                "-t",
                "-f",
                str(policy.sshd_config),
                description="validate the tunnel-only SSH policy",
            )
        )
        if not result.ok:
            if previous is None:
                policy.drop_in.unlink(missing_ok=True)
            else:
                policy.drop_in.write_text(previous, encoding="utf-8")
                os.chmod(policy.drop_in, 0o644)
            raise BackendError(f"sshd rejected the tunnel policy: {result.output()}")
        _reload_sshd(runner)
    except Exception:
        with contextlib.suppress(Exception):
            Path(temporary).unlink(missing_ok=True)
        raise
    return f"tunnel-only SSH policy installed for group {policy.group}"


def remove(policy: TunnelPolicy, runner: CommandRunner, *, dry_run: bool = False) -> str:
    if dry_run:
        return f"DRY RUN: would remove {policy.drop_in}"
    policy.drop_in.unlink(missing_ok=True)
    _reload_sshd(runner)
    return f"tunnel-only SSH policy removed ({policy.drop_in})"
