"""Tunnel-only SSH policy for customer accounts.

DEIZZEN accounts are sold for tunnelling, not for an interactive shell on the
VPS. New accounts can join a dedicated group whose ``sshd`` match block keeps
TCP forwarding enabled but disables TTYs, agent forwarding and interactive
commands.

``ForceCommand`` runs a sleeping keepalive, not ``nologin``. A keepalive is
deliberate: some tunnel clients open a session channel in addition to their
forwarded channels. ``nologin`` exits immediately and that session channel
closing can tear down the whole connection, so the tunnel appears to connect
and then lose internet. ``sleep`` keeps the forced session alive while the
client's own TCP channels keep forwarding. ``PermitTTY no`` still prevents an
interactive terminal. The account's normal shell is the same no-input script
so a session request cannot fall back to a real shell; suspension still switches
the account to ``/usr/sbin/nologin`` as before.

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
#: A managed, no-input shell. OpenSSH runs ``ForceCommand`` through the user's
#: login shell, so nologin would exit before a sleeping force-command could
#: keep a client session channel alive. This script ignores ``-c`` and sleeps,
#: which keeps forwarding clients connected without ever exposing a prompt.
TUNNEL_SHELL = "/usr/local/sbin/deizzen-tunnel-shell"
SHELL_SCRIPT = (
    "#!/bin/sh\n"
    "# Managed by DEIZZEN ORBIT. Tunnel-only: no shell, no input.\n"
    "exec /bin/sleep 2147483647\n"
)


@dataclass(frozen=True)
class TunnelPolicy:
    group: str
    drop_in: Path
    sshd_config: Path
    sshd_binary: Path = Path("/usr/sbin/sshd")
    shell: Path = Path(TUNNEL_SHELL)
    shells: Path = Path("/etc/shells")

    @classmethod
    def from_config(cls, config: object) -> TunnelPolicy:
        group = str(getattr(config, "tunnel_group", "deizzen-tunnel"))
        sshd = Path(getattr(getattr(config, "paths", None), "sshd_config", "/etc/ssh/sshd_config"))
        return cls(
            group=group,
            drop_in=sshd.parent / "sshd_config.d" / DROP_IN_NAME,
            sshd_config=sshd,
        )


def drop_in_text(group: str, shell: Path | str = TUNNEL_SHELL) -> str:
    return "\n".join(
        [
            "# Managed by DEIZZEN ORBIT.",
            "# Tunnel-only accounts: forwarding is allowed, an interactive shell is not.",
            f"Match Group {group}",
            # A global ``DisableForwarding yes`` wins over AllowTcpForwarding,
            # so both must be overridden for a tunnel account on a hardened host.
            "    DisableForwarding no",
            "    AllowTcpForwarding yes",
            "    PermitTTY no",
            "    X11Forwarding no",
            "    AllowAgentForwarding no",
            f"    ForceCommand {shell}",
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


def _ensure_shells(policy: TunnelPolicy) -> None:
    """List both managed shells in /etc/shells when pam_shells is in use."""
    try:
        text = policy.shells.read_text(encoding="utf-8")
    except OSError:
        return
    present = {line.strip() for line in text.splitlines()}
    missing = [value for value in (NOLOGIN, str(policy.shell)) if value not in present]
    if not missing:
        return
    try:
        backup = policy.shells.with_name(policy.shells.name + ".deizzen-backup")
        if not backup.exists():
            shutil.copy2(policy.shells, backup)
            os.chmod(backup, 0o644)
        with policy.shells.open("a", encoding="utf-8") as handle:
            if text and not text.endswith("\n"):
                handle.write("\n")
            for value in missing:
                handle.write(value + "\n")
    except OSError as exc:
        raise BackendError(f"cannot add the tunnel shells to {policy.shells}: {exc}") from exc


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
    try:
        policy.shell.parent.mkdir(parents=True, exist_ok=True)
        policy.shell.write_text(SHELL_SCRIPT, encoding="utf-8")
        os.chmod(policy.shell, 0o755)
    except OSError as exc:
        raise BackendError(f"cannot write the tunnel-only shell {policy.shell}: {exc}") from exc
    _ensure_shells(policy)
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
