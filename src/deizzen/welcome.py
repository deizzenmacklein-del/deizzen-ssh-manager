"""SSH login welcome banner management.

There are two different things an administrator may mean by "welcome message":

* a static SSH banner shown by sshd before authentication (``Banner`` in
  ``sshd_config``), and
* a message printed after login by a shell profile.

This module manages the first one because it is the only one SSH itself can
deliver. It writes a DEIZZEN-marked file, places one drop-in in
``sshd_config.d``, validates the whole configuration with ``sshd -t``, checks
that the banner is actually the effective one with ``sshd -T``, reloads the SSH
service, and restores the previous files if validation fails. The message may
contain ``{server}`` and ``{domain}`` placeholders.

Proxy protocols are different: VLESS, VMess and Trojan clients do not display an
SSH login banner. The protocol screens say so instead of pretending one message
reaches every application.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import socket
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .errors import BackendError, ValidationError
from .logsetup import get_logger
from .run import Command, CommandRunner

log = get_logger("welcome")

#: Named so it sorts before zz-deizzen-tunnel.conf; the tunnel Match block must
#: not hide the global Banner from HTTP Custom/HTTP Injector clients.
DROP_IN_NAME = "10-deizzen-welcome.conf"
BANNER_NAME = "welcome.txt"
DEFAULT_SSHD_BINARY = Path("/usr/sbin/sshd")


@dataclass(frozen=True)
class WelcomePaths:
    banner: Path
    drop_in: Path
    sshd_config: Path
    sshd_binary: Path

    @classmethod
    def from_config(cls, config: Config, *, sshd_binary: Path | None = None) -> WelcomePaths:
        config_dir = config.paths.config_file.parent
        sshd_dir = config.paths.sshd_config.parent / "sshd_config.d"
        return cls(
            banner=config_dir / BANNER_NAME,
            drop_in=sshd_dir / DROP_IN_NAME,
            sshd_config=config.paths.sshd_config,
            sshd_binary=sshd_binary or DEFAULT_SSHD_BINARY,
        )


@dataclass(frozen=True)
class WelcomeStatus:
    configured: bool
    drop_in_present: bool
    banner_present: bool
    effective_banner: str | None
    detail: str = ""

    @property
    def active(self) -> bool:
        return self.drop_in_present and self.banner_present and self.effective_banner is not None


@dataclass(frozen=True)
class WelcomeChange:
    action: str
    changed: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines = ["DRY RUN: no sshd file was changed."] if self.dry_run else []
        lines.extend(f"changed  : {path}" for path in self.changed)
        lines.extend(f"systemd  : {command}" for command in self.commands)
        lines.extend(f"note     : {note}" for note in self.notes)
        return "\n".join(lines) or f"{self.action}: nothing to do"


def render_message(message: str, config: Config, hostname: str | None = None) -> str:
    """Replace the two placeholders DEIZZEN knows without inventing others."""
    server = hostname or socket.gethostname()
    domain = config.primary_domain or "(domain not configured)"
    return message.replace("{server}", server).replace("{domain}", domain)


class WelcomeManager:
    """Apply, preview and remove the managed SSH banner."""

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        paths: WelcomePaths | None = None,
        hostname: str | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self.paths = paths or WelcomePaths.from_config(config)
        self.hostname = hostname

    # -- status ------------------------------------------------------------ #

    def status(self) -> WelcomeStatus:
        effective, detail = self._effective_banner()
        return WelcomeStatus(
            configured=self.config.welcome_message is not None,
            drop_in_present=self.paths.drop_in.is_file(),
            banner_present=self.paths.banner.is_file(),
            effective_banner=effective,
            detail=detail,
        )

    def preview(self, message: str | None = None) -> str:
        text = message if message is not None else self.config.welcome_message
        if not text:
            raise ValidationError("no welcome message is configured")
        return render_message(text, self.config, self.hostname)

    # -- changes ----------------------------------------------------------- #

    def apply(self, message: str) -> WelcomeChange:
        """Write and validate the banner; never leave a half-applied file set."""
        text = message.strip("\n")
        if not text.strip():
            raise ValidationError("the welcome message must not be empty")
        if len(text) > 4096:
            raise ValidationError("the welcome message must be at most 4096 characters")
        if "\x00" in text:
            raise ValidationError("the welcome message must not contain a NUL character")
        rendered = render_message(text, self.config, self.hostname).rstrip("\n") + "\n"
        drop_in = (
            "# Managed by DEIZZEN ORBIT. Do not edit; use 'deizzen welcome'.\n"
            f"Banner {shlex.quote(str(self.paths.banner))}\n"
        )
        if self.dry_run:
            return WelcomeChange(
                "apply",
                (self.paths.banner, self.paths.drop_in),
                commands=("systemctl reload ssh",),
                dry_run=True,
            )
        previous_banner = _read_optional(self.paths.banner)
        previous_drop_in = _read_optional(self.paths.drop_in)
        try:
            self._write(self.paths.banner, rendered)
            self._write(self.paths.drop_in, drop_in)
            self._validate()
            effective, detail = self._effective_banner()
            if effective != str(self.paths.banner):
                raise BackendError(
                    "sshd accepted the configuration but its effective banner is "
                    f"{effective or 'none'} rather than {self.paths.banner}; check that "
                    f"{self.paths.sshd_config} includes sshd_config.d/*.conf ({detail})"
                )
        except Exception:
            self._restore(self.paths.banner, previous_banner)
            self._restore(self.paths.drop_in, previous_drop_in)
            raise
        notes = self._reload()
        return WelcomeChange(
            "apply",
            (self.paths.banner, self.paths.drop_in),
            notes=tuple(notes),
        )

    def disable(self) -> WelcomeChange:
        """Remove the managed drop-in and banner, keeping the saved message."""
        if self.dry_run:
            return WelcomeChange(
                "disable",
                (self.paths.drop_in, self.paths.banner),
                commands=("systemctl reload ssh",),
                dry_run=True,
            )
        previous_drop_in = _read_optional(self.paths.drop_in)
        if self.paths.drop_in.is_file():
            with contextlib.suppress(OSError):
                self.paths.drop_in.unlink()
            try:
                self._validate()
            except Exception:
                self._restore(self.paths.drop_in, previous_drop_in)
                raise
        if self.paths.banner.is_file():
            with contextlib.suppress(OSError):
                self.paths.banner.unlink()
        notes = self._reload()
        return WelcomeChange(
            "disable",
            (self.paths.drop_in, self.paths.banner),
            notes=tuple(notes),
        )

    # -- internals --------------------------------------------------------- #

    def _write(self, path: Path, text: str) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                dir=str(path.parent), prefix=".deizzen-welcome-", suffix=".tmp"
            )
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text)
                os.chmod(temporary, 0o600 if path == self.paths.banner else 0o644)
                os.replace(temporary, path)
            except Exception:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as exc:
            raise BackendError(f"cannot write {path}: {exc}") from exc

    def _run(self, *arguments: str, description: str) -> tuple[int, str]:
        result = self.runner.run(
            Command.of(
                str(self.paths.sshd_binary),
                *arguments,
                description=description,
                env={"LC_ALL": "C"},
            )
        )
        return result.returncode, result.output()

    def _validate(self) -> None:
        code, output = self._run(
            "-t", "-f", str(self.paths.sshd_config), description="validate sshd configuration"
        )
        if code != 0:
            raise BackendError(f"sshd rejected the configuration: {output or 'no output'}")

    def _effective_banner(self) -> tuple[str | None, str]:
        try:
            code, output = self._run(
                "-T", "-f", str(self.paths.sshd_config), description="read effective sshd settings"
            )
        except BackendError as exc:
            return None, str(exc)
        if code != 0:
            return None, output or "sshd -T failed"
        for line in output.splitlines():
            key, separator, value = line.partition(" ")
            if separator and key.lower() == "banner":
                return value.strip() or None, ""
        return None, "sshd -T did not report a banner"

    def _reload(self) -> list[str]:
        """Reload the running SSH service when one is present; report otherwise."""
        notes: list[str] = []
        for unit in ("ssh", "sshd"):
            try:
                result = self.runner.run(
                    Command.of(
                        "systemctl",
                        "reload",
                        unit,
                        description=f"reload {unit} to apply the welcome banner",
                        env={"LC_ALL": "C"},
                    )
                )
            except BackendError as exc:
                notes.append(f"reload {unit} skipped: {exc}")
                continue
            if result.ok:
                notes.append(f"reloaded {unit}")
                return notes
            notes.append(f"reload {unit} failed: {result.output() or 'systemctl failed'}")
        notes.append("sshd configuration is valid; restart the SSH service to apply the banner")
        return notes

    def _restore(self, path: Path, previous: str | None) -> None:
        with contextlib.suppress(OSError):
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                self._write(path, previous)


def _read_optional(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None
