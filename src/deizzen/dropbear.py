"""A second, independently managed SSH daemon (Dropbear).

OpenSSH stays the primary SSH server. This module installs a DEIZZEN-owned
Dropbear instance on its own port, with its own unit, host key and environment
file, so an administrator can offer a second SSH transport without replacing
OpenSSH or touching a distribution-provided Dropbear service.

Why a second daemon
-------------------
Dropbear is small, starts quickly and is widely used by SSH clients that expect
it. It authenticates the *same* Linux users, so it is a transport for the SSH
account family, not a new account family. Its traffic gets its own ledger
transport (``dropbear``) because the listener is known, while the account and
quota stay shared with direct SSH and SSH-WS.

Privileges
----------
Dropbear must run as root: it reads the shadow database, allocates a pty,
switches to the account's uid and may bind a low port. The unit therefore does
not use ``DynamicUser`` or ``NoNewPrivileges`` (the latter would remove the
ability to run ``sudo`` from an account's shell). It is still confined with
read-only system paths, protected kernel interfaces and a private runtime
directory. Only *one* thing is privileged: the daemon process.

Host key
--------
``dropbearkey`` creates one Ed25519 host key inside a root-only directory. The
key is never overwritten silently: a bad existing key stops the install and is
reported. Backup and restore include the key so clients do not see a changed
host identity after a disaster recovery.

Connection limits
-----------------
Dropbear has no per-user simultaneous-session limit. DEIZZEN writes its PAM
maxlogins rule for OpenSSH's sshd and does not configure or verify a Dropbear PAM
stack; it does not pretend the limit applies here. An account's
``max_connections`` value therefore applies to OpenSSH only, and
status/diagnostics say so. Quota enforcement is different: it
ends established sessions by signalling the Dropbear connection handler, which
is implemented and tested.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from . import netcheck
from .config import PROTECTED_KEY_DIRECTORIES, RESERVED_UNIT_NAMES, Config
from .errors import BackendError, ValidationError
from .run import Command, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus

UNIT = "deizzen-dropbear.service"
UNIT_NAME = "deizzen-dropbear"
SYSTEM_UNIT = "dropbear.service"
SYSTEM_DEFAULTS = Path("/etc/default/dropbear")
HOST_KEY_NAME = "dropbear_ed25519_host_key"
ENV_NAME = "dropbear.env"
RUNTIME_DIR = "deizzen-dropbear"


@dataclass(frozen=True)
class DropbearSettings:
    """Everything the managed unit needs, resolved and validated."""

    bind: str
    port: int
    binary: Path
    keygen: Path
    key_dir: Path
    unit_name: str = UNIT_NAME

    @classmethod
    def from_config(cls, config: Config) -> DropbearSettings:
        return cls(
            bind=config.dropbear_bind,
            port=config.dropbear_port,
            binary=config.dropbear_binary,
            keygen=config.dropbear_keygen,
            key_dir=config.dropbear_key_dir,
            unit_name=config.dropbear_unit,
        )

    def __post_init__(self) -> None:
        try:
            ipaddress.ip_address(self.bind)
        except ValueError as exc:
            raise ValidationError(
                "dropbear_bind must be an IP address such as 0.0.0.0 or 127.0.0.1"
            ) from exc
        if not 1 <= self.port <= 65535:
            raise ValidationError("the Dropbear port must be between 1 and 65535")
        if not self.unit_name.strip() or any(c.isspace() for c in self.unit_name):
            raise ValidationError("dropbear_unit must be a systemd unit name without spaces")
        if not self.unit_name.startswith("deizzen-"):
            raise ValidationError("dropbear_unit must start with 'deizzen-'")
        if self.unit_name in RESERVED_UNIT_NAMES:
            raise ValidationError(
                f"{self.unit_name} is another DEIZZEN unit; choose a different dropbear_unit"
            )
        for label, path in (
            ("dropbear_binary", self.binary),
            ("dropbear_keygen", self.keygen),
            ("dropbear_key_dir", self.key_dir),
        ):
            if any(char.isspace() for char in str(path)):
                raise ValidationError(f"{label} must not contain whitespace")
        if not self.key_dir.is_absolute():
            raise ValidationError("dropbear_key_dir must be an absolute path")
        if self.key_dir in PROTECTED_KEY_DIRECTORIES:
            raise ValidationError("dropbear_key_dir must be a dedicated directory")

    @property
    def unit(self) -> str:
        return f"{self.unit_name}.service"

    @property
    def host_key(self) -> Path:
        return self.key_dir / HOST_KEY_NAME

    @property
    def env_file(self) -> Path:
        return self.key_dir / ENV_NAME

    def listen_spec(self) -> str:
        """The ``-p`` value for this bind, bracketing IPv6 literals."""
        if self.bind in {"0.0.0.0", "::"}:
            return str(self.port)
        if ":" in self.bind:
            return f"[{self.bind}]:{self.port}"
        return f"{self.bind}:{self.port}"

    def label(self) -> str:
        if ":" in self.bind:
            return f"[{self.bind}]:{self.port}"
        return f"{self.bind}:{self.port}"


@dataclass(frozen=True)
class DropbearStatus:
    """What the unit, listener, host key and binary actually say."""

    configured: bool
    settings: DropbearSettings
    service: ServiceStatus | None = None
    listening: netcheck.PortCheck | None = None
    banner: str | None = None
    binary_present: bool = False
    key_present: bool = False
    pam_linked: bool | None = None
    detail: str = ""

    @property
    def running(self) -> bool:
        return bool(
            self.service
            and self.service.state is ServiceState.RUNNING
            and self.listening is not None
            and self.listening.in_use
            and self.banner is not None
            and "dropbear" in self.banner.lower()
        )

    @property
    def state_label(self) -> str:
        if not self.configured:
            return "NOT CONFIGURED"
        if not self.binary_present:
            return "BINARY MISSING"
        if not self.key_present:
            return "HOST KEY MISSING"
        if self.service is None:
            return "UNKNOWN"
        if self.service.state is ServiceState.UNKNOWN:
            return "UNKNOWN"
        if self.service.state is not ServiceState.RUNNING:
            return "INACTIVE"
        if self.listening is None or not self.listening.in_use:
            return "LISTENER MISSING"
        if self.banner is None:
            return "BANNER UNREADABLE"
        if "dropbear" not in self.banner.lower():
            return "NOT DROPBEAR"
        return "ACTIVE"

    @property
    def connection_limits(self) -> str:
        """What a configured ``max_connections`` means for this daemon."""
        return "UNSUPPORTED: Dropbear has no per-account simultaneous-session limit"


@dataclass(frozen=True)
class DropbearChange:
    """Result of an install, restart or remove request."""

    action: str
    unit_path: Path | None = None
    key_path: Path | None = None
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines = ["DRY RUN: no Dropbear unit, key or service was changed."] if self.dry_run else []
        if self.unit_path is not None:
            lines.append(f"Unit     : {self.unit_path}")
        if self.key_path is not None:
            lines.append(f"Host key : {self.key_path}")
        for command in self.commands:
            lines.append(f"command  : {command}")
        lines.extend(f"note     : {note}" for note in self.notes)
        if not lines:
            lines.append(f"{self.action}: nothing to do")
        return "\n".join(lines)


def unit_installed(config: Config, unit_dir: Path | None = None) -> bool:
    """Whether the managed unit file exists, without asking systemd."""
    settings = DropbearSettings.from_config(config)
    return ((unit_dir or config.paths.systemd_dir) / settings.unit).is_file()


def _service_text(settings: DropbearSettings) -> str:
    """Render the managed unit.

    ``${DROPBEAR_PORT}`` and ``${DROPBEAR_HOST_KEY}`` are expanded by systemd from
    the root-only environment file, so the unit and the file cannot disagree.
    """
    return "\n".join(
        [
            "[Unit]",
            "Description=DEIZZEN ORBIT Dropbear SSH server",
            "Documentation=man:dropbear(8)",
            "After=network-online.target",
            "Wants=network-online.target",
            f"ConditionPathExists={settings.binary}",
            f"ConditionPathExists={settings.host_key}",
            "",
            "[Service]",
            "Type=simple",
            "EnvironmentFile=" + str(settings.env_file),
            # Dropbear is a privilege boundary: it must authenticate against
            # /etc/shadow, allocate a pty and setuid to the account. The daemon
            # stays root; there is no DynamicUser variant that can do this.
            # -w disallows root logins, -j/-k disable local/remote forwarding.
            # The latter closes the root-owned forwarding path in older
            # Dropbear releases; OpenSSH remains available for tunnels.
            f"ExecStart={settings.binary} -F -E -w -j -k -p ${{DROPBEAR_LISTEN}} "
            f"-r ${{DROPBEAR_HOST_KEY}} -P /run/{RUNTIME_DIR}/dropbear.pid",
            f"RuntimeDirectory={RUNTIME_DIR}",
            "RuntimeDirectoryMode=0755",
            "Restart=on-failure",
            "RestartSec=2s",
            "KillMode=mixed",
            "TimeoutStopSec=10s",
            "LimitNOFILE=65536",
            "ProtectSystem=full",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "SystemCallArchitectures=native",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
            "UMask=0022",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _env_text(settings: DropbearSettings) -> str:
    return "\n".join(
        [
            "# Managed by DEIZZEN ORBIT. Rewritten by 'deizzen dropbear install'.",
            f"DROPBEAR_PORT={settings.port}",
            f"DROPBEAR_LISTEN={settings.listen_spec()}",
            f"DROPBEAR_HOST_KEY={settings.host_key}",
            "",
        ]
    )


def binary_links_libpam(path: Path) -> bool | None:
    """Whether the Dropbear binary names libpam in its dynamic strings.

    This is deliberately read-only and conservative. ``None`` means the binary
    could not be read; ``False`` means no PAM library reference was found. Even a
    ``True`` result is only a link, not proof that the daemon's PAM stack
    enforces maxlogins, which is why DEIZZEN does not claim per-account limits
    for Dropbear.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read()
    except OSError:
        return None
    return b"libpam.so" in data


class DropbearManager:
    """Install, inspect, restart, re-port and remove the managed daemon."""

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        unit_dir: Path | None = None,
        listening: Mapping[int, str] | None = None,
        banner: Callable[[int], str | None] | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self.unit_dir = unit_dir or config.paths.systemd_dir
        self.listening = listening
        self._banner = banner

    @property
    def unit_path(self) -> Path:
        return self.unit_dir / self.settings().unit

    def settings(self) -> DropbearSettings:
        return DropbearSettings.from_config(self.config)

    def configured(self) -> bool:
        return self.unit_path.is_file()

    def service_running(self) -> bool:
        """Whether systemd reports the managed unit active (no socket probe)."""
        return (
            self._probe().status(ServiceSpec(self.settings().unit, "Dropbear SSH server")).state
            is ServiceState.RUNNING
        )

    def _probe(self) -> ServiceProbe:
        return ServiceProbe(self.runner)

    def _banner_for(self, port: int, bind: str) -> str | None:
        if self._banner is not None:
            return self._banner(port)
        hosts: tuple[str, ...] = ("127.0.0.1", "::1")
        try:
            address = ipaddress.ip_address(bind)
        except ValueError:
            address = None
        if address is not None and not address.is_unspecified:
            hosts = (bind,)
        return netcheck.ssh_banner(port, hosts=hosts, timeout=0.5)

    def status(self) -> DropbearStatus:
        settings = self.settings()
        configured = self.configured()
        service = self._probe().status(ServiceSpec(settings.unit, "Dropbear SSH server"))
        port = netcheck.check_ports([settings.port], self.listening)[0]
        banner = self._banner_for(settings.port, settings.bind) if port.in_use else None
        binary_present = settings.binary.is_file()
        key_present = settings.host_key.is_file()
        detail = ""
        if not configured:
            detail = f"no managed unit at {self.unit_path}"
        elif not binary_present:
            detail = f"Dropbear binary not found at {settings.binary}"
        elif not key_present:
            detail = f"host key not found at {settings.host_key}"
        elif service.state is not ServiceState.RUNNING:
            detail = f"unit {settings.unit} is {service.state.value}"
        elif not port.in_use:
            detail = f"nothing is listening on {settings.label()}"
        elif banner is None:
            detail = "the listener did not answer with an SSH banner"
        elif "dropbear" not in banner.lower():
            detail = f"the listener answered as {banner!r}, not Dropbear"
        return DropbearStatus(
            configured=configured,
            settings=settings,
            service=service,
            listening=port,
            banner=banner,
            binary_present=binary_present,
            key_present=key_present,
            pam_linked=binary_links_libpam(settings.binary) if binary_present else None,
            detail=detail,
        )

    def ensure_host_key(self) -> tuple[str, ...]:
        """Create one Ed25519 host key when absent, and verify an existing one."""
        settings = self.settings()
        if not settings.keygen.is_file():
            raise ValidationError(
                f"{settings.keygen} is missing; install the dropbear-bin package before "
                "installing the managed daemon"
            )
        if settings.key_dir.is_symlink():
            raise BackendError(f"{settings.key_dir} is a symlink; refusing to chmod it")
        if settings.host_key.is_symlink():
            raise BackendError(f"{settings.host_key} is a symlink; refusing to use it")
        if self.dry_run:
            if not settings.host_key.exists():
                return (f"would create {settings.host_key}",)
            return ()
        try:
            settings.key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(settings.key_dir, 0o700)
        except OSError as exc:
            raise BackendError(f"cannot prepare {settings.key_dir}: {exc}") from exc
        commands: list[str] = []
        if not settings.host_key.exists():
            result = self.runner.run(
                Command.of(
                    str(settings.keygen),
                    "-t",
                    "ed25519",
                    "-f",
                    str(settings.host_key),
                    description="create Dropbear host key",
                )
            )
            commands.append(f"{settings.keygen} -t ed25519 -f {settings.host_key}")
            if not result.ok:
                raise BackendError(
                    f"dropbearkey could not create {settings.host_key}: "
                    f"{result.output() or 'no output'}"
                )
            try:
                os.chmod(settings.host_key, 0o600)
            except OSError as exc:
                raise BackendError(f"cannot protect {settings.host_key}: {exc}") from exc
        # Verify the key (new or existing) so a truncated file is not installed.
        result = self.runner.run(
            Command.of(
                str(settings.keygen),
                "-y",
                "-f",
                str(settings.host_key),
                description="verify Dropbear host key",
            )
        )
        commands.append(f"{settings.keygen} -y -f {settings.host_key}")
        if not result.ok:
            raise BackendError(
                f"{settings.host_key} is not a valid Dropbear host key: "
                f"{result.output() or 'no output'}; refusing to overwrite it"
            )
        try:
            os.chmod(settings.host_key, 0o600)
        except OSError as exc:
            raise BackendError(f"cannot protect {settings.host_key}: {exc}") from exc
        return tuple(commands)

    def install(self, *, enable: bool = True, ssh_port: int | None = None) -> DropbearChange:
        settings = self.settings()
        if not settings.binary.is_file():
            raise ValidationError(
                f"Dropbear binary not found at {settings.binary}; install the dropbear-bin "
                "package first (for example: apt-get install dropbear-bin)"
            )
        self._refuse_system_dropbear()
        self._refuse_port_conflict(settings, ssh_port)
        key_commands = self.ensure_host_key()
        text = _service_text(settings)
        env_text = _env_text(settings)
        if self.dry_run:
            return DropbearChange(
                "install",
                self.unit_path,
                key_path=settings.host_key,
                commands=(
                    *key_commands,
                    "systemctl daemon-reload",
                    f"systemctl enable {settings.unit}",
                    f"systemctl restart {settings.unit}",
                ),
                dry_run=True,
            )

        previous_unit = (
            self.unit_path.read_text(encoding="utf-8") if self.unit_path.is_file() else None
        )
        previous_env = (
            settings.env_file.read_text(encoding="utf-8") if settings.env_file.is_file() else None
        )
        commands: list[str] = list(key_commands)
        try:
            self.unit_dir.mkdir(parents=True, exist_ok=True)
            self._write_atomic(settings.env_file, env_text, mode=0o600)
            self._write_atomic(self.unit_path, text, mode=0o644)
            self._systemctl(("daemon-reload",), commands)
            if enable:
                self._systemctl(("enable", settings.unit), commands)
            self._systemctl(("restart", settings.unit), commands)
            self._verify_listening(settings)
        except Exception:
            self._restore(previous_unit, previous_env)
            raise
        return DropbearChange(
            "install",
            self.unit_path,
            key_path=settings.host_key,
            commands=tuple(commands),
        )

    def restart(self) -> DropbearChange:
        settings = self.settings()
        if not self.unit_path.is_file():
            raise ValidationError(
                f"no managed Dropbear unit at {self.unit_path}; run 'deizzen dropbear install'"
            )
        if self.dry_run:
            return DropbearChange(
                "restart",
                self.unit_path,
                key_path=settings.host_key,
                commands=(f"systemctl restart {settings.unit}",),
                dry_run=True,
            )
        commands: list[str] = []
        self._systemctl(("restart", settings.unit), commands)
        self._verify_listening(settings)
        return DropbearChange(
            "restart",
            self.unit_path,
            key_path=settings.host_key,
            commands=tuple(commands),
        )

    def remove(self) -> DropbearChange:
        settings = self.settings()
        if self.dry_run:
            return DropbearChange(
                "remove",
                self.unit_path,
                key_path=settings.host_key,
                commands=(
                    f"systemctl disable --now {settings.unit}",
                    "systemctl daemon-reload",
                ),
                notes=("host keys and account data are kept",),
                dry_run=True,
            )
        commands: list[str] = []
        notes: list[str] = ["host keys and account data are kept"]
        try:
            self._systemctl(("disable", "--now", settings.unit), commands)
        except BackendError as exc:
            notes.append(f"the unit could not be stopped: {exc}")
        with contextlib.suppress(OSError):
            self.unit_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            settings.env_file.unlink(missing_ok=True)
        try:
            self._systemctl(("daemon-reload",), commands)
        except BackendError as exc:
            notes.append(f"systemd reload failed: {exc}")
        return DropbearChange(
            "remove",
            self.unit_path,
            key_path=settings.host_key,
            commands=tuple(commands),
            notes=tuple(notes),
        )

    # -- internals --------------------------------------------------------- #

    def _refuse_system_dropbear(self) -> None:
        """Never adopt or replace the distribution's own Dropbear service."""
        if self.unit_path.exists():
            return
        status = self._probe().status(ServiceSpec(SYSTEM_UNIT, "system Dropbear"))
        if status.state is not ServiceState.NOT_INSTALLED:
            raise ValidationError(
                f"{SYSTEM_UNIT} already exists on this host ({status.state.value}); DEIZZEN "
                "will not replace or reconfigure it. Disable it deliberately and run the "
                "install again, or choose OpenSSH for this account family."
            )
        if SYSTEM_DEFAULTS.exists():
            raise ValidationError(
                f"{SYSTEM_DEFAULTS} belongs to a system Dropbear installation; DEIZZEN will "
                "not overwrite it. Remove that package or keep using its own service."
            )

    def _refuse_port_conflict(
        self, settings: DropbearSettings, ssh_port: int | None = None
    ) -> None:
        roles = {
            ssh_port or self.config.ssh_port: "OpenSSH",
            self.config.ssh_ws_port: "SSH-WebSocket relay",
            self.config.ssh_ws_relay_port: "SSH-WebSocket relay",
            self.config.ssh_ws_listener_port: "SSH-WebSocket sshd listener",
            self.config.xray_trojan_port: "Trojan inbound",
            self.config.xray_vless_port: "VLESS inbound",
            self.config.xray_vmess_port: "VMess inbound",
            int(self.config.xray_api.rpartition(":")[2]): "Xray API",
        }
        if settings.port in roles:
            raise ValidationError(
                f"port {settings.port} is assigned to the {roles[settings.port]} role; "
                "choose a different dropbear_port"
            )
        status = self.status()
        if status.listening is not None and status.listening.in_use:
            if (
                status.service is not None
                and status.service.state is ServiceState.RUNNING
                and status.banner
                and "dropbear" in status.banner.lower()
            ):
                # Idempotent reinstall of our own daemon.
                return
            raise ValidationError(
                f"port {settings.port} is already listening"
                + (f" ({status.listening.source})" if status.listening.source else "")
                + "; DEIZZEN will not replace the process that owns it. Stop it or choose "
                "another dropbear_port with 'deizzen dropbear set-port <port>'."
            )

    def _write_atomic(self, path: Path, text: str, *, mode: int) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                dir=str(path.parent), prefix=".deizzen-dropbear-", suffix=".tmp"
            )
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text)
                os.chmod(temporary, mode)
                os.replace(temporary, path)
            except Exception:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as exc:
            raise BackendError(f"cannot write {path}: {exc}") from exc

    def _systemctl(self, arguments: tuple[str, ...], transcript: list[str]) -> None:
        result = self.runner.run(
            Command.of(
                "systemctl",
                *arguments,
                description=f"Dropbear {arguments[0]}",
                env={"LC_ALL": "C"},
            )
        )
        transcript.append("systemctl " + " ".join(arguments))
        if not result.ok:
            raise BackendError(
                f"systemctl {' '.join(arguments)} failed: "
                f"{result.output() or 'no output from systemctl'}"
            )

    def _verify_listening(self, settings: DropbearSettings) -> None:
        import time

        for _ in range(20):
            reading = netcheck.check_ports([settings.port], self.listening)[0]
            if reading.in_use:
                banner = self._banner_for(settings.port, settings.bind)
                if banner is not None and "dropbear" in banner.lower():
                    return
            if self.dry_run:
                return
            time.sleep(0.25)
        raise BackendError(
            f"the Dropbear unit started but no Dropbear banner appeared on "
            f"{settings.label()}; check 'journalctl -u {settings.unit}'"
        )

    def _restore(self, previous_unit: str | None, previous_env: str | None) -> None:
        """Best-effort rollback of the unit and environment file after failure."""
        settings = self.settings()
        with contextlib.suppress(OSError):
            if previous_unit is None:
                self.unit_path.unlink(missing_ok=True)
            else:
                self._write_atomic(self.unit_path, previous_unit, mode=0o644)
        with contextlib.suppress(OSError):
            if previous_env is None:
                settings.env_file.unlink(missing_ok=True)
            else:
                self._write_atomic(settings.env_file, previous_env, mode=0o600)
        with contextlib.suppress(BackendError):
            self.runner.run(
                Command.of("systemctl", "daemon-reload", description="Dropbear rollback")
            )
        if previous_unit is None:
            with contextlib.suppress(BackendError):
                self.runner.run(
                    Command.of(
                        "systemctl",
                        "disable",
                        "--now",
                        settings.unit,
                        description="Dropbear rollback stop",
                    )
                )
        else:
            # The failed restart may have stopped the old daemon; bring the
            # restored configuration back up rather than leaving SSH transport
            # down after a failed port change.
            with contextlib.suppress(BackendError):
                self.runner.run(
                    Command.of(
                        "systemctl",
                        "restart",
                        settings.unit,
                        description="Dropbear rollback restart",
                    )
                )


def status_text(config: Config, manager: DropbearManager) -> str:
    """Human-readable status, including the limits that are honestly unsupported."""
    status = manager.status()
    settings = status.settings
    lines = ["DROPBEAR SSH (SECOND DAEMON)"]
    lines.append(f"State       : {status.state_label}")
    if status.detail:
        lines.append(f"Detail      : {status.detail}")
    lines.append(
        f"Binary      : {settings.binary} ({'present' if status.binary_present else 'missing'})"
    )
    lines.append(f"Unit        : {settings.unit}")
    lines.append(f"Listen      : {settings.label()}")
    lines.append(
        f"Host key    : {settings.host_key} ({'present' if status.key_present else 'missing'})"
    )
    if status.service is not None:
        lines.append(f"Service     : {status.service.state.value} ({status.service.detail})")
    if status.listening is not None:
        lines.append(f"Socket      : {status.listening.summary()}")
    lines.append(f"Banner      : {status.banner or 'not readable'}")
    if status.pam_linked is None:
        lines.append("PAM linkage : unknown (binary not readable)")
    else:
        lines.append(f"PAM linkage : {'linked' if status.pam_linked else 'not linked'}")
    lines.append(f"Limits      : {status.connection_limits}")
    lines.append("Accounts    : same Linux users as SSH; create/suspend/expire/delete apply")
    lines.append(
        "Accounting  : per-connection kernel counters, attributed through the "
        "Dropbear handler's managed shell child"
    )
    if settings.port == config.dropbear_port and not status.configured:
        lines.append("")
        lines.append("Install it with 'deizzen dropbear install' (requires dropbear-bin).")
    return "\n".join(lines)


__all__ = [
    "DropbearChange",
    "DropbearManager",
    "DropbearSettings",
    "DropbearStatus",
    "ENV_NAME",
    "HOST_KEY_NAME",
    "SYSTEM_DEFAULTS",
    "SYSTEM_UNIT",
    "UNIT",
    "UNIT_NAME",
    "binary_links_libpam",
    "unit_installed",
    "status_text",
]
