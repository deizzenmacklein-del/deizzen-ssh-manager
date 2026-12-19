"""Install the badvpn UDP gateway used by tunnel-only SSH accounts.

``badvpn-udpgw`` carries UDP traffic over a TCP SSH tunnel. It listens on
``127.0.0.1:7300`` only: a tunnel user reaches it through the SSH forwarding
path, and it is never exposed on a public interface.

Ubuntu does not package badvpn, so DEIZZEN builds the one reviewed upstream tag
from its source archive and verifies the archive SHA-256 first. The managed unit
is separate from any other badvpn installation and runs without privilege.
"""

from __future__ import annotations

import hashlib
import os
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import netcheck
from .config import Config
from .errors import BackendError, ValidationError
from .run import Command, CommandRunner

UNIT = "deizzen-udpgw.service"
UNIT_NAME = "deizzen-udpgw"
BINARY = Path("/usr/local/bin/badvpn-udpgw")
LISTEN_ADDRESS = "127.0.0.1"
LISTEN_PORT = 7300
UNIT_MARKER = "# Managed by DEIZZEN ORBIT"

#: One reviewed upstream release. Changing it means reviewing the source, its
#: digest and the build commands before the new values are accepted.
PINNED_VERSION = "1.999.130"
SOURCE_URL = "https://github.com/ambrop72/badvpn/archive/refs/tags/1.999.130.tar.gz"
SOURCE_SHA256 = "bfd4bbfebd7274bcec792558c9a2fd60e39cd92e04673825ade5d04154766109"
MAX_SOURCE_BYTES = 64 * 1024 * 1024
BUILD_TIMEOUT = 900.0


@dataclass(frozen=True)
class UdpgwInstallResult:
    binary: Path
    unit: Path
    version: str
    changed: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    dry_run: bool = False

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT badvpn UDP gateway"]
        if self.dry_run:
            lines.append("DRY RUN: no binary, unit or service was changed.")
        lines.extend(
            [
                f"  binary  : {self.binary}",
                f"  version : {self.version}",
                f"  listen  : {LISTEN_ADDRESS}:{LISTEN_PORT} (loopback only)",
                f"  unit    : {self.unit}",
            ]
        )
        for path in self.changed:
            lines.append(f"  changed : {path}")
        for command in self.commands:
            lines.append(f"  command : {command}")
        for warning in self.warnings:
            lines.append(f"  warning : {warning}")
        return "\n".join(lines)


def unit_path(config: Config) -> Path:
    return config.paths.systemd_dir / UNIT


def unit_text() -> str:
    arguments = [
        str(BINARY),
        "--listen-addr",
        f"{LISTEN_ADDRESS}:{LISTEN_PORT}",
        "--max-clients",
        "5000",
        "--max-connections-for-client",
        "1000",
        "--loglevel",
        "warning",
    ]
    exec_start = " ".join(_systemd_quote(argument) for argument in arguments)
    return "\n".join(
        [
            UNIT_MARKER,
            "[Unit]",
            "Description=DEIZZEN ORBIT badvpn UDP gateway",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "ProtectControlGroups=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "RestrictNamespaces=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "SystemCallArchitectures=native",
            "UMask=0077",
            f"ExecStart={exec_start}",
            "Restart=on-failure",
            "RestartSec=2s",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _systemd_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as exc:
        raise ValidationError(f"cannot read the badvpn archive {path}: {exc}") from exc
    return digest.hexdigest()


def download_source(
    directory: Path,
    *,
    opener: Any | None = None,
    timeout: float = 120.0,
) -> Path:
    """Download the pinned source archive and refuse a digest mismatch."""
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"badvpn-{PINNED_VERSION}.tar.gz"
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "deizzen-orbit/0.8", "Accept": "application/gzip"},
    )
    open_url = opener or urllib.request.urlopen
    try:
        with open_url(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            try:
                status_code = int(status) if status is not None else 200
            except (TypeError, ValueError):
                status_code = 200
            if status_code != 200:
                raise BackendError(f"the badvpn source server returned HTTP {status}")
            descriptor, temporary = tempfile.mkstemp(
                dir=str(directory), prefix=".deizzen-badvpn-", suffix=".tar.gz"
            )
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    total = 0
                    while True:
                        block = response.read(1024 * 1024)
                        if not block:
                            break
                        total += len(block)
                        if total > MAX_SOURCE_BYTES:
                            raise ValidationError(
                                f"the badvpn source exceeded the {MAX_SOURCE_BYTES}-byte limit"
                            )
                        handle.write(block)
                os.chmod(temporary, 0o600)
                actual = _sha256(Path(temporary))
                if actual != SOURCE_SHA256:
                    raise ValidationError(
                        f"the badvpn source SHA-256 is {actual}, not the expected "
                        f"{SOURCE_SHA256}; the download was discarded"
                    )
                os.replace(temporary, target)
                return target
            except Exception:
                Path(temporary).unlink(missing_ok=True)
                raise
    except (ValidationError, BackendError):
        raise
    except urllib.error.URLError as exc:
        raise BackendError(
            f"cannot download {SOURCE_URL}: "
            f"{exc.reason if hasattr(exc, 'reason') else exc}. Check outbound HTTPS access."
        ) from exc
    except Exception as exc:
        raise BackendError(f"cannot download the badvpn source: {exc}") from exc


def _extract(archive: Path, target: Path) -> Path:
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            root = target.resolve()
            for member in bundle.getmembers():
                destination = (target / member.name).resolve()
                if destination != root and root not in destination.parents:
                    raise ValidationError("the badvpn archive contains an unsafe path")
                if member.isfile() or member.isdir():
                    bundle.extract(member, target)
    except (tarfile.TarError, OSError) as exc:
        raise ValidationError(f"cannot read the badvpn archive {archive}: {exc}") from exc
    for candidate in sorted(target.iterdir()):
        if candidate.is_dir() and (candidate / "CMakeLists.txt").is_file():
            return candidate
    raise ValidationError("the badvpn archive does not contain a CMake source tree")


def _run(
    runner: CommandRunner,
    *argv: str,
    description: str,
    timeout: float | None = None,
) -> str:
    result = runner.run(
        Command.of(
            *argv,
            description=description,
            env={"LC_ALL": "C"},
            timeout=timeout,
        )
    )
    if not result.ok:
        raise BackendError(
            f"{description} failed: {result.output() or 'command returned no output'}"
        )
    return result.stdout


def build_binary(source: Path, build: Path, runner: CommandRunner) -> bytes:
    """Build only ``badvpn-udpgw`` from a checked source tree."""
    _run(
        runner,
        "cmake",
        "-S",
        str(source),
        "-B",
        str(build),
        "-DBUILD_NOTHING_BY_DEFAULT=1",
        "-DBUILD_UDPGW=1",
        # The reviewed source predates the modern CMake minimum. This policy
        # value keeps a current CMake from refusing the old project file.
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        description="configure the badvpn build",
        timeout=BUILD_TIMEOUT,
    )
    _run(
        runner,
        "cmake",
        "--build",
        str(build),
        "--target",
        "badvpn-udpgw",
        "--",
        "-j2",
        description="build badvpn-udpgw",
        timeout=BUILD_TIMEOUT,
    )
    candidates = [
        build / "udpgw" / "badvpn-udpgw",
        *sorted(build.rglob("badvpn-udpgw")),
    ]
    for candidate in candidates:
        if candidate.is_file():
            try:
                payload = candidate.read_bytes()
            except OSError as exc:
                raise BackendError(f"cannot read the built binary {candidate}: {exc}") from exc
            if not payload:
                raise BackendError("the badvpn build produced an empty binary")
            return payload
    raise BackendError("the badvpn build produced no badvpn-udpgw binary")


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".deizzen-udpgw-", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, path)
        except Exception:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise BackendError(f"cannot write {path}: {exc}") from exc


def wait_for_listener(
    port: int = LISTEN_PORT,
    *,
    in_use: Callable[[int], bool] | None = None,
    attempts: int = 20,
    delay: float = 0.25,
) -> bool:
    """Wait for the unit to open its loopback socket."""
    probe = in_use or (lambda number: netcheck.check_ports([number])[0].in_use)
    for attempt in range(max(1, attempts)):
        if probe(port):
            return True
        if attempt + 1 < attempts:
            time.sleep(delay)
    return False


def _install_unit(runner: CommandRunner, target: Path) -> tuple[str, ...]:
    text = unit_text()
    prefix = f"{target}"
    try:
        previous = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        previous = None
    except OSError as exc:
        raise BackendError(f"cannot read {prefix}: {exc}") from exc
    if previous is not None and UNIT_MARKER not in previous:
        raise ValidationError(
            f"{target} exists and is not managed by DEIZZEN; refusing to overwrite it"
        )
    _atomic_write(target, text.encode("utf-8"), 0o644)
    commands = ["systemctl daemon-reload", f"systemctl enable --now {UNIT}"]
    try:
        _run(runner, "systemctl", "daemon-reload", description="reload systemd units")
        _run(
            runner,
            "systemctl",
            "enable",
            "--now",
            UNIT,
            description="enable and start the badvpn UDP gateway",
        )
    except Exception:
        # Leave the host as it was, not with a unit that never started.
        if previous is None:
            target.unlink(missing_ok=True)
        else:
            _atomic_write(target, previous.encode("utf-8"), 0o644)
        runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd units"))
        raise
    return tuple(commands)


def provision_udpgw(
    config: Config,
    runner: CommandRunner,
    *,
    binary: Path | None = None,
    unit_dir: Path | None = None,
    archive: Path | None = None,
    force: bool = False,
    dry_run: bool = False,
    opener: Any | None = None,
    listener_in_use: Callable[[int], bool] | None = None,
    listener_attempts: int = 20,
    listener_delay: float = 0.25,
) -> UdpgwInstallResult:
    """Install or repair the managed badvpn UDP gateway."""
    target = binary or BINARY
    target_unit = (unit_dir or config.paths.systemd_dir) / UNIT
    version = f"badvpn {PINNED_VERSION}"
    if dry_run:
        return UdpgwInstallResult(
            target,
            target_unit,
            version,
            warnings=(
                "dry run: would build the pinned source and install "
                f"{target}, then enable {UNIT} on {LISTEN_ADDRESS}:{LISTEN_PORT}",
            ),
            dry_run=True,
        )

    changed: list[Path] = []
    warnings: list[str] = []
    if force or not target.is_file() or not os.access(target, os.X_OK):
        with tempfile.TemporaryDirectory(prefix="deizzen-badvpn-") as directory:
            work = Path(directory)
            source_archive = archive or download_source(work, opener=opener)
            if archive is not None:
                actual = _sha256(source_archive)
                if actual != SOURCE_SHA256:
                    raise ValidationError(
                        f"the badvpn source SHA-256 is {actual}, not the expected "
                        f"{SOURCE_SHA256}; nothing changed"
                    )
            source = _extract(source_archive, work / "source")
            payload = build_binary(source, work / "build", runner)
        _atomic_write(target, payload, 0o755)
        changed.append(target)
        warnings.append(f"built badvpn {PINNED_VERSION} from {SOURCE_URL}")
    else:
        warnings.append(f"kept the existing binary at {target}")

    commands = _install_unit(runner, target_unit)
    changed.append(target_unit)
    if not wait_for_listener(
        LISTEN_PORT,
        in_use=listener_in_use,
        attempts=listener_attempts,
        delay=listener_delay,
    ):
        # Do not leave an enabled unit that never opened its socket.
        runner.run(
            Command.of(
                "systemctl",
                "disable",
                "--now",
                UNIT,
                description="stop the UDP gateway after a missing listener",
            )
        )
        runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd units"))
        raise BackendError(
            f"{UNIT} started but no listener appeared on "
            f"{LISTEN_ADDRESS}:{LISTEN_PORT}; check 'journalctl -u {UNIT}'"
        )
    return UdpgwInstallResult(
        binary=target,
        unit=target_unit,
        version=version,
        changed=tuple(changed),
        commands=commands,
        warnings=tuple(dict.fromkeys(warnings)),
    )


def remove_unit(config: Config, runner: CommandRunner, *, dry_run: bool = False) -> str:
    """Stop and remove the managed unit; the binary is kept."""
    target = unit_path(config)
    if not target.is_file():
        return f"{target} does not exist; nothing changed"
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackendError(f"cannot read {target}: {exc}") from exc
    if UNIT_MARKER not in text:
        raise ValidationError(f"{target} is not a DEIZZEN-managed unit; refusing to remove it")
    if dry_run:
        return f"DRY RUN: would stop, disable and remove {target}; the binary stays"
    stopped = runner.run(
        Command.of("systemctl", "disable", "--now", UNIT, description="stop the UDP gateway")
    )
    if not stopped.ok:
        raise BackendError(
            f"{UNIT} could not be stopped: {stopped.output() or 'systemctl disable failed'}"
        )
    target.unlink()
    runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd units"))
    return f"Removed {target}. The binary at {BINARY} was kept."


__all__ = [
    "BINARY",
    "LISTEN_ADDRESS",
    "LISTEN_PORT",
    "PINNED_VERSION",
    "SOURCE_SHA256",
    "SOURCE_URL",
    "UNIT",
    "UdpgwInstallResult",
    "build_binary",
    "download_source",
    "provision_udpgw",
    "remove_unit",
    "unit_path",
    "unit_text",
    "wait_for_listener",
]
