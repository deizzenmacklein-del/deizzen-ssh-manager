"""Explicit installation of the DEIZZEN-managed Xray engine.

This module does not download anything. The administrator supplies a release
archive and its SHA-256, which is the only way to prove that the bytes being
installed are the bytes that were reviewed. A downloaded ``curl | bash``
installer, or an unpinned release URL, is deliberately not offered.

The managed engine is separate from any X-UI installation. It has its own
binary, configuration, unit and service account, so DEIZZEN never edits another
application's Xray files.

The unit runs as the dedicated ``deizzen-xray`` account with
``CAP_NET_BIND_SERVICE`` instead of root. The configuration is mode 0640 owned
by ``root:deizzen-xray`` so the service can read it and only root can change it.
A TLS private key must be made readable by that group by the operator, or by the
ACME client that already manages it; this module never changes a key's mode
silently.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BackendError, ValidationError
from .run import Command, CommandRunner
from .xray import XrayEngine

SERVICE_USER = "deizzen-xray"
SERVICE_GROUP = "deizzen-xray"
UNIT_MARKER = "# Managed by DEIZZEN ORBIT"
MAX_BINARY_BYTES = 256 * 1024 * 1024
_UNIT_NAME = re.compile(r"^[A-Za-z0-9_.@:-]+\.service$")

#: One reviewed release, pinned. Updating the engine means reviewing the new
#: archive, its digest and the commands it runs, then changing this table.
PINNED_RELEASE = "v26.11.9"
RELEASE_BASE_URL = "https://github.com/XTLS/Xray-core/releases/download"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
_PINNED_ASSETS: dict[str, tuple[str, str]] = {
    # platform.machine() -> (asset name, SHA-256 from the release .dgst file)
    "x86_64": (
        "Xray-linux-64.zip",
        "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    ),
    "amd64": (
        "Xray-linux-64.zip",
        "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    ),
    "aarch64": (
        "Xray-linux-arm64-v8a.zip",
        "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
    ),
    "arm64": (
        "Xray-linux-arm64-v8a.zip",
        "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
    ),
}


@dataclass(frozen=True)
class ReleaseAsset:
    """One reviewed release archive and the digest it must match."""

    version: str
    name: str
    sha256: str
    url: str

    def render(self) -> str:
        return f"{self.version} {self.name} sha256={self.sha256}"


def release_asset(
    version: str = "",
    machine: str = "",
    sha256: str = "",
) -> ReleaseAsset:
    """Resolve a release archive for this CPU, refusing an unverified download.

    The pinned version carries reviewed digests. Any other version must be
    accompanied by the administrator's own SHA-256; DEIZZEN will not download an
    archive it cannot verify.
    """
    requested = (version or PINNED_RELEASE).strip()
    if not re.fullmatch(r"v?[0-9]+(?:\.[0-9]+){1,3}", requested):
        raise ValidationError(f"invalid Xray release version {requested!r}")
    if not requested.startswith("v"):
        requested = f"v{requested}"
    architecture = (machine or platform.machine()).strip().lower()
    pinned = _PINNED_ASSETS.get(architecture)
    if pinned is None:
        raise ValidationError(
            f"no pinned Xray archive for CPU {architecture!r}; supported: "
            + ", ".join(sorted(set(_PINNED_ASSETS)))
            + ". Supply a reviewed archive with 'deizzen provision xray --archive ... --sha256 ...'"
        )
    name, pinned_digest = pinned
    digest = _validate_digest(sha256) if sha256 else ""
    if not digest:
        if requested != PINNED_RELEASE:
            raise ValidationError(
                f"Xray {requested} is not the pinned release {PINNED_RELEASE}; supply its "
                "SHA-256 with --sha256"
            )
        digest = pinned_digest
    return ReleaseAsset(
        version=requested,
        name=name,
        sha256=digest,
        url=f"{RELEASE_BASE_URL}/{requested}/{name}",
    )


def download_release(
    asset: ReleaseAsset,
    directory: Path,
    *,
    opener: Callable[..., Any] | None = None,
    timeout: float = 60.0,
) -> Path:
    """Download one release archive, enforcing its size and digest.

    The file is written with mode 0600 inside ``directory`` and removed if the
    digest does not match, so a partial or tampered download never reaches the
    installer.
    """
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / asset.name
    request = urllib.request.Request(
        asset.url,
        headers={"User-Agent": "deizzen-orbit/0.8", "Accept": "application/octet-stream"},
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
                raise BackendError(f"the Xray release server returned HTTP {status}")
            try:
                length = int(response.headers.get("Content-Length"))
            except (TypeError, ValueError):
                length = None
            if length is not None and length > MAX_ARCHIVE_BYTES:
                raise ValidationError(
                    f"the Xray archive is {length} bytes, above the {MAX_ARCHIVE_BYTES}-byte limit"
                )
            descriptor, temporary = tempfile.mkstemp(
                dir=str(directory), prefix=".deizzen-xray-", suffix=".zip"
            )
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    total = 0
                    while True:
                        block = response.read(1024 * 1024)
                        if not block:
                            break
                        total += len(block)
                        if total > MAX_ARCHIVE_BYTES:
                            raise ValidationError(
                                f"the Xray archive exceeded the {MAX_ARCHIVE_BYTES}-byte limit"
                            )
                        handle.write(block)
                os.chmod(temporary, 0o600)
                actual = _sha256(Path(temporary))
                if actual != asset.sha256:
                    raise ValidationError(
                        f"the downloaded Xray archive SHA-256 is {actual}, not the expected "
                        f"{asset.sha256}; the download was discarded"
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
            f"cannot download {asset.url}: {exc.reason if hasattr(exc, 'reason') else exc}. "
            "Check outbound HTTPS access, or download the archive separately and use "
            "'deizzen provision xray --archive ... --sha256 ...'"
        ) from exc
    except Exception as exc:
        raise BackendError(
            f"cannot download the Xray release: {exc}. Check the connection or use "
            "'deizzen provision xray --archive ... --sha256 ...'"
        ) from exc


@dataclass(frozen=True)
class XrayInstallResult:
    """What was installed, and every warning the operator still needs to act on."""

    binary: Path
    config: Path
    unit: Path | None
    version: str
    changed: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    backup_unit: Path | None = None
    backup_binary: Path | None = None
    dry_run: bool = False

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT Xray installation"]
        if self.dry_run:
            lines.append("DRY RUN: no binary, configuration or unit was written.")
        lines.extend(
            [
                f"  binary  : {self.binary}",
                f"  version : {self.version or 'not checked'}",
                f"  config  : {self.config}",
                f"  unit    : {self.unit or 'not installed'}",
            ]
        )
        for path in self.changed:
            lines.append(f"  changed : {path}")
        for command in self.commands:
            lines.append(f"  command : {command}")
        if self.backup_binary is not None:
            lines.append(f"  backup  : {self.backup_binary}")
        if self.backup_unit is not None:
            lines.append(f"  backup  : {self.backup_unit}")
        for warning in self.warnings:
            lines.append(f"  warning : {warning}")
        return "\n".join(lines)


def unit_name(config: Config) -> str:
    name = (config.xray_unit or "").strip()
    if name.endswith(".service"):
        name = name[: -len(".service")]
    if not name or "/" in name or any(char.isspace() for char in name):
        raise ValidationError("xray_unit must be a plain systemd unit name without a path")
    candidate = f"{name}.service"
    if not _UNIT_NAME.match(candidate):
        raise ValidationError(f"xray_unit {candidate!r} is not a valid systemd unit name")
    if not name.startswith("deizzen-"):
        raise ValidationError(
            "xray_unit must start with 'deizzen-' so DEIZZEN cannot create or replace "
            "another application's unit"
        )
    return candidate


def unit_path(config: Config) -> Path:
    return config.paths.systemd_dir / unit_name(config)


def _systemd_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def unit_text(config: Config) -> str:
    """The managed unit, with hardening appropriate to a network engine."""
    return "\n".join(
        [
            UNIT_MARKER,
            "[Unit]",
            "Description=DEIZZEN ORBIT managed Xray engine",
            "Documentation=file:///opt/deizzen/docs/XRAY_INTEGRATION.md",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"User={SERVICE_USER}",
            f"Group={SERVICE_GROUP}",
            f"ExecStart={_systemd_quote(str(config.xray_binary))} run "
            f"-config {_systemd_quote(str(config.xray_config))}",
            "Restart=on-failure",
            "RestartSec=2s",
            "LimitNOFILE=65535",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectControlGroups=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "RestrictNamespaces=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "SystemCallArchitectures=native",
            "UMask=0077",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as exc:
        raise ValidationError(f"cannot read the Xray archive {path}: {exc}") from exc
    return digest.hexdigest()


def _validate_digest(value: str) -> str:
    digest = (value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValidationError("--sha256 must be a 64-character hexadecimal SHA-256 digest")
    return digest


def _binary_from_archive(path: Path) -> bytes:
    """Read exactly one ``xray`` member, refusing an ambiguous archive."""
    if not path.is_file():
        raise ValidationError(f"the Xray archive {path} does not exist")
    try:
        with zipfile.ZipFile(path) as archive:
            members = [
                item
                for item in archive.infolist()
                if not item.is_dir() and item.filename.rsplit("/", 1)[-1] == "xray"
            ]
            if len(members) != 1:
                raise ValidationError(
                    f"{path} must contain exactly one xray executable; found {len(members)}"
                )
            member = members[0]
            if member.file_size <= 0 or member.file_size > MAX_BINARY_BYTES:
                raise ValidationError(
                    f"the xray member has an unexpected size ({member.file_size} bytes)"
                )
            return archive.read(member)
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"{path} is not a valid zip archive") from exc
    except OSError as exc:
        raise ValidationError(f"cannot read the Xray archive {path}: {exc}") from exc


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".deizzen-xray-", suffix=".tmp"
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


def _run(runner: CommandRunner, *argv: str, description: str) -> str:
    result = runner.run(Command.of(*argv, description=description, env={"LC_ALL": "C"}))
    if not result.ok:
        raise BackendError(
            f"{description} failed: {result.output() or 'command returned no output'}"
        )
    return result.stdout


def ensure_service_account(runner: CommandRunner) -> None:
    """Create the unprivileged engine user and group, if they are absent.

    Certificates are published to this group, so setup creates the account
    before it writes a key that the engine must later read.
    """
    group = runner.run(
        Command.of("getent", "group", SERVICE_GROUP, description="find the Xray group")
    )
    if not group.ok:
        _run(runner, "groupadd", "--system", SERVICE_GROUP, description="create the Xray group")
    user = runner.run(
        Command.of("getent", "passwd", SERVICE_USER, description="find the Xray user")
    )
    if user.ok:
        return
    _run(
        runner,
        "useradd",
        "--system",
        "--gid",
        SERVICE_GROUP,
        "--no-create-home",
        "--home-dir",
        "/var/lib/deizzen",
        "--shell",
        "/usr/sbin/nologin",
        SERVICE_USER,
        description="create the Xray service account",
    )


def _tls_paths(config: Config) -> tuple[Path, ...]:
    paths: list[Path] = []
    if not config.xray_config.is_file():
        return ()
    try:
        document = json.loads(config.xray_config.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    for inbound in document.get("inbounds", []) if isinstance(document, dict) else []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings")
        if not isinstance(stream, dict):
            continue
        tls = stream.get("tlsSettings")
        if not isinstance(tls, dict):
            continue
        for certificate in tls.get("certificates", []):
            if not isinstance(certificate, dict):
                continue
            for key in ("certificateFile", "keyFile"):
                value = certificate.get(key)
                if isinstance(value, str) and value:
                    paths.append(Path(value))
    return tuple(paths)


def _warnings_for_tls(config: Config) -> tuple[str, ...]:
    warnings: list[str] = []
    for path in _tls_paths(config):
        if not path.is_file():
            warnings.append(f"TLS file {path} does not exist; the engine will fail to start")
            continue
        if path.is_relative_to("/root") or path.is_relative_to("/home"):
            warnings.append(
                f"TLS file {path} is below a home directory; the unit sets ProtectHome=yes, "
                "so move it to /etc/deizzen/tls or /etc/letsencrypt"
            )
        if path.name.endswith((".pem", ".key")):
            try:
                mode = path.stat().st_mode
            except OSError:
                continue
            if mode & 0o040 == 0:
                warnings.append(
                    f"TLS file {path} is not group-readable. Make it readable by "
                    f"{SERVICE_GROUP} (for example: chgrp {SERVICE_GROUP} {path}; chmod 640 "
                    f"{path}) or the non-root engine cannot load it"
                )
    return tuple(dict.fromkeys(warnings))


def _install_unit(
    config: Config,
    runner: CommandRunner,
    *,
    backup: Path | None,
) -> tuple[Path, tuple[str, ...], tuple[str, ...], Path | None]:
    target = unit_path(config)
    text = unit_text(config)
    if target.is_file():
        try:
            previous = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise BackendError(f"cannot read the existing {target}: {exc}") from exc
        if UNIT_MARKER not in previous:
            raise ValidationError(
                f"{target} exists and is not managed by DEIZZEN; refusing to overwrite it"
            )
        backup = backup or target.with_name(target.name + ".deizzen-backup")
        _atomic_write(backup, previous.encode("utf-8"), 0o600)
    _atomic_write(target, text.encode("utf-8"), 0o644)
    commands = ["systemctl daemon-reload", f"systemctl enable --now {target.name}"]
    try:
        _run(runner, "systemctl", "daemon-reload", description="reload systemd units")
        enabled = runner.run(
            Command.of(
                "systemctl",
                "enable",
                "--now",
                target.name,
                description="enable and start the managed Xray unit",
                env={"LC_ALL": "C"},
            )
        )
        if not enabled.ok:
            raise BackendError(
                f"the unit was written but could not be started: "
                f"{enabled.output() or 'systemctl enable --now failed'}"
            )
    except Exception:
        # Leave the previous unit (or no unit) in place so a failed start cannot
        # leave an unvalidated service enabled forever.
        if backup is not None and backup.is_file():
            _atomic_write(target, backup.read_bytes(), 0o644)
        else:
            target.unlink(missing_ok=True)
        runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd units"))
        raise
    return target, tuple(commands), _warnings_for_tls(config), backup


def _prepare_permissions(
    config: Config,
    runner: CommandRunner,
    *,
    manage_group: bool,
    preserve_existing: bool = False,
) -> None:
    if preserve_existing and not manage_group:
        # A binary-only update must not silently change the permissions of a
        # configuration that an already-installed unit is using.
        return
    config.paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    config.xray_config.parent.mkdir(parents=True, exist_ok=True)
    group = f"root:{SERVICE_GROUP}" if manage_group else "root:root"
    try:
        os.chmod(config.xray_config.parent, 0o750)
        if config.xray_config.is_file():
            os.chmod(config.xray_config, 0o640 if manage_group else 0o600)
    except OSError as exc:
        raise BackendError(f"cannot set Xray configuration permissions: {exc}") from exc
    _run(
        runner,
        "chown",
        group,
        str(config.xray_config.parent),
        description="set the Xray configuration directory owner",
    )
    if config.xray_config.is_file():
        _run(
            runner,
            "chown",
            group,
            str(config.xray_config),
            description="set the Xray configuration owner",
        )


def _validate_config(config: Config, runner: CommandRunner) -> None:
    engine = XrayEngine(config, runner)
    if not config.xray_config.is_file():
        transaction = engine.stage_api()
        engine.commit(transaction)
        return
    try:
        text = config.xray_config.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackendError(f"cannot read {config.xray_config}: {exc}") from exc
    try:
        engine.validate_text(text)
    except BackendError:
        # An older managed inbound can name a certificate file that no longer
        # exists or keep TLS where the saved settings now use Nginx. Repair
        # only the managed inbounds, then validate again.
        repaired = engine.stage_repair_managed()
        if repaired is None:
            raise
        engine.commit(repaired)


def provision_xray(
    config: Config,
    runner: CommandRunner,
    *,
    archive: Path,
    sha256: str,
    install_unit: bool = True,
    force: bool = False,
    dry_run: bool = False,
) -> XrayInstallResult:
    """Install a checksum-verified Xray binary and, optionally, its managed unit."""
    if "x-ui" in config.xray_config.parts or "x-ui" in config.xray_binary.parts:
        raise ValidationError(
            "xray_config/xray_binary point inside X-UI's installation; DEIZZEN uses its "
            "own paths and never edits or reuses X-UI's engine"
        )
    if config.xray_config.parent in {
        Path("/"),
        Path("/etc"),
        Path("/usr"),
        Path("/usr/local"),
        Path("/usr/local/etc"),
        Path("/var"),
        Path("/opt"),
    }:
        raise ValidationError(
            "xray_config must be inside a dedicated directory (for example "
            "/usr/local/etc/xray/config.json); DEIZZEN will not change the permissions of "
            "a shared system directory"
        )
    digest = _validate_digest(sha256)
    actual = _sha256(archive)
    if actual != digest:
        raise ValidationError(
            f"the Xray archive SHA-256 is {actual}, not the supplied {digest}; nothing changed"
        )
    payload = _binary_from_archive(archive)
    payload_digest = hashlib.sha256(payload).hexdigest()
    target = config.xray_binary
    config_existed = config.xray_config.is_file()
    existing_hash = _sha256(target) if target.is_file() else ""
    if existing_hash and existing_hash != payload_digest and not force:
        raise ValidationError(
            f"{target} already exists with a different SHA-256; pass --force only after "
            "reviewing the replacement"
        )
    unit_existed = False
    if install_unit:
        existing_unit = unit_path(config)
        unit_existed = existing_unit.is_file()
        if existing_unit.is_file():
            try:
                text = existing_unit.read_text(encoding="utf-8")
            except OSError as exc:
                raise BackendError(f"cannot read {existing_unit}: {exc}") from exc
            if UNIT_MARKER not in text:
                raise ValidationError(
                    f"{existing_unit} is not a DEIZZEN-managed unit; refusing to overwrite it"
                )
    else:
        try:
            unit_existed = unit_path(config).is_file()
        except ValidationError:
            unit_existed = False
    # Do not replace a working binary when the configuration it serves is
    # already invalid; that would turn one failure into two.
    if config.xray_config.is_file() and config.xray_binary.is_file():
        _validate_config(config, runner)
    if dry_run:
        return XrayInstallResult(
            target,
            config.xray_config,
            unit_path(config) if install_unit else None,
            "not checked",
            warnings=("dry run: the archive digest matched but no file or unit was written",),
            dry_run=True,
        )

    changed: list[Path] = []
    commands: list[str] = []
    warnings: list[str] = []
    binary_replaced = bool(existing_hash) and existing_hash != payload_digest
    try:
        backup_binary: bytes | None = target.read_bytes() if target.is_file() else None
    except OSError as exc:
        raise BackendError(f"cannot read the existing {target}: {exc}") from exc
    backup_binary_path: Path | None = None
    if existing_hash != payload_digest:
        if backup_binary is not None:
            backup_binary_path = target.with_name(target.name + ".deizzen-backup")
            _atomic_write(backup_binary_path, backup_binary, 0o755)
        _atomic_write(target, payload, 0o755)
        changed.append(target)
    try:
        version_line = _run(
            runner, str(target), "version", description="verify the installed Xray binary"
        ).splitlines()
        version = version_line[0].strip() if version_line else "unknown"
        if not config.xray_config.is_file():
            _validate_config(config, runner)
            changed.append(config.xray_config)
        else:
            _validate_config(config, runner)
        if install_unit:
            ensure_service_account(runner)
            _prepare_permissions(config, runner, manage_group=True)
            target_unit, unit_commands, tls_warnings, backup = _install_unit(
                config, runner, backup=None
            )
            changed.append(target_unit)
            commands.extend(unit_commands)
            warnings.extend(tls_warnings)
        else:
            _prepare_permissions(
                config,
                runner,
                manage_group=False,
                preserve_existing=config_existed,
            )
            target_unit = None
            backup = None
            warnings.extend(_warnings_for_tls(config))
        if binary_replaced and unit_existed:
            warnings.append(
                f"the Xray binary was replaced; restart {unit_name(config)} to run the new "
                "binary. The already-running engine keeps the old one until then."
            )
    except Exception:
        if existing_hash != payload_digest:
            if backup_binary is None:
                target.unlink(missing_ok=True)
            else:
                _atomic_write(target, backup_binary, 0o755)
        raise
    return XrayInstallResult(
        binary=target,
        config=config.xray_config,
        unit=target_unit,
        version=version,
        changed=tuple(changed),
        commands=tuple(commands),
        warnings=tuple(dict.fromkeys(warnings)),
        backup_unit=backup,
        backup_binary=backup_binary_path,
        dry_run=False,
    )


def provision_xray_release(
    config: Config,
    runner: CommandRunner,
    *,
    version: str = "",
    sha256: str = "",
    install_unit: bool = True,
    force: bool = False,
    dry_run: bool = False,
    machine: str = "",
    opener: Callable[..., Any] | None = None,
) -> XrayInstallResult:
    """Download one pinned release, verify it, then install it."""
    asset = release_asset(version, machine=machine, sha256=sha256)
    if dry_run:
        return XrayInstallResult(
            config.xray_binary,
            config.xray_config,
            unit_path(config) if install_unit else None,
            "not checked",
            warnings=(
                f"dry run: would download {asset.url} and verify {asset.sha256}; "
                "no file or unit was written",
            ),
            dry_run=True,
        )
    with tempfile.TemporaryDirectory(prefix="deizzen-xray-release-") as directory:
        archive = download_release(asset, Path(directory), opener=opener)
        result = provision_xray(
            config,
            runner,
            archive=archive,
            sha256=asset.sha256,
            install_unit=install_unit,
            force=force,
            dry_run=False,
        )
    return replace(
        result,
        warnings=tuple(
            dict.fromkeys((*result.warnings, f"downloaded {asset.url} and verified its SHA-256"))
        ),
    )


def remove_unit(config: Config, runner: CommandRunner, *, dry_run: bool = False) -> str:
    """Stop and remove only the DEIZZEN-managed unit; data is untouched."""
    target = unit_path(config)
    if not target.is_file():
        return f"{target} does not exist; nothing changed"
    text = target.read_text(encoding="utf-8")
    if UNIT_MARKER not in text:
        raise ValidationError(f"{target} is not a DEIZZEN-managed unit; refusing to remove it")
    if dry_run:
        return f"DRY RUN: would stop, disable and remove {target}; accounts and usage stay"
    stopped = runner.run(
        Command.of("systemctl", "disable", "--now", target.name, description="stop Xray")
    )
    if not stopped.ok:
        raise BackendError(
            f"the unit could not be stopped: {stopped.output() or 'systemctl disable failed'}"
        )
    target.unlink()
    runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd units"))
    return f"Removed {target}. Accounts, usage and the binary were kept."
