"""Point the managed Nginx site and Xray inbounds at an existing certificate.

This module handles an existing certificate pair. Issuance and renewal through
the host's certbot live in :mod:`deizzen.acme`; both paths end in the same
validation here. It makes the safe part of the hand-off explicit: validate the
supplied files with OpenSSL, save the paths, and update only the managed Xray
inbounds that already exist. Nginx is deployed by the existing ``nginx apply``
operation after the paths are saved.

A certificate that cannot be read, does not match its key, or has expired is
refused before any file is written. Existing inbounds are staged and validated
first; if one fails, no saved path or live configuration is left half-changed.
"""

from __future__ import annotations

import contextlib
import grp
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .config_writer import write_settings
from .errors import BackendError, ValidationError
from .models import Protocol
from .nginx import TlsReading, check_tls
from .run import Command, CommandRunner
from .xray import PROXY_PROTOCOLS, ConfigTransaction, XrayEngine

SERVICES = ("both", "nginx", "xray")


@dataclass(frozen=True)
class CertificateChange:
    cert: Path
    key: Path
    services: str
    reading: TlsReading
    changed: tuple[Path, ...] = ()
    updated_inbounds: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    backup: Path | None = None
    dry_run: bool = False

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT certificate configuration"]
        if self.dry_run:
            lines.append("DRY RUN: no configuration was written.")
        lines.extend(
            [
                f"  certificate : {self.cert}",
                f"  private key : {self.key}",
                f"  services    : {self.services}",
                f"  key match   : {self.reading.key_matches}",
                f"  expires     : {self.reading.not_after or 'unknown'}",
            ]
        )
        if self.updated_inbounds:
            lines.append("  inbounds    : " + ", ".join(self.updated_inbounds))
        for path in self.changed:
            lines.append(f"  changed     : {path}")
        if self.backup is not None:
            lines.append(f"  backup      : {self.backup}")
        for command in self.commands:
            lines.append(f"  command     : {command}")
        for warning in self.warnings:
            lines.append(f"  warning     : {warning}")
        return "\n".join(lines)


SERVICE_GROUP = "deizzen-xray"


@dataclass(frozen=True)
class CertificatePublication:
    """A copy of a validated pair that the unprivileged engine can read."""

    cert: Path
    key: Path
    group: str | None = None
    changed: tuple[Path, ...] = ()
    warnings: tuple[str, ...] = ()

    def render(self) -> str:
        lines = [
            "DEIZZEN ORBIT certificate publication",
            f"  certificate : {self.cert}",
            f"  private key : {self.key}",
            f"  group       : {self.group or 'not assigned (engine cannot read the key)'}",
        ]
        for path in self.changed:
            lines.append(f"  changed     : {path}")
        for warning in self.warnings:
            lines.append(f"  warning     : {warning}")
        return "\n".join(lines)


def _atomic_pair(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        Path(temporary).unlink(missing_ok=True)
        raise


def _service_gid(name: str) -> int | None:
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def publish_certificate(
    config: Config,
    cert: Path,
    key: Path,
    *,
    group: str = SERVICE_GROUP,
) -> CertificatePublication:
    """Copy a validated pair into DEIZZEN's own store for the managed engine.

    Let's Encrypt and Certbot keep ``/etc/letsencrypt`` root-only. The managed
    Xray unit runs as ``deizzen-xray`` and cannot traverse that tree, so pointing
    its configuration at the original file produces a service that cannot start.
    This copy is owner-root, group-readable by the engine, and is the pair saved
    in ``deizzen.yaml``. The originals are read, never modified.
    """
    try:
        cert_bytes = cert.read_bytes()
        key_bytes = key.read_bytes()
    except OSError as exc:
        raise ValidationError(f"cannot read the certificate pair: {exc}") from exc
    target_dir = config.paths.config_file.parent / "tls"
    target_cert = target_dir / "fullchain.pem"
    target_key = target_dir / "privkey.pem"
    changed: list[Path] = []
    for target, data, mode in (
        (target_cert, cert_bytes, 0o644),
        (target_key, key_bytes, 0o640),
    ):
        if target.is_file():
            try:
                if target.read_bytes() == data:
                    continue
            except OSError:
                pass
        _atomic_pair(target, data, mode)
        changed.append(target)
    warnings: list[str] = []
    assigned_group: str | None = None
    gid = _service_gid(group)
    if gid is None:
        warnings.append(
            f"the {group} group does not exist yet; install the managed Xray unit, then "
            "re-run setup so the engine can read the private key"
        )
    else:
        assigned_group = group
        if os.geteuid() == 0:
            for path in (target_cert, target_key):
                os.chown(path, 0, gid)
            os.chmod(target_dir, 0o750)
            os.chown(target_dir, 0, gid)
            # Group traverse-only on the parent: the engine reaches a known path
            # without gaining the ability to list the configuration directory.
            parent = config.paths.config_file.parent
            parent_mode = parent.stat().st_mode & 0o7777
            os.chown(parent, 0, gid)
            os.chmod(parent, (parent_mode & 0o700) | 0o010)
        else:
            warnings.append(
                f"not running as root; the copied key was not given to the {group} group"
            )
    return CertificatePublication(
        target_cert,
        target_key,
        assigned_group,
        tuple(changed),
        tuple(warnings),
    )


def validate_pair(cert: Path, key: Path, runner: CommandRunner) -> TlsReading:
    """Validate a pair before it is published or saved (public wrapper)."""
    return _validate(cert, key, runner)


def _validate(cert: Path, key: Path, runner: CommandRunner) -> TlsReading:
    if not cert.is_file():
        raise ValidationError(f"the certificate {cert} does not exist")
    if not key.is_file():
        raise ValidationError(f"the private key {key} does not exist")
    reading = check_tls(cert, key, runner)
    if not reading.available:
        raise ValidationError(f"the certificate/key pair could not be read: {reading.detail}")
    if reading.key_matches is False:
        raise ValidationError("the certificate and private key do not match")
    if reading.key_matches is None:
        raise ValidationError(
            "the certificate and private key could not be compared with OpenSSL; refusing "
            "to save an unverified pair"
        )
    if reading.days_remaining is not None and reading.days_remaining < 0:
        raise ValidationError("the certificate has expired; renew it before configuring it")
    return reading


def _inbound_transaction(
    config: Config, runner: CommandRunner, cert: Path, key: Path
) -> tuple[XrayEngine | None, ConfigTransaction | None, tuple[str, ...]]:
    if not config.xray_binary.is_file() or not config.xray_config.is_file():
        return None, None, ()
    engine = XrayEngine(config, runner)
    protocols: list[Protocol] = []
    for protocol in PROXY_PROTOCOLS:
        try:
            engine.inbound(protocol)
        except BackendError as exc:
            if "not configured" in str(exc):
                continue
            raise
        protocols.append(protocol)
    if not protocols:
        return engine, None, ()
    transaction = engine.stage_set_tls_many(tuple(protocols), cert, key)
    return engine, transaction, tuple(protocol.value for protocol in protocols)


def _tls_permission_warning(config: Config, cert: Path, key: Path) -> tuple[str, ...]:
    warnings: list[str] = []
    if any(path.is_relative_to(home) for path in (cert, key) for home in ("/root", "/home")):
        warnings.append(
            "the certificate or key is below a home directory; the managed Xray unit "
            "sets ProtectHome=yes and will not be able to read it"
        )
    try:
        mode = key.stat().st_mode
    except OSError:
        return tuple(warnings)
    if mode & 0o040 == 0:
        warnings.append(
            "the private key is not group-readable; give the deizzen-xray group read "
            "access if the managed engine must load it (chgrp deizzen-xray <key>; chmod 640 <key>)"
        )
    return tuple(warnings)


def apply_certificate(
    config: Config,
    runner: CommandRunner,
    *,
    cert: Path,
    key: Path,
    services: str = "both",
    restart: bool = False,
    dry_run: bool = False,
) -> CertificateChange:
    """Validate a pair, save its paths and update existing managed Xray inbounds."""
    if services not in SERVICES:
        raise ValidationError("services must be one of both, nginx or xray")
    reading = _validate(cert, key, runner)
    warnings = list(_tls_permission_warning(config, cert, key))
    if (
        services in {"both", "xray"}
        and config.xray_config.is_file()
        and not config.xray_binary.is_file()
    ):
        warnings.append(
            "the Xray binary is missing, so existing inbounds were not updated; "
            "install the engine and re-run this command"
        )
    if dry_run:
        return CertificateChange(
            cert,
            key,
            services,
            reading,
            warnings=tuple(warnings),
            dry_run=True,
        )

    values: dict[str, str] = {}
    changed: list[Path] = []
    if services in {"both", "nginx"}:
        values["nginx_tls_cert"] = str(cert)
        values["nginx_tls_key"] = str(key)
    if services in {"both", "xray"}:
        values["xray_tls_cert"] = str(cert)
        values["xray_tls_key"] = str(key)

    if services in {"both", "xray"}:
        engine, transaction, protocols = _inbound_transaction(config, runner, cert, key)
    else:
        engine, transaction, protocols = None, None, ()
    previous_config = (
        config.paths.config_file.read_bytes() if config.paths.config_file.is_file() else None
    )
    config_backup: Path | None = None
    if previous_config is not None:
        config_backup = config.paths.config_file.with_name(
            config.paths.config_file.name + ".deizzen-backup"
        )
        config_backup.unlink(missing_ok=True)
        config_backup.write_bytes(previous_config)
        os.chmod(config_backup, 0o600)
    committed: ConfigTransaction | None = None
    try:
        write_settings(config, values)
        changed.append(config.paths.config_file)
        if engine is not None and transaction is not None:
            engine.commit(transaction)
            committed = transaction
            changed.append(config.xray_config)
    except Exception:
        if engine is not None and committed is not None:
            with contextlib.suppress(BackendError):
                engine.restore(committed)
        if previous_config is None:
            config.paths.config_file.unlink(missing_ok=True)
        else:
            config.paths.config_file.write_bytes(previous_config)
            os.chmod(config.paths.config_file, 0o600)
        raise

    commands: list[str] = []
    if services in {"both", "nginx"}:
        warnings.append("run 'deizzen nginx apply' to validate and deploy the Nginx site")
    if transaction is not None and restart:
        result = runner.run(
            Command.of(
                "systemctl",
                "restart",
                config.xray_unit,
                description="activate the certificate in the Xray unit",
                env={"LC_ALL": "C"},
            )
        )
        if result.ok:
            commands.append(f"systemctl restart {config.xray_unit}")
        else:
            warnings.append(
                f"the certificate was saved but restarting {config.xray_unit} failed: "
                f"{result.output() or 'systemctl restart failed'}"
            )
    elif transaction is not None:
        warnings.append(
            f"restart {config.xray_unit} when convenient; the running engine keeps the old "
            "certificate until then"
        )
    return CertificateChange(
        cert=cert,
        key=key,
        services=services,
        reading=reading,
        changed=tuple(changed),
        updated_inbounds=protocols,
        commands=tuple(commands),
        warnings=tuple(dict.fromkeys(warnings)),
        backup=config_backup,
    )


def ensure_self_signed(
    config: Config, runner: CommandRunner, *, domain: str | None
) -> CertificatePublication:
    """Create a short-lived self-signed pair when ACME cannot be used yet.

    The certificate is only a bootstrap: a public CA certificate replaces it by
    the ordinary ``deizzen tls issue`` path. It is written into DEIZZEN's own
    store with the same permissions as a published ACME pair, so the
    unprivileged Xray service can read the key. An existing published pair is
    never overwritten.
    """
    target_dir = config.paths.config_file.parent / "tls"
    published_cert = target_dir / "fullchain.pem"
    published_key = target_dir / "privkey.pem"
    if published_cert.is_file() and published_key.is_file():
        return CertificatePublication(published_cert, published_key, group=SERVICE_GROUP)

    source_cert = target_dir / "selfsigned.pem"
    source_key = target_dir / "selfsigned-key.pem"
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    subject = f"/CN={domain or 'deizzen-orbit'}"
    sans = [f"DNS:{domain}"] if domain else []
    command = [
        "openssl",
        "req",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        "825",
        "-subj",
        subject,
        "-keyout",
        str(source_key),
        "-out",
        str(source_cert),
        "-addext",
        "subjectAltName=" + ",".join(sans) if sans else "subjectAltName=DNS:localhost",
    ]
    result = runner.run(
        Command.of(*command, description="generate a bootstrap self-signed certificate")
    )
    result.raise_for_failure()
    os.chmod(source_cert, 0o644)
    os.chmod(source_key, 0o640)
    publication = publish_certificate(config, source_cert, source_key)
    with contextlib.suppress(OSError):
        source_cert.unlink(missing_ok=True)
        source_key.unlink(missing_ok=True)
    return publication
