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
import os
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
