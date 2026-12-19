"""Certificate issuance and renewal through the host's ACME client.

DEIZZEN does not implement the ACME protocol itself. It drives ``certbot`` when
the administrator has installed it, using either the webroot challenge (an
existing web server keeps port 80) or the standalone challenge (Certbot binds
port 80 and refuses when another service already owns it). The command is
explicit: nothing here runs from a timer unless the administrator installs one,
and every host command is an argv list with no shell.

After Certbot succeeds, the resulting pair is passed through the same validation
and deployment path as a manually supplied certificate. A failed validation
leaves the previous Nginx/Xray configuration untouched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .certificates import (
    SERVICES,
    CertificateChange,
    apply_certificate,
    publish_certificate,
    validate_pair,
)
from .config import Config
from .errors import BackendError, ValidationError
from .netcheck import check_ports
from .run import Command, CommandRunner
from .validation import validate_domain

DEFAULT_LIVE_DIR = Path("/etc/letsencrypt/live")
#: Staging must never share Certbot's account, archive or live directory with
#: the production certificate it could overwrite.
STAGING_ROOT = Path("/etc/letsencrypt-staging")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass(frozen=True)
class AcmeReading:
    """What the ACME operation did, without exposing account secrets."""

    action: str
    domain: str
    cert: Path
    key: Path
    commands: tuple[str, ...] = ()
    change: CertificateChange | None = None
    dry_run: bool = False
    staging: bool = False

    def render(self) -> str:
        lines = [f"DEIZZEN ORBIT certificate {self.action}"]
        if self.dry_run:
            lines.append("DRY RUN: no certificate was requested and no file was changed.")
        if self.staging:
            lines.append(
                "  staging     : a staging certificate is not trusted; it was not deployed"
            )
        lines.extend(
            [
                f"  domain      : {self.domain}",
                f"  certificate : {self.cert}",
                f"  private key : {self.key}",
                f"  ACME staging: {'yes' if self.staging else 'no'}",
            ]
        )
        for command in self.commands:
            lines.append(f"  command     : {command}")
        if self.change is not None:
            lines.extend(self.change.render().splitlines()[1:])
        return "\n".join(lines)


def _email(value: str) -> str | None:
    text = value.strip()
    if not text:
        return None
    if not _EMAIL.match(text):
        raise ValidationError("the ACME account email address is not valid")
    return text


def _live_paths(config: Config, domain: str) -> tuple[Path, Path]:
    # Certbot's default layout. A configured pair from another directory (for
    # example CyberPanel's or a manual /etc/deizzen/tls copy) is not where
    # Certbot writes, so deploying it after renewal would serve the stale file.
    expected = DEFAULT_LIVE_DIR / domain
    if (
        config.nginx_tls_cert is not None
        and config.nginx_tls_key is not None
        and config.nginx_tls_cert.parent == expected
    ):
        return config.nginx_tls_cert, config.nginx_tls_key
    if (
        config.xray_tls_cert is not None
        and config.xray_tls_key is not None
        and config.xray_tls_cert.parent == expected
    ):
        return config.xray_tls_cert, config.xray_tls_key
    return expected / "fullchain.pem", expected / "privkey.pem"


def _certbot_present(runner: CommandRunner) -> str:
    result = runner.run(Command.of("certbot", "--version", description="check the ACME client"))
    if not result.ok:
        raise BackendError(
            "certbot is not installed or not usable on this host; install it from the "
            "distribution packages before using ACME"
        )
    return result.output() or "certbot"


def issue_certificate(
    config: Config,
    runner: CommandRunner,
    *,
    domain: str | None = None,
    email: str | None = None,
    webroot: Path | None = None,
    services: str = "both",
    staging: bool = False,
    dry_run: bool = False,
    standalone: bool = False,
) -> AcmeReading:
    """Request a certificate with the HTTP-01 challenge.

    ``standalone`` lets Certbot bind port 80 itself, which is the only option on
    a host with no web server yet. It is refused when port 80 is already
    listening: taking that port from OpenLiteSpeed, Nginx or the relay would
    break a working service and make renewal fail again later.
    """
    name = validate_domain(domain or config.primary_domain or "")
    if services not in SERVICES:
        raise ValidationError("services must be one of both, nginx or xray")
    account_email = _email(email or "")
    root = webroot
    if standalone:
        if root is not None:
            raise ValidationError("choose either --standalone or --webroot, not both")
        if not dry_run:
            occupied = check_ports([80])[0]
            if occupied.in_use:
                raise BackendError(
                    "port 80 is already listening, so the standalone HTTP-01 challenge "
                    "cannot run; stop that service for the challenge, use --webroot with "
                    "its document root, or choose a DNS-01 client"
                )
    else:
        if root is None:
            raise ValidationError("an ACME webroot is required; pass --webroot <directory>")
        root = Path(root)
        if not dry_run and not root.is_dir():
            raise ValidationError(f"the ACME webroot {root} is not a directory")
    if staging:
        cert = STAGING_ROOT / "live" / name / "fullchain.pem"
        key = STAGING_ROOT / "live" / name / "privkey.pem"
    else:
        cert, key = _live_paths(config, name)
    argv = ["certbot", "certonly"]
    if standalone:
        argv.append("--standalone")
    else:
        argv.extend(["--webroot", "--webroot-path", str(root)])
    argv.extend(
        [
            "--domain",
            name,
            "--cert-name",
            name,
            "--non-interactive",
            "--agree-tos",
            "--no-eff-email",
            "--keep-until-expiring",
        ]
    )
    if account_email:
        argv.extend(["--email", account_email])
    else:
        argv.append("--register-unsafely-without-email")
    if staging:
        argv.extend(
            [
                "--staging",
                "--config-dir",
                str(STAGING_ROOT),
                "--work-dir",
                str(STAGING_ROOT / "work"),
                "--logs-dir",
                str(STAGING_ROOT / "logs"),
            ]
        )
    command = Command.of(*argv, description=f"issue a certificate for {name}")
    if dry_run:
        return AcmeReading(
            action="issue",
            domain=name,
            cert=cert,
            key=key,
            commands=(command.label(),),
            dry_run=True,
            staging=staging,
        )
    _certbot_present(runner)
    result = runner.run(command)
    result.raise_for_failure()
    if staging:
        # A staging certificate is intentionally untrusted. Deploying it would
        # break the working endpoint, so the test result stays a report only.
        return AcmeReading(
            action="issue",
            domain=name,
            cert=cert,
            key=key,
            commands=(command.label(),),
            staging=True,
        )
    change = apply_certificate(
        config,
        runner,
        cert=cert,
        key=key,
        services=services,
        dry_run=False,
    )
    return AcmeReading(
        action="issue",
        domain=name,
        cert=cert,
        key=key,
        commands=(command.label(),),
        change=change,
    )


def renew_certificate(
    config: Config,
    runner: CommandRunner,
    *,
    domain: str | None = None,
    services: str = "both",
    dry_run: bool = False,
) -> AcmeReading:
    """Renew one named certificate, then validate and deploy the new pair."""
    name = validate_domain(domain or config.primary_domain or "")
    if services not in SERVICES:
        raise ValidationError("services must be one of both, nginx or xray")
    cert, key = _live_paths(config, name)
    command = Command.of(
        "certbot",
        "renew",
        "--cert-name",
        name,
        "--non-interactive",
        description=f"renew the certificate for {name}",
    )
    if dry_run:
        return AcmeReading(
            action="renew",
            domain=name,
            cert=cert,
            key=key,
            commands=(command.label(),),
            dry_run=True,
        )
    _certbot_present(runner)
    result = runner.run(command)
    result.raise_for_failure()
    if not cert.is_file() or not key.is_file():
        raise BackendError(
            f"Certbot reported success but {cert} or {key} is missing; the existing "
            "configuration was not changed"
        )
    store = config.paths.config_file.parent / "tls"
    configured_paths = (
        config.xray_tls_cert,
        config.xray_tls_key,
        config.nginx_tls_cert,
        config.nginx_tls_key,
    )
    if any(path is not None and path.is_relative_to(store) for path in configured_paths):
        validate_pair(cert, key, runner)
        publication = publish_certificate(config, cert, key)
        cert, key = publication.cert, publication.key
    change = apply_certificate(config, runner, cert=cert, key=key, services=services)
    return AcmeReading(
        action="renew",
        domain=name,
        cert=cert,
        key=key,
        commands=(command.label(),),
        change=change,
    )
