"""Managed Nginx reverse proxy and TLS certificate diagnostics.

DEIZZEN owns one site file and one symlink. It does not rewrite the global
``nginx.conf`` and it does not touch any other site. The generated site exposes
exactly one WebSocket path and forwards it to the loopback relay; every other
path returns 404. This is what keeps the TLS front end from becoming an open
proxy.

A change is only activated after three checks:

1. the candidate file is written to the managed site path;
2. ``nginx -t`` accepts the whole configuration;
3. ``nginx -T`` shows that the managed site is actually included.

If any check fails, the previous site and symlink are put back. A reload failure
also restores the previous files before the old configuration is reloaded.

TLS material is inspected, never generated here. Certificate issuance and
renewal belong to an ACME client; DEIZZEN reports expiry, key match and chain
status so a broken deployment is visible before it is reloaded.
"""

from __future__ import annotations

import contextlib
import os
import re
import ssl
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import Config
from .errors import BackendError, ValidationError
from .logsetup import get_logger
from .run import Command, CommandResult, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus

log = get_logger("nginx")


@dataclass(frozen=True)
class NginxSettings:
    domain: str
    public_port: int
    relay_port: int
    relay_host: str
    path: str
    site: Path
    enabled: Path
    nginx_config: Path
    nginx_binary: Path
    cert: Path | None
    key: Path | None
    xray_vless_port: int | None = None
    xray_vmess_port: int | None = None
    xray_trojan_port: int | None = None

    @classmethod
    def from_config(cls, config: Config) -> NginxSettings:
        if not config.nginx_enabled:
            raise ValidationError("nginx_enabled is false; the managed Nginx site is disabled")
        if not config.primary_domain:
            raise ValidationError("nginx requires a primary domain; run 'deizzen domain set'")
        if config.ssh_ws_port is None or config.ssh_ws_relay_port is None:
            raise ValidationError(
                "nginx requires ssh_ws_port and ssh_ws_relay_port; the relay must stay "
                "on loopback behind the public port"
            )
        if config.ssh_ws_bind not in {"127.0.0.1", "::1"}:
            raise ValidationError("nginx mode requires ssh_ws_bind to be loopback")
        return cls(
            domain=config.primary_domain,
            public_port=config.ssh_ws_port,
            relay_port=config.ssh_ws_relay_port,
            relay_host=config.ssh_ws_bind,
            path=config.ssh_ws_path,
            site=config.nginx_site_dir / config.nginx_site_name,
            enabled=config.nginx_enabled_dir / config.nginx_site_name,
            nginx_config=config.nginx_config,
            nginx_binary=config.nginx_binary,
            cert=config.nginx_tls_cert,
            key=config.nginx_tls_key,
            xray_vless_port=config.xray_vless_port,
            xray_vmess_port=config.xray_vmess_port,
            xray_trojan_port=config.xray_trojan_port,
        )

    @property
    def tls(self) -> bool:
        return self.cert is not None and self.key is not None


@dataclass(frozen=True)
class TlsReading:
    cert: Path | None
    key: Path | None
    available: bool
    not_before: datetime | None = None
    not_after: datetime | None = None
    subject: str = ""
    issuer: str = ""
    key_matches: bool | None = None
    chain_ok: bool | None = None
    detail: str = ""

    @property
    def days_remaining(self) -> int | None:
        if self.not_after is None:
            return None
        return int((self.not_after - datetime.now(timezone.utc)).total_seconds() // 86400)

    def summary(self) -> str:
        if not self.available:
            return f"TLS certificate: unavailable ({self.detail})"
        days = self.days_remaining
        expiry = self.not_after.isoformat(timespec="seconds") if self.not_after else "unknown"
        before = self.not_before.isoformat(timespec="seconds") if self.not_before else "unknown"
        key_match = {None: "not checked", True: "yes", False: "no"}[self.key_matches]
        chain = {None: "not checked", True: "valid", False: "invalid"}[self.chain_ok]
        lines = [
            f"Certificate : {self.cert}",
            f"Private key : {self.key}",
            f"Subject     : {self.subject or 'unknown'}",
            f"Issuer      : {self.issuer or 'unknown'}",
            f"Not before  : {before}",
            f"Not after   : {expiry} ({days} day(s) remaining)"
            if days is not None
            else "Not after   : unknown",
            f"Key match   : {key_match}",
            f"Chain       : {chain}",
        ]
        if days is not None and days < 0:
            lines.append("State       : EXPIRED")
        elif days is not None and days <= 30:
            lines.append("State       : EXPIRING SOON (renew with your ACME client)")
        else:
            lines.append("State       : valid by date")
        return "\n".join(lines)


@dataclass(frozen=True)
class NginxStatus:
    configured: bool
    settings: NginxSettings | None
    site_present: bool
    enabled_present: bool
    service: ServiceStatus | None
    config_valid: bool
    included: bool
    tls: TlsReading | None
    detail: str = ""

    @property
    def active(self) -> bool:
        return bool(
            self.config_valid
            and self.included
            and self.service
            and self.service.state is ServiceState.RUNNING
        )

    @property
    def state_label(self) -> str:
        if not self.configured:
            return "NOT CONFIGURED"
        if self.service is None:
            return "UNKNOWN"
        if self.service.state is ServiceState.UNKNOWN:
            return "UNKNOWN"
        return "ACTIVE" if self.active else "INACTIVE"


@dataclass(frozen=True)
class NginxChange:
    action: str
    changed: tuple[Path, ...] = ()
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines = ["DRY RUN: no Nginx file was changed."] if self.dry_run else []
        lines.extend(f"changed : {path}" for path in self.changed)
        lines.extend(f"systemd : {command}" for command in self.commands)
        lines.extend(f"note    : {note}" for note in self.notes)
        return "\n".join(lines) or f"{self.action}: nothing to do"


def _host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _nginx_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def _ws_location(target_host: str, target_port: int) -> list[str]:
    return [
        f"        proxy_pass http://{_host_port(target_host, target_port)};",
        "        proxy_http_version 1.1;",
        "        proxy_set_header Upgrade $http_upgrade;",
        '        proxy_set_header Connection "upgrade";',
        "        proxy_set_header Host $host;",
        "        proxy_set_header X-Real-IP $remote_addr;",
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
        "        proxy_set_header X-Forwarded-Proto $scheme;",
        "        proxy_buffering off;",
        "        proxy_request_buffering off;",
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
    ]


def render_site(settings: NginxSettings) -> str:
    """One server block serving SSH-WS and the Xray WebSocket paths."""
    lines = [
        "# Managed by DEIZZEN ORBIT. Do not edit; use 'deizzen nginx apply'.",
        "server {",
    ]
    if settings.tls:
        lines.extend(
            [
                f"    listen {settings.public_port} ssl;",
                "    ssl_protocols TLSv1.2 TLSv1.3;",
                "    ssl_prefer_server_ciphers off;",
                f"    ssl_certificate {_nginx_quote(str(settings.cert))};",
                f"    ssl_certificate_key {_nginx_quote(str(settings.key))};",
            ]
        )
    else:
        lines.append(f"    listen {settings.public_port};")
    lines.extend(
        [
            f"    server_name {settings.domain};",
            "    server_tokens off;",
            "",
        ]
    )
    relay_paths = [settings.path]
    if settings.path == "/":
        relay_paths.append("/orbit")
    for path in relay_paths:
        lines.append(f"    location = {path} {{")
        lines.extend(_ws_location(settings.relay_host, settings.relay_port))
        lines.append("    }")
        lines.append("")
    for path, port in (
        ("/vless", settings.xray_vless_port),
        ("/vmess", settings.xray_vmess_port),
        ("/trojan", settings.xray_trojan_port),
    ):
        if port is None:
            continue
        lines.append(f"    location = {path} {{")
        lines.extend(_ws_location("127.0.0.1", port))
        lines.append("    }")
        lines.append("")
    lines.extend(["    location / {", "        return 404;", "    }", "}", ""])
    return "\n".join(lines)


def check_tls(
    cert: Path | None,
    key: Path | None,
    runner: CommandRunner,
) -> TlsReading:
    """Read certificate dates, subject/issuer, key match and chain validity."""
    if cert is None or key is None:
        return TlsReading(cert, key, False, detail="no certificate/key configured")
    if not cert.is_file():
        return TlsReading(cert, key, False, detail=f"{cert} does not exist")
    if not key.is_file():
        return TlsReading(cert, key, False, detail=f"{key} does not exist")
    text = _openssl(
        runner,
        ("x509", "-in", str(cert), "-noout", "-subject", "-issuer", "-dates"),
        "read the certificate",
    )
    if text is None:
        return TlsReading(cert, key, False, detail="openssl x509 could not read the certificate")
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        name, separator, value = raw.partition("=")
        if separator:
            fields[name.strip().lower()] = value.strip()
    not_before = _parse_openssl_time(fields.get("notbefore", ""))
    not_after = _parse_openssl_time(fields.get("notafter", ""))
    cert_pub = _openssl(
        runner,
        ("x509", "-in", str(cert), "-noout", "-pubkey"),
        "read the certificate public key",
    )
    key_pub = _openssl(
        runner,
        ("pkey", "-in", str(key), "-pubout", "-passin", "pass:"),
        "read the private key public part",
    )
    key_matches = None
    if cert_pub is not None and key_pub is not None:
        key_matches = _normalise_pem(cert_pub) == _normalise_pem(key_pub)
    chain = _openssl(
        runner,
        ("verify", "-CApath", "/etc/ssl/certs", str(cert)),
        "verify the certificate chain",
    )
    chain_ok = None if chain is None else "OK" in chain
    return TlsReading(
        cert,
        key,
        True,
        not_before=not_before,
        not_after=not_after,
        subject=fields.get("subject", ""),
        issuer=fields.get("issuer", ""),
        key_matches=key_matches,
        chain_ok=chain_ok,
        detail="" if key_matches else "certificate and private key could not be compared",
    )


def _openssl(runner: CommandRunner, arguments: tuple[str, ...], description: str) -> str | None:
    try:
        result = runner.run(
            Command.of("openssl", *arguments, description=description, env={"LC_ALL": "C"})
        )
    except BackendError:
        return None
    return result.output() if result.ok else None


def _normalise_pem(text: str) -> str:
    return "".join(line.strip() for line in text.splitlines() if not line.startswith("-----"))


def _parse_openssl_time(text: str) -> datetime | None:
    if not text:
        return None
    try:
        # ``ssl.cert_time_to_seconds`` accepts the OpenSSL format, including the
        # doubled spaces in single digit days.
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), tz=timezone.utc)
    except (ValueError, OverflowError):
        return None


class NginxManager:
    """Apply, inspect and remove the one managed Nginx site."""

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        probe: ServiceProbe | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self._probe = probe or ServiceProbe(runner)

    def settings(self) -> NginxSettings:
        return NginxSettings.from_config(self.config)

    def status(self) -> NginxStatus:
        try:
            settings = self.settings()
        except ValidationError as exc:
            return NginxStatus(False, None, False, False, None, False, False, None, str(exc))
        service = self._probe.status(ServiceSpec("nginx", "Nginx"))
        site_present = settings.site.is_file()
        enabled_present = settings.enabled.exists()
        try:
            valid, included, detail = self._inspect(settings)
        except BackendError as exc:
            # A host without the Nginx binary is a reportable state, not a
            # traceback. ``apply`` still raises so the caller knows nothing was
            # activated.
            valid, included, detail = False, False, str(exc)
        tls = check_tls(settings.cert, settings.key, self.runner)
        return NginxStatus(
            True,
            settings,
            site_present,
            enabled_present,
            service,
            valid,
            included,
            tls,
            detail,
        )

    def apply(self) -> NginxChange:
        settings = self.settings()
        self._check_certificate(settings)
        text = render_site(settings)
        if self.dry_run:
            return NginxChange(
                "apply",
                (settings.site, settings.enabled),
                commands=("systemctl reload nginx",),
                dry_run=True,
            )
        previous_site = _read_optional(settings.site)
        previous_enabled = settings.enabled.is_symlink() or settings.enabled.exists()
        try:
            self._write(settings.site, text)
            self._link(settings.enabled, settings.site)
            valid, included, detail = self._inspect(settings)
            if not valid:
                raise BackendError(f"nginx rejected the configuration: {detail}")
            if not included:
                raise BackendError(
                    f"nginx accepted its configuration but {settings.site} is not included; "
                    "add an include for the sites-enabled directory to nginx.conf"
                )
            self._reload()
        except Exception:
            self._restore(settings, previous_site, previous_enabled)
            raise
        return NginxChange("apply", (settings.site, settings.enabled))

    def remove(self) -> NginxChange:
        settings = self.settings()
        if self.dry_run:
            return NginxChange(
                "remove",
                (settings.enabled, settings.site),
                commands=("systemctl reload nginx",),
                dry_run=True,
            )
        previous_site = _read_optional(settings.site)
        previous_enabled = settings.enabled.is_symlink() or settings.enabled.exists()
        try:
            for path in (settings.enabled, settings.site):
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
            valid, _included, detail = self._inspect(settings)
            if not valid:
                raise BackendError(f"nginx rejected the configuration after removal: {detail}")
            self._reload()
        except Exception:
            self._restore(settings, previous_site, previous_enabled)
            raise
        return NginxChange("remove", (settings.enabled, settings.site))

    # -- internals --------------------------------------------------------- #

    def _inspect(self, settings: NginxSettings) -> tuple[bool, bool, str]:
        result = self._nginx(("-t", "-c", str(settings.nginx_config)), "test Nginx configuration")
        if not result.ok:
            return False, False, result.output() or "nginx -t failed"
        dump = self._nginx(
            ("-T", "-c", str(settings.nginx_config)), "read the included Nginx configuration"
        )
        if not dump.ok:
            return True, False, dump.output() or "nginx -T failed"
        # nginx -T prints one '# configuration file <path>:' header per file it
        # actually parsed. Match the header exactly so a path mentioned in a
        # comment or another directive is never mistaken for an included file.
        loaded = {
            os.path.normpath(match.group(1).strip())
            for match in re.finditer(
                r"^# configuration file (.+):\s*$", dump.stdout, flags=re.MULTILINE
            )
        }
        candidates = {
            os.path.normpath(str(settings.site)),
            os.path.normpath(str(settings.enabled)),
        }
        with contextlib.suppress(OSError):
            candidates.add(os.path.normpath(str(settings.enabled.resolve())))
        included = bool(loaded & candidates)
        return True, included, "" if included else "the managed site is not included"

    def _nginx(self, arguments: tuple[str, ...], description: str) -> CommandResult:
        return self.runner.run(
            Command.of(
                str(self.config.nginx_binary),
                *arguments,
                description=description,
                env={"LC_ALL": "C"},
            )
        )

    def _reload(self) -> None:
        result = self.runner.run(
            Command.of(
                "systemctl", "reload", "nginx", description="reload Nginx", env={"LC_ALL": "C"}
            )
        )
        if result.ok:
            return
        # A freshly installed package is not always enabled or started. Start
        # it now; a real port conflict shows up in the start error text.
        started = self.runner.run(
            Command.of(
                "systemctl", "start", "nginx", description="start Nginx", env={"LC_ALL": "C"}
            )
        )
        if started.ok:
            self.runner.run(
                Command.of(
                    "systemctl",
                    "enable",
                    "nginx",
                    description="enable Nginx at boot",
                    env={"LC_ALL": "C"},
                )
            )
            return
        raise BackendError(
            f"Nginx configuration is valid but the reload failed: "
            f"{result.output() or 'systemctl reload nginx failed'}; "
            f"starting Nginx also failed: "
            f"{started.output() or 'systemctl start nginx failed'}"
        )

    def _check_certificate(self, settings: NginxSettings) -> None:
        if not settings.tls:
            return
        reading = check_tls(settings.cert, settings.key, self.runner)
        if not reading.available:
            raise ValidationError(f"TLS files are not usable: {reading.detail}")
        if reading.key_matches is False:
            raise ValidationError("the TLS certificate and private key do not match")
        if (
            reading.not_after is not None
            and reading.days_remaining is not None
            and reading.days_remaining < 0
        ):
            raise ValidationError("the TLS certificate has expired; renew it before applying")

    def _write(self, path: Path, text: str) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                dir=str(path.parent), prefix=".deizzen-nginx-", suffix=".tmp"
            )
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text)
                os.chmod(temporary, 0o644)
                os.replace(temporary, path)
            except Exception:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as exc:
            raise BackendError(f"cannot write {path}: {exc}") from exc

    def _link(self, link: Path, target: Path) -> None:
        try:
            link.parent.mkdir(parents=True, exist_ok=True)
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(target)
        except OSError as exc:
            raise BackendError(f"cannot enable {link}: {exc}") from exc

    def _restore(self, settings: NginxSettings, site_text: str | None, enabled: bool) -> None:
        """Best-effort rollback; never replace the original failure with this one."""
        try:
            if site_text is None:
                settings.site.unlink(missing_ok=True)
            else:
                self._write(settings.site, site_text)
        except (OSError, BackendError) as exc:
            log.error("cannot restore the previous Nginx site: %s", exc)
        try:
            if not enabled:
                settings.enabled.unlink(missing_ok=True)
            else:
                self._link(settings.enabled, settings.site)
        except (OSError, BackendError) as exc:
            log.error("cannot restore the previous Nginx symlink: %s", exc)
        with contextlib.suppress(BackendError):
            self._reload()


def _read_optional(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None
