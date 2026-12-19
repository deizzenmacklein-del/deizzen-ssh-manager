"""Configuration loading.

The configuration file is small and strictly validated: unknown keys are an
error rather than silently ignored, so a typo such as ``dryrun: true`` can never
leave the operator believing the system is in dry-run mode when it is not.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .errors import ConfigError
from .paths import Paths
from .scheduler import (
    DEFAULT_MAINTENANCE_TIME,
    DEFAULT_SAMPLING_INTERVAL,
    SUPPORTED_INTERVALS,
    parse_maintenance_time,
)
from .validation import validate_domain

ENVIRONMENTS = frozenset({"lab", "staging", "production"})

#: Directories a key store must never be pointed at: the installer chmods the
#: key directory to 0700, so a typo here must not lock down /etc or /home.
PROTECTED_KEY_DIRECTORIES = frozenset(
    {Path("/"), Path("/etc"), Path("/var"), Path("/usr"), Path("/home"), Path("/root")}
)

#: Unit names DEIZZEN already owns. A second daemon must never write over one.
RESERVED_UNIT_NAMES = frozenset(
    {"deizzen-xray", "deizzen-ssh-ws", "deizzen-collector", "deizzen-expiry", "deizzen-health"}
)

#: Every key accepted in ``deizzen.yaml``.
ALLOWED_KEYS = frozenset(
    {
        "primary_domain",
        "payload_host",
        "ssh_port",
        "ssh_ws_port",
        "ssh_ws_listener_port",
        "ssh_ws_relay_port",
        "ssh_ws_bind",
        "ssh_ws_path",
        "tunnel_only_accounts",
        "tunnel_group",
        "udpgw_port",
        "acme_webroot",
        "dropbear_binary",
        "dropbear_keygen",
        "dropbear_port",
        "dropbear_bind",
        "dropbear_unit",
        "dropbear_key_dir",
        "welcome_message",
        "nginx_enabled",
        "nginx_binary",
        "nginx_config",
        "nginx_site_dir",
        "nginx_enabled_dir",
        "nginx_site_name",
        "nginx_port",
        "nginx_tls_cert",
        "nginx_tls_key",
        "timezone",
        "environment",
        "dry_run",
        "database_path",
        "sshd_config_path",
        "limits_file",
        "pam_dir",
        "utmp_file",
        "quota_warn_percent",
        "quota_alert_percent",
        "quota_enforcement",
        "sampling_enabled",
        "sampling_interval_seconds",
        "maintenance_time",
        "secrets_dir",
        "xray_binary",
        "xray_config",
        "xray_api",
        "xray_unit",
        "xray_trojan_port",
        "xray_vless_port",
        "xray_vmess_port",
        "xray_trojan_tag",
        "xray_vless_tag",
        "xray_vmess_tag",
        "xray_tls_cert",
        "xray_tls_key",
        "xray_ws_path",
        "xray_vless_path",
        "xray_vmess_path",
        "xray_trojan_path",
        "xray_domain_strategy",
    }
)

DEFAULT_TIMEZONE = "UTC"


@dataclass(frozen=True)
class Config:
    """Validated DEIZZEN configuration."""

    paths: Paths
    primary_domain: str | None = None
    payload_host: str | None = None
    ssh_port: int | None = None
    #: Public relay port shown on a receipt.
    ssh_ws_port: int | None = None
    #: Local sshd port the relay forwards to. Only a connection accepted on this
    #: dedicated port can be told apart from a direct SSH login.
    ssh_ws_listener_port: int | None = None
    #: Relay process port. When Nginx terminates TLS it differs from the public
    #: ``ssh_ws_port`` and the relay binds loopback only.
    ssh_ws_relay_port: int | None = None
    ssh_ws_bind: str = "0.0.0.0"
    ssh_ws_path: str = "/"
    #: Newly created SSH accounts join this group. The sshd drop-in for the
    #: group disables the interactive shell while allowing TCP forwarding.
    #: Existing accounts keep their current group, and the default is off so an
    #: upgrade never changes a working login.
    tunnel_only_accounts: bool = False
    tunnel_group: str = "deizzen-tunnel"
    #: Loopback UDP gateway port used by SSH clients for UDP forwarding.
    udpgw_port: int = 7300
    #: Webroot served by the relay for an HTTP-01 certificate challenge. It lets
    #: Certbot renew while the relay owns port 80.
    acme_webroot: Path = Path("/var/lib/deizzen/acme")
    #: A second SSH daemon with its own listener and ledger transport. It
    #: authenticates the same Linux accounts as OpenSSH; it is not the WebSocket
    #: relay. The managed unit is installed only by an explicit `dropbear
    #: install` (or `setup --dropbear`).
    dropbear_binary: Path = Path("/usr/sbin/dropbear")
    dropbear_keygen: Path = Path("/usr/bin/dropbearkey")
    dropbear_port: int = 2222
    dropbear_bind: str = "0.0.0.0"
    dropbear_unit: str = "deizzen-dropbear"
    dropbear_key_dir: Path = Path("/etc/deizzen/dropbear")
    #: Static SSH login banner. Empty means "not configured"; a configured
    #: message is applied to sshd only by an explicit `deizzen welcome set`.
    welcome_message: str | None = None
    #: Optional Nginx TLS/reverse-proxy front end for the SSH-WS relay. When it
    #: is enabled the relay must bind loopback, so port 80/443 is not a second
    #: unmanaged public entrance.
    nginx_enabled: bool = False
    nginx_binary: Path = Path("/usr/sbin/nginx")
    nginx_config: Path = Path("/etc/nginx/nginx.conf")
    nginx_site_dir: Path = Path("/etc/nginx/sites-available")
    nginx_enabled_dir: Path = Path("/etc/nginx/sites-enabled")
    nginx_site_name: str = "deizzen-orbit.conf"
    nginx_port: int = 443
    nginx_tls_cert: Path | None = None
    nginx_tls_key: Path | None = None
    timezone: str = DEFAULT_TIMEZONE
    environment: str = "lab"
    dry_run: bool = False
    database_path: Path | None = None
    #: Quota warning thresholds, as a percentage of the configured quota. The
    #: first is the point where an account is flagged, the second is the alert.
    quota_warn_percent: int = 80
    quota_alert_percent: int = 90
    #: Whether an exhausted quota locks the account. Measurement still happens
    #: when this is off; only the host change is skipped.
    quota_enforcement: bool = True
    #: Scheduled automation. The timer units are installed separately by
    #: ``deizzen schedule install``; these values decide whether the collector
    #: timer is enabled and at what interval it fires.
    sampling_enabled: bool = True
    sampling_interval_seconds: int = DEFAULT_SAMPLING_INTERVAL
    maintenance_time: str = DEFAULT_MAINTENANCE_TIME
    #: Xray integration. The engine owns its configuration; DEIZZEN stages a
    #: validated copy and talks to the loopback-only API, never to a public one.
    xray_binary: Path = Path("/usr/local/bin/xray")
    xray_config: Path = Path("/usr/local/etc/xray/config.json")
    xray_api: str = "127.0.0.1:10085"
    xray_unit: str = "deizzen-xray"
    #: Each managed inbound binds its own TCP port, so the three defaults must
    #: differ. 443 stays the first choice only when it is free; these values are
    #: a safe starting point on a host whose 443 already belongs to a web server.
    xray_trojan_port: int = 8443
    xray_vless_port: int = 8444
    xray_vmess_port: int = 8445
    xray_trojan_tag: str = "deizzen-trojan"
    xray_vless_tag: str = "deizzen-vless"
    xray_vmess_tag: str = "deizzen-vmess"
    #: Only used when DEIZZEN creates a managed inbound; an existing inbound
    #: keeps whatever TLS and transport settings it already has.
    xray_tls_cert: Path | None = None
    xray_tls_key: Path | None = None
    xray_ws_path: str = "/orbit"
    #: Per-protocol WebSocket paths used by the managed Nginx routes.
    xray_vless_path: str = "/vless"
    xray_vmess_path: str = "/vmess"
    xray_trojan_path: str = "/trojan"
    #: Outbound address-family hint. ``UseIPv4`` keeps clients working on a host
    #: whose IPv6 route is unreachable, which is common on budget VPS hosts.
    xray_domain_strategy: str = "UseIPv4"
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:  # pragma: no cover - platform dependent
            raise ConfigError(
                f"unknown timezone {self.timezone!r}; install the tzdata package or use UTC"
            ) from exc
        if not _is_loopback_address(self.xray_api):
            raise ConfigError(
                "xray_api must be a loopback address such as 127.0.0.1:10085; "
                "the statistics and handler API is never exposed publicly"
            )
        if self.ssh_ws_listener_port is not None and self.ssh_ws_listener_port == self.ssh_port:
            raise ConfigError(
                "ssh_ws_listener_port must differ from ssh_port; a shared listener "
                "cannot separate WebSocket logins from direct SSH"
            )
        if self.ssh_ws_relay_port is not None:
            if self.ssh_ws_port is None:
                raise ConfigError("ssh_ws_relay_port requires ssh_ws_port")
            if self.ssh_ws_relay_port == self.ssh_ws_listener_port:
                raise ConfigError(
                    "ssh_ws_relay_port must differ from ssh_ws_listener_port; the relay "
                    "cannot forward to itself"
                )
        try:
            ipaddress.ip_address(self.ssh_ws_bind)
        except ValueError as exc:
            raise ConfigError(
                "ssh_ws_bind must be an IP address such as 0.0.0.0 or 127.0.0.1"
            ) from exc
        if not self.ssh_ws_path.startswith("/") or any(
            char.isspace() or char in "?#" for char in self.ssh_ws_path
        ):
            raise ConfigError("ssh_ws_path must start with '/' and contain no spaces, '?' or '#'")
        if len(self.ssh_ws_path) > 128:
            raise ConfigError("ssh_ws_path must be at most 128 characters")
        if self.tunnel_group and (
            not self.tunnel_group[0].isalpha()
            or any(
                char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                for char in self.tunnel_group
            )
        ):
            raise ConfigError("tunnel_group must be a valid Linux group name")
        if not 1 <= self.udpgw_port <= 65535:
            raise ConfigError("udpgw_port must be between 1 and 65535")
        if not self.acme_webroot.is_absolute() or any(
            char.isspace() for char in str(self.acme_webroot)
        ):
            raise ConfigError("acme_webroot must be an absolute path without whitespace")
        if not 1 <= self.nginx_port <= 65535:
            raise ConfigError("nginx_port must be between 1 and 65535")
        for label, value in (
            ("xray_vless_path", self.xray_vless_path),
            ("xray_vmess_path", self.xray_vmess_path),
            ("xray_trojan_path", self.xray_trojan_path),
        ):
            if not value.startswith("/") or any(char.isspace() or char in "?#" for char in value):
                raise ConfigError(f"{label} must start with '/' and contain no spaces, '?' or '#'")
        if not 1 <= self.dropbear_port <= 65535:
            raise ConfigError("dropbear_port must be between 1 and 65535")
        try:
            ipaddress.ip_address(self.dropbear_bind)
        except ValueError as exc:
            raise ConfigError(
                "dropbear_bind must be an IP address such as 0.0.0.0 or 127.0.0.1"
            ) from exc
        if not self.dropbear_unit.strip() or any(c.isspace() for c in self.dropbear_unit):
            raise ConfigError("dropbear_unit must be a systemd unit name without spaces")
        if not self.dropbear_unit.startswith("deizzen-"):
            raise ConfigError("dropbear_unit must start with 'deizzen-'")
        if self.dropbear_unit in RESERVED_UNIT_NAMES:
            raise ConfigError(
                f"{self.dropbear_unit} is another DEIZZEN unit; choose a different dropbear_unit"
            )
        for label, path in (
            ("dropbear_binary", self.dropbear_binary),
            ("dropbear_keygen", self.dropbear_keygen),
            ("dropbear_key_dir", self.dropbear_key_dir),
        ):
            if any(char.isspace() for char in str(path)):
                raise ConfigError(f"{label} must not contain whitespace")
        if not self.dropbear_key_dir.is_absolute():
            raise ConfigError("dropbear_key_dir must be an absolute path")
        if self.dropbear_key_dir in PROTECTED_KEY_DIRECTORIES:
            raise ConfigError("dropbear_key_dir must be a dedicated directory, not a system path")
        if (self.xray_tls_cert is None) != (self.xray_tls_key is None):
            raise ConfigError("xray_tls_cert and xray_tls_key must be set together")
        if self.xray_domain_strategy not in {"UseIPv4", "UseIPv6", "UseIP", "AsIs"}:
            raise ConfigError("xray_domain_strategy must be UseIPv4, UseIPv6, UseIP or AsIs")
        if (self.nginx_tls_cert is None) != (self.nginx_tls_key is None):
            raise ConfigError("nginx_tls_cert and nginx_tls_key must be set together")
        if not self.nginx_site_name.endswith(".conf") or "/" in self.nginx_site_name:
            raise ConfigError("nginx_site_name must be a .conf file name without a path")
        if any(char.isspace() for char in self.nginx_site_name):
            raise ConfigError("nginx_site_name must not contain spaces")
        if self.nginx_enabled:
            if self.ssh_ws_port is None or self.ssh_ws_listener_port is None:
                raise ConfigError(
                    "nginx_enabled requires ssh_ws_port and ssh_ws_listener_port: Nginx "
                    "serves a TLS entry point and the relay forwards to a dedicated sshd "
                    "listener"
                )
            relay_port = self.ssh_ws_relay_port or self.ssh_ws_port
            if self.nginx_port == relay_port:
                raise ConfigError(
                    "nginx_port and the relay port must differ; two listeners cannot share one port"
                )
            if self.nginx_tls_cert is None:
                raise ConfigError(
                    "nginx_enabled requires nginx_tls_cert and nginx_tls_key; issue or "
                    "generate a certificate first"
                )
        if self.sampling_interval_seconds not in SUPPORTED_INTERVALS:
            raise ConfigError(
                "sampling_interval_seconds must be one of "
                + ", ".join(str(item) for item in SUPPORTED_INTERVALS)
            )
        try:
            parse_maintenance_time(self.maintenance_time)
        except Exception as exc:
            raise ConfigError(str(exc)) from exc
        tags = (self.xray_trojan_tag, self.xray_vless_tag, self.xray_vmess_tag)
        if len(set(tags)) != len(tags):
            raise ConfigError("xray inbound tags must be different for each protocol")
        for tag in tags:
            if not tag or any(char.isspace() for char in tag):
                raise ConfigError("xray inbound tags must be non-empty and contain no spaces")

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    @property
    def db_file(self) -> Path:
        return self.database_path or self.paths.database_file

    @property
    def receipt_host(self) -> str | None:
        """Host name to print on account receipts, if one is configured."""
        return self.primary_domain

    @property
    def effective_payload_host(self) -> str | None:
        """Host header used in generated HTTP Custom payloads."""
        return self.payload_host or self.primary_domain

    @classmethod
    def load(
        cls,
        path: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> Config:
        """Read the configuration file, falling back to defaults when absent."""
        env = os.environ if environ is None else environ
        paths = Paths.from_environment(env, config_file=path)
        warnings: list[str] = []
        raw: dict[str, Any] = {}
        if paths.config_file.is_file():
            try:
                loaded = yaml.safe_load(paths.config_file.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                raise ConfigError(f"cannot read {paths.config_file}: {exc}") from exc
            if loaded is not None and not isinstance(loaded, dict):
                raise ConfigError(f"{paths.config_file} must contain a mapping of settings")
            raw = dict(loaded or {})
        else:
            warnings.append(f"no configuration file at {paths.config_file}; using defaults")

        unknown = set(raw) - ALLOWED_KEYS
        if unknown:
            raise ConfigError(
                f"unknown configuration key(s): {', '.join(sorted(unknown))}; "
                f"allowed keys are {', '.join(sorted(ALLOWED_KEYS))}"
            )

        config = cls(
            paths=paths,
            primary_domain=_optional_domain(raw.get("primary_domain"), "primary_domain"),
            payload_host=_optional_domain(raw.get("payload_host"), "payload_host"),
            ssh_port=_optional_port(raw.get("ssh_port"), "ssh_port"),
            ssh_ws_port=_optional_port(raw.get("ssh_ws_port"), "ssh_ws_port"),
            ssh_ws_listener_port=_optional_port(
                raw.get("ssh_ws_listener_port"), "ssh_ws_listener_port"
            ),
            ssh_ws_relay_port=_optional_port(raw.get("ssh_ws_relay_port"), "ssh_ws_relay_port"),
            ssh_ws_bind=_bind_address(raw.get("ssh_ws_bind")),
            ssh_ws_path=_relay_path(raw.get("ssh_ws_path")),
            tunnel_only_accounts=_boolean(
                raw.get("tunnel_only_accounts"), "tunnel_only_accounts", False
            ),
            tunnel_group=_tunnel_group(raw.get("tunnel_group")),
            udpgw_port=_optional_port(raw.get("udpgw_port"), "udpgw_port") or 7300,
            acme_webroot=_optional_path(raw.get("acme_webroot"), "acme_webroot")
            or Path("/var/lib/deizzen/acme"),
            dropbear_binary=_optional_path(raw.get("dropbear_binary"), "dropbear_binary")
            or Path("/usr/sbin/dropbear"),
            dropbear_keygen=_optional_path(raw.get("dropbear_keygen"), "dropbear_keygen")
            or Path("/usr/bin/dropbearkey"),
            dropbear_port=_optional_port(raw.get("dropbear_port"), "dropbear_port") or 2222,
            dropbear_bind=_bind_address(raw.get("dropbear_bind"), "dropbear_bind"),
            dropbear_unit=_unit_name(raw.get("dropbear_unit"), "deizzen-dropbear"),
            dropbear_key_dir=_optional_path(raw.get("dropbear_key_dir"), "dropbear_key_dir")
            or Path("/etc/deizzen/dropbear"),
            welcome_message=_welcome_message(raw.get("welcome_message")),
            nginx_enabled=_boolean(raw.get("nginx_enabled"), "nginx_enabled", False),
            nginx_binary=_optional_path(raw.get("nginx_binary"), "nginx_binary")
            or Path("/usr/sbin/nginx"),
            nginx_config=_optional_path(raw.get("nginx_config"), "nginx_config")
            or Path("/etc/nginx/nginx.conf"),
            nginx_site_dir=_optional_path(raw.get("nginx_site_dir"), "nginx_site_dir")
            or Path("/etc/nginx/sites-available"),
            nginx_enabled_dir=_optional_path(raw.get("nginx_enabled_dir"), "nginx_enabled_dir")
            or Path("/etc/nginx/sites-enabled"),
            nginx_site_name=_nginx_site_name(raw.get("nginx_site_name")),
            nginx_port=_optional_port(raw.get("nginx_port"), "nginx_port") or 443,
            nginx_tls_cert=_optional_path(raw.get("nginx_tls_cert"), "nginx_tls_cert"),
            nginx_tls_key=_optional_path(raw.get("nginx_tls_key"), "nginx_tls_key"),
            timezone=_timezone(raw.get("timezone")),
            environment=_environment(raw.get("environment")),
            dry_run=_boolean(raw.get("dry_run"), "dry_run"),
            database_path=_optional_path(raw.get("database_path"), "database_path"),
            quota_warn_percent=_percent(raw.get("quota_warn_percent"), "quota_warn_percent", 80),
            quota_alert_percent=_percent(raw.get("quota_alert_percent"), "quota_alert_percent", 90),
            quota_enforcement=_boolean(raw.get("quota_enforcement"), "quota_enforcement", True),
            sampling_enabled=_boolean(raw.get("sampling_enabled"), "sampling_enabled", True),
            sampling_interval_seconds=_sampling_interval(raw.get("sampling_interval_seconds")),
            maintenance_time=_maintenance_time(raw.get("maintenance_time")),
            xray_binary=_optional_path(raw.get("xray_binary"), "xray_binary")
            or Path("/usr/local/bin/xray"),
            xray_config=_optional_path(raw.get("xray_config"), "xray_config")
            or Path("/usr/local/etc/xray/config.json"),
            xray_api=_xray_api(raw.get("xray_api")),
            xray_unit=_unit_name(raw.get("xray_unit"), "deizzen-xray"),
            xray_trojan_port=_optional_port(raw.get("xray_trojan_port"), "xray_trojan_port")
            or 8443,
            xray_vless_port=_optional_port(raw.get("xray_vless_port"), "xray_vless_port") or 8444,
            xray_vmess_port=_optional_port(raw.get("xray_vmess_port"), "xray_vmess_port") or 8445,
            xray_trojan_tag=_inbound_tag(raw.get("xray_trojan_tag"), "deizzen-trojan"),
            xray_vless_tag=_inbound_tag(raw.get("xray_vless_tag"), "deizzen-vless"),
            xray_vmess_tag=_inbound_tag(raw.get("xray_vmess_tag"), "deizzen-vmess"),
            xray_tls_cert=_optional_path(raw.get("xray_tls_cert"), "xray_tls_cert"),
            xray_tls_key=_optional_path(raw.get("xray_tls_key"), "xray_tls_key"),
            xray_ws_path=_ws_path(raw.get("xray_ws_path")),
            xray_vless_path=_ws_path(
                raw.get("xray_vless_path", raw.get("xray_ws_path")), "xray_vless_path"
            ),
            xray_vmess_path=_ws_path(
                raw.get("xray_vmess_path", raw.get("xray_ws_path")), "xray_vmess_path"
            ),
            xray_trojan_path=_ws_path(
                raw.get("xray_trojan_path", raw.get("xray_ws_path")), "xray_trojan_path"
            ),
            xray_domain_strategy=str(raw.get("xray_domain_strategy") or "UseIPv4"),
            warnings=tuple(warnings),
        )
        if config.quota_warn_percent >= config.quota_alert_percent:
            raise ConfigError("quota_warn_percent must be lower than quota_alert_percent")
        if config.ssh_ws_port is not None and config.ssh_ws_listener_port is None:
            warnings.append(
                "ssh_ws_port is set but ssh_ws_listener_port is not: an SSH-WebSocket "
                "login will be counted as SSH until the relay forwards to a dedicated "
                "sshd listener"
            )
            config = replace(config, warnings=tuple(warnings))
        override = paths.database_override(env)
        if override is not None:
            config = replace(config, database_path=override)
        sshd_override = _optional_path(raw.get("sshd_config_path"), "sshd_config_path")
        if sshd_override is not None:
            config = replace(config, paths=replace(paths, sshd_config=sshd_override))
        limits_override = _optional_limits_path(raw.get("limits_file"), "limits_file")
        if limits_override is not None:
            config = replace(config, paths=replace(config.paths, limits_file=limits_override))
        pam_override = _optional_path(raw.get("pam_dir"), "pam_dir")
        if pam_override is not None:
            config = replace(config, paths=replace(config.paths, pam_dir=pam_override))
        utmp_override = _optional_path(raw.get("utmp_file"), "utmp_file")
        if utmp_override is not None:
            config = replace(config, paths=replace(config.paths, utmp_file=utmp_override))
        secrets_override = _optional_path(raw.get("secrets_dir"), "secrets_dir")
        if secrets_override is not None:
            config = replace(config, paths=replace(config.paths, secrets_dir=secrets_override))
        return config

    @classmethod
    def defaults(cls, paths: Paths | None = None) -> Config:
        return cls(paths=paths or Paths())

    def to_mapping(self) -> dict[str, str | int | bool | None]:
        """Secret free view used by ``deizzen config show``."""
        return {
            "primary_domain": self.primary_domain,
            "payload_host": self.payload_host,
            "ssh_port": self.ssh_port,
            "ssh_ws_port": self.ssh_ws_port,
            "ssh_ws_listener_port": self.ssh_ws_listener_port,
            "ssh_ws_relay_port": self.ssh_ws_relay_port,
            "ssh_ws_bind": self.ssh_ws_bind,
            "ssh_ws_path": self.ssh_ws_path,
            "tunnel_only_accounts": self.tunnel_only_accounts,
            "tunnel_group": self.tunnel_group,
            "udpgw_port": self.udpgw_port,
            "acme_webroot": str(self.acme_webroot),
            "dropbear_binary": str(self.dropbear_binary),
            "dropbear_keygen": str(self.dropbear_keygen),
            "dropbear_port": self.dropbear_port,
            "dropbear_bind": self.dropbear_bind,
            "dropbear_unit": self.dropbear_unit,
            "dropbear_key_dir": str(self.dropbear_key_dir),
            "welcome_message": self.welcome_message,
            "nginx_enabled": self.nginx_enabled,
            "nginx_binary": str(self.nginx_binary),
            "nginx_config": str(self.nginx_config),
            "nginx_site_dir": str(self.nginx_site_dir),
            "nginx_enabled_dir": str(self.nginx_enabled_dir),
            "nginx_site_name": self.nginx_site_name,
            "nginx_port": self.nginx_port,
            "nginx_tls_cert": str(self.nginx_tls_cert) if self.nginx_tls_cert else None,
            "nginx_tls_key": str(self.nginx_tls_key) if self.nginx_tls_key else None,
            "timezone": self.timezone,
            "environment": self.environment,
            "dry_run": self.dry_run,
            "database_path": str(self.db_file),
            "sshd_config_path": str(self.paths.sshd_config),
            "limits_file": str(self.paths.limits_file),
            "pam_dir": str(self.paths.pam_dir),
            "utmp_file": str(self.paths.utmp_file),
            "quota_warn_percent": self.quota_warn_percent,
            "quota_alert_percent": self.quota_alert_percent,
            "quota_enforcement": self.quota_enforcement,
            "sampling_enabled": self.sampling_enabled,
            "sampling_interval_seconds": self.sampling_interval_seconds,
            "maintenance_time": self.maintenance_time,
            "xray_binary": str(self.xray_binary),
            "xray_config": str(self.xray_config),
            "xray_api": self.xray_api,
            "xray_unit": self.xray_unit,
            "xray_trojan_port": self.xray_trojan_port,
            "xray_vless_port": self.xray_vless_port,
            "xray_vmess_port": self.xray_vmess_port,
            "xray_trojan_tag": self.xray_trojan_tag,
            "xray_vless_tag": self.xray_vless_tag,
            "xray_vmess_tag": self.xray_vmess_tag,
            "xray_tls_cert": str(self.xray_tls_cert) if self.xray_tls_cert else None,
            "xray_tls_key": str(self.xray_tls_key) if self.xray_tls_key else None,
            "xray_ws_path": self.xray_ws_path,
            "xray_vless_path": self.xray_vless_path,
            "xray_vmess_path": self.xray_vmess_path,
            "xray_trojan_path": self.xray_trojan_path,
            "xray_domain_strategy": self.xray_domain_strategy,
        }


def _optional_domain(value: Any, key: str) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a domain name")
    try:
        return validate_domain(value)
    except Exception as exc:
        raise ConfigError(f"{key}: {exc}") from exc


def _optional_port(value: Any, key: str) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} must be an integer port number")
    if not 1 <= value <= 65535:
        raise ConfigError(f"{key} must be between 1 and 65535")
    return value


def _bind_address(value: Any, key: str = "ssh_ws_bind") -> str:
    if value in (None, ""):
        return "0.0.0.0"
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be an IP address")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ConfigError(f"{key} must be an IP address such as 0.0.0.0 or 127.0.0.1") from exc


def _relay_path(value: Any) -> str:
    if value in (None, ""):
        return "/"
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or any(char.isspace() or char in "?#" for char in value)
        or len(value) > 128
    ):
        raise ConfigError("ssh_ws_path must start with '/' and contain no spaces, '?' or '#'")
    return value


def _welcome_message(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ConfigError("welcome_message must be text")
    if len(value) > 4096:
        raise ConfigError("welcome_message must be at most 4096 characters")
    if "\x00" in value:
        raise ConfigError("welcome_message must not contain a NUL character")
    for character in value:
        if character not in "\n\t" and ord(character) < 32:
            raise ConfigError("welcome_message must not contain control characters")
    return value


def _nginx_site_name(value: Any) -> str:
    if value in (None, ""):
        return "deizzen-orbit.conf"
    if (
        not isinstance(value, str)
        or not value.endswith(".conf")
        or "/" in value
        or any(char.isspace() for char in value)
    ):
        raise ConfigError("nginx_site_name must be a .conf file name without a path")
    return value


def _timezone(value: Any) -> str:
    if value in (None, ""):
        return DEFAULT_TIMEZONE
    if not isinstance(value, str):
        raise ConfigError("timezone must be a name such as Europe/Berlin")
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(
            f"unknown timezone {value!r}; install the tzdata package or use UTC"
        ) from exc
    return value


def _environment(value: Any) -> str:
    if value in (None, ""):
        return "lab"
    if not isinstance(value, str) or value not in ENVIRONMENTS:
        raise ConfigError(f"environment must be one of {', '.join(sorted(ENVIRONMENTS))}")
    return value


def _boolean(value: Any, key: str, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{key} must be true or false")
    return value


def _percent(value: Any, key: str, default: int) -> int:
    if value in (None, ""):
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} must be a whole percentage between 1 and 99")
    if not 1 <= value <= 99:
        raise ConfigError(f"{key} must be between 1 and 99 percent")
    return value


def _sampling_interval(value: Any) -> int:
    if value in (None, ""):
        return DEFAULT_SAMPLING_INTERVAL
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(
            "sampling_interval_seconds must be an integer number of seconds; "
            f"allowed values are {', '.join(str(item) for item in SUPPORTED_INTERVALS)}"
        )
    if value not in SUPPORTED_INTERVALS:
        raise ConfigError(
            "sampling_interval_seconds must be one of "
            + ", ".join(str(item) for item in SUPPORTED_INTERVALS)
        )
    return value


def _maintenance_time(value: Any) -> str:
    if value in (None, ""):
        return DEFAULT_MAINTENANCE_TIME
    # YAML reads an unquoted ``23:59`` as the sexagesimal integer 1439. Accept
    # that form as minutes since midnight so a valid time is not rejected only
    # because it was written without quotes.
    if isinstance(value, int) and not isinstance(value, bool):
        if not 0 <= value < 24 * 60:
            raise ConfigError("maintenance_time must be between 00:00 and 23:59")
        hour, minute = divmod(value, 60)
        return f"{hour:02d}:{minute:02d}"
    if not isinstance(value, str):
        raise ConfigError("maintenance_time must use the 24-hour HH:MM form, e.g. 00:15")
    try:
        hour, minute = parse_maintenance_time(value)
    except Exception as exc:
        raise ConfigError(str(exc)) from exc
    return f"{hour:02d}:{minute:02d}"


def _optional_path(value: Any, key: str) -> Path | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a filesystem path")
    return Path(value)


def _optional_limits_path(value: Any, key: str) -> Path | None:
    path = _optional_path(value, key)
    if path is not None and path.suffix != ".conf":
        # limits.d only reads *.conf, and the suffix guard keeps a typo from
        # pointing DEIZZEN's atomic rewrite at an unrelated system file.
        raise ConfigError(f"{key} must name a .conf file, for example deizzen.conf")
    return path


def _is_loopback_address(value: str) -> bool:
    """True for an API address that cannot be reached from another host."""
    host, separator, port = value.rpartition(":")
    if not separator or not port.isdigit() or not 1 <= int(port) <= 65535:
        return False
    host = host.strip("[]").lower()
    return host in {"127.0.0.1", "::1", "localhost"}


def _xray_api(value: Any) -> str:
    if value in (None, ""):
        return "127.0.0.1:10085"
    if not isinstance(value, str) or not _is_loopback_address(value):
        raise ConfigError("xray_api must be a loopback address such as 127.0.0.1:10085")
    return value


def _inbound_tag(value: Any, default: str) -> str:
    if value in (None, ""):
        return default
    if not isinstance(value, str) or any(char.isspace() for char in value):
        raise ConfigError("xray inbound tags must be non-empty and contain no spaces")
    if len(value) > 64:
        raise ConfigError("xray inbound tags must be at most 64 characters")
    return value


def _tunnel_group(value: Any) -> str:
    if value in (None, ""):
        return "deizzen-tunnel"
    if not isinstance(value, str) or len(value) > 32:
        raise ConfigError("tunnel_group must be a short Linux group name")
    return value


def _ws_path(value: Any, key: str = "xray_ws_path") -> str:
    if value in (None, ""):
        return "/orbit"
    if not isinstance(value, str) or not value.startswith("/") or any(c.isspace() for c in value):
        raise ConfigError(f"{key} must start with '/' and contain no spaces")
    return value


def _unit_name(value: Any, default: str) -> str:
    if value in (None, ""):
        return default
    if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value):
        raise ConfigError("xray_unit must be a systemd unit name without spaces")
    return value.strip()
