"""Configuration loading.

The configuration file is small and strictly validated: unknown keys are an
error rather than silently ignored, so a typo such as ``dryrun: true`` can never
leave the operator believing the system is in dry-run mode when it is not.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .errors import ConfigError
from .paths import Paths
from .validation import validate_domain

ENVIRONMENTS = frozenset({"lab", "staging", "production"})

#: Every key accepted in ``deizzen.yaml``.
ALLOWED_KEYS = frozenset(
    {
        "primary_domain",
        "payload_host",
        "ssh_port",
        "ssh_ws_port",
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
    ssh_ws_port: int | None = None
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
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:  # pragma: no cover - platform dependent
            raise ConfigError(
                f"unknown timezone {self.timezone!r}; install the tzdata package or use UTC"
            ) from exc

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
            timezone=_timezone(raw.get("timezone")),
            environment=_environment(raw.get("environment")),
            dry_run=_boolean(raw.get("dry_run"), "dry_run"),
            database_path=_optional_path(raw.get("database_path"), "database_path"),
            quota_warn_percent=_percent(raw.get("quota_warn_percent"), "quota_warn_percent", 80),
            quota_alert_percent=_percent(raw.get("quota_alert_percent"), "quota_alert_percent", 90),
            quota_enforcement=_boolean(raw.get("quota_enforcement"), "quota_enforcement", True),
            warnings=tuple(warnings),
        )
        if config.quota_warn_percent >= config.quota_alert_percent:
            raise ConfigError("quota_warn_percent must be lower than quota_alert_percent")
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
