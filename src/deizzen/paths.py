"""Filesystem layout used by DEIZZEN.

The layout is fixed by the installer (see ``docs/ARCHITECTURE.md``) but every
location can be redirected from the environment, which is how the launcher and
the test suite point the application at a different installation.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ENV_CONFIG = "DEIZZEN_CONFIG"
ENV_STATE_DIR = "DEIZZEN_STATE_DIR"
ENV_LOG_DIR = "DEIZZEN_LOG_DIR"
ENV_DB = "DEIZZEN_DB"
ENV_SECRETS_DIR = "DEIZZEN_SECRETS_DIR"
ENV_SYSTEMD_DIR = "DEIZZEN_SYSTEMD_DIR"
ENV_SSHD_CONFIG = "DEIZZEN_SSHD_CONFIG"

DEFAULT_CONFIG_FILE = Path("/etc/deizzen/deizzen.yaml")
DEFAULT_STATE_DIR = Path("/var/lib/deizzen")
DEFAULT_LOG_DIR = Path("/var/log/deizzen")
#: Root-only store for engine credentials. The database keeps the mapping to an
#: engine identity, never the credential that authenticates with it.
DEFAULT_SECRETS_DIR = Path("/etc/deizzen/secrets")
#: Where the six DEIZZEN-owned systemd units are installed.
DEFAULT_SYSTEMD_DIR = Path("/etc/systemd/system")
#: sshd reads its managed drop-ins from the directory next to this file.
DEFAULT_SSHD_CONFIG = Path("/etc/ssh/sshd_config")
#: DEIZZEN manages one marked block in this file. Other lines are preserved.
DEFAULT_LIMITS_FILE = Path("/etc/security/limits.d/deizzen.conf")
DEFAULT_PAM_DIR = Path("/etc/pam.d")
#: Session records ``pam_limits`` counts logins in (systemd creates it at boot).
DEFAULT_UTMP_FILE = Path("/run/utmp")


@dataclass(frozen=True)
class Paths:
    """Resolved installation paths."""

    config_file: Path = DEFAULT_CONFIG_FILE
    state_dir: Path = DEFAULT_STATE_DIR
    log_dir: Path = DEFAULT_LOG_DIR
    secrets_dir: Path = DEFAULT_SECRETS_DIR
    sshd_config: Path = DEFAULT_SSHD_CONFIG
    limits_file: Path = DEFAULT_LIMITS_FILE
    pam_dir: Path = DEFAULT_PAM_DIR
    #: A missing session-records file means no limit is enforced, which is why
    #: the enforcement check looks at it.
    utmp_file: Path = DEFAULT_UTMP_FILE
    systemd_dir: Path = DEFAULT_SYSTEMD_DIR

    @property
    def database_file(self) -> Path:
        return self.state_dir / "database" / "deizzen.db"

    @property
    def application_log(self) -> Path:
        return self.log_dir / "application.log"

    @property
    def audit_log(self) -> Path:
        return self.log_dir / "audit.log"

    @classmethod
    def from_environment(
        cls,
        environ: Mapping[str, str] | None = None,
        config_file: Path | None = None,
    ) -> Paths:
        env = os.environ if environ is None else environ
        return cls(
            config_file=config_file or Path(env.get(ENV_CONFIG) or DEFAULT_CONFIG_FILE),
            state_dir=Path(env.get(ENV_STATE_DIR) or DEFAULT_STATE_DIR),
            log_dir=Path(env.get(ENV_LOG_DIR) or DEFAULT_LOG_DIR),
            secrets_dir=Path(env.get(ENV_SECRETS_DIR) or DEFAULT_SECRETS_DIR),
            sshd_config=Path(env.get(ENV_SSHD_CONFIG) or DEFAULT_SSHD_CONFIG),
            systemd_dir=Path(env.get(ENV_SYSTEMD_DIR) or DEFAULT_SYSTEMD_DIR),
        )

    def database_override(self, environ: Mapping[str, str] | None = None) -> Path | None:
        env = os.environ if environ is None else environ
        value = env.get(ENV_DB)
        return Path(value) if value else None
