"""Domain model for DEIZZEN accounts.

The model keeps the *intent* (what DEIZZEN believes) apart from the *host state*
(what Linux actually reports). Both are checked on every provisioning step; a
database row is never treated as proof that an account works.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from zoneinfo import ZoneInfo

from .errors import InvalidTransitionError
from .timeutil import expiry_moment
from .validation import format_bytes, format_connections


class Protocol(str, Enum):
    """Account families.

    Only SSH accounts can be created in this release. The proxy families are
    declared so that account rows, references and reports have a single
    vocabulary; no Trojan, VLESS or VMess account can be stored until its
    integration exists.
    """

    SSH = "ssh"
    TROJAN = "trojan"
    VLESS = "vless"
    VMESS = "vmess"

    @property
    def label(self) -> str:
        return self.value.upper()


class AccountStatus(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    EXPIRED = "expired"
    DELETED = "deleted"


#: Status changes the application is allowed to make. Anything else is a bug.
ALLOWED_TRANSITIONS: dict[AccountStatus, frozenset[AccountStatus]] = {
    AccountStatus.PENDING: frozenset({AccountStatus.ACTIVE, AccountStatus.DELETED}),
    AccountStatus.ACTIVE: frozenset(
        {AccountStatus.SUSPENDED, AccountStatus.EXPIRED, AccountStatus.DELETED}
    ),
    AccountStatus.SUSPENDED: frozenset(
        {AccountStatus.ACTIVE, AccountStatus.EXPIRED, AccountStatus.DELETED}
    ),
    AccountStatus.EXPIRED: frozenset({AccountStatus.ACTIVE, AccountStatus.DELETED}),
    AccountStatus.DELETED: frozenset(),
}


def ensure_transition(current: AccountStatus, target: AccountStatus) -> None:
    """Raise unless ``current -> target`` is a legal status change."""
    if target == current:
        return
    if target not in ALLOWED_TRANSITIONS[current]:
        raise InvalidTransitionError(
            f"cannot change account status from {current.value} to {target.value}"
        )


@dataclass(frozen=True)
class Account:
    """One managed account."""

    id: int
    username: str
    protocol: Protocol
    status: AccountStatus
    created_at: datetime
    quota_bytes: int | None = None
    max_connections: int | None = None
    used_bytes: int = 0
    expires_on: date | None = None
    last_seen_at: datetime | None = None
    notes: str = ""

    @property
    def quota_label(self) -> str:
        return format_bytes(self.quota_bytes)

    @property
    def connections_label(self) -> str:
        return format_connections(self.max_connections)

    def expiry_at(self, tz: ZoneInfo) -> datetime | None:
        return expiry_moment(self.expires_on, tz)

    def is_expired(self, now: datetime, tz: ZoneInfo) -> bool:
        moment = self.expiry_at(tz)
        if moment is None:
            return False
        return moment <= now.astimezone(timezone.utc)

    def remaining(self, now: datetime, tz: ZoneInfo) -> timedelta | None:
        moment = self.expiry_at(tz)
        if moment is None:
            return None
        return moment - now.astimezone(timezone.utc)


@dataclass(frozen=True)
class SshAccountLink:
    """Mapping between an account row and the Linux user backing it."""

    account_id: int
    linux_uid: int | None = None
    linux_gid: int | None = None
    home_dir: str | None = None
    shell: str | None = None
    expiry_applied_on: date | None = None
