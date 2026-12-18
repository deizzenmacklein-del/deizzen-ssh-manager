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

    SSH uses a Linux user; Trojan, VLESS and VMess use an Xray client identity.
    The protocol is stored on every account row so the same username can exist
    in different families without one being mistaken for the other.
    """

    SSH = "ssh"
    TROJAN = "trojan"
    VLESS = "vless"
    VMESS = "vmess"

    @property
    def label(self) -> str:
        return self.value.upper()


class Transport(str, Enum):
    """How the bytes reached the account.

    A transport is not an account family. SSH-WebSocket and Dropbear
    authenticate the same Linux user as a direct SSH login, so their usage
    belongs to the same account and the same quota; only the recorded channel
    differs. Proxy bytes come from the Xray engine instead of an SSH daemon.
    """

    SSH = "ssh"
    SSH_WS = "ssh-ws"
    DROPBEAR = "dropbear"
    XRAY = "xray"

    @property
    def label(self) -> str:
        return self.value.upper()


class AccountStatus(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    EXPIRED = "expired"
    DELETED = "deleted"


#: Stored in ``accounts.suspended_reason`` when the quota sweep revoked an
#: account. Any other value is the administrator's own suspension.
QUOTA_SUSPEND_REASON = "quota"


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
    #: Traffic measured since the last ``reset usage``, split by direction.
    #: ``used_bytes`` is their sum, so one number never contradicts the other.
    used_down_bytes: int = 0
    used_up_bytes: int = 0
    usage_sampled_at: datetime | None = None
    usage_reset_at: datetime | None = None
    #: ``quota`` when DEIZZEN suspended the account for using up its quota,
    #: empty when the administrator suspended it by hand.
    suspended_reason: str = ""

    @property
    def quota_label(self) -> str:
        return format_bytes(self.quota_bytes)

    @property
    def connections_label(self) -> str:
        return format_connections(self.max_connections)

    @property
    def used_label(self) -> str:
        return format_bytes(self.used_bytes)

    @property
    def suspended_for_quota(self) -> bool:
        return self.suspended_reason == QUOTA_SUSPEND_REASON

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


@dataclass(frozen=True)
class SshUidEntry:
    """A managed account behind one Linux uid.

    Per-account traffic is attributed through the uid that owns the login
    session, so the uid is the only fact needed to name the account.
    """

    account_id: int
    username: str


@dataclass(frozen=True)
class XrayAccountLink:
    """Mapping from an ORBIT account to the client identity inside Xray.

    ``email`` is the stable Xray ``email`` field and therefore the name the
    statistics API reports. It is generated once and survives renewal; a new
    account never reuses it. The credential is deliberately absent: it lives in
    the root-only secret store.
    """

    account_id: int
    protocol: Protocol
    email: str
    inbound_tag: str
    created_at: datetime


@dataclass(frozen=True)
class XrayCounter:
    """The cumulative Xray counters last read for one client identity."""

    protocol: Protocol
    email: str
    account_id: int
    down_bytes: int
    up_bytes: int
    engine_id: str
    sampled_at: datetime
