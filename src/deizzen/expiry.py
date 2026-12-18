"""Automatic expiry enforcement.

The sweep is deliberately boring and repeatable:

* it only considers accounts still marked ``active`` or ``suspended``, so a
  second run in the same minute finds nothing to do;
* a failure on one account is recorded and does not stop the sweep;
* every revocation is verified against the host before the status is written.

An account dated to expire on 2026-01-31 stays usable for the whole of that day
in the configured timezone; the sweep revokes access at local midnight.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from zoneinfo import ZoneInfo

from .errors import DeizzenError
from .models import AccountStatus
from .provisioning import SshAccountService
from .proxy_provisioning import XrayAccountService
from .timeutil import utcnow

SWEEP_STATUSES = (AccountStatus.ACTIVE, AccountStatus.SUSPENDED)


class ExpiryOutcome(str, Enum):
    EXPIRED = "expired"
    FAILED = "failed"


@dataclass(frozen=True)
class ExpiryFailure:
    username: str
    reason: str


@dataclass(frozen=True)
class ExpiryReport:
    """Result of one sweep."""

    checked: int
    examined_at: datetime
    expired: tuple[str, ...] = ()
    failures: tuple[ExpiryFailure, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.failures

    @property
    def changed(self) -> bool:
        return bool(self.expired)

    def summary(self) -> str:
        parts = [f"{self.checked} account(s) checked", f"{len(self.expired)} suspended"]
        if self.failures:
            parts.append(f"{len(self.failures)} failed")
        return ", ".join(parts)


def expire_due(
    service: SshAccountService,
    now: datetime | None = None,
    tz: ZoneInfo | None = None,
) -> ExpiryReport:
    """Revoke every account whose expiry date has passed."""
    moment = now or utcnow()
    timezone_ = tz or service.timezone
    candidates = service.list_accounts(SWEEP_STATUSES)
    expired: list[str] = []
    failures: list[ExpiryFailure] = []
    for account in candidates:
        if not account.is_expired(moment, timezone_):
            continue
        try:
            service.expire(account.username)
        except DeizzenError as exc:
            failures.append(ExpiryFailure(username=account.username, reason=str(exc)))
            continue
        expired.append(account.username)
    return ExpiryReport(
        checked=len(candidates),
        examined_at=moment,
        expired=tuple(expired),
        failures=tuple(failures),
    )


def expire_proxy_due(
    service: XrayAccountService,
    now: datetime | None = None,
    tz: ZoneInfo | None = None,
) -> ExpiryReport:
    """Revoke every expired proxy account across the three Xray families."""
    moment = now or utcnow()
    timezone_ = tz or service.timezone
    candidates = service.managed_accounts()
    candidates = [account for account in candidates if account.status in SWEEP_STATUSES]
    expired: list[str] = []
    failures: list[ExpiryFailure] = []
    for account in candidates:
        if not account.is_expired(moment, timezone_):
            continue
        try:
            service.expire(account.username, account.protocol)
        except DeizzenError as exc:
            failures.append(
                ExpiryFailure(
                    username=f"{account.username} ({account.protocol.value})",
                    reason=str(exc),
                )
            )
            continue
        expired.append(f"{account.username} ({account.protocol.value})")
    return ExpiryReport(
        checked=len(candidates),
        examined_at=moment,
        expired=tuple(expired),
        failures=tuple(failures),
    )


def merge_reports(first: ExpiryReport, second: ExpiryReport) -> ExpiryReport:
    return ExpiryReport(
        checked=first.checked + second.checked,
        examined_at=first.examined_at,
        expired=first.expired + second.expired,
        failures=first.failures + second.failures,
    )
