"""Account bandwidth quotas.

A quota is only ever compared with *measured* usage. When a protocol has no
measurement source the state is ``UNKNOWN``, because "no data" and "no traffic"
are different facts and a customer must not be suspended on a guess.

States
------
``NORMAL``     below the warning threshold, or an unlimited account
``WARNING``    at or above the warning threshold (80% by default), including
               the alert threshold (90% by default)
``EXHAUSTED``  at or above 100% of the quota
``UNKNOWN``    a quota exists but usage for that protocol is not measured

Enforcement
-----------
An exhausted account is locked on the host - the same revocation as a manual
suspension - and its open sessions are terminated, because locking the password
only stops the *next* login and an open tunnel would keep transferring. The
sweep is idempotent: an account that is already suspended for its quota is
reported, not touched again, and an unlimited account is never restricted.

Once the administrator raises the quota or resets the usage, the account stays
suspended until it is explicitly activated, so a quota change can never silently
restore access.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Protocol

from .logsetup import get_logger
from .models import QUOTA_SUSPEND_REASON, Account, AccountStatus
from .usage import AccountUsage, UsageOverview, measurable_protocols
from .validation import format_bytes

log = get_logger("quotas")

DEFAULT_WARN_PERCENT = 80
DEFAULT_ALERT_PERCENT = 90


class QuotaState(str, Enum):
    NORMAL = "normal"
    WARNING = "warning"
    EXHAUSTED = "exhausted"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return self.value.upper()


@dataclass(frozen=True)
class QuotaReading:
    """How one account stands against its quota."""

    quota_bytes: int | None
    used_bytes: int
    measured: bool = True
    warn_percent: int = DEFAULT_WARN_PERCENT
    alert_percent: int = DEFAULT_ALERT_PERCENT

    @property
    def unlimited(self) -> bool:
        return self.quota_bytes is None

    @property
    def percent(self) -> float | None:
        if self.quota_bytes is None or self.quota_bytes <= 0:
            return None
        return self.used_bytes / self.quota_bytes * 100.0

    @property
    def remaining_bytes(self) -> int | None:
        if self.quota_bytes is None:
            return None
        return max(self.quota_bytes - self.used_bytes, 0)

    @property
    def state(self) -> QuotaState:
        if self.quota_bytes is None:
            # Without a quota there is nothing to exceed, whatever the usage.
            return QuotaState.NORMAL
        if not self.measured:
            return QuotaState.UNKNOWN
        if self.used_bytes >= self.quota_bytes:
            return QuotaState.EXHAUSTED
        if (self.percent or 0.0) >= self.warn_percent:
            return QuotaState.WARNING
        return QuotaState.NORMAL

    @property
    def threshold(self) -> int | None:
        """The highest configured threshold the usage has reached."""
        if self.quota_bytes is None or not self.measured:
            return None
        percent = self.percent or 0.0
        if percent >= self.alert_percent:
            return self.alert_percent
        if percent >= self.warn_percent:
            return self.warn_percent
        return None

    def percent_label(self) -> str:
        if self.quota_bytes is None:
            return "unlimited"
        if not self.measured:
            return "not measured"
        return f"{(self.percent or 0.0):.0f}%"

    def remaining_label(self) -> str:
        remaining = self.remaining_bytes
        return "unlimited" if remaining is None else format_bytes(remaining)


def reading_for(
    account: Account,
    usage: AccountUsage | None,
    *,
    warn_percent: int = DEFAULT_WARN_PERCENT,
    alert_percent: int = DEFAULT_ALERT_PERCENT,
    measurable: bool = True,
    protocol_measured: bool | None = None,
) -> QuotaReading:
    """Quota state for one account, from measured traffic only."""
    used_bytes = usage.quota_used.total_bytes if usage is not None else account.used_bytes
    measured = measurable and account.protocol in measurable_protocols()
    if protocol_measured is not None:
        measured = measured and protocol_measured
    return QuotaReading(
        quota_bytes=account.quota_bytes,
        used_bytes=used_bytes,
        measured=measured,
        warn_percent=warn_percent,
        alert_percent=alert_percent,
    )


def readings(
    accounts: Sequence[Account],
    usages: UsageOverview,
    *,
    warn_percent: int = DEFAULT_WARN_PERCENT,
    alert_percent: int = DEFAULT_ALERT_PERCENT,
) -> dict[int, QuotaReading]:
    """Quota state for every managed account, keyed by account id."""
    return {
        account.id: reading_for(
            account,
            usages.for_account(account.id),
            warn_percent=warn_percent,
            alert_percent=alert_percent,
            measurable=usages.has_measurements,
            protocol_measured=usages.protocol_measured(account.protocol),
        )
        for account in accounts
    }


@dataclass(frozen=True)
class QuotaBreach:
    """An account whose quota is used up.

    The overshoot is measured: it is how far the stored usage had passed the
    quota when the sample saw it. The latency is the time since the previous
    sample, which is the best available upper bound on how long the account was
    over its quota before this run enforced it.
    """

    username: str
    used_bytes: int
    quota_bytes: int
    reading: QuotaReading
    sampled_at: datetime | None = None
    previous_sample_at: datetime | None = None

    @property
    def percent(self) -> float:
        return self.reading.percent or 0.0

    @property
    def overshoot_bytes(self) -> int:
        return max(self.used_bytes - self.quota_bytes, 0)

    @property
    def enforced_after_seconds(self) -> float | None:
        if self.sampled_at is None or self.previous_sample_at is None:
            return None
        seconds = (self.sampled_at - self.previous_sample_at).total_seconds()
        return seconds if seconds >= 0 else None

    def detail(self) -> str:
        text = (
            f"quota exhausted: {format_bytes(self.used_bytes)} of "
            f"{format_bytes(self.quota_bytes)} used"
        )
        if self.overshoot_bytes:
            text += f" ({format_bytes(self.overshoot_bytes)} over quota)"
        if self.enforced_after_seconds is not None:
            text += f"; detected {self.enforced_after_seconds:.0f}s after the previous sample"
        return text


@dataclass(frozen=True)
class QuotaReport:
    """Outcome of one quota sweep."""

    checked: int = 0
    breaches: tuple[QuotaBreach, ...] = ()
    suspended: tuple[str, ...] = ()
    already_suspended: tuple[str, ...] = ()
    unmeasured: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    failures: tuple[tuple[str, str], ...] = ()
    skipped: str = ""
    #: Largest measured overshoot in this sweep, and the sample boundaries that
    #: make the enforcement latency a measured interval rather than a promise.
    max_overshoot_bytes: int = 0
    sampled_at: datetime | None = None
    previous_sample_at: datetime | None = None

    def summary(self) -> str:
        if self.skipped:
            return f"quota enforcement skipped: {self.skipped}"
        if not (self.checked or self.unmeasured or self.breaches):
            return "quota enforcement: no account has a quota"
        parts = [f"{self.checked} account(s) with a quota checked"]
        if self.suspended:
            parts.append(f"{len(self.suspended)} suspended")
        if self.already_suspended:
            parts.append(f"{len(self.already_suspended)} already suspended")
        if self.warnings:
            parts.append(f"{len(self.warnings)} near the limit")
        if self.unmeasured:
            parts.append(f"{len(self.unmeasured)} not measurable")
        if self.failures:
            parts.append(f"{len(self.failures)} failed")
        if self.max_overshoot_bytes:
            parts.append(f"max overshoot {format_bytes(self.max_overshoot_bytes)}")
        return "quota enforcement: " + ", ".join(parts)


class QuotaEnforcer(Protocol):
    """The one engine operation a quota sweep needs."""

    def suspend_for_quota(self, account: Account, detail: str) -> Account: ...


def enforce(
    accounts: Sequence[Account],
    usages: UsageOverview,
    enforcer: QuotaEnforcer,
    *,
    warn_percent: int = DEFAULT_WARN_PERCENT,
    alert_percent: int = DEFAULT_ALERT_PERCENT,
    enabled: bool = True,
    sampled_at: datetime | None = None,
    previous_sample_at: datetime | None = None,
) -> QuotaReport:
    """Lock every account whose measured usage reached its quota."""
    if not enabled:
        return QuotaReport(skipped="quota_enforcement is false in the configuration")

    checked = 0
    breaches: list[QuotaBreach] = []
    suspended: list[str] = []
    already: list[str] = []
    unmeasured: list[str] = []
    warnings: list[str] = []
    failures: list[tuple[str, str]] = []

    for account in accounts:
        if account.status is AccountStatus.DELETED or account.quota_bytes is None:
            continue
        reading = reading_for(
            account,
            usages.for_account(account.id),
            warn_percent=warn_percent,
            alert_percent=alert_percent,
            measurable=usages.has_measurements,
            protocol_measured=usages.protocol_measured(account.protocol),
        )
        state = reading.state
        if state is QuotaState.UNKNOWN:
            unmeasured.append(account.username)
            continue
        checked += 1
        if state is QuotaState.WARNING:
            warnings.append(account.username)
            continue
        if state is not QuotaState.EXHAUSTED:
            continue
        breach = QuotaBreach(
            username=account.username,
            used_bytes=reading.used_bytes,
            quota_bytes=account.quota_bytes,
            reading=reading,
            sampled_at=sampled_at,
            previous_sample_at=previous_sample_at,
        )
        breaches.append(breach)
        if account.status is AccountStatus.SUSPENDED:
            # Either DEIZZEN already acted, or the administrator did; both are
            # reasons not to touch the host again.
            already.append(account.username)
            continue
        if account.status is not AccountStatus.ACTIVE:
            # An expired account is already revoked; nothing left to take away.
            already.append(account.username)
            continue
        try:
            enforcer.suspend_for_quota(account, breach.detail())
        except Exception as exc:  # one failure must not stop the sweep
            log.error("quota suspension failed for %s: %s", account.username, exc)
            failures.append((account.username, str(exc)))
            continue
        suspended.append(account.username)

    return QuotaReport(
        checked=checked,
        breaches=tuple(breaches),
        suspended=tuple(suspended),
        already_suspended=tuple(already),
        unmeasured=tuple(unmeasured),
        warnings=tuple(warnings),
        failures=tuple(failures),
        max_overshoot_bytes=max((breach.overshoot_bytes for breach in breaches), default=0),
        sampled_at=sampled_at,
        previous_sample_at=previous_sample_at,
    )


@dataclass(frozen=True)
class QuotaSummary:
    """Counts for the dashboard and the list screens."""

    warning: tuple[str, ...] = ()
    exhausted: tuple[str, ...] = ()
    unmeasured: tuple[str, ...] = ()


def summarise(
    accounts: Sequence[Account],
    usages: UsageOverview,
    *,
    warn_percent: int = DEFAULT_WARN_PERCENT,
    alert_percent: int = DEFAULT_ALERT_PERCENT,
) -> QuotaSummary:
    """Which accounts are near their quota and which are over it."""
    warning: list[str] = []
    exhausted: list[str] = []
    unmeasured: list[str] = []
    for account in accounts:
        if account.quota_bytes is None:
            continue
        reading = reading_for(
            account,
            usages.for_account(account.id),
            warn_percent=warn_percent,
            alert_percent=alert_percent,
            measurable=usages.has_measurements,
            protocol_measured=usages.protocol_measured(account.protocol),
        )
        state = reading.state
        if state is QuotaState.EXHAUSTED:
            exhausted.append(account.username)
        elif state is QuotaState.WARNING:
            warning.append(account.username)
        elif state is QuotaState.UNKNOWN:
            unmeasured.append(account.username)
    return QuotaSummary(
        warning=tuple(warning), exhausted=tuple(exhausted), unmeasured=tuple(unmeasured)
    )


__all__ = [
    "DEFAULT_ALERT_PERCENT",
    "DEFAULT_WARN_PERCENT",
    "QUOTA_SUSPEND_REASON",
    "QuotaBreach",
    "QuotaEnforcer",
    "QuotaReading",
    "QuotaReport",
    "QuotaState",
    "QuotaSummary",
    "enforce",
    "reading_for",
    "readings",
    "summarise",
]
