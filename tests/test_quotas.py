"""Quota states and the enforcement sweep.

The rules under test are the ones a customer would notice: an unlimited account
is never restricted, an account whose usage cannot be measured is never locked
on a guess, the sweep is safe to repeat, and one failure does not stop the rest.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest

from deizzen import quotas
from deizzen.models import QUOTA_SUSPEND_REASON, Account, AccountStatus, Protocol
from deizzen.quotas import QuotaReading, QuotaState
from deizzen.traffic import TrafficTotals
from deizzen.usage import AccountUsage, UsageOverview

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
GIB = 1024**3


def make_account(
    username: str = "alice",
    quota: int | None = GIB,
    used: int = 0,
    status: AccountStatus = AccountStatus.ACTIVE,
    protocol: Protocol = Protocol.SSH,
    account_id: int = 1,
) -> Account:
    return Account(
        id=account_id,
        username=username,
        protocol=protocol,
        status=status,
        created_at=NOW - timedelta(days=5),
        quota_bytes=quota,
        used_bytes=used,
        used_down_bytes=used,
        suspended_reason=QUOTA_SUSPEND_REASON if status is AccountStatus.SUSPENDED else "",
    )


def usage_for(account: Account, used: int = 0, measured: bool = True) -> AccountUsage:
    totals = TrafficTotals(down_bytes=used)
    return AccountUsage(
        account_id=account.id,
        username=account.username,
        today=totals,
        month=totals,
        lifetime=totals,
        quota_used=totals,
        last_sampled_at=NOW if measured else None,
    )


def overview(*usages: AccountUsage, unmeasured: tuple[Protocol, ...] = ()) -> UsageOverview:
    samples: dict[Protocol, datetime | None] = {}
    if unmeasured:
        samples[Protocol.SSH] = NOW
        samples.update(dict.fromkeys(unmeasured))
    return UsageOverview(
        usages=tuple(usages),
        collector_available=True,
        samples=1,
        protocol_samples=samples,
    )


def reading(used: int, quota: int | None = GIB, **kwargs: object) -> QuotaReading:
    return QuotaReading(quota_bytes=quota, used_bytes=used, **kwargs)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# States
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("used", "expected"),
    [
        (0, QuotaState.NORMAL),
        (500, QuotaState.NORMAL),
        (799, QuotaState.NORMAL),
        (800, QuotaState.WARNING),
        (899, QuotaState.WARNING),
        (900, QuotaState.WARNING),
        (999, QuotaState.WARNING),
        (1000, QuotaState.EXHAUSTED),
        (3000, QuotaState.EXHAUSTED),
    ],
)
def test_quota_states_follow_the_thresholds(used: int, expected: QuotaState) -> None:
    # A quota of 1000 bytes makes each boundary an exact percentage.
    assert reading(used, quota=1000).state is expected


def test_unlimited_accounts_are_never_warned_or_exhausted() -> None:
    unlimited = reading(10**15, quota=None)
    assert unlimited.state is QuotaState.NORMAL
    assert unlimited.percent is None
    assert unlimited.remaining_bytes is None
    assert unlimited.percent_label() == "unlimited"
    assert unlimited.remaining_label() == "unlimited"


def test_usage_that_cannot_be_measured_is_unknown_not_zero() -> None:
    unmeasured = reading(0, measured=False)
    assert unmeasured.state is QuotaState.UNKNOWN
    assert unmeasured.percent_label() == "not measured"
    assert unmeasured.threshold is None


def test_thresholds_are_configurable() -> None:
    early = reading(550, quota=1000, warn_percent=50, alert_percent=60)
    assert early.state is QuotaState.WARNING
    assert early.threshold == 50
    late = reading(650, quota=1000, warn_percent=50, alert_percent=60)
    assert late.threshold == 60
    assert reading(400, quota=1000, warn_percent=50).state is QuotaState.NORMAL


def test_remaining_and_percentage_are_clamped() -> None:
    over = reading(GIB * 2)
    assert over.remaining_bytes == 0
    assert over.percent_label() == "200%"
    assert reading(GIB // 4).percent_label() == "25%"


def test_reading_prefers_measured_usage_over_the_stored_counter() -> None:
    account = make_account(used=10)
    measured = usage_for(account, used=99)
    assert quotas.reading_for(account, measured).used_bytes == 99


def test_a_protocol_whose_collector_has_not_run_is_never_measured() -> None:
    proxy = make_account(protocol=Protocol.VLESS, used=GIB)
    result = quotas.reading_for(proxy, usage_for(proxy, used=GIB * 5), protocol_measured=False)
    assert result.state is QuotaState.UNKNOWN
    assert result.used_bytes == GIB * 5


# --------------------------------------------------------------------------- #
# Enforcement
# --------------------------------------------------------------------------- #


@dataclass
class RecordingEnforcer:
    """Stands in for the account service and records what it was asked to do."""

    suspended: list[tuple[Account, str]]

    def __init__(self) -> None:
        self.suspended = []

    def suspend_for_quota(self, account: Account, detail: str) -> Account:
        self.suspended.append((account, detail))
        return make_account(account.username, status=AccountStatus.SUSPENDED)


def test_an_exhausted_account_is_locked() -> None:
    over = make_account(used=GIB)
    enforcer = RecordingEnforcer()
    report = quotas.enforce([over], overview(usage_for(over, used=GIB)), enforcer)
    assert report.suspended == ("alice",)
    assert enforcer.suspended[0][0].username == "alice"
    assert "quota exhausted" in enforcer.suspended[0][1]
    assert "1 suspended" in report.summary()


def test_the_sweep_is_idempotent_for_an_account_already_suspended() -> None:
    over = make_account(used=GIB, status=AccountStatus.SUSPENDED)
    enforcer = RecordingEnforcer()
    report = quotas.enforce([over], overview(usage_for(over, used=GIB)), enforcer)
    assert enforcer.suspended == []
    assert report.already_suspended == ("alice",)


def test_unrelated_accounts_are_not_touched() -> None:
    over = make_account("alice", used=GIB, account_id=1)
    fine = make_account("bob", used=10, account_id=2)
    unlimited = make_account("carol", quota=None, used=GIB * 9, account_id=3)
    enforcer = RecordingEnforcer()
    report = quotas.enforce(
        [over, fine, unlimited],
        overview(
            usage_for(over, used=GIB), usage_for(fine, used=10), usage_for(unlimited, used=GIB * 9)
        ),
        enforcer,
    )
    assert [account.username for account, _ in enforcer.suspended] == ["alice"]
    assert report.checked == 2  # the unlimited account has no quota to check


def test_an_unmeasured_protocol_is_never_locked() -> None:
    proxy = make_account("proxy", protocol=Protocol.VLESS, used=GIB)
    enforcer = RecordingEnforcer()
    report = quotas.enforce(
        [proxy],
        overview(usage_for(proxy, used=GIB), unmeasured=(Protocol.VLESS,)),
        enforcer,
    )
    assert enforcer.suspended == []
    assert report.unmeasured == ("proxy",)
    assert "not measurable" in report.summary()


def test_an_expired_account_is_left_alone() -> None:
    expired = make_account(used=GIB, status=AccountStatus.EXPIRED)
    enforcer = RecordingEnforcer()
    report = quotas.enforce([expired], overview(usage_for(expired, used=GIB)), enforcer)
    assert enforcer.suspended == []
    assert report.already_suspended == ("alice",)


def test_a_failure_does_not_stop_the_sweep() -> None:
    first = make_account("alice", used=GIB, account_id=1)
    second = make_account("bob", used=GIB, account_id=2)

    class FlakyEnforcer(RecordingEnforcer):
        def suspend_for_quota(self, account: Account, detail: str) -> Account:
            if account.username == "alice":
                raise RuntimeError("engine removal failed")
            return super().suspend_for_quota(account, detail)

    enforcer = FlakyEnforcer()
    report = quotas.enforce(
        [first, second],
        overview(usage_for(first, used=GIB), usage_for(second, used=GIB)),
        enforcer,
    )
    assert report.failures[0][0] == "alice"
    assert report.suspended == ("bob",)


def test_enforcement_can_be_disabled() -> None:
    over = make_account(used=GIB)
    enforcer = RecordingEnforcer()
    report = quotas.enforce([over], overview(usage_for(over, used=GIB)), enforcer, enabled=False)
    assert enforcer.suspended == []
    assert "quota_enforcement is false" in report.skipped
    assert report.summary().startswith("quota enforcement skipped")


def test_no_quotas_means_nothing_to_do() -> None:
    account = make_account(quota=None)
    report = quotas.enforce([account], overview(usage_for(account)), RecordingEnforcer())
    assert report.checked == 0
    assert report.summary() == "quota enforcement: no account has a quota"


def test_near_quota_accounts_are_reported_as_warnings() -> None:
    near = make_account(used=int(GIB * 0.85))
    enforcer = RecordingEnforcer()
    report = quotas.enforce([near], overview(usage_for(near, used=int(GIB * 0.85))), enforcer)
    assert report.warnings == ("alice",)
    assert enforcer.suspended == []
    assert "near the limit" in report.summary()


def test_summarise_counts_warning_exhausted_and_unmeasured() -> None:
    over = make_account("alice", used=GIB, account_id=1)
    near = make_account("bob", used=int(GIB * 0.85), account_id=2)
    proxy = make_account("carol", protocol=Protocol.VLESS, used=1, account_id=3)
    plain = make_account("dave", quota=None, account_id=4)
    summary = quotas.summarise(
        [over, near, proxy, plain],
        overview(
            usage_for(over, used=GIB),
            usage_for(near, used=int(GIB * 0.85)),
            usage_for(proxy, used=1),
            usage_for(plain, used=1),
            unmeasured=(Protocol.VLESS,),
        ),
    )
    assert summary.exhausted == ("alice",)
    assert summary.warning == ("bob",)
    assert summary.unmeasured == ("carol",)


def test_readings_cover_every_account(database: object) -> None:
    accounts = [make_account("alice", account_id=1), make_account("bob", account_id=2)]
    result = quotas.readings(accounts, overview(usage_for(accounts[0], used=GIB)))
    assert set(result) == {1, 2}
    assert result[1].state is QuotaState.EXHAUSTED
    assert result[2].state is QuotaState.NORMAL


def test_stored_usage_stays_measurable_when_the_latest_sample_failed() -> None:
    """A failed collection run must not turn a measured quota back into UNKNOWN."""
    account = make_account(used=GIB)
    stored = usage_for(account, used=GIB)
    overview_with_failed_sampler = UsageOverview(
        usages=(stored,),
        collector_available=False,
        collector_detail="ss: not found",
        samples=3,
    )
    assert overview_with_failed_sampler.has_measurements
    reading = quotas.reading_for(
        account, stored, measurable=overview_with_failed_sampler.has_measurements
    )
    assert reading.state is QuotaState.EXHAUSTED
    report = quotas.enforce([account], overview_with_failed_sampler, RecordingEnforcer())
    assert report.suspended == ("alice",)


def test_an_account_never_measured_is_still_unknown() -> None:
    account = make_account(used=0)
    overview_without_history = UsageOverview(
        usages=(usage_for(account, used=0, measured=False),), collector_available=True
    )
    assert not overview_without_history.has_measurements
    report = quotas.enforce([account], overview_without_history, RecordingEnforcer())
    assert report.unmeasured == ("alice",)


def test_a_breach_reports_measured_overshoot_and_sample_latency() -> None:
    over = make_account(used=GIB + 50 * 1024**2)
    enforcer = RecordingEnforcer()
    report = quotas.enforce(
        [over],
        overview(usage_for(over, used=GIB + 50 * 1024**2)),
        enforcer,
        sampled_at=NOW,
        previous_sample_at=NOW - timedelta(seconds=60),
    )
    breach = report.breaches[0]
    assert breach.overshoot_bytes == 50 * 1024**2
    assert breach.enforced_after_seconds == 60
    assert "50.0 MiB over quota" in breach.detail()
    assert "detected 60s after the previous sample" in breach.detail()
    assert report.max_overshoot_bytes == 50 * 1024**2
    assert "max overshoot 50.0 MiB" in report.summary()
    assert enforcer.suspended[0][1] == breach.detail()


def test_without_a_previous_sample_no_latency_is_claimed() -> None:
    over = make_account(used=GIB + 1)
    report = quotas.enforce(
        [over],
        overview(usage_for(over, used=GIB + 1)),
        RecordingEnforcer(),
        sampled_at=NOW,
    )
    assert report.breaches[0].enforced_after_seconds is None
    assert "detected" not in report.breaches[0].detail()
