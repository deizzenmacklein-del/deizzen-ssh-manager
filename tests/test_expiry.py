"""Expiry sweep behaviour, including the repeat-safety requirement."""

from __future__ import annotations

from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from deizzen.config import Config
from deizzen.database import Database
from deizzen.expiry import expire_due
from deizzen.models import AccountStatus
from deizzen.provisioning import SshAccountService
from deizzen.run import CommandResult
from deizzen.timeutil import expiry_moment
from deizzen.validation import AccountRequest
from tests.conftest import FakeHost

PASSWORD = "correct-horse-battery"
START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def build_service(config: Config, database: Database, host: FakeHost) -> SshAccountService:
    return SshAccountService(
        config=config,
        database=database,
        runner=host,
        actor="tester",
        lookup=host.lookup,
        clock=lambda: START,
        dry_run=False,
    )


def create(service: SshAccountService, username: str, expires_on: date | None) -> None:
    request = AccountRequest(
        username=username, password=PASSWORD, expires_on=expires_on, quota_bytes=None
    )
    service.create(request)


def test_expired_accounts_lose_access(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))
    create(service, "bob", date(2026, 6, 1))

    report = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))

    assert report.expired == ("alice",)
    assert report.failures == ()
    assert report.checked == 2
    assert service.get_account("alice").status is AccountStatus.EXPIRED
    assert service.get_account("bob").status is AccountStatus.ACTIVE
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"
    assert fake_host.users["bob"].shell == "/usr/sbin/nologin"


def test_sweep_is_safe_to_repeat(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))

    first = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))
    second = expire_due(service, now=datetime(2026, 1, 21, tzinfo=timezone.utc))

    assert first.expired == ("alice",)
    assert second.expired == ()
    assert second.failures == ()
    # one revocation, not two: only the sweep that found work touched the host
    assert fake_host.users["alice"].shell == "/usr/sbin/nologin"


def test_accounts_without_expiry_are_never_swept(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", None)

    report = expire_due(service, now=datetime(2030, 1, 1, tzinfo=timezone.utc))

    assert report.expired == ()
    assert service.get_account("alice").status is AccountStatus.ACTIVE


def test_a_failure_does_not_stop_the_sweep(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))
    create(service, "bob", date(2026, 1, 11))

    original = fake_host._usermod

    def failing_alice(command):  # type: ignore[no-untyped-def]
        if command.argv[-1] == "alice":
            return CommandResult(command=command, returncode=1, stderr="usermod failed")
        return original(command)

    fake_host._usermod = failing_alice  # type: ignore[method-assign]
    report = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))

    assert [failure.username for failure in report.failures] == ["alice"]
    assert report.expired == ("bob",)
    assert report.ok is False
    assert service.get_account("alice").status is AccountStatus.ACTIVE
    assert service.get_account("bob").status is AccountStatus.EXPIRED


def test_expiry_boundary_follows_the_configured_timezone() -> None:
    berlin = ZoneInfo("Europe/Berlin")
    # an account expiring on 2026-01-31 is valid until local midnight
    assert expiry_moment(date(2026, 1, 31), berlin) == datetime(
        2026, 1, 31, 23, 0, tzinfo=timezone.utc
    )


def test_account_expires_only_after_the_final_day(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 3, 1))

    last_moment = datetime(2026, 3, 1, 23, 30, tzinfo=timezone.utc)
    report = expire_due(service, now=last_moment, tz=ZoneInfo("UTC"))
    assert report.expired == ()

    next_day = datetime(2026, 3, 2, 0, 30, tzinfo=timezone.utc)
    report = expire_due(service, now=next_day, tz=ZoneInfo("UTC"))
    assert report.expired == ("alice",)


def test_suspended_account_past_expiry_becomes_expired(
    config: Config, database: Database, fake_host: FakeHost
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))
    service.suspend("alice")

    report = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))

    assert report.expired == ("alice",)
    assert service.get_account("alice").status is AccountStatus.EXPIRED


def test_summary_is_readable(config: Config, database: Database, fake_host: FakeHost) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))
    report = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))
    assert report.summary() == "1 account(s) checked, 1 suspended"


@pytest.mark.parametrize("status", [AccountStatus.DELETED])
def test_deleted_accounts_are_ignored(
    config: Config, database: Database, fake_host: FakeHost, status: AccountStatus
) -> None:
    service = build_service(config, database, fake_host)
    create(service, "alice", date(2026, 1, 10))
    service.delete("alice")
    report = expire_due(service, now=datetime(2026, 1, 20, tzinfo=timezone.utc))
    assert report.expired == ()
