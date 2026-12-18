"""The server-wide traffic ledger.

These tests pin the three honesty rules from the module: the first sample is a
baseline, a reset counter contributes nothing, and bytes are attributed to the
local day that observed them.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from deizzen.database import Database
from deizzen.system_monitor import InterfaceCounters
from deizzen.traffic import local_day, record_sample, summarise

UTC = ZoneInfo("UTC")
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
GB = 1024**3


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    return database


def counters(rx: int, tx: int, name: str = "eth0") -> InterfaceCounters:
    return InterfaceCounters(name=name, rx_bytes=rx, tx_bytes=tx)


def test_first_sample_only_records_a_baseline(db: Database) -> None:
    with db.session() as connection:
        report = record_sample(connection, [counters(10 * GB, 2 * GB)], NOW, UTC)
        summary = summarise(connection, NOW, UTC)
    assert report.baselined == ("eth0",)
    assert report.interfaces == 1
    assert summary.available is True
    assert summary.today.down_bytes == 0
    assert summary.lifetime.down_bytes == 0
    assert summary.interfaces == ()
    assert summary.detail


def test_second_sample_records_the_difference(db: Database) -> None:
    with db.session() as connection:
        record_sample(connection, [counters(10 * GB, 2 * GB)], NOW, UTC)
        report = record_sample(
            connection, [counters(11 * GB, 3 * GB)], NOW + timedelta(minutes=5), UTC
        )
        summary = summarise(connection, NOW + timedelta(minutes=5), UTC)
    assert report.baselined == ()
    assert summary.today.down_bytes == GB
    assert summary.today.up_bytes == GB
    assert summary.today.total_bytes == 2 * GB
    assert summary.lifetime.total_bytes == 2 * GB
    assert summary.interfaces == ("eth0",)


def test_a_reset_counter_contributes_nothing(db: Database) -> None:
    with db.session() as connection:
        record_sample(connection, [counters(10 * GB, 2 * GB)], NOW, UTC)
        report = record_sample(connection, [counters(1 * GB, 0)], NOW + timedelta(minutes=5), UTC)
        summary = summarise(connection, NOW + timedelta(minutes=5), UTC)
    assert report.resets == ("eth0",)
    assert summary.today.total_bytes == 0


def test_bytes_are_attributed_to_the_local_day_that_observed_them(db: Database) -> None:
    with db.session() as connection:
        record_sample(connection, [counters(0, 0)], NOW, UTC)
        # Next sample is after midnight: the delta belongs to the new day.
        later = datetime(2026, 1, 16, 1, 0, tzinfo=timezone.utc)
        record_sample(connection, [counters(5 * GB, 0)], later, UTC)
        summary = summarise(connection, later, UTC)
        old = summarise(connection, NOW, UTC)
    assert summary.today.down_bytes == 5 * GB
    assert old.today.down_bytes == 0
    assert summary.lifetime.down_bytes == 5 * GB


def test_a_new_month_starts_a_new_monthly_total(db: Database) -> None:
    january = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    february = datetime(2026, 2, 2, 12, 0, tzinfo=timezone.utc)
    with db.session() as connection:
        record_sample(connection, [counters(0, 0)], january, UTC)
        record_sample(connection, [counters(4 * GB, 0)], january + timedelta(hours=1), UTC)
        record_sample(connection, [counters(4 * GB, 0)], february, UTC)
        record_sample(connection, [counters(5 * GB, 0)], february + timedelta(hours=1), UTC)
        in_january = summarise(connection, january, UTC)
        in_february = summarise(connection, february + timedelta(hours=1), UTC)
    assert in_january.month.down_bytes == 4 * GB
    assert in_february.month.down_bytes == GB
    assert in_february.lifetime.down_bytes == 5 * GB


def test_loopback_is_ignored(db: Database) -> None:
    with db.session() as connection:
        report = record_sample(
            connection, [counters(1, 1, name="lo"), counters(5, 5, name="eth0")], NOW, UTC
        )
    assert report.interfaces == 1
    assert report.baselined == ("eth0",)


def test_samples_persist_across_connections(db: Database) -> None:
    with db.session() as connection:
        record_sample(connection, [counters(0, 0)], NOW, UTC)
        record_sample(connection, [counters(2 * GB, GB)], NOW + timedelta(seconds=30), UTC)
    # A fresh connection (a new process, in practice) still sees the ledger.
    with db.session() as connection:
        summary = summarise(connection, NOW + timedelta(seconds=30), UTC)
    assert summary.today.down_bytes == 2 * GB
    assert summary.last_sample is not None


def test_local_day_uses_the_configured_timezone() -> None:
    tokyo = ZoneInfo("Asia/Tokyo")
    late = datetime(2026, 1, 15, 23, 30, tzinfo=timezone.utc)
    assert local_day(late, UTC) == "2026-01-15"
    assert local_day(late, tokyo) == "2026-01-16"
