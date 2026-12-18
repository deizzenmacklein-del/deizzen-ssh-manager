"""Xray per-account usage: deltas, resets, restart identity and isolation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import cast
from zoneinfo import ZoneInfo

import pytest

from deizzen.accounts import AccountRepository, XrayAccountMapRepository
from deizzen.database import Database
from deizzen.models import Account, AccountStatus, Protocol, XrayAccountLink
from deizzen.proxy_usage import XrayUsageOutcome, record_xray_sample
from deizzen.xray import XrayBackend, XrayStats

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
UTC = ZoneInfo("UTC")
GIB = 1024**3


class FakeEngine:
    def __init__(self, stats: XrayStats) -> None:
        self.reading = stats

    def stats(self) -> XrayStats:
        return self.reading


def make_account(
    database: Database,
    username: str,
    protocol: Protocol,
    email: str,
    status: AccountStatus = AccountStatus.ACTIVE,
) -> Account:
    with database.session() as connection:
        account = AccountRepository(connection).add(username, NOW, protocol=protocol, status=status)
        XrayAccountMapRepository(connection).add(
            XrayAccountLink(
                account_id=account.id,
                protocol=protocol,
                email=email,
                inbound_tag=f"deizzen-{protocol.value}",
                created_at=NOW,
            )
        )
    return account


def sample(
    database: Database,
    stats: XrayStats,
    key: str = "sample-1",
    at: datetime = NOW,
) -> XrayUsageOutcome:
    with database.session() as connection:
        return record_xray_sample(
            connection,
            cast(XrayBackend, FakeEngine(stats)),
            sampled_at=at,
            tz=UTC,
            sample_key=key,
        )


def test_first_sample_records_upload_download_and_the_daily_ledger(
    database: Database,
) -> None:
    account = make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    outcome = sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="b1"))
    assert outcome.available
    assert outcome.total_down == 1000
    assert outcome.total_up == 200
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", Protocol.VLESS)
        assert stored.used_bytes == 1200
        assert stored.id == account.id
        row = connection.execute(
            "SELECT down_bytes, up_bytes FROM usage_daily WHERE account_id = ?", (account.id,)
        ).fetchone()
    assert (row["down_bytes"], row["up_bytes"]) == (1000, 200)


def test_a_repeat_sample_only_adds_the_increase(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="b1"))
    second = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (1500, 250)}, engine_id="b1"),
        key="sample-2",
    )
    assert second.total_down == 500
    assert second.total_up == 50
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", Protocol.VLESS)
    assert stored.used_bytes == 1750


def test_the_same_sample_key_adds_nothing(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    stats = XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="b1")
    first = sample(database, stats)
    second = sample(database, stats)
    assert not first.duplicate
    assert second.duplicate
    assert second.total_bytes == 0
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", Protocol.VLESS)
        samples = connection.execute("SELECT COUNT(*) FROM usage_samples").fetchone()[0]
    assert stored.used_bytes == 1200
    assert samples == 1


def test_an_engine_restart_counts_the_new_counter_from_zero(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="b1"))
    after = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (300, 100)}, engine_id="b2"),
        key="sample-2",
    )
    assert after.total_down == 300
    assert after.total_up == 100
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", Protocol.VLESS)
    assert stored.used_bytes == 1600


def test_a_counter_that_goes_backwards_is_a_reset_not_a_negative_delta(
    database: Database,
) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}))
    after = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (40, 10)}),
        key="sample-2",
    )
    assert after.total_down == 40
    assert after.total_up == 10


def test_identities_are_never_shared_between_accounts_or_protocols(
    database: Database,
) -> None:
    vless = make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    trojan = make_account(database, "alice", Protocol.TROJAN, "orbit-trojan-b")
    outcome = sample(
        database,
        XrayStats(
            True,
            {"orbit-vless-a": (10, 1), "orbit-trojan-b": (20, 2)},
            engine_id="b1",
        ),
    )
    assert outcome.total_down == 30
    with database.session() as connection:
        repository = AccountRepository(connection)
        assert repository.require("alice", Protocol.VLESS).used_bytes == 11
        assert repository.require("alice", Protocol.TROJAN).used_bytes == 22
        rows = connection.execute(
            "SELECT protocol, account_id, down_bytes FROM usage_daily ORDER BY protocol"
        ).fetchall()
    assert [(row["protocol"], row["account_id"], row["down_bytes"]) for row in rows] == [
        ("trojan", trojan.id, 20),
        ("vless", vless.id, 10),
    ]


def test_an_unmapped_engine_client_is_ignored(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    outcome = sample(
        database,
        XrayStats(
            True,
            {
                "orbit-vless-a": (10, 1),
                "hand-made": (9999, 9999),
            },
            engine_id="b1",
        ),
    )
    assert outcome.total_bytes == 11
    assert outcome.unmapped == 1


def test_a_deleted_account_is_not_attributed(database: Database) -> None:
    make_account(
        database,
        "alice",
        Protocol.VLESS,
        "orbit-vless-a",
        status=AccountStatus.DELETED,
    )
    outcome = sample(database, XrayStats(True, {"orbit-vless-a": (10, 1)}, engine_id="b1"))
    assert outcome.total_bytes == 0
    assert outcome.identities == 0


def test_unavailable_statistics_record_nothing(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    outcome = sample(database, XrayStats(False, {}, detail="API down"))
    assert not outcome.available
    assert "API down" in outcome.detail
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM usage_samples").fetchone()[0] == 0
        assert AccountRepository(connection).require("alice", Protocol.VLESS).used_bytes == 0


def test_the_overview_marks_only_collected_protocols_as_measured(
    database: Database,
) -> None:
    from deizzen import usage

    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (10, 1)}, engine_id="b1"))
    with database.session() as connection:
        accounts = AccountRepository(connection).list()
        overview = usage.overview(connection, accounts, NOW, UTC)
    assert overview.protocol_measured(Protocol.VLESS) is True
    assert overview.protocol_measured(Protocol.TROJAN) is True
    assert overview.protocol_measured(Protocol.SSH) is False
    account_usage = overview.for_account(accounts[0].id)
    assert account_usage is not None
    assert account_usage.quota_used.total_bytes == 11


@pytest.mark.parametrize("protocol", [Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS])
def test_every_proxy_family_is_measured(database: Database, protocol: Protocol) -> None:
    email = f"orbit-{protocol.value}-x"
    make_account(database, "alice", protocol, email)
    outcome = sample(database, XrayStats(True, {email: (5, 7)}, engine_id="b1"))
    assert outcome.total_bytes == 12
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", protocol)
    assert stored.used_bytes == 12


def test_a_one_second_engine_start_drift_is_not_a_restart(database: Database) -> None:
    """`statssys` has one-second resolution; a clock-boundary drift is normal.

    Recounting the whole cumulative counter here would inflate usage and could
    falsely exhaust a quota without any traffic at all.
    """
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="1000"))
    after = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (1500, 250)}, engine_id="1001"),
        key="sample-2",
    )
    assert after.total_down == 500
    assert after.total_up == 50
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice", Protocol.VLESS)
    assert stored.used_bytes == 1750


def test_a_real_engine_restart_is_still_counted_from_zero(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id="1000"))
    after = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (300, 100)}, engine_id="2000"),
        key="sample-2",
    )
    assert after.total_down == 300
    assert after.total_up == 100


def test_an_engine_identity_that_appears_later_does_not_recount(database: Database) -> None:
    make_account(database, "alice", Protocol.VLESS, "orbit-vless-a")
    sample(database, XrayStats(True, {"orbit-vless-a": (1000, 200)}, engine_id=""))
    after = sample(
        database,
        XrayStats(True, {"orbit-vless-a": (1500, 250)}, engine_id="1000"),
        key="sample-2",
    )
    assert after.total_down == 500
    assert after.total_up == 50
