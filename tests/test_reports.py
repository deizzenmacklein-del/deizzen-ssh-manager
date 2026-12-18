"""Report screens: aggregates that come from records, never from guesses."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from deizzen import quotas, reports
from deizzen.accounts import AccountRepository
from deizzen.audit import OperationLog, OperationResult
from deizzen.console import PLAIN
from deizzen.database import Database
from deizzen.models import Account, AccountStatus, Protocol, Transport
from deizzen.protocols import REGISTRY, PortReading, ProtocolStatus
from deizzen.proxy_sessions import AccountSessions, ProxySessionsReading
from deizzen.services import ServiceState, ServiceStatus
from deizzen.sessions import LoginSession, SessionReading
from deizzen.traffic import TrafficSummary, TrafficTotals
from deizzen.usage import AccountUsage, UsageOverview
from deizzen.xray import XrayOnline, XrayOnlineIP


def flat_text(text: str) -> str:
    """Collapse a framed report into one line so a wrapped phrase can be found."""
    return " ".join(text.replace("|", " ").replace("│", " ").split())


UTC = ZoneInfo("UTC")
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
WIDTH = 78


def make_accounts(database: Database) -> list[Account]:
    with database.session() as connection:
        repository = AccountRepository(connection)
        repository.add("alice", NOW - timedelta(days=2), expires_on=NOW.date() + timedelta(days=3))
        repository.add("bob", NOW - timedelta(days=40), expires_on=NOW.date() + timedelta(days=90))
        suspended = repository.add("carol", NOW - timedelta(days=10))
        repository.set_status(suspended.id, AccountStatus.SUSPENDED)
        gone = repository.add("dave", NOW - timedelta(days=60))
        repository.set_status(gone.id, AccountStatus.DELETED)
        return [
            account for account in repository.list() if account.status is not AccountStatus.DELETED
        ]


def test_engagement_counts_records_and_sessions(database: Database) -> None:
    accounts = make_accounts(database)
    sessions = SessionReading(
        sessions=(LoginSession(user="alice", terminal="pts/0"),), available=True
    )
    with database.session() as connection:
        engagement = reports.engagement_summary(connection, accounts, sessions, NOW, UTC)
    assert engagement.managed == 3
    assert engagement.active == 2
    assert engagement.suspended == 1
    assert engagement.online_accounts == 1
    assert engagement.created_7d == 1  # only alice was created recently
    assert engagement.created_30d == 2  # alice and carol
    assert engagement.by_protocol[Protocol.SSH] == 3


def test_engagement_counts_renewals_from_operations(database: Database) -> None:
    accounts = make_accounts(database)
    with database.session() as connection:
        log = OperationLog(connection)
        first = log.start("alice", "renew", when=NOW - timedelta(days=3))
        log.finish(first, OperationResult.SUCCEEDED, when=NOW - timedelta(days=3))
        failed = log.start("bob", "renew", when=NOW - timedelta(days=2))
        log.finish(failed, OperationResult.FAILED, when=NOW - timedelta(days=2))
        old = log.start("bob", "renew", when=NOW - timedelta(days=90))
        log.finish(old, OperationResult.SUCCEEDED, when=NOW - timedelta(days=90))
        engagement = reports.engagement_summary(connection, accounts, SessionReading(), NOW, UTC)
    assert engagement.renewals_30d == 1


def test_engagement_counts_accounts_expiring_soon(database: Database) -> None:
    accounts = make_accounts(database)
    with database.session() as connection:
        engagement = reports.engagement_summary(connection, accounts, SessionReading(), NOW, UTC)
    assert engagement.expiring_7d == 1  # alice expires in three days


def test_engagement_without_a_session_source_counts_nothing_online(database: Database) -> None:
    accounts = make_accounts(database)
    with database.session() as connection:
        engagement = reports.engagement_summary(connection, accounts, SessionReading(), NOW, UTC)
    assert engagement.online_accounts == 0


def test_render_engagement_shows_every_section(database: Database) -> None:
    accounts = make_accounts(database)
    with database.session() as connection:
        engagement = reports.engagement_summary(connection, accounts, SessionReading(), NOW, UTC)
    text = reports.render_engagement(engagement, PLAIN, WIDTH)
    assert "ACCOUNT ENGAGEMENT SUMMARY" in text
    assert "PROTOCOL DISTRIBUTION" in text
    assert "ACTIVITY (FROM STORED RECORDS)" in text
    assert "Managed accounts          : 3" in text
    assert "not a count of physical devices" in text
    for line in text.splitlines():
        assert len(line) <= WIDTH


def test_render_sessions_explains_an_unavailable_source() -> None:
    text = reports.render_sessions(
        SessionReading(available=False, detail="who is not installed"), [], UTC, PLAIN, WIDTH
    )
    assert "could not be read" in text
    assert "who is not installed" in text


def test_render_sessions_marks_accounts_and_other_users() -> None:
    accounts = [
        Account(
            id=1,
            username="alice",
            protocol=Protocol.SSH,
            status=AccountStatus.ACTIVE,
            created_at=NOW,
        )
    ]
    reading = SessionReading(
        sessions=(
            LoginSession(user="alice", terminal="pts/0", source="203.0.113.10"),
            LoginSession(user="root", terminal="pts/1"),
        ),
        available=True,
    )
    text = reports.render_sessions(reading, accounts, UTC, PLAIN, WIDTH)
    assert "managed" in text
    assert "not a managed account" in text
    assert "203.0.113.10" in text


def test_render_bandwidth_never_invents_per_account_usage() -> None:
    accounts = [
        Account(
            id=1,
            username="alice",
            protocol=Protocol.SSH,
            status=AccountStatus.ACTIVE,
            created_at=NOW,
            quota_bytes=10 * 1024**3,
        )
    ]
    empty = TrafficSummary(
        today=TrafficTotals(), month=TrafficTotals(), lifetime=TrafficTotals(), available=False
    )
    overview = UsageOverview(collector_available=False)
    readings = {1: quotas.reading_for(accounts[0], None, measurable=False)}
    text = reports.render_bandwidth(empty, accounts, overview, readings, UTC, PLAIN, WIDTH)
    assert "not measured yet" in text
    assert "10.0 GiB" in text
    assert "not measured" in text  # the Used column
    assert "UNKNOWN" in text  # a quota on unmeasured usage is never "NORMAL"
    assert "never divided between accounts" in flat_text(text)


def test_render_bandwidth_shows_measured_totals() -> None:
    traffic = TrafficSummary(
        today=TrafficTotals(down_bytes=1024**3, up_bytes=1024**2),
        month=TrafficTotals(down_bytes=2 * 1024**3, up_bytes=1024**2),
        lifetime=TrafficTotals(down_bytes=3 * 1024**3, up_bytes=1024**2),
        interfaces=("eth0",),
        last_sample=NOW,
        available=True,
    )
    text = reports.render_bandwidth(traffic, [], UsageOverview(samples=1), {}, UTC, PLAIN, WIDTH)
    assert "1.0 GiB" in text
    assert "3.0 GiB" in text
    assert "eth0" in text
    assert "not measured yet" not in text
    assert "SERVER BANDWIDTH" in text
    assert "ACCOUNT BANDWIDTH" in text


def test_render_bandwidth_shows_measured_account_usage() -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.SSH,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
        quota_bytes=4 * 1024**3,
        used_bytes=1024**3,
        used_down_bytes=1024**3,
    )
    usage = AccountUsage(
        account_id=1,
        username="alice",
        today=TrafficTotals(down_bytes=1024**3),
        month=TrafficTotals(down_bytes=1024**3),
        lifetime=TrafficTotals(down_bytes=1024**3),
        quota_used=TrafficTotals(down_bytes=1024**3),
        last_sampled_at=NOW,
    )
    overview = UsageOverview(
        usages=(usage,), collector_available=True, samples=2, last_sample_at=NOW
    )
    readings = {1: quotas.reading_for(account, usage)}
    empty = TrafficSummary(today=TrafficTotals(), month=TrafficTotals(), lifetime=TrafficTotals())
    text = reports.render_bandwidth(empty, [account], overview, readings, UTC, PLAIN, WIDTH)
    assert "25%" in flat_text(text)
    assert "1.0 GiB" in flat_text(text)
    assert "3.0 GiB" in text  # remaining
    assert "NORMAL" in text
    assert "2 sample(s)" in text


def test_render_account_usage_lists_the_history() -> None:
    account = Account(
        id=7,
        username="alice",
        protocol=Protocol.SSH,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
        quota_bytes=2 * 1024**3,
        used_bytes=2 * 1024**3,
        used_down_bytes=2 * 1024**3,
    )
    usage = AccountUsage(
        account_id=7,
        username="alice",
        today=TrafficTotals(down_bytes=100),
        month=TrafficTotals(down_bytes=200),
        lifetime=TrafficTotals(down_bytes=300, up_bytes=50),
        quota_used=TrafficTotals(down_bytes=2 * 1024**3),
        last_sampled_at=NOW,
        history=(),
    )
    reading = quotas.reading_for(account, usage)
    text = reports.render_account_usage(account, usage, reading, UTC, PLAIN, WIDTH)
    flat = flat_text(text)
    assert "USAGE - ALICE" in text
    assert "EXHAUSTED" in text
    assert "Download (all time)" in flat
    assert "300 B" in flat


def test_protocol_detail_states_the_capability_honestly() -> None:
    spec = REGISTRY[0]
    status = ProtocolStatus(
        spec=spec,
        service=ServiceStatus("ssh", "SSH", ServiceState.RUNNING, "active"),
        accounts=2,
        port=PortReading(port=22, source="sshd_config"),
        active=True,
        sessions=1,
    )
    text = reports.render_protocol_detail(status, PLAIN, WIDTH)
    flat = flat_text(text)
    assert "SSH MANAGEMENT" in text
    assert "Create, renew, suspend" in flat
    assert "ACTIVE" in text


def test_protocol_detail_uses_the_dashboard_vocabulary() -> None:
    spec = next(entry for entry in REGISTRY if entry.key.value == "vless")
    unknown = ProtocolStatus(
        spec=spec,
        service=ServiceStatus("xray", "VLESS", ServiceState.UNKNOWN, "systemctl is missing"),
        accounts=0,
        port=PortReading(port=443, source="default"),
        active=False,
    )
    text = reports.render_protocol_detail(unknown, PLAIN, WIDTH)
    # "could not be read" must not be printed as "not running".
    assert "UNKNOWN" in text
    assert "INACTIVE" not in text
    assert "systemctl is missing" in text


def test_protocol_detail_describes_the_proxy_management_path() -> None:
    spec = next(entry for entry in REGISTRY if entry.key.value == "trojan")
    status = ProtocolStatus(
        spec=spec,
        service=ServiceStatus("xray", "Trojan", ServiceState.NOT_INSTALLED, "no unit file"),
        accounts=0,
        port=PortReading(port=443, source="default"),
        active=False,
    )
    text = reports.render_protocol_detail(status, PLAIN, WIDTH)
    flat = flat_text(text)
    assert "INACTIVE" in text
    assert "TROJAN MANAGEMENT menu" in flat
    assert "reachable Xray API" in flat
    assert "no unit file" in text


def test_proxy_sessions_are_listed_from_the_engine() -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.VLESS,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
    )
    proxy = ProxySessionsReading(
        True,
        accounts=(
            AccountSessions(
                account=account,
                email="orbit-vless-alice",
                online=XrayOnline(
                    True,
                    email="orbit-vless-alice",
                    count=2,
                    ips=(XrayOnlineIP("203.0.113.7", NOW),),
                ),
            ),
        ),
    )
    text = reports.render_sessions(
        SessionReading(sessions=(), available=True), [], UTC, PLAIN, WIDTH, proxy=proxy
    )
    flat = flat_text(text)
    assert "PROXY SESSIONS (XRAY)" in flat
    assert "orbit" not in flat  # the engine identity is internal
    assert "alice" in flat
    assert "203.0.113.7" in flat
    assert "2 authenticated Xray session" in flat


def test_an_unreadable_proxy_source_is_not_shown_as_zero() -> None:
    proxy = ProxySessionsReading(False, detail="connection refused")
    text = reports.render_sessions(
        SessionReading(sessions=(), available=True), [], UTC, PLAIN, WIDTH, proxy=proxy
    )
    assert "could not be read" in flat_text(text)
    assert "connection refused" in flat_text(text)


def test_the_ssh_transport_split_is_shown_only_when_configured() -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.SSH,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
    )
    usage = AccountUsage(
        account_id=1,
        username="alice",
        today=TrafficTotals(down_bytes=400, up_bytes=0),
        month=TrafficTotals(down_bytes=400, up_bytes=0),
        lifetime=TrafficTotals(down_bytes=400, up_bytes=0),
        quota_used=TrafficTotals(down_bytes=400, up_bytes=0),
        today_by_transport={
            Transport.SSH: TrafficTotals(down_bytes=100, up_bytes=0),
            Transport.SSH_WS: TrafficTotals(down_bytes=300, up_bytes=0),
        },
    )
    overview = UsageOverview(
        usages=(usage,),
        samples=1,
        ssh_ws_available=True,
        ssh_ws_rows=1,
        ssh_ws_detail="port 10022",
    )
    text = reports.render_bandwidth(
        TrafficSummary(
            today=TrafficTotals(), month=TrafficTotals(), lifetime=TrafficTotals(), available=False
        ),
        [account],
        overview,
        {1: quotas.reading_for(account, usage)},
        UTC,
        PLAIN,
        WIDTH,
    )
    flat = flat_text(text)
    assert "SSH TRANSPORT SPLIT (MEASURED)" in flat
    assert "100 B" in flat
    assert "300 B" in flat
    assert "port 10022" in flat


def test_without_a_dedicated_listener_the_bandwidth_screen_states_the_limitation() -> None:
    text = reports.render_bandwidth(
        TrafficSummary(
            today=TrafficTotals(), month=TrafficTotals(), lifetime=TrafficTotals(), available=False
        ),
        [],
        UsageOverview(samples=1),
        {},
        UTC,
        PLAIN,
        WIDTH,
    )
    assert "counted as SSH" in flat_text(text)
    assert "ORB-002" in flat_text(text)
