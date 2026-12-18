"""Per-account traffic measurement.

The parser is tested against output captured from a real Ubuntu host, including
the continuation line iproute2 prints for ``-i``, an IPv6 socket, a socket with
no counters and a line it cannot understand. The ledger tests prove the rules
that keep the numbers honest: a first sighting counts in full, a repeat sample
adds only the increase, a replayed sample adds nothing, a reused 4-tuple is not
counted twice, and two accounts never share traffic.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from deizzen import usage
from deizzen.accounts import AccountRepository, SshAccountMapRepository
from deizzen.database import Database
from deizzen.models import Account, AccountStatus, Protocol, SshAccountLink, Transport
from deizzen.run import CommandResult
from tests.conftest import FakeHost

UTC = ZoneInfo("UTC")
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)

#: Captured from ``ss -H -t -n -p -i`` on Ubuntu 22.04 (iproute2 5.15) while a
#: real SSH session was open: the server side first, then the client side.
SS_SESSION = (
    # Verbatim iproute2 output: long lines are the evidence, not a style choice.
    'ESTAB 0      0                 127.0.0.1:2222             127.0.0.1:51858 users:(("sshd",pid=5461,fd=4),("sshd",pid=5450,fd=4))\n'  # noqa: E501
    "\t cubic wscale:10,10 rto:204 rtt:0.09/0.118 ato:40 mss:65483 pmtu:65535 rcvmss:1384 advmss:65483 cwnd:598 ssthresh:598 bytes_sent:4936606 bytes_acked:4936606 bytes_received:4993 segs_out:15791 segs_in:6361 data_segs_out:15786 data_segs_in:91 send 3480785244444bps lastsnd:9492 lastrcv:9496 lastack:9496\n"  # noqa: E501
    'ESTAB 0      0                 127.0.0.1:51858            127.0.0.1:2222  users:(("ssh",pid=5449,fd=3))\n'  # noqa: E501
    "\t ts sack cubic wscale:10,10 rto:204 rtt:0.025/0.014 ato:40 mss:40448 pmtu:65535 rcvmss:10772 advmss:65483 cwnd:10 bytes_sent:4993 bytes_acked:4994 bytes_received:4936606 segs_out:6361 segs_in:15792 data_segs_out:91 data_segs_in:15786\n"  # noqa: E501
)

#: Captured IPv6 rendering plus a socket the kernel reported no counters for
#: (the shape a TIME-WAIT entry has) and a line that is not a socket at all.
SS_ODDITIES = (
    'ESTAB      0      0                     [::1]:2222                 [::1]:51446 users:(("sshd",pid=6200,fd=5))\n'  # noqa: E501
    "\t cubic wscale:10,10 bytes_acked:1000 bytes_received:2000\n"
    "TIME-WAIT  0      0               127.0.0.1:46158       185.125.190.83:80\n"
    "\n"
    "not a socket line at all\n"
)


@dataclass
class FakeProcess:
    """What ``/proc/<pid>/status`` would say about a pid."""

    uid: int
    name: str = "sshd"


def owner_map(processes: dict[int, FakeProcess]) -> Callable[[int], FakeProcess | None]:
    def owner(pid: int) -> FakeProcess | None:
        return processes.get(pid)

    return owner


def make_account(
    database: Database,
    username: str = "alice",
    uid: int = 1001,
    quota_bytes: int | None = None,
) -> Account:
    with database.session() as connection:
        account = AccountRepository(connection).add(
            username, NOW - timedelta(days=1), quota_bytes=quota_bytes
        )
        SshAccountMapRepository(connection).upsert(
            SshAccountLink(account_id=account.id, linux_uid=uid)
        )
    return account


def socket_line(
    local: str = "10.0.0.5:22",
    peer: str = "198.51.100.7:41000",
    down: int = 0,
    up: int = 0,
    pid: int = 5461,
    name: str = "sshd",
) -> str:
    """One ``ss`` record plus its tcp_info continuation line."""
    header = f'ESTAB 0 0 {local} {peer} users:(("{name}",pid={pid},fd=4))'
    info = f"\t bytes_acked:{down} bytes_received:{up}"
    return f"{header}\n{info}\n"


def sample(
    database: Database,
    sockets: list[usage.AttributedSocket],
    *,
    at: datetime = NOW,
    key: str | None = None,
    boot_id: str = "boot-1",
    seen: tuple[str, ...] = (),
) -> usage.SampleOutcome:
    with database.session() as connection:
        return usage.record_sample(
            connection,
            sockets,
            sampled_at=at,
            tz=UTC,
            boot_id=boot_id,
            sample_key=key,
            seen_connections=seen,
        )


def attributed(
    database: Database,
    text: str,
    ssh_port: int = 22,
    ssh_ws_listener_port: int | None = None,
) -> list[usage.AttributedSocket]:
    """Attribute one captured ``ss`` snapshot using a simulated /proc."""
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    snapshot = usage.parse_ss(text)
    processes = {5461: FakeProcess(uid=1001), 6200: FakeProcess(uid=1001)}
    result = usage.attribute(
        snapshot,
        by_uid,
        ssh_port,
        owner=owner_map(processes),
        ssh_ws_listener_port=ssh_ws_listener_port,
    )
    return list(result.sockets)


# --------------------------------------------------------------------------- #
# Parsing what the kernel reported
# --------------------------------------------------------------------------- #


def test_parse_ss_reads_endpoints_processes_and_counters() -> None:
    snapshot = usage.parse_ss(SS_SESSION)
    assert snapshot.skipped == 0
    assert len(snapshot.sockets) == 2
    server = snapshot.sockets[0]
    assert server.state == "ESTAB"
    assert server.local == usage.Endpoint("127.0.0.1", 2222)
    assert server.peer == usage.Endpoint("127.0.0.1", 51858)
    assert server.down_bytes == 4936606
    assert server.up_bytes == 4993
    assert [process.pid for process in server.processes] == [5461, 5450]
    assert server.processes[0].name == "sshd"


def test_parse_ss_handles_ipv6_and_a_socket_without_counters() -> None:
    snapshot = usage.parse_ss(SS_ODDITIES)
    assert len(snapshot.sockets) == 2
    ipv6 = snapshot.sockets[0]
    assert ipv6.local == usage.Endpoint("::1", 2222)
    assert ipv6.local.label() == "[::1]:2222"
    assert ipv6.measured
    time_wait = snapshot.sockets[1]
    assert not time_wait.measured
    assert snapshot.skipped == 1  # the line that is not a socket


def test_parse_ss_of_empty_output_is_empty_not_an_error() -> None:
    snapshot = usage.parse_ss("")
    assert snapshot.sockets == ()
    assert snapshot.skipped == 0


def test_read_sockets_reports_a_missing_ss(fake_host: FakeHost) -> None:
    fake_host.ss_missing = True
    reading = usage.read_sockets(fake_host)
    assert not reading.available
    assert "ss: not found" in reading.detail


def test_read_sockets_returns_the_snapshot(fake_host: FakeHost) -> None:
    fake_host.ss_output = SS_SESSION
    reading = usage.read_sockets(fake_host)
    assert reading.available
    assert len(reading.sockets) == 2


# --------------------------------------------------------------------------- #
# Attribution
# --------------------------------------------------------------------------- #


def test_attribute_matches_the_session_process_uid(database: Database) -> None:
    account = make_account(database, uid=1001)
    sockets = attributed(database, SS_SESSION, ssh_port=2222)
    assert len(sockets) == 1
    assert sockets[0].username == "alice"
    assert sockets[0].account_id == account.id
    assert sockets[0].uid == 1001


def test_attribute_ignores_the_client_side_and_other_processes(database: Database) -> None:
    make_account(database, uid=1001)
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    snapshot = usage.parse_ss(SS_SESSION)
    # The client socket's process is "ssh" and its local port is not the SSH port.
    result = usage.attribute(snapshot, by_uid, 2222, owner=owner_map({5461: FakeProcess(uid=1001)}))
    assert result.attributed == 1
    assert result.foreign == 1


def test_attribute_needs_root_for_the_owners(database: Database) -> None:
    make_account(database, uid=1001)
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    # Without root, ss lists no processes at all.
    blind = usage.parse_ss(
        "ESTAB 0 0 10.0.0.5:22 198.51.100.7:41000\n\t bytes_acked:10 bytes_received:20"
    )
    result = usage.attribute(blind, by_uid, 22, owner=owner_map({}))
    assert result.attributed == 0
    assert result.blind
    assert "requires root" in result.detail


def test_deleted_accounts_are_not_attributed(database: Database) -> None:
    account = make_account(database, uid=1001)
    with database.session() as connection:
        AccountRepository(connection).set_status(account.id, AccountStatus.DELETED)
        assert usage.accounts_by_uid(connection) == {}


# --------------------------------------------------------------------------- #
# The ledger
# --------------------------------------------------------------------------- #


def test_first_sample_counts_the_whole_connection(database: Database) -> None:
    make_account(database)
    sockets = attributed(database, socket_line(down=500, up=100))
    outcome = sample(database, sockets)
    assert outcome.total_down == 500
    assert outcome.total_up == 100
    assert outcome.new_connections == 1
    assert outcome.deltas[0].username == "alice"


def test_a_second_sample_adds_only_the_increase(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=500, up=100)))
    outcome = sample(
        database,
        attributed(database, socket_line(down=900, up=150)),
        at=NOW + timedelta(minutes=1),
    )
    assert outcome.total_down == 400
    assert outcome.total_up == 50
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice")
    assert stored.used_down_bytes == 900
    assert stored.used_up_bytes == 150
    assert stored.used_bytes == 1050


def test_replaying_the_same_sample_adds_nothing(database: Database) -> None:
    make_account(database)
    sockets = attributed(database, socket_line(down=500, up=100))
    first = sample(database, sockets, key="sample-1")
    replay = sample(database, sockets, key="sample-1")
    assert not first.duplicate
    assert replay.duplicate
    assert replay.deltas == ()
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice")
    assert stored.used_bytes == 600


def test_the_same_snapshot_processed_twice_adds_nothing(database: Database) -> None:
    """A second run over identical counters has no increase to attribute."""
    make_account(database)
    sockets = attributed(database, socket_line(down=500, up=100))
    sample(database, sockets, key="one")
    again = sample(database, sockets, key="two")
    assert again.total_down == 0
    assert again.total_up == 0
    with database.session() as connection:
        assert AccountRepository(connection).require("alice").used_bytes == 600


def test_a_reused_tuple_starts_from_zero(database: Database) -> None:
    """A new connection on the same 4-tuple counts from scratch, not negatively."""
    make_account(database)
    sample(database, attributed(database, socket_line(down=5000, up=1000)))
    reused = sample(database, attributed(database, socket_line(down=300, up=10)))
    assert reused.reused_connections == 1
    assert reused.total_down == 300
    assert reused.total_up == 10


def test_two_accounts_never_share_traffic(database: Database) -> None:
    make_account(database, "alice", uid=1001)
    make_account(database, "bob", uid=1002)
    text = socket_line(down=100, up=10) + socket_line(
        local="10.0.0.5:22", peer="198.51.100.9:51000", down=7, up=3, pid=6000
    )
    snapshot = usage.parse_ss(text)
    with database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    result = usage.attribute(
        snapshot,
        by_uid,
        22,
        owner=owner_map({5461: FakeProcess(uid=1001), 6000: FakeProcess(uid=1002)}),
    )
    outcome = sample(database, list(result.sockets))
    by_name = {delta.username: delta for delta in outcome.deltas}
    assert by_name["alice"].down_bytes == 100
    assert by_name["bob"].down_bytes == 7
    with database.session() as connection:
        assert AccountRepository(connection).require("alice").used_bytes == 110
        assert AccountRepository(connection).require("bob").used_bytes == 10


def test_daily_usage_is_bucketed_in_the_configured_timezone(database: Database) -> None:
    make_account(database)
    berlin = ZoneInfo("Europe/Berlin")
    # 23:30 UTC is already the next day in Berlin.
    late = datetime(2026, 1, 15, 23, 30, tzinfo=timezone.utc)
    sockets = attributed(database, socket_line(down=10, up=1))
    with database.session() as connection:
        usage.record_sample(
            connection,
            sockets,
            sampled_at=late,
            tz=berlin,
            boot_id="boot-1",
            sample_key="late",
        )
        rows = connection.execute("SELECT day, down_bytes FROM usage_daily").fetchall()
    assert [row["day"] for row in rows] == ["2026-01-16"]


def test_usage_survives_a_new_connection_to_the_database(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=1234, up=56)))
    # A brand new Database object opens the same file again.
    reopened = Database(database.path)
    with reopened.session() as connection:
        stored = AccountRepository(connection).require("alice")
        account_usage = usage.account_usage(connection, stored, NOW + timedelta(days=1), UTC)
    assert stored.used_bytes == 1290
    assert account_usage.lifetime.total_bytes == 1290
    assert account_usage.today.total_bytes == 0  # a different day


def test_today_month_and_lifetime_are_separate_totals(database: Database) -> None:
    make_account(database)
    # Three separate sessions, one per day, so each day's bucket is exact.
    sample(database, attributed(database, socket_line(down=100, up=0, peer="198.51.100.7:41000")))
    sample(
        database,
        attributed(database, socket_line(down=200, up=0, peer="198.51.100.7:41001")),
        at=NOW + timedelta(days=1),
    )
    sample(
        database,
        attributed(database, socket_line(down=400, up=0, peer="198.51.100.7:41002")),
        at=NOW + timedelta(days=40),
    )
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice")
        account_usage = usage.account_usage(
            connection, stored, NOW + timedelta(days=40), UTC, history_days=5
        )
    assert account_usage.today.total_bytes == 400
    assert account_usage.month.total_bytes == 400
    assert account_usage.lifetime.total_bytes == 700
    assert [entry.day for entry in account_usage.history] == [
        "2026-02-24",
        "2026-01-16",
        "2026-01-15",
    ]


def test_unattributable_sockets_keep_their_baseline(database: Database) -> None:
    """A socket that vanishes from attribution must not be counted from zero again."""
    make_account(database)
    sockets = attributed(database, socket_line(down=1000, up=100))
    sample(database, sockets)
    # Same connection, but this run could not name its owner.
    blob = "ESTAB 0 0 10.0.0.5:22 198.51.100.7:41000\n\t bytes_acked:1500 bytes_received:150"
    snapshot = usage.parse_ss(blob)
    with database.session() as connection:
        usage.record_sample(
            connection,
            [],
            sampled_at=NOW + timedelta(minutes=1),
            tz=UTC,
            boot_id="boot-1",
            sample_key="blind",
            seen_connections=tuple(socket.connection for socket in snapshot.sockets),
        )
        stored = AccountRepository(connection).require("alice")
    assert stored.used_bytes == 1100
    # The next attributed sample still adds only the increase since 1000/100.
    outcome = sample(
        database,
        attributed(database, socket_line(down=1500, up=150)),
        at=NOW + timedelta(minutes=2),
    )
    assert outcome.total_down == 500
    assert outcome.total_up == 50


def test_an_old_baseline_is_pruned(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=10, up=1)))
    with database.session() as connection:
        before = connection.execute("SELECT COUNT(*) AS total FROM usage_sockets").fetchone()
    sample(
        database,
        [],
        at=NOW + usage.BASELINE_RETENTION + timedelta(days=1),
        key="later",
    )
    with database.session() as connection:
        after = connection.execute("SELECT COUNT(*) AS total FROM usage_sockets").fetchone()
    assert int(before["total"]) == 1
    assert int(after["total"]) == 0


def test_a_new_boot_is_a_different_baseline(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=100, up=10)))
    outcome = sample(
        database,
        attributed(database, socket_line(down=100, up=10)),
        boot_id="boot-2",
        key="after-reboot",
    )
    # The counters belong to a new boot's connection, so they are counted again.
    assert outcome.new_connections == 1
    assert outcome.total_down == 100


def test_sampling_never_touches_the_server_wide_ledger(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=100, up=10)))
    with database.session() as connection:
        rows = connection.execute("SELECT COUNT(*) AS total FROM traffic_daily").fetchone()
    assert int(rows["total"]) == 0


# --------------------------------------------------------------------------- #
# Overview and measurement sources
# --------------------------------------------------------------------------- #


def test_overview_counts_only_accounts_with_a_sample(database: Database) -> None:
    make_account(database, "alice", uid=1001)
    make_account(database, "bob", uid=1002)
    sample(database, attributed(database, socket_line(down=10, up=1)))
    with database.session() as connection:
        accounts = AccountRepository(connection).list()
        overview = usage.overview(connection, accounts, NOW, UTC)
    assert overview.samples == 1
    assert overview.measured_accounts == 1
    assert overview.lifetime.total_bytes == 11


def test_overview_without_samples_reports_no_measurement(database: Database) -> None:
    make_account(database)
    with database.session() as connection:
        accounts = AccountRepository(connection).list()
        overview = usage.overview(connection, accounts, NOW, UTC)
    assert not overview.collector_available
    assert overview.samples == 0
    assert overview.measured_accounts == 0


def test_ssh_and_the_xray_families_have_a_measurement_source() -> None:
    for protocol in (Protocol.SSH, Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS):
        source = usage.source_for(protocol)
        assert source is not None
        assert source.measured
    trojan = usage.source_for(Protocol.TROJAN)
    assert trojan is not None
    assert trojan.source == "xray StatsService"
    assert "Xray" in trojan.detail
    assert usage.measurable_protocols() == {
        Protocol.SSH,
        Protocol.TROJAN,
        Protocol.VLESS,
        Protocol.VMESS,
    }


def test_managed_usage_accounts_skip_deleted_records(database: Database) -> None:
    ssh = make_account(database, "alice")
    with database.session() as connection:
        reporter = AccountRepository(connection)
        proxy = reporter.add("bob", NOW, protocol=Protocol.VLESS)
        gone = reporter.add("carol", NOW)
        reporter.set_status(gone.id, AccountStatus.DELETED)
        accounts = reporter.list()
    assert [account.username for account in usage.managed_usage_accounts(accounts)] == [
        "bob",
        "alice",
    ]
    assert ssh.id != proxy.id


def test_read_boot_id_reads_its_file(tmp_path: Path) -> None:
    path = tmp_path / "boot_id"
    path.write_text("abc-123\n", encoding="utf-8")
    assert usage.read_boot_id(path) == "abc-123"
    assert usage.read_boot_id(tmp_path / "missing") == "unknown"


def test_ss_command_is_read_only() -> None:
    assert usage.SS_COMMAND[0] == "ss"
    for flag in ("-t", "-n", "-p", "-i", "-H"):
        assert flag in usage.SS_COMMAND
    assert "-K" not in usage.SS_COMMAND  # never kill sockets


def test_fake_host_reports_ss_failure_as_unavailable(fake_host: FakeHost) -> None:
    fake_host.ss_missing = True
    reading = usage.read_sockets(fake_host)
    assert reading.snapshot is None
    assert reading.sockets == ()
    assert isinstance(reading.detail, str)
    result = fake_host.run(__import__("deizzen.run", fromlist=["Command"]).Command.of("ss"))
    assert isinstance(result, CommandResult)


def test_old_run_records_are_pruned_but_the_daily_ledger_is_not(database: Database) -> None:
    make_account(database)
    sample(database, attributed(database, socket_line(down=10, up=1)), key="old")
    later = NOW + usage.SAMPLE_RETENTION + timedelta(days=1)
    sample(database, attributed(database, socket_line(down=5, up=0)), at=later, key="new")
    with database.session() as connection:
        keys = [
            row["sample_key"] for row in connection.execute("SELECT sample_key FROM usage_samples")
        ]
        days = connection.execute("SELECT COUNT(*) AS total FROM usage_daily").fetchone()
    assert keys == ["new"]
    assert int(days["total"]) == 2


# --------------------------------------------------------------------------- #
# SSH-WebSocket transport split
# --------------------------------------------------------------------------- #


def test_dedicated_websocket_listener_is_a_separate_transport(database: Database) -> None:
    make_account(database)
    text = socket_line(local="10.0.0.5:22", peer="198.51.100.7:41000", down=100, up=10)
    text += socket_line(local="10.0.0.5:10022", peer="198.51.100.8:42000", down=300, up=30)
    sockets = attributed(database, text, ssh_port=22, ssh_ws_listener_port=10022)
    assert {socket.transport for socket in sockets} == {Transport.SSH, Transport.SSH_WS}
    outcome = sample(database, sockets)
    by_transport = {
        entry.transport: (entry.down_bytes, entry.up_bytes)
        for entry in outcome.deltas[0].transports
    }
    assert by_transport == {
        Transport.SSH: (100, 10),
        Transport.SSH_WS: (300, 30),
    }
    assert outcome.total_down == 400
    assert outcome.total_up == 40
    with database.session() as connection:
        account = AccountRepository(connection).require("alice")
        rows = connection.execute(
            "SELECT transport, down_bytes, up_bytes FROM usage_daily ORDER BY transport"
        ).fetchall()
    # Both transports count against one account and one quota.
    assert account.used_down_bytes == 400
    assert account.used_up_bytes == 40
    assert [(row["transport"], row["down_bytes"], row["up_bytes"]) for row in rows] == [
        ("ssh", 100, 10),
        ("ssh-ws", 300, 30),
    ]


def test_without_a_websocket_listener_everything_is_ssh(database: Database) -> None:
    make_account(database)
    text = socket_line(local="10.0.0.5:22", down=10, up=1)
    text += socket_line(local="10.0.0.5:22", peer="198.51.100.8:42000", down=20, up=2, pid=6200)
    sockets = attributed(database, text, ssh_port=22)
    assert {socket.transport for socket in sockets} == {Transport.SSH}
    outcome = sample(database, sockets)
    assert outcome.total_down == 30
    assert [entry.transport for entry in outcome.deltas[0].transports] == [Transport.SSH]


def test_a_foreign_port_is_not_counted_as_either_transport(database: Database) -> None:
    make_account(database)
    text = socket_line(local="10.0.0.5:9000", down=10, up=1)
    sockets = attributed(database, text, ssh_port=22, ssh_ws_listener_port=10022)
    assert sockets == []


def test_websocket_usage_is_readable_by_transport(database: Database) -> None:
    account = make_account(database)
    text = socket_line(local="10.0.0.5:22", down=100, up=10)
    text += socket_line(
        local="10.0.0.5:10022",
        peer="198.51.100.8:42000",
        down=300,
        up=30,
        pid=6200,
    )
    sample(database, attributed(database, text, ssh_port=22, ssh_ws_listener_port=10022))
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice")
        result = usage.account_usage(connection, stored, NOW, UTC)
        overview = usage.overview(
            connection,
            [stored],
            NOW,
            UTC,
            ssh_ws_available=True,
            ssh_ws_detail="port 10022",
        )
    assert result.today_by_transport[Transport.SSH].total_bytes == 110
    assert result.today_by_transport[Transport.SSH_WS].total_bytes == 330
    assert result.today.total_bytes == 440
    assert result.lifetime_by_transport[Transport.SSH_WS].total_bytes == 330
    assert overview.ssh_ws_available
    assert overview.ssh_ws_measured
    assert overview.ssh_ws_rows == 1
    assert account.id == stored.id


def test_history_merges_transports_into_one_day(database: Database) -> None:
    make_account(database)
    text = socket_line(local="10.0.0.5:22", down=100, up=10)
    text += socket_line(
        local="10.0.0.5:10022",
        peer="198.51.100.8:42000",
        down=300,
        up=30,
        pid=6200,
    )
    sample(database, attributed(database, text, ssh_port=22, ssh_ws_listener_port=10022))
    with database.session() as connection:
        stored = AccountRepository(connection).require("alice")
        result = usage.account_usage(connection, stored, NOW, UTC, history_days=5)
    assert len(result.history) == 1
    assert result.history[0].totals.total_bytes == 440
