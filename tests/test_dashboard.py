"""Dashboard rendering: real values, honest gaps, and a stable layout.

The dashboard is the screen an administrator looks at first, so the tests here
check three things: that every measured value reaches the right panel, that a
missing measurement is shown as unavailable instead of as zero, and that colour
never changes the layout (the same text with and without ANSI codes).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date, datetime, timezone
from pathlib import Path

from deizzen import theme as palette
from deizzen.config import Config
from deizzen.console import PLAIN, Theme, strip_ansi, usage_bar, visible_len
from deizzen.dashboard import (
    DashboardData,
    DatabaseInfo,
    render_dashboard,
)
from deizzen.models import Account, AccountStatus, Protocol
from deizzen.protocols import (
    REGISTRY,
    PortReading,
    ProtocolKey,
    ProtocolStatus,
)
from deizzen.quotas import QuotaSummary
from deizzen.receipt import (
    ReceiptContext,
    account_lines,
    build_http_custom_payload,
    build_nginx_payload,
    build_quick_connection,
    build_ssh_receipt,
    format_host_port,
)
from deizzen.services import ServiceState, ServiceStatus
from deizzen.sessions import LoginSession, SessionReading
from deizzen.system_monitor import (
    DiskInfo,
    HostInfo,
    InterfaceCounters,
    MemoryInfo,
    Reading,
    SystemSnapshot,
    TextReading,
)
from deizzen.traffic import TrafficSummary, TrafficTotals
from deizzen.usage import AccountUsage, UsageOverview

NOW = datetime(2026, 1, 15, 9, 30, tzinfo=timezone.utc)
WIDTH = 78


def make_snapshot(**overrides: object) -> SystemSnapshot:
    defaults = {
        "host": HostInfo(
            os_name="Ubuntu 24.04.1 LTS",
            os_version="24.04",
            os_id="ubuntu",
            kernel="6.8.0-45-generic",
            architecture="x86_64",
            hostname="vps1",
            cpu_model="AMD EPYC 7003",
            cpu_cores=4,
        ),
        "cpu_usage": Reading.of(12.5, "/proc/stat", "sampled over 0.20s"),
        "memory": MemoryInfo(total_kib=4_000_000, available_kib=2_500_000),
        "disk": DiskInfo(
            mount="/", total_bytes=50 * 1024**3, used_bytes=10 * 1024**3, free_bytes=40 * 1024**3
        ),
        "uptime_seconds": 3 * 86400 + 3600,
        "load_average": (0.12, 0.08, 0.05),
        "addresses": TextReading.of("203.0.113.10", "ip route"),
        "virtualization": TextReading.of("kvm", "systemd-detect-virt"),
        "ipv6": TextReading.of("2001:db8::10", "ip -6 addr"),
        "interfaces": (InterfaceCounters("eth0", 1_000_000, 500_000),),
    }
    defaults.update(overrides)
    return SystemSnapshot(**defaults)  # type: ignore[arg-type]


def make_protocol(
    key: ProtocolKey,
    state: ServiceState = ServiceState.RUNNING,
    accounts: int = 3,
    sessions: int | None = 2,
    port: int = 22,
) -> ProtocolStatus:
    spec = next(entry for entry in REGISTRY if entry.key is key)
    return ProtocolStatus(
        spec=spec,
        service=ServiceStatus(spec.key.value, spec.title, state, state.value),
        accounts=accounts,
        port=PortReading(port=port, source="sshd_config"),
        active=state is ServiceState.RUNNING,
        sessions=sessions,
    )


def make_data(**overrides: object) -> DashboardData:
    defaults = {
        "snapshot": make_snapshot(),
        "protocols": tuple(make_protocol(entry.key) for entry in REGISTRY),
        "sessions": SessionReading(
            sessions=(
                LoginSession(user="alice", terminal="pts/0"),
                LoginSession(user="root", terminal="pts/1"),
            ),
            available=True,
        ),
        "traffic": TrafficSummary(
            today=TrafficTotals(down_bytes=2 * 1024**3, up_bytes=512 * 1024**2),
            month=TrafficTotals(down_bytes=20 * 1024**3, up_bytes=5 * 1024**3),
            lifetime=TrafficTotals(down_bytes=200 * 1024**3, up_bytes=50 * 1024**3),
            interfaces=("eth0",),
            last_sample=NOW,
            available=True,
        ),
        "database": DatabaseInfo(
            path=Path("/var/lib/deizzen/database/deizzen.db"),
            schema_version=2,
            latest_version=2,
            healthy=True,
        ),
        "now": NOW,
    }
    defaults.update(overrides)
    return DashboardData(**defaults)  # type: ignore[arg-type]


def rendered(config: Config, theme: Theme = PLAIN, **overrides: object) -> str:
    return render_dashboard(make_data(**overrides), config, theme, WIDTH)


def test_usage_bar_is_bounded_at_zero_mid_and_full() -> None:
    assert usage_bar(0.0, width=4) == "░░░░"
    assert usage_bar(1.0, width=4) == "████"
    assert usage_bar(0.5, width=4) == "██░░"
    assert usage_bar(None, width=4) == "░░░░"


def test_dashboard_matches_the_reference_shell_and_never_overflows(config: Config) -> None:
    text = rendered(config)
    assert "◷" in text
    assert "Total Accounts" in text
    assert "👑 Powered by DEIZZEN" in text
    assert "🚀 DEIZZEN ORBIT" in text
    assert "🟢 ONLINE" in text
    for width in (40, 54, 78, 100):
        page = render_dashboard(make_data(), config, PLAIN, width)
        for line in page.splitlines():
            assert visible_len(line) <= width


def test_dashboard_has_the_five_required_panels(config: Config) -> None:
    text = rendered(config)
    for title in (
        "SERVER INFORMATION",
        "SYSTEM PERFORMANCE",
        "NETWORK PERFORMANCE",
        "PROTOCOL & SERVICE STATUS",
        "MAIN MENU",
    ):
        assert title in text


def test_dashboard_shows_measured_server_information(config: Config) -> None:
    text = rendered(config)
    assert "Ubuntu 24.04.1 LTS" in text
    assert "6.8.0-45-generic" in text
    assert "AMD EPYC 7003" in text
    assert "4 core(s)" in text
    assert "panel.example.com" in text
    assert "203.0.113.10" in text
    assert "2001:db8::10" in text
    assert "3d 1h" in text


def test_dashboard_shows_performance_bars(config: Config) -> None:
    text = rendered(config)
    # 12.5% of 4 cores, 37.5% of memory and 20% of the filesystem.
    assert "12%" in text
    assert "([=-----------------])" not in text
    assert "[" in text and "]" in text
    assert "GiB" in text


def test_dashboard_counts_active_devices_from_sessions(config: Config) -> None:
    assert "2 session(s) online" in rendered(config)


def test_dashboard_reports_zero_sessions_without_calling_it_unavailable(
    config: Config,
) -> None:
    text = rendered(config, sessions=SessionReading(sessions=(), available=True))
    assert "0 session(s)" in text


def test_dashboard_marks_unreadable_sessions_as_unavailable(config: Config) -> None:
    text = rendered(config, sessions=SessionReading(available=False, detail="who is not installed"))
    assert "who is not installed" in text
    assert "COLLECTION PROBLEMS" in text


def test_dashboard_shows_traffic_from_the_ledger(config: Config) -> None:
    text = rendered(config)
    assert "2.0 GiB" in text  # daily download
    assert "512.0 MiB" in text  # daily upload
    assert "25.0 GiB" in text  # monthly total, both directions
    assert "250.0 GiB" in text  # lifetime total, both directions
    assert "eth0" in text


def test_dashboard_never_invents_traffic_without_a_sample(config: Config) -> None:
    empty = TrafficSummary(
        today=TrafficTotals(), month=TrafficTotals(), lifetime=TrafficTotals(), available=False
    )
    text = rendered(config, traffic=empty)
    assert text.count("not measured yet") >= 5
    assert "COLLECTION PROBLEMS" in text


def test_protocol_table_marks_inactive_and_unknown_honestly(config: Config) -> None:
    protocols = (
        make_protocol(ProtocolKey.SSH),
        make_protocol(ProtocolKey.SSH_WS, state=ServiceState.NOT_INSTALLED, sessions=None),
        make_protocol(ProtocolKey.TROJAN, state=ServiceState.UNKNOWN, sessions=None),
    )
    text = rendered(config, protocols=protocols)
    assert "ACTIVE" in text
    assert "INACTIVE" in text
    assert "UNKNOWN" in text
    assert "INACTIVE" in text and "UNKNOWN" in text


def test_dashboard_marks_missing_readings_as_unavailable(config: Config) -> None:
    snapshot = make_snapshot(
        cpu_usage=Reading.unavailable("/proc/stat", "cannot read"),
        memory=None,
        disk=None,
        uptime_seconds=None,
        load_average=None,
        addresses=TextReading.unavailable("ip route", "ip is not installed"),
        virtualization=TextReading.unavailable("systemd-detect-virt", "not installed"),
        ipv6=TextReading.unavailable("ip -6 addr", "no global IPv6 address configured"),
        interfaces=(),
    )
    text = rendered(config, snapshot=snapshot)
    assert "unavailable" in text
    assert "COLLECTION PROBLEMS" in text
    assert "12.5%" not in text


def test_dashboard_shows_dry_run(config: Config) -> None:
    dry = replace(config, dry_run=True)
    assert "DRY RUN" in rendered(dry)


def test_dashboard_reports_missing_domain(config: Config) -> None:
    without_domain = replace(config, primary_domain=None)
    assert "not configured" in rendered(without_domain)


def test_colour_does_not_change_the_layout(config: Config) -> None:
    plain = rendered(config)
    coloured = rendered(config, Theme(enabled=True))
    assert palette.palette()["B"] in coloured
    assert strip_ansi(coloured) == plain


def test_dashboard_fits_an_eighty_column_terminal(config: Config) -> None:
    text = render_dashboard(make_data(), config, PLAIN, 80)
    for line in text.splitlines():
        assert len(line) <= 80


def test_dashboard_wraps_long_values_instead_of_cutting_them(config: Config) -> None:
    model = "q" * 120
    snapshot = make_snapshot(host=replace(make_snapshot().host, cpu_model=model))
    text = render_dashboard(make_data(snapshot=snapshot), config, PLAIN, 60)
    for line in text.splitlines():
        assert len(line) <= 60
    # The value is wrapped, never cut: every one of the 120 q's is still present.
    assert text.count("q") == 120


def test_database_info_label() -> None:
    healthy = DatabaseInfo(Path("/db"), 2, 2, True)
    assert "ok" in healthy.label()
    assert "up to date" in healthy.label()
    stale = DatabaseInfo(Path("/db"), 1, 2, True)
    assert "migrate needed" in stale.label()
    broken = DatabaseInfo(Path("/db"), 2, 2, False)
    assert "integrity problem" in broken.label()


def test_http_custom_payload_format() -> None:
    payload = build_http_custom_payload("panel.example.com")
    assert payload.startswith("GET / HTTP/1.1[crlf]")
    assert "Host: panel.example.com[crlf]" in payload
    assert payload.endswith("[crlf][crlf]")


def test_http_custom_payload_uses_the_configured_relay_path() -> None:
    payload = build_http_custom_payload("panel.example.com", "/orbit")
    assert payload.startswith("GET /orbit HTTP/1.1[crlf]")


def make_account(**overrides: object) -> Account:
    defaults = {
        "id": 1,
        "username": "alice",
        "protocol": Protocol.SSH,
        "status": AccountStatus.ACTIVE,
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "quota_bytes": 100 * 1024**3,
        "expires_on": date(2026, 2, 1),
        "notes": "",
    }
    defaults.update(overrides)
    return Account(**defaults)  # type: ignore[arg-type]


def test_receipt_contains_the_configured_connection_details(config: Config) -> None:
    context = ReceiptContext(
        host="panel.example.com",
        ip_address="203.0.113.10",
        ssh_port=22,
        ssh_ws_port=80,
        payload_host="panel.example.com",
        ssh_port_source="/etc/ssh/sshd_config",
        ssh_ws_active=True,
    )
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "🎉 SSH ACCOUNT CREATED" in receipt
    assert "Username" in receipt and "alice" in receipt
    assert "Password" in receipt and "correct-horse-battery" in receipt
    assert "31 day(s)" in receipt
    assert "2026-02-01" in receipt
    assert "unlimited" in receipt
    assert "100.0 GiB" in receipt
    assert "panel.example.com" in receipt
    assert "203.0.113.10" in receipt
    assert "22 (detected from /etc/ssh/sshd_config)" in receipt
    assert "80 (relay running)" in receipt
    assert "QUICK CONNECTION" in receipt
    assert "panel.example.com:80@alice:correct-horse-battery" in receipt
    assert "🔗 READY PAYLOADS" in receipt
    assert "CONNECT panel.example.com:GET HTTP/1.1[crlf]" in receipt
    assert "Host:panel.example.com:80[crlf]" in receipt
    assert "GET / HTTP/1.1[crlf]" in receipt
    assert "Host: panel.example.com[crlf]" in receipt


def test_receipt_marks_payloads_reference_only_when_the_relay_is_inactive(
    config: Config,
) -> None:
    context = ReceiptContext(
        host="panel.example.com",
        ip_address="203.0.113.10",
        ssh_port=22,
        ssh_ws_port=80,
        payload_host="panel.example.com",
        ssh_ws_active=False,
    )
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "relay is NOT running" in receipt
    assert "🔗 READY PAYLOADS" in receipt


def test_receipt_omits_the_password_when_it_is_not_known(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address=None, ssh_port=None)
    receipt = build_ssh_receipt(make_account(), None, context, config.tz, NOW)
    assert "correct-horse-battery" not in receipt
    assert "not stored by DEIZZEN" in receipt
    assert "QUICK CONNECTION" not in receipt


def test_receipt_names_the_dropbear_port_and_its_limit_gap(config: Config) -> None:
    account = replace(make_account(), max_connections=2)
    context = ReceiptContext(
        host="panel.example.com",
        ip_address="203.0.113.10",
        ssh_port=22,
        dropbear_port=2222,
        dropbear_active=True,
    )
    receipt = build_ssh_receipt(account, "correct-horse-battery", context, config.tz, NOW)
    assert "2222 (managed daemon running)" in receipt
    assert "not enforced; OpenSSH only" in receipt


def test_receipt_says_what_is_missing_instead_of_inventing_values(config: Config) -> None:
    context = ReceiptContext(host=None, ip_address=None, ssh_port=None)
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "not configured" in receipt
    assert "deizzen domain set" in receipt
    assert "example.com" not in receipt


def test_receipt_still_shows_payloads_before_a_relay_port_is_configured(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address="203.0.113.10", ssh_port=22)
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "🔗 READY PAYLOADS" in receipt
    assert "GET / HTTP/1.1[crlf]" in receipt


def test_quick_connection_brackets_ipv6_and_joins_details() -> None:
    assert format_host_port("2001:db8::10", 80) == "[2001:db8::10]:80"
    assert build_quick_connection("panel.example.com", 80, "alice", "secret") == (
        "panel.example.com:80@alice:secret"
    )


def test_nginx_payload_uses_the_configured_host_and_port() -> None:
    payload = build_nginx_payload("panel.example.com", 80)
    assert payload.startswith("CONNECT panel.example.com:GET HTTP/1.1[crlf]")
    assert "Host:panel.example.com:80[crlf]" in payload


def test_connect_payload_brackets_ipv6_and_uses_the_relay_port() -> None:
    payload = build_nginx_payload("2001:db8::10", 8080)
    assert payload.startswith("CONNECT [2001:db8::10]:GET HTTP/1.1[crlf]")
    assert "Host:[2001:db8::10]:8080[crlf]" in payload


def test_receipt_accepts_a_short_password_without_a_warning(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address="203.0.113.10", ssh_port=22)
    receipt = build_ssh_receipt(make_account(), "1234", context, config.tz, NOW)
    assert "PASSWORD WARNING" not in receipt
    assert "1234" in receipt


def test_dry_run_receipt_is_labelled(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address="203.0.113.10", ssh_port=22)
    receipt = build_ssh_receipt(
        make_account(status=AccountStatus.PENDING),
        "correct-horse-battery",
        context,
        config.tz,
        NOW,
        dry_run=True,
    )
    assert "DRY RUN" in receipt
    assert "NOTHING WAS CREATED" in receipt


def test_account_lines_cover_the_documented_fields(config: Config) -> None:
    rows = dict(account_lines(make_account(), config.tz, NOW))
    assert rows["Username"] == "alice"
    assert rows["Protocol"] == "SSH"
    assert rows["Status"] == "active"
    assert rows["Expires on"] == "2026-02-01"
    # 2026-02-01 (UTC) minus 2026-01-15 09:30 is 17 days and 14 hours
    assert rows["Remaining"] == "17d 14h"
    assert rows["Quota"] == "100.0 GiB"
    assert rows["Max connections"] == "unlimited"
    assert rows["Used"] == "not collected"


def test_account_lines_for_a_permanent_account(config: Config) -> None:
    rows = dict(account_lines(make_account(expires_on=None, quota_bytes=None), config.tz, NOW))
    assert rows["Expires on"] == "never"
    assert rows["Remaining"] == "no expiry"
    assert rows["Quota"] == "unlimited"
    assert rows["Max connections"] == "unlimited"


# --------------------------------------------------------------------------- #
# Per-account usage on the dashboard
# --------------------------------------------------------------------------- #


def flat(text: str) -> str:
    """Collapse frames so a wrapped label can be found."""
    return " ".join(text.replace("|", " ").replace("│", " ").split())


def make_usage(measured: int = 1, samples: int = 3) -> UsageOverview:
    usages = tuple(
        AccountUsage(
            account_id=index,
            username=f"user{index}",
            today=TrafficTotals(down_bytes=1000),
            month=TrafficTotals(down_bytes=1000),
            lifetime=TrafficTotals(down_bytes=1000),
            quota_used=TrafficTotals(down_bytes=1000),
            last_sampled_at=NOW,
        )
        for index in range(1, measured + 1)
    )
    return UsageOverview(
        usages=usages, collector_available=True, samples=samples, last_sample_at=NOW
    )


def test_dashboard_shows_account_usage_next_to_server_traffic(config: Config) -> None:
    text = rendered(config, usage=make_usage(measured=2))
    flattened = flat(text)
    assert "Daily Total" in flattened  # the server-wide measurement
    assert "Accounts Measured" in flattened
    assert "2 account(s) measured" in flattened
    assert "0 over quota" in flattened


def test_dashboard_flags_accounts_over_their_quota(config: Config) -> None:
    quota = QuotaSummary(warning=("bob",), exhausted=("alice",))
    text = rendered(config, usage=make_usage(), quota=quota)
    flattened = flat(text)
    assert "1 near quota" in flattened
    assert "1 over quota" in flattened
    assert "1 account(s) over their quota" in flattened
    assert "deizzen usage sample" in flattened


def test_dashboard_says_account_usage_is_not_measured_yet(config: Config) -> None:
    text = rendered(config, usage=UsageOverview())
    assert "not measured yet" in flat(text)


def test_dashboard_keeps_server_and_account_traffic_apart(config: Config) -> None:
    text = rendered(config, usage=make_usage())
    footer = flat(text)
    assert "measured from interface counters" in footer
    assert "never derived from the server total" in footer


def test_dashboard_reports_disabled_quota_enforcement_honestly(config: Config) -> None:
    from dataclasses import replace as replace_config

    quota = QuotaSummary(exhausted=("alice",))
    disabled = replace_config(config, quota_enforcement=False)
    text = render_dashboard(make_data(usage=make_usage(), quota=quota), disabled, PLAIN, 78)
    flattened = flat(text)
    assert "1 account(s) over their quota" in flattened
    assert "quota enforcement is disabled" in flattened
    assert "deizzen usage sample" not in flattened


def test_dashboard_uses_the_reference_emoji_sections_and_payloads(config: Config) -> None:
    text = rendered(config)
    for title in (
        "🚀 DEIZZEN ORBIT │ VPS CONSOLE",
        "🌐 SERVER INFORMATION",
        "💻 SYSTEM PERFORMANCE",
        "📡 NETWORK PERFORMANCE",
        "📊 PROTOCOL & SERVICE STATUS",
        "🔑 RECENT SSH ACCOUNTS",
        "🔗 READY PAYLOADS",
        "🧭 MAIN MENU",
    ):
        assert title in text
    assert "🟢 ONLINE" in text
    assert "🐧 OS" in text
    assert "🔥 CPU" in text
    assert "📥 Download Today" in text
    assert "👑 Powered by DEIZZEN" in text
    assert "GET / HTTP/1.1[crlf]" in text
    assert "CONNECT panel.example.com:GET HTTP/1.1[crlf]" in text
    assert "Host:panel.example.com:443[crlf]" in text


def test_dashboard_recent_ssh_accounts_are_a_compact_card(config: Config) -> None:
    account = make_account(username="HomeUser")
    text = rendered(config, recent_accounts=(account,))
    assert "🔑 RECENT SSH ACCOUNTS" in text
    assert "HomeUser" in text
    assert "🟢 active" in text
    assert "2026-02-01" in text


def test_dashboard_removes_the_protocol_explanatory_paragraph(config: Config) -> None:
    text = rendered(config)
    assert "INACTIVE means the service is not running" not in text
    assert "Online: authenticated sessions per protocol" not in text


def test_wide_main_menu_uses_two_columns(config: Config) -> None:
    text = render_dashboard(make_data(), config, PLAIN, 96)
    rows = [line for line in text.splitlines() if "[01]" in line]
    assert rows
    assert "[07]" in rows[0]
    assert "[L] 🌟 MORE ACTIONS" in text


def test_receipts_are_clean_copy_ready_and_free_of_compatibility_warnings(config: Config) -> None:
    context = ReceiptContext(
        host="panel.example.com",
        ip_address="203.0.113.10",
        ssh_port=22,
        ssh_ws_port=8080,
        payload_host="203.0.113.10",
        host_usable=False,
        ssh_ws_active=True,
        ssh_ws_path="/orbit",
    )
    receipt = build_ssh_receipt(make_account(), "1234", context, config.tz, NOW)
    assert "🎉 SSH ACCOUNT CREATED SUCCESSFULLY" in receipt
    assert "🔗 READY PAYLOADS" in receipt
    assert "📥 Payload 1" in receipt
    assert "🔁 Payload 2" in receipt
    assert "GET /orbit HTTP/1.1[crlf]" in receipt
    assert "Host: 203.0.113.10[crlf]" in receipt
    assert "CONNECT 203.0.113.10:GET HTTP/1.1[crlf]" in receipt
    assert "COMPATIBILITY" not in receipt
    assert "REFERENCE ONLY" not in receipt
    assert "Store the password securely" not in receipt


def test_tls_front_end_is_the_public_port_on_a_receipt(config: Config) -> None:
    context = ReceiptContext(
        host="panel.example.com",
        ip_address="203.0.113.10",
        ssh_port=22,
        ssh_ws_port=80,
        tls_port=443,
        payload_host="panel.example.com",
        ssh_ws_active=True,
    )
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    # The relay port is the universal entrance; Nginx's HTTP module cannot
    # proxy CONNECT, so the TLS port is only advertised for the GET payload.
    assert "panel.example.com:80@alice:correct-horse-battery" in receipt
    assert "Payload 1 — GET WebSocket (port 443)" in receipt
    assert "CONNECT panel.example.com:GET HTTP/1.1[crlf]" in receipt
    assert "Host:panel.example.com:80[crlf]" in receipt
