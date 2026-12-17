"""Dashboard and receipt rendering: real values, honest gaps."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path

from deizzen.config import Config
from deizzen.dashboard import (
    DashboardData,
    DatabaseInfo,
    render_dashboard,
    usage_bar,
)
from deizzen.models import Account, AccountStatus, Protocol
from deizzen.receipt import (
    ReceiptContext,
    account_lines,
    build_http_custom_payload,
    build_ssh_receipt,
)
from deizzen.services import ServiceState, ServiceStatus
from deizzen.system_monitor import (
    CpuTimes,  # noqa: F401 - imported for symmetry with the monitor tests
    DiskInfo,
    HostInfo,
    InterfaceCounters,
    MemoryInfo,
    Reading,
    SystemSnapshot,
    TextReading,
)

NOW = datetime(2026, 1, 15, 9, 30, tzinfo=timezone.utc)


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
        "memory": MemoryInfo(total_kib=4_000_000, available_kib=1_000_000),
        "disk": DiskInfo(
            mount="/", total_bytes=50 * 1024**3, used_bytes=10 * 1024**3, free_bytes=40 * 1024**3
        ),
        "uptime_seconds": 3 * 86400 + 3600,
        "load_average": (0.12, 0.08, 0.05),
        "addresses": TextReading.of("203.0.113.10", "ip route"),
        "virtualization": TextReading.of("kvm", "systemd-detect-virt"),
        "interfaces": (InterfaceCounters("eth0", 1_000_000, 500_000),),
    }
    defaults.update(overrides)
    return SystemSnapshot(**defaults)  # type: ignore[arg-type]


def make_data(**overrides: object) -> DashboardData:
    defaults = {
        "snapshot": make_snapshot(),
        "counts": {AccountStatus.ACTIVE: 3, AccountStatus.SUSPENDED: 1},
        "services": (ServiceStatus("ssh", "SSH server", ServiceState.RUNNING),),
        "database": DatabaseInfo(
            path=Path("/var/lib/deizzen/database/deizzen.db"),
            schema_version=1,
            latest_version=1,
            healthy=True,
        ),
        "now": NOW,
    }
    defaults.update(overrides)
    return DashboardData(**defaults)  # type: ignore[arg-type]


def test_usage_bar_is_ascii_and_bounded() -> None:
    assert usage_bar(0.0, width=4) == "[----]"
    assert usage_bar(1.0, width=4) == "[====]"
    assert usage_bar(0.5, width=4) == "[==--]"
    assert usage_bar(None, width=4) == "[----]"


def test_dashboard_shows_measured_values(config: Config) -> None:
    text = render_dashboard(make_data(), config)
    assert "Ubuntu 24.04.1 LTS" in text
    assert "203.0.113.10" in text
    assert "kvm" in text
    assert "12.5%" in text
    assert "3 active" in text
    assert "1 suspended" in text
    assert "running" in text
    assert "panel.example.com" in text
    assert "2026-01-15 09:30 UTC" in text


def test_dashboard_marks_missing_readings_as_unavailable(config: Config) -> None:
    snapshot = make_snapshot(
        cpu_usage=Reading.unavailable("/proc/stat", "cannot read"),
        memory=None,
        disk=None,
        uptime_seconds=None,
        load_average=None,
        addresses=TextReading.unavailable("ip route", "ip is not installed"),
        virtualization=TextReading.unavailable("systemd-detect-virt", "not installed"),
        interfaces=(),
    )
    text = render_dashboard(make_data(snapshot=snapshot), config)
    assert "unavailable" in text
    assert "COLLECTION PROBLEMS" in text
    assert "0.0%" not in text


def test_dashboard_never_claims_uncollected_traffic(config: Config) -> None:
    text = render_dashboard(make_data(), config)
    assert "Not collected in this phase" in text
    assert "per-account traffic" in text


def test_dashboard_shows_dry_run(config: Config) -> None:
    from dataclasses import replace

    dry = replace(config, dry_run=True)
    assert "[DRY RUN]" in render_dashboard(make_data(), dry)


def test_dashboard_reports_missing_domain(config: Config) -> None:
    from dataclasses import replace

    without_domain = replace(config, primary_domain=None)
    assert "not configured" in render_dashboard(make_data(), without_domain)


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
    )
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "SSH ACCOUNT CREATED" in receipt
    assert "Username: alice" in receipt
    assert "Password: correct-horse-battery" in receipt
    assert "Expires on: 2026-02-01" in receipt
    assert "100.0 GiB" in receipt
    assert "Host: panel.example.com" in receipt
    assert "IP address: 203.0.113.10" in receipt
    assert "SSH port: 22 (detected from /etc/ssh/sshd_config)" in receipt
    assert "SSH-WebSocket port: 80" in receipt
    assert "Host: panel.example.com[crlf]" in receipt
    assert "Store the password securely" in receipt


def test_receipt_omits_the_password_when_it_is_not_known(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address=None, ssh_port=None)
    receipt = build_ssh_receipt(make_account(), None, context, config.tz, NOW)
    assert "correct-horse-battery" not in receipt
    assert "not stored by DEIZZEN" in receipt


def test_receipt_says_what_is_missing_instead_of_inventing_values(config: Config) -> None:
    context = ReceiptContext(host=None, ip_address=None, ssh_port=None)
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "Host: not configured" in receipt
    assert "IP address: not configured" in receipt
    assert "SSH port: not configured" in receipt
    assert "deizzen domain set" in receipt
    assert "example.com" not in receipt


def test_receipt_omits_the_payload_when_the_relay_is_not_configured(config: Config) -> None:
    context = ReceiptContext(host="panel.example.com", ip_address="203.0.113.10", ssh_port=22)
    receipt = build_ssh_receipt(make_account(), "correct-horse-battery", context, config.tz, NOW)
    assert "HTTP Custom" not in receipt
    assert "not configured (no relay port is set" in receipt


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
    assert rows["Used"] == "not collected"


def test_account_lines_for_a_permanent_account(config: Config) -> None:
    rows = dict(account_lines(make_account(expires_on=None, quota_bytes=None), config.tz, NOW))
    assert rows["Expires on"] == "never"
    assert rows["Remaining"] == "no expiry"
    assert rows["Quota"] == "unlimited"
