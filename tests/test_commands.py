"""The command layer, driven with a simulated host.

The CLI tests already cover argument handling; these tests cover the operations
themselves with real provisioning against a fake machine, so behaviour such as
"a deleted account disappears from the listing" is checked without root.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen import commands
from deizzen.config import Config
from deizzen.models import AccountStatus
from deizzen.paths import Paths
from deizzen.protocols import ProtocolKey
from deizzen.system_monitor import TextReading
from tests.conftest import FakeHost

PASSWORD = "correct-horse-battery"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_host: FakeHost
) -> commands.AppContext:
    config_file = tmp_path / "deizzen.yaml"
    config_file.write_text(
        "primary_domain: panel.example.com\nssh_port: 22\ntimezone: UTC\nenvironment: lab\n",
        encoding="utf-8",
    )
    paths = Paths(
        config_file=config_file,
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
    )
    configured = Config(
        paths=paths,
        primary_domain="panel.example.com",
        ssh_port=22,
        timezone="UTC",
        environment="lab",
    )
    # root is required for mutations; the fake host records instead of executing
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        commands, "primary_ip", lambda runner: TextReading.of("203.0.113.10", "test")
    )
    monkeypatch.setattr(
        Config, "load", classmethod(lambda cls, path=None, environ=None: configured)
    )
    return commands.AppContext.build(
        runner=fake_host, actor="tester", clock=NOW, lookup=fake_host.lookup
    )


def create(context: commands.AppContext, username: str = "alice") -> str:
    return commands.create_ssh_account(context, username, PASSWORD, "30d", "10G")


def test_create_returns_a_receipt_with_server_details(context: commands.AppContext) -> None:
    receipt = create(context)
    assert "SSH ACCOUNT CREATED" in receipt
    assert "Username: alice" in receipt
    assert "Host: panel.example.com" in receipt
    assert "IP address: 203.0.113.10" in receipt
    assert "SSH port: 22" in receipt


def test_list_shows_active_accounts(context: commands.AppContext) -> None:
    create(context, "alice")
    listing = commands.list_ssh_accounts(context)
    assert "alice" in listing
    assert "active" in listing


def test_list_hides_deleted_accounts_unless_requested(context: commands.AppContext) -> None:
    create(context, "alice")
    commands.delete_ssh_account(context, "alice")

    assert "alice" not in commands.list_ssh_accounts(context)
    only_deleted = commands.list_ssh_accounts(context, [AccountStatus.DELETED])
    assert "alice" in only_deleted
    assert "deleted" in only_deleted


def test_account_detail_reports_the_host_state(context: commands.AppContext) -> None:
    create(context)
    detail = commands.account_detail(context, "alice")
    assert "Linux account" in detail
    assert "/bin/bash" in detail
    assert "/home/alice" in detail


def test_account_detail_flags_a_missing_linux_account(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    create(context)
    del fake_host.users["alice"]
    assert "missing on this host" in commands.account_detail(context, "alice")


def test_suspend_and_activate_round_trip(context: commands.AppContext) -> None:
    create(context)
    assert commands.suspend_ssh_account(context, "alice").status is AccountStatus.SUSPENDED
    assert commands.activate_ssh_account(context, "alice").status is AccountStatus.ACTIVE


def test_renew_with_a_past_date_is_rejected(context: commands.AppContext) -> None:
    create(context)
    from deizzen.errors import ValidationError

    with pytest.raises(ValidationError, match="future"):
        commands.renew_ssh_account(context, "alice", "2020-01-01")


def test_expiry_sweep_text(context: commands.AppContext) -> None:
    create(context)
    report = commands.run_expiry_sweep(context)
    assert "1 account(s) checked, 0 suspended" in report
    assert "revoked" not in report


def test_domain_set_reports_the_address_and_is_audited(
    context: commands.AppContext, tmp_path: Path
) -> None:
    target = tmp_path / "deizzen.yaml"
    messages = commands.domain_set(context, "new.example.com", path=target)
    assert "new.example.com" in messages
    assert "203.0.113.10" in messages
    assert "new.example.com" in target.read_text()
    assert "config.domain_set" in commands.recent_audit(context)


def test_database_info_reports_the_migrated_schema(context: commands.AppContext) -> None:
    create(context)
    info = commands.database_info(context)
    assert info.schema_version == info.latest_version
    assert info.healthy is True


def test_dashboard_renders_for_the_context(context: commands.AppContext) -> None:
    create(context)
    data = commands.dashboard_data(context)
    ssh = next(status for status in data.protocols if status.spec.key is ProtocolKey.SSH)
    assert ssh.accounts == 1
    assert ssh.port.port == 22
    text = commands.dashboard_text(context)
    assert "PROTOCOL & SERVICE STATUS" in text
    assert "MAIN MENU" in text


def test_diagnostics_return_a_summary(context: commands.AppContext) -> None:
    report, failed = commands.diagnostics_report(context)
    assert "Summary:" in report
    assert isinstance(failed, bool)


def test_migration_status_and_migrate(context: commands.AppContext) -> None:
    assert "migration required" in commands.migration_status(context)
    assert "Applied migration" in commands.migrate(context)
    assert "up to date" in commands.migration_status(context)


def test_audit_lists_operations(context: commands.AppContext) -> None:
    create(context)
    assert "alice" in commands.recent_operations(context)
    assert "ssh.create" in commands.recent_audit(context)
