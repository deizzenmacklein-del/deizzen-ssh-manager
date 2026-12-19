"""The command layer, driven with a simulated host.

The CLI tests already cover argument handling; these tests cover the operations
themselves with real provisioning against a fake machine, so behaviour such as
"a deleted account disappears from the listing" is checked without root.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deizzen import commands, migrations, scheduler
from deizzen.auth import AuthenticationRequired
from deizzen.config import Config
from deizzen.models import AccountStatus
from deizzen.paths import Paths
from deizzen.protocols import ProtocolKey
from deizzen.run import Command, CommandResult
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
        "primary_domain: panel.example.com\n"
        "ssh_port: 22\n"
        "ssh_ws_port: 80\n"
        "timezone: UTC\n"
        "environment: lab\n",
        encoding="utf-8",
    )
    pam_dir = tmp_path / "pam.d"
    pam_dir.mkdir()
    (pam_dir / "sshd").write_text("session required pam_limits.so\n", encoding="utf-8")
    utmp_file = tmp_path / "utmp"
    utmp_file.touch()
    sshd_config = tmp_path / "ssh" / "sshd_config"
    sshd_config.parent.mkdir()
    sshd_config.write_text("# managed by tests\n", encoding="utf-8")
    paths = Paths(
        config_file=config_file,
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        sshd_config=sshd_config,
        limits_file=tmp_path / "limits.d" / "deizzen.conf",
        pam_dir=pam_dir,
        utmp_file=utmp_file,
    )
    configured = Config(
        paths=paths,
        primary_domain="panel.example.com",
        ssh_port=22,
        ssh_ws_port=80,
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
        runner=fake_host,
        actor="tester",
        clock=NOW,
        lookup=fake_host.lookup,
        proc_root=make_proc(tmp_path),
        host_root=tmp_path,
    )


def make_proc(tmp_path: Path) -> Path:
    """A /proc lookalike the tests can add process entries to."""
    root = tmp_path / "proc"
    root.mkdir(exist_ok=True)
    return root


def add_process(context: commands.AppContext, pid: int, uid: int, name: str = "sshd") -> None:
    directory = context.proc_root / str(pid)
    directory.mkdir(exist_ok=True)
    (directory / "status").write_text(
        f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8"
    )


def create(context: commands.AppContext, username: str = "alice") -> str:
    return commands.create_ssh_account(context, username, PASSWORD, "30d", "10G")


def test_the_ssh_port_falls_back_to_the_daemon_when_the_config_has_none(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    context.config = replace(context.config, ssh_port=None)
    context.config.paths.sshd_config.write_text("#Port 22\n", encoding="utf-8")
    monkeypatch.setattr("deizzen.ssh_manager.shutil.which", lambda name: "sshd")
    assert commands.resolved_ssh_port(context) == (22, "sshd -T")


def test_create_returns_a_receipt_with_server_details(context: commands.AppContext) -> None:
    receipt = create(context)
    assert "SSH ACCOUNT CREATED" in receipt
    assert "Username" in receipt and "alice" in receipt
    assert "panel.example.com" in receipt
    assert "203.0.113.10" in receipt
    assert "22" in receipt
    assert "30 day(s)" in receipt
    assert "2026-01-31" in receipt
    assert "QUICK CONNECTION" in receipt
    assert "READY PAYLOADS" in receipt
    assert "GET / HTTP/1.1[crlf]" in receipt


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


def test_a_mixed_case_account_completes_the_lifecycle(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    receipt = create(context, "HomeUser")
    assert "HomeUser" in receipt
    assert "HomeUser" in fake_host.users
    assert "homeuser" not in fake_host.users
    assert commands.suspend_ssh_account(context, "HomeUser").status is AccountStatus.SUSPENDED
    assert commands.activate_ssh_account(context, "HomeUser").status is AccountStatus.ACTIVE
    commands.delete_ssh_account(context, "HomeUser")
    assert "HomeUser" not in fake_host.users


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
    udpgw = next(status for status in data.protocols if status.spec.key is ProtocolKey.UDPGW)
    assert udpgw.port.port == 7300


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


def test_create_with_a_connection_limit_shows_it_on_the_receipt(
    context: commands.AppContext,
) -> None:
    receipt = commands.create_ssh_account(
        context, "alice", PASSWORD, "30d", "10G", max_connections="2"
    )
    assert "2 simultaneous login(s)" in receipt
    assert "alice hard maxlogins 2" in context.config.paths.limits_file.read_text()


def test_list_and_detail_show_the_stored_connection_limit(
    context: commands.AppContext,
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "10G", max_connections="2")
    assert "2 simultaneous" in commands.list_ssh_accounts(context)
    assert "Max connections" in commands.account_detail(context, "alice")


def test_set_connection_limit_command_changes_the_host_and_audits(
    context: commands.AppContext,
) -> None:
    create(context)
    account = commands.set_connection_limit(context, "alice", 3)
    assert account.max_connections == 3
    assert "alice hard maxlogins 3" in context.config.paths.limits_file.read_text()

    with context.database.session() as connection:
        actions = [row["action"] for row in connection.execute("SELECT action FROM audit_events")]
    assert "ssh.connection_limit" in actions


# --------------------------------------------------------------------------- #
# Per-account usage and quotas
# --------------------------------------------------------------------------- #


def record_usage(context: commands.AppContext, username: str, down: int, up: int = 0) -> None:
    """Put measured traffic in the ledger, as a real sample would."""
    account = context.service().get_account(username)
    with context.database.session() as connection:
        connection.execute(
            "UPDATE accounts SET used_down_bytes = used_down_bytes + ?, "
            "used_up_bytes = used_up_bytes + ?, used_bytes = used_bytes + ? + ?, "
            "usage_sampled_at = ? WHERE id = ?",
            (down, up, down, up, "2026-01-01T12:00:00+00:00", account.id),
        )
        connection.execute(
            "INSERT INTO usage_daily (day, protocol, account_id, username, down_bytes, up_bytes) "
            "VALUES ('2026-01-01', 'ssh', ?, ?, ?, ?)",
            (account.id, username, down, up),
        )
        # A real sample always records its run, which is what makes the
        # collector "available" for the status screens.
        connection.execute(
            "INSERT OR IGNORE INTO usage_samples "
            "(sample_key, sampled_at, source, connections, down_bytes, up_bytes) "
            "VALUES ('test-sample', '2026-01-01T12:00:00+00:00', 'ss', 1, ?, ?)",
            (down, up),
        )


def test_collect_usage_records_the_attributed_traffic(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "10G")
    uid = fake_host.users["alice"].uid
    fake_host.ss_output = (
        'ESTAB 0 0 203.0.113.10:22 198.51.100.7:41000 users:(("sshd",pid=4242,fd=4))\n'
        "\t bytes_acked:2000 bytes_received:500\n"
    )
    original = context.service()

    # Attribute through the uid the fake host assigned, without touching /proc.
    from deizzen import usage
    from deizzen.ssh_manager import SessionProcess

    snapshot = usage.parse_ss(fake_host.ss_output)
    with context.database.session() as connection:
        result = usage.attribute(
            snapshot,
            usage.accounts_by_uid(connection),
            22,
            owner=lambda pid: SessionProcess(pid=pid, name="sshd", uid=uid),
        )
        outcome = usage.record_sample(
            connection, result.sockets, sampled_at=NOW, tz=context.config.tz, boot_id="boot"
        )
    assert outcome.total_down == 2000
    assert outcome.total_up == 500
    assert original.get_account("alice").used_bytes == 2500


def test_collect_usage_records_a_successful_run(context: commands.AppContext) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "10G")
    commands.collect_usage(context, enforce=False)
    with context.database.session() as connection:
        run = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_SUCCESS)
    assert run is not None
    assert run.source == "manual"


def test_collect_usage_records_a_failed_run(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    fake_host.ss_missing = True
    commands.collect_usage(context, enforce=False)
    with context.database.session() as connection:
        run = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_FAILED)
    assert run is not None
    assert "ss: not found" in run.detail


def test_a_concurrent_sampler_is_skipped_not_double_counted(
    context: commands.AppContext,
) -> None:
    lock = scheduler.SamplingLock(context.config.paths.state_dir)
    with lock.hold() as acquired:
        assert acquired
        run = commands.collect_usage(context, enforce=False)
    assert run.busy is True
    assert "already in progress" in run.detail
    with context.database.session() as connection:
        skipped = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_SKIPPED)
    assert skipped is not None


def test_schedule_install_enable_interval_and_disable(
    context: commands.AppContext, fake_host: FakeHost, tmp_path: Path
) -> None:
    from dataclasses import replace

    fake_host.systemd_available = True
    context.config = replace(
        context.config,
        paths=replace(context.config.paths, systemd_dir=tmp_path / "systemd"),
    )
    text = commands.schedule_install(context)
    assert "Installed unit files" in text
    assert (tmp_path / "systemd" / scheduler.COLLECTOR_TIMER).is_file()

    configured = context.config
    assert configured.sampling_enabled is True

    text = commands.schedule_set_interval(context, "5m")
    assert "5 minutes" in text
    assert context.config.sampling_interval_seconds == 300
    timer_text = (tmp_path / "systemd" / scheduler.COLLECTOR_TIMER).read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* *:0/5:00" in timer_text

    text = commands.schedule_set_enabled(context, False)
    assert "disabled" in text
    assert context.config.sampling_enabled is False
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"

    text = commands.schedule_set_enabled(context, True)
    assert "enabled" in text
    assert context.config.sampling_enabled is True
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "active"


def test_removing_the_timers_keeps_the_database(
    context: commands.AppContext, fake_host: FakeHost, tmp_path: Path
) -> None:
    from dataclasses import replace

    fake_host.systemd_available = True
    context.config = replace(
        context.config,
        paths=replace(context.config.paths, systemd_dir=tmp_path / "systemd"),
    )
    context.migrate()
    commands.schedule_install(context)
    database_path = context.database.path
    commands.schedule_remove(context)
    assert not (tmp_path / "systemd" / scheduler.COLLECTOR_TIMER).exists()
    assert database_path.is_file()
    assert context.database.quick_check() == "ok"


def test_collect_usage_reports_a_missing_measurement_source(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "10G")
    fake_host.ss_missing = True
    run = commands.collect_usage(context)
    assert not run.available
    assert "ss: not found" in run.detail
    assert run.quotas is None
    assert run.summary().startswith("Usage sampling unavailable")


def test_collect_usage_locks_an_account_that_used_its_quota(
    context: commands.AppContext,
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 2 * 1024**3)

    run = commands.collect_usage(context)

    assert run.quotas is not None
    assert run.quotas.suspended == ("alice",)
    assert "locked alice: quota exhausted" in run.summary()
    account = context.service().get_account("alice")
    assert account.status is AccountStatus.SUSPENDED
    assert account.suspended_for_quota
    with context.database.session() as connection:
        actions = [row["action"] for row in connection.execute("SELECT action FROM audit_events")]
    assert "ssh.quota_suspend" in actions


def test_a_sample_that_crosses_the_quota_locks_in_the_same_run(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    """The reading must include the traffic the run just recorded."""
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1M")
    uid = fake_host.users["alice"].uid
    add_process(context, 4243, uid)
    fake_host.ss_output = (
        'ESTAB 0 0 203.0.113.10:22 198.51.100.7:41001 users:(("sshd",pid=4243,fd=4))\n'
        "\t bytes_acked:5000000 bytes_received:1000\n"
    )

    run = commands.collect_usage(context)

    assert run.quotas is not None
    assert run.quotas.suspended == ("alice",)
    assert context.service().get_account("alice").status is AccountStatus.SUSPENDED


def test_a_second_sweep_does_not_lock_the_account_again(
    context: commands.AppContext,
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 2 * 1024**3)
    commands.collect_usage(context)
    again = commands.collect_usage(context)
    assert again.quotas is not None
    assert again.quotas.suspended == ()
    assert again.quotas.already_suspended == ("alice",)


def test_enforcement_can_be_turned_off_in_the_configuration(
    context: commands.AppContext,
) -> None:
    from dataclasses import replace

    context.config = replace(context.config, quota_enforcement=False)
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 2 * 1024**3)
    run = commands.collect_usage(context)
    assert run.quotas is not None
    assert run.quotas.suspended == ()
    assert context.service().get_account("alice").status is AccountStatus.ACTIVE


def test_an_unlimited_account_is_never_locked(context: commands.AppContext) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "0")
    record_usage(context, "alice", 10 * 1024**4)
    run = commands.collect_usage(context)
    assert run.quotas is not None
    assert run.quotas.suspended == ()
    assert context.service().get_account("alice").status is AccountStatus.ACTIVE


def test_set_quota_and_reset_usage_through_the_command_layer(
    context: commands.AppContext,
) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 1024)

    account = commands.set_account_quota(context, "alice", "5G")
    assert account.quota_bytes == 5 * 1024**3
    assert commands.set_account_quota(context, "alice", "0").quota_bytes is None

    reset = commands.reset_account_usage(context, "alice")
    assert reset.used_bytes == 0
    assert reset.usage_reset_at is not None


def test_account_detail_shows_measured_usage(context: commands.AppContext) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 512 * 1024**2)
    detail = commands.account_detail(context, "alice")
    assert "Quota state" in detail
    assert "50%" in detail
    assert "Used today" in detail
    assert "512.0 MiB" in detail


def test_account_list_shows_used_and_remaining(context: commands.AppContext) -> None:
    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 256 * 1024**2)
    listing = commands.list_ssh_accounts(context)
    assert "USED" in listing
    assert "LEFT" in listing
    assert "256.0 MiB" in listing
    assert "768.0 MiB" in listing
    assert "25%" in listing


def test_bandwidth_screen_separates_server_and_account_traffic(
    context: commands.AppContext,
) -> None:
    from deizzen import screens

    commands.create_ssh_account(context, "alice", PASSWORD, "30d", "1G")
    record_usage(context, "alice", 1024)
    text = screens.bandwidth_screen(context)
    assert "SERVER BANDWIDTH" in text
    assert "ACCOUNT BANDWIDTH" in text
    assert "alice" in text
    assert "NORMAL" in text


def test_a_dry_run_sweep_says_it_would_lock_but_did_not() -> None:
    from deizzen import quotas
    from deizzen.usage import SampleOutcome

    run = commands.UsageRun(
        sampled_at=NOW,
        available=True,
        sample=SampleOutcome(sampled_at=NOW),
        quotas=quotas.QuotaReport(checked=1, suspended=("alice",)),
        dry_run=True,
    ).summary()
    assert "would lock alice: quota exhausted" in run
    assert "dry run: no account was changed" in run


def test_collect_usage_migrates_a_fresh_database_before_reading_the_ledger(
    context: commands.AppContext,
) -> None:
    run = commands.collect_usage(context, enforce=False)
    assert run.sample is not None
    assert context.database.version() == migrations.latest_version()


def test_expiry_sweep_records_a_scheduled_run(context: commands.AppContext) -> None:
    commands.run_expiry_sweep(context, trigger="timer")
    with context.database.session() as connection:
        run = scheduler.last_run(connection, scheduler.JOB_EXPIRY, scheduler.RUN_SUCCESS)
    assert run is not None
    assert run.source == "timer"


def test_a_dry_run_schedule_change_writes_no_config(
    context: commands.AppContext, tmp_path: Path
) -> None:
    from dataclasses import replace

    context.config = replace(
        context.config,
        paths=replace(context.config.paths, systemd_dir=tmp_path / "systemd"),
    )
    config_path = context.config.paths.config_file
    before = config_path.read_text(encoding="utf-8")
    context.dry_run_override = True
    commands.schedule_set_enabled(context, False)
    commands.schedule_set_interval(context, "5m")
    assert config_path.read_text(encoding="utf-8") == before
    assert not (tmp_path / "systemd").exists()


def test_collect_usage_records_a_measurement_gap(context: commands.AppContext) -> None:
    from deizzen.timeutil import format_timestamp

    context.migrate()
    previous = NOW - timedelta(days=1)
    with context.database.session() as connection:
        connection.execute(
            "INSERT INTO usage_samples (sample_key, sampled_at, source) VALUES (?, ?, 'ss')",
            ("old-sample", format_timestamp(previous)),
        )
    run = commands.collect_usage(context, enforce=False)
    assert "measurement gap" in run.summary()
    with context.database.session() as connection:
        record = scheduler.last_run(connection, scheduler.JOB_USAGE)
    assert record is not None
    assert "measurement gap" in record.detail


def test_changing_the_interval_does_not_reactivate_disabled_sampling(
    context: commands.AppContext, fake_host: FakeHost, tmp_path: Path
) -> None:
    from dataclasses import replace

    fake_host.systemd_available = True
    context.config = replace(
        context.config,
        sampling_enabled=False,
        paths=replace(context.config.paths, systemd_dir=tmp_path / "systemd"),
    )
    commands.schedule_install(context)
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"

    message = commands.schedule_set_interval(context, "5m")

    assert "remains disabled" in message
    assert context.config.sampling_enabled is False
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"
    timer_text = (tmp_path / "systemd" / scheduler.COLLECTOR_TIMER).read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* *:0/5:00" in timer_text


def test_health_check_records_a_maintenance_run(context: commands.AppContext) -> None:
    report, failed = commands.run_health_check(context)
    assert "Summary:" in report
    with context.database.session() as connection:
        row = connection.execute(
            "SELECT job, source, outcome, detail FROM maintenance_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["job"] == "health"
    assert row["source"] == "manual"
    assert row["outcome"] == ("failed" if failed else "success")
    assert "pass" in row["detail"]
    assert "0 pass, 0 warn, 0 fail" not in row["detail"]


def test_health_check_dry_run_records_nothing(context: commands.AppContext) -> None:
    context.dry_run_override = True
    report, _ = commands.run_health_check(context)
    assert "Summary:" in report
    with context.database.session() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM maintenance_runs WHERE job = 'health'"
        ).fetchone()[0]
    assert count == 0


def test_restore_reports_active_accounts_missing_from_the_linux_host(
    context: commands.AppContext, fake_host: FakeHost
) -> None:
    commands.create_ssh_account(context, "restored", "secretpw", "30d")
    created = commands.create_backup(context)
    assert not isinstance(created, str)
    fake_host.users.pop("restored")
    result = commands.restore_backup(context, str(created.entry.path))
    assert not isinstance(result, str)
    assert any("without a Linux user" in note for note in result.notes)
    assert "restored" in " ".join(result.notes)


def test_database_migration_command_requires_a_session_once_configured(
    context: commands.AppContext,
) -> None:
    commands.add_admin(context, "owner", "owner", "migration-password")
    with pytest.raises(AuthenticationRequired):
        commands.migrate(context)


def test_ssh_set_port_audits_and_updates_the_override(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen.ssh_manager import SshPortChange

    class FakeManager:
        def change(self, value: str) -> SshPortChange:
            assert value == "2222"
            return SshPortChange(
                old_port=22,
                new_port=2222,
                changed=(),
                backup_dir=None,
                reloaded_unit="ssh",
                banner="SSH-2.0-OpenSSH_test",
            )

    monkeypatch.setattr(commands, "ssh_port_manager", lambda ctx: FakeManager())
    text = commands.ssh_set_port(context, "2222")
    assert "SSH port : 22 -> 2222" in text
    assert "ssh.set_port" in commands.recent_audit(context)
    assert "ssh_port: 2222" in context.config.paths.config_file.read_text(encoding="utf-8")


def test_relay_configure_persists_ports_bind_and_path(
    context: commands.AppContext,
) -> None:
    import socket

    context.config = replace(context.config, ssh_ws_port=80, ssh_ws_listener_port=10022)
    path = context.config.paths.config_file
    path.write_text(
        path.read_text(encoding="utf-8") + "ssh_ws_listener_port: 10022\n",
        encoding="utf-8",
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        public = int(sock.getsockname()[1])
    commands.relay_configure(
        context, port=public, listener_port=10022, bind="127.0.0.1", path="/ws"
    )
    written = path.read_text(encoding="utf-8")
    assert f"ssh_ws_port: {public}" in written
    assert "ssh_ws_listener_port: 10022" in written
    assert "ssh_ws_bind: 127.0.0.1" in written
    assert "ssh_ws_path: /ws" in written
    with context.database.session() as connection:
        actions = [row["action"] for row in connection.execute("SELECT action FROM audit_events")]
    assert "relay.configure" in actions


def test_xray_repair_commits_a_validated_config_and_starts_the_unit(
    context: commands.AppContext, tmp_path: Path
) -> None:
    """File presence alone must not skip the repair of an invalid engine."""
    from pathlib import Path as PathType

    binary = tmp_path / "xray"
    config_file = tmp_path / "xray.json"
    binary.write_text("{}", encoding="utf-8")
    config_file.write_text("{}", encoding="utf-8")
    calls: list[str] = []

    class FakeEngine:
        def __init__(self) -> None:
            self.binary = PathType(binary)
            self.config_file = PathType(config_file)

        def stage_api(self) -> str:
            calls.append("stage")
            return "transaction"

        def commit(self, transaction: str) -> None:
            calls.append("commit")

    class SystemctlRunner:
        def __init__(self) -> None:
            self.commands: list[Command] = []

        def run(self, command: Command) -> CommandResult:
            self.commands.append(command)
            return CommandResult(command=command, returncode=0, stdout="")

    runner = SystemctlRunner()
    context.runner = runner
    context._engine = FakeEngine()  # type: ignore[assignment]
    context.config = replace(context.config, xray_unit="deizzen-xray")
    result = commands.xray_repair(context)
    assert calls == ["stage", "commit"]
    assert "running" in result
    actions = [command.argv[1] for command in runner.commands]
    assert actions == ["enable", "restart"]
