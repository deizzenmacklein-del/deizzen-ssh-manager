"""Automatic sampling units, installers and run records.

These tests never ask the real systemd. The generated unit text is checked as
text, and the installer talks to :class:`tests.conftest.FakeHost`, which records
the commands and keeps a tiny unit-state table. A booted Ubuntu host is still
needed to prove that systemd itself loads and schedules the files.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deizzen import scheduler
from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import BackendError, ValidationError
from deizzen.services import ServiceState
from deizzen.timeutil import format_timestamp
from tests.conftest import FakeHost

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_config(config: Config, tmp_path: Path, *, sampling_enabled: bool | None = None) -> Config:
    configured = replace(config, paths=replace(config.paths, systemd_dir=tmp_path / "systemd"))
    if sampling_enabled is not None:
        configured = replace(configured, sampling_enabled=sampling_enabled)
    return configured


def test_every_supported_interval_has_an_exact_calendar() -> None:
    assert scheduler.sampling_calendar(15) == "*-*-* *:*:0/15"
    assert scheduler.sampling_calendar(30) == "*-*-* *:*:0/30"
    assert scheduler.sampling_calendar(60) == "*-*-* *:*:00"
    assert scheduler.sampling_calendar(120) == "*-*-* *:0/2:00"
    assert scheduler.sampling_calendar(300) == "*-*-* *:0/5:00"
    assert scheduler.sampling_calendar(900) == "*-*-* *:0/15:00"
    assert scheduler.sampling_calendar(3600) == "*-*-* *:00:00"


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("60", 60), ("60s", 60), ("5m", 300), ("1h", 3600), (" 15 ", 15)],
)
def test_parse_interval_accepts_the_documented_forms(text: str, seconds: int) -> None:
    assert scheduler.parse_interval(text) == seconds


@pytest.mark.parametrize("text", ["", "0", "10", "45", "90m", "2d", "many", "-5"])
def test_parse_interval_refuses_unsupported_values(text: str) -> None:
    with pytest.raises(ValidationError):
        scheduler.parse_interval(text)


def test_maintenance_time_is_a_daily_host_clock_expression() -> None:
    assert scheduler.maintenance_calendar("00:15") == "*-*-* 00:15:00"
    assert scheduler.parse_maintenance_time("9:05") == (9, 5)
    with pytest.raises(ValidationError):
        scheduler.parse_maintenance_time("24:00")


def test_generated_units_run_the_same_commands_and_environment(config: Config) -> None:
    units = {
        unit.name: unit.content for unit in scheduler.unit_files(config, "/usr/local/bin/deizzen")
    }
    assert set(units) == set(scheduler.UNIT_NAMES)
    collector = units[scheduler.COLLECTOR_SERVICE]
    assert 'ExecStart="/usr/local/bin/deizzen" usage sample --scheduled' in collector
    assert 'Environment="DEIZZEN_CONFIG=' in collector
    assert 'Environment="DEIZZEN_DB=' in collector
    assert "Environment=DEIZZEN_SERVICE=1" in collector
    assert "Type=oneshot" in collector
    assert "User=root" in collector
    assert "NoNewPrivileges=yes" in collector
    timer = units[scheduler.COLLECTOR_TIMER]
    assert "OnCalendar=*-*-* *:*:00" in timer
    assert "Persistent=true" in timer
    assert f"Unit={scheduler.COLLECTOR_SERVICE}" in timer
    expiry = units[scheduler.EXPIRY_TIMER]
    assert "OnCalendar=*-*-* 00:15:00" in expiry
    assert f"Unit={scheduler.EXPIRY_SERVICE}" in expiry
    health = units[scheduler.HEALTH_SERVICE]
    assert "health --scheduled" in health
    assert "OnCalendar=*-*-* 00:15:00" in units[scheduler.HEALTH_TIMER]


def test_generated_units_pin_the_effective_database(config: Config, tmp_path: Path) -> None:
    database = tmp_path / "custom.db"
    configured = replace(make_config(config, tmp_path), database_path=database)
    service = next(
        unit
        for unit in scheduler.unit_files(configured)
        if unit.name == scheduler.COLLECTOR_SERVICE
    )
    assert f'Environment="DEIZZEN_DB={database}"' in service.content


def test_restart_does_not_reactivate_a_disabled_collector(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path, sampling_enabled=False)
    installer = scheduler.ScheduleInstaller(configured, fake_host)
    installer.install()
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"
    result = installer.install(restart=True)
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"
    assert f"systemctl restart {scheduler.COLLECTOR_TIMER}" not in result.commands
    assert fake_host.systemd_units[scheduler.EXPIRY_TIMER] == "active"


def test_units_are_generated_from_the_current_interval(config: Config, tmp_path: Path) -> None:
    changed = replace(make_config(config, tmp_path), sampling_interval_seconds=300)
    timer = next(
        unit for unit in scheduler.unit_files(changed) if unit.name == scheduler.COLLECTOR_TIMER
    )
    assert "OnCalendar=*-*-* *:0/5:00" in timer.content


def test_installer_writes_all_units_and_enables_every_timer(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path)
    result = scheduler.ScheduleInstaller(configured, fake_host).install()
    assert len(result.files) == 6
    for path in result.files:
        assert path.is_file()
        assert path.stat().st_mode & 0o777 == 0o644
    assert f"systemctl enable --now {scheduler.COLLECTOR_TIMER}" in result.commands
    assert f"systemctl enable --now {scheduler.EXPIRY_TIMER}" in result.commands
    assert f"systemctl enable --now {scheduler.HEALTH_TIMER}" in result.commands
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "active"
    assert fake_host.systemd_units[scheduler.EXPIRY_TIMER] == "active"
    assert fake_host.systemd_units[scheduler.HEALTH_TIMER] == "active"


def test_installer_respects_a_disabled_sampler(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path, sampling_enabled=False)
    result = scheduler.ScheduleInstaller(configured, fake_host).install()
    assert f"systemctl disable --now {scheduler.COLLECTOR_TIMER}" in result.commands
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"
    assert fake_host.systemd_units[scheduler.EXPIRY_TIMER] == "active"
    assert fake_host.systemd_units[scheduler.HEALTH_TIMER] == "active"


def test_dry_run_writes_and_runs_nothing(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path)
    result = scheduler.ScheduleInstaller(configured, fake_host, dry_run=True).install()
    assert result.dry_run is True
    assert not (tmp_path / "systemd").exists()
    assert fake_host.commands == []


def test_failed_install_restores_the_previous_unit(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path)
    path = tmp_path / "systemd" / scheduler.COLLECTOR_TIMER
    path.parent.mkdir(parents=True)
    path.write_text("old timer\n", encoding="utf-8")
    fake_host.failing.add("systemctl")
    with pytest.raises(BackendError):
        scheduler.ScheduleInstaller(configured, fake_host).install()
    assert path.read_text(encoding="utf-8") == "old timer\n"
    assert fake_host.systemd_units.get(scheduler.HEALTH_TIMER, "inactive") == "inactive"


def test_remove_deletes_only_the_owned_units(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path)
    database = tmp_path / "deizzen.db"
    database.write_text("keep me", encoding="utf-8")
    installer = scheduler.ScheduleInstaller(configured, fake_host)
    installer.install()
    result = installer.remove()
    assert len(result.removed) == 6
    assert all(not path.exists() for path in result.removed)
    assert database.read_text(encoding="utf-8") == "keep me"
    assert fake_host.systemd_units[scheduler.COLLECTOR_TIMER] == "inactive"
    assert fake_host.systemd_units[scheduler.EXPIRY_TIMER] == "inactive"
    assert fake_host.systemd_units[scheduler.HEALTH_TIMER] == "inactive"


def test_status_reads_files_timer_state_and_next_run(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    configured = make_config(config, tmp_path)
    installer = scheduler.ScheduleInstaller(configured, fake_host)
    installer.install()
    status = installer.status()
    assert status.installed is True
    assert status.collector_timer.state is ServiceState.RUNNING
    assert status.expiry_timer.state is ServiceState.RUNNING
    assert status.health_timer.state is ServiceState.RUNNING
    assert "2026-01-01 12:01" in status.collector_clock.next_run
    assert "2026-01-01 12:00" in status.collector_clock.last_trigger


def test_status_does_not_claim_an_uninstalled_timer(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    fake_host.systemd_available = True
    status = scheduler.ScheduleInstaller(make_config(config, tmp_path), fake_host).status()
    assert status.installed is False
    assert status.collector_timer.state is ServiceState.NOT_INSTALLED
    assert status.expiry_timer.state is ServiceState.NOT_INSTALLED
    assert status.health_timer.state is ServiceState.NOT_INSTALLED


def test_sampling_lock_refuses_a_second_holder(tmp_path: Path) -> None:
    lock = scheduler.SamplingLock(tmp_path)
    with lock.hold() as first:
        assert first is True
        with lock.hold() as second:
            assert second is False
    with lock.hold() as again:
        assert again is True


def test_run_records_success_and_failure(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    with database.session() as connection:
        success = scheduler.start_run(connection, scheduler.JOB_USAGE, NOW, source="timer")
        scheduler.finish_run(connection, success, scheduler.RUN_SUCCESS, "measured", NOW)
        failed = scheduler.start_run(connection, scheduler.JOB_USAGE, NOW, source="timer")
        scheduler.finish_run(connection, failed, scheduler.RUN_FAILED, "ss unavailable", NOW)
        runs = scheduler.recent_runs(connection, scheduler.JOB_USAGE)
        last_success = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_SUCCESS)
        last_failure = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_FAILED)
    assert [run.outcome for run in runs] == [scheduler.RUN_FAILED, scheduler.RUN_SUCCESS]
    assert last_success is not None and last_success.detail == "measured"
    assert last_failure is not None and last_failure.detail == "ss unavailable"


def test_an_interrupted_run_is_closed_instead_of_staying_running(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    old = NOW - timedelta(hours=1)
    with database.session() as connection:
        stale = scheduler.start_run(connection, scheduler.JOB_USAGE, old)
        scheduler.start_run(connection, scheduler.JOB_USAGE, NOW)
        rows = connection.execute(
            "SELECT id, outcome, detail FROM maintenance_runs ORDER BY id"
        ).fetchall()
    assert rows[0]["id"] == stale
    assert rows[0]["outcome"] == scheduler.RUN_FAILED
    assert "interrupted" in rows[0]["detail"]
    assert rows[1]["outcome"] == scheduler.RUN_RUNNING


def test_old_run_records_are_pruned_but_not_running_ones(tmp_path: Path) -> None:
    database = Database(tmp_path / "deizzen.db")
    database.migrate()
    old = NOW - scheduler.RUN_RETENTION - timedelta(days=1)
    with database.session() as connection:
        connection.execute(
            "INSERT INTO maintenance_runs (job, source, started_at, finished_at, outcome, detail) "
            "VALUES ('usage', 'manual', ?, ?, 'success', '')",
            (format_timestamp(old), format_timestamp(old)),
        )
        running = scheduler.start_run(connection, scheduler.JOB_USAGE, NOW)
        rows = connection.execute("SELECT id FROM maintenance_runs").fetchall()
    assert [int(row["id"]) for row in rows] == [running]
