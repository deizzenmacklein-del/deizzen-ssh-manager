"""Compatibility checks.

The supported target is Ubuntu Server 22.04 LTS and 24.04 LTS. Any other host is
reported as a warning rather than a failure, because DEIZZEN refuses to claim
support it has not tested. These tests pin that list, so the documented promise
and the code cannot drift apart.
"""

from __future__ import annotations

import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from deizzen import diagnostics
from deizzen.config import Config
from deizzen.database import Database
from deizzen.login_limits import LoginLimitStore
from deizzen.system_monitor import (
    DiskInfo,
    HostInfo,
    InterfaceCounters,
    MemoryInfo,
    Reading,
    SystemSnapshot,
    TextReading,
)


def make_snapshot(os_id: str = "ubuntu", os_version: str = "24.04") -> SystemSnapshot:
    return SystemSnapshot(
        host=HostInfo(
            os_name=f"Ubuntu {os_version} LTS",
            os_version=os_version,
            os_id=os_id,
            kernel="6.8.0-45-generic",
            architecture="x86_64",
            hostname="vps1",
            cpu_model="unknown",
            cpu_cores=2,
        ),
        cpu_usage=Reading.of(5.0, "/proc/stat"),
        memory=MemoryInfo(total_kib=1024, available_kib=512),
        disk=DiskInfo(mount="/", total_bytes=100, used_bytes=10, free_bytes=90),
        uptime_seconds=60.0,
        load_average=(0.0, 0.0, 0.0),
        addresses=TextReading.of("203.0.113.10", "ip route"),
        virtualization=TextReading.of("kvm", "systemd-detect-virt"),
        ipv6=TextReading.unavailable("ip -6 addr", "none"),
        interfaces=(InterfaceCounters("eth0", 1, 1),),
    )


def test_the_supported_releases_are_the_two_lts_targets() -> None:
    assert diagnostics.SUPPORTED_UBUNTU_RELEASES == ("22.04", "24.04")


def test_both_target_releases_are_accepted() -> None:
    for release in ("22.04", "24.04"):
        check = diagnostics.check_operating_system(make_snapshot(os_version=release))
        assert check.status is diagnostics.CheckStatus.OK
        assert release in check.detail


def test_another_ubuntu_release_is_a_warning_with_the_supported_list() -> None:
    check = diagnostics.check_operating_system(make_snapshot(os_version="26.04"))
    assert check.status is diagnostics.CheckStatus.WARN
    assert "22.04 / 24.04" in check.detail


def test_another_operating_system_is_a_warning_not_a_pass() -> None:
    check = diagnostics.check_operating_system(make_snapshot(os_id="amzn", os_version="2023"))
    assert check.status is diagnostics.CheckStatus.WARN
    assert "unverified" in check.detail


def test_python_floor_matches_the_ubuntu_22_04_interpreter() -> None:
    # Ubuntu 22.04 ships Python 3.10, so that is the floor the code supports.
    assert diagnostics.MINIMUM_PYTHON == (3, 10)
    assert diagnostics.check_python_version().status is diagnostics.CheckStatus.OK


def test_disk_space_warns_below_ten_percent() -> None:
    tight = replace(
        make_snapshot(),
        disk=DiskInfo(mount="/", total_bytes=100, used_bytes=99, free_bytes=1),
    )
    assert diagnostics.check_disk_space(tight).status is diagnostics.CheckStatus.WARN
    assert diagnostics.check_disk_space(make_snapshot()).status is diagnostics.CheckStatus.OK


def test_disk_space_is_unknown_when_the_filesystem_cannot_be_read() -> None:
    missing = replace(make_snapshot(), disk=None)
    assert diagnostics.check_disk_space(missing).status is diagnostics.CheckStatus.UNKNOWN


def test_summary_counts_each_status() -> None:
    checks = [
        diagnostics.Check("a", diagnostics.CheckStatus.OK, ""),
        diagnostics.Check("b", diagnostics.CheckStatus.WARN, ""),
        diagnostics.Check("c", diagnostics.CheckStatus.UNKNOWN, ""),
    ]
    summary = diagnostics.summarise(checks)
    assert "1 ok" in summary
    assert "1 warn" in summary
    assert "1 unknown" in summary
    assert diagnostics.has_failures(checks) is False
    checks.append(diagnostics.Check("d", diagnostics.CheckStatus.FAIL, ""))
    assert diagnostics.has_failures(checks) is True


def make_config(config: Config, tmp_path: Path, *, pam: bool, managed: bool) -> Config:
    pam_dir = tmp_path / "pam.d"
    pam_dir.mkdir()
    if pam:
        (pam_dir / "sshd").write_text("session required pam_limits.so\n", encoding="utf-8")
    limits = tmp_path / "limits.d" / "deizzen.conf"
    if managed:
        LoginLimitStore(limits, pam_dir).set("alice", 2)
    return replace(
        config,
        paths=replace(config.paths, limits_file=limits, pam_dir=pam_dir),
    )


def test_login_limits_ok_when_pam_applies_and_entries_exist(config: Config, tmp_path: Path) -> None:
    checks = diagnostics.check_login_limits(make_config(config, tmp_path, pam=True, managed=True))
    assert [check.status for check in checks] == [diagnostics.CheckStatus.OK] * 2


def test_login_limits_warn_when_pam_cannot_enforce(config: Config, tmp_path: Path) -> None:
    checks = diagnostics.check_login_limits(make_config(config, tmp_path, pam=False, managed=False))
    assert checks[0].status is diagnostics.CheckStatus.WARN


def test_login_limits_fail_when_entries_exist_without_pam(config: Config, tmp_path: Path) -> None:
    checks = diagnostics.check_login_limits(make_config(config, tmp_path, pam=False, managed=True))
    assert checks[1].status is diagnostics.CheckStatus.FAIL


def test_login_limits_report_an_invalid_config_path_instead_of_crashing(
    config: Config, tmp_path: Path
) -> None:
    invalid = replace(
        config,
        paths=replace(
            config.paths,
            limits_file=tmp_path / "deizzen",
            pam_dir=tmp_path,
        ),
    )
    checks = diagnostics.check_login_limits(invalid)
    assert checks[0].status is diagnostics.CheckStatus.WARN
    assert checks[1].status is diagnostics.CheckStatus.FAIL
    assert ".conf" in checks[1].detail


def test_bandwidth_measurement_needs_ss(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    check = diagnostics.check_bandwidth_measurement()
    assert check.status is diagnostics.CheckStatus.WARN
    assert "iproute2" in check.detail


def test_bandwidth_measurement_needs_root_for_other_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    check = diagnostics.check_bandwidth_measurement()
    assert check.status is diagnostics.CheckStatus.WARN
    assert "not running as root" in check.detail


def test_bandwidth_measurement_is_ok_as_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    check = diagnostics.check_bandwidth_measurement()
    assert check.status is diagnostics.CheckStatus.OK
    assert "readable as root" in check.detail


# --------------------------------------------------------------------------- #
# Automatic sampling schedule
# --------------------------------------------------------------------------- #


def schedule_config(config: Config, tmp_path: Path, *, enabled: bool = True) -> Config:
    from dataclasses import replace

    systemd = tmp_path / "systemd"
    systemd.mkdir()
    (systemd / "deizzen-collector.timer").write_text("[Timer]\n", encoding="utf-8")
    return replace(
        config,
        sampling_enabled=enabled,
        paths=replace(config.paths, systemd_dir=systemd),
    )


def test_sampling_schedule_warns_when_disabled(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from deizzen.services import ServiceProbe
    from tests.conftest import FakeHost

    configured = schedule_config(config, tmp_path, enabled=False)
    check = diagnostics.check_sampling_schedule(configured, database, ServiceProbe(FakeHost()))
    assert check.status is diagnostics.CheckStatus.WARN
    assert "disabled" in check.detail


def test_sampling_schedule_warns_when_no_timer_is_installed(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from dataclasses import replace

    from deizzen.services import ServiceProbe
    from tests.conftest import FakeHost

    configured = replace(
        config,
        paths=replace(config.paths, systemd_dir=tmp_path / "missing"),
    )
    check = diagnostics.check_sampling_schedule(configured, database, ServiceProbe(FakeHost()))
    assert check.status is diagnostics.CheckStatus.WARN
    assert "schedule install" in check.detail


def test_sampling_schedule_reports_an_active_timer_without_a_run(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from deizzen.services import ServiceProbe
    from tests.conftest import FakeHost

    host = FakeHost(systemd_available=True)
    host.systemd_units["deizzen-collector.timer"] = "active"
    check = diagnostics.check_sampling_schedule(
        schedule_config(config, tmp_path), database, ServiceProbe(host)
    )
    assert check.status is diagnostics.CheckStatus.WARN
    assert "no successful run" in check.detail


def test_sampling_schedule_is_ok_after_a_recorded_run(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from deizzen import scheduler
    from deizzen.services import ServiceProbe
    from deizzen.timeutil import utcnow
    from tests.conftest import FakeHost

    host = FakeHost(systemd_available=True)
    host.systemd_units["deizzen-collector.timer"] = "active"
    with database.session() as connection:
        run_id = scheduler.start_run(connection, scheduler.JOB_USAGE, utcnow(), source="timer")
        scheduler.finish_run(connection, run_id, scheduler.RUN_SUCCESS, "measured", utcnow())
    check = diagnostics.check_sampling_schedule(
        schedule_config(config, tmp_path), database, ServiceProbe(host)
    )
    assert check.status is diagnostics.CheckStatus.OK


def test_sampling_schedule_reports_a_failed_last_run(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from deizzen import scheduler
    from deizzen.services import ServiceProbe
    from deizzen.timeutil import utcnow
    from tests.conftest import FakeHost

    host = FakeHost(systemd_available=True)
    host.systemd_units["deizzen-collector.timer"] = "active"
    with database.session() as connection:
        run_id = scheduler.start_run(connection, scheduler.JOB_USAGE, utcnow(), source="timer")
        scheduler.finish_run(connection, run_id, scheduler.RUN_FAILED, "ss missing", utcnow())
    check = diagnostics.check_sampling_schedule(
        schedule_config(config, tmp_path), database, ServiceProbe(host)
    )
    assert check.status is diagnostics.CheckStatus.WARN
    assert "ss missing" in check.detail


def test_a_manual_run_does_not_prove_automatic_sampling(
    config: Config, database: Database, tmp_path: Path
) -> None:
    from deizzen import scheduler
    from deizzen.services import ServiceProbe
    from deizzen.timeutil import utcnow
    from tests.conftest import FakeHost

    host = FakeHost(systemd_available=True)
    host.systemd_units["deizzen-collector.timer"] = "active"
    with database.session() as connection:
        run_id = scheduler.start_run(connection, scheduler.JOB_USAGE, utcnow(), source="manual")
        scheduler.finish_run(connection, run_id, scheduler.RUN_SUCCESS, "measured", utcnow())
    check = diagnostics.check_sampling_schedule(
        schedule_config(config, tmp_path), database, ServiceProbe(host)
    )
    assert check.status is diagnostics.CheckStatus.WARN
    assert "no successful run" in check.detail
