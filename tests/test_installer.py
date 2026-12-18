"""Installer preflight, file layout and upgrade safety."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from deizzen import installer, migrations
from deizzen.database import Database
from deizzen.run import Command, CommandResult

REPO = Path(__file__).resolve().parents[1]
ALL_COMMANDS = set(installer.REQUIRED_COMMANDS)


def good_preflight() -> installer.PreflightReport:
    return installer.run_preflight(
        installer.InstallPaths(),
        source=REPO,
        os_release=("ubuntu", "24.04"),
        architecture="x86_64",
        python_version=(3, 12),
        euid=0,
        commands=ALL_COMMANDS,
        disk_free=2 * 1024 * 1024 * 1024,
        memory_kb=1024 * 1024,
        ports={},
    )


def temp_paths(tmp_path: Path) -> installer.InstallPaths:
    return installer.InstallPaths().under(tmp_path)


class FakeInstallRunner:
    """Records commands and creates the venv interpreter the launcher needs."""

    def __init__(self) -> None:
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        arguments = list(command.argv)
        if "-m" in arguments and "venv" in arguments:
            root = Path(arguments[-1])
            (root / "bin").mkdir(parents=True, exist_ok=True)
            python = root / "bin" / "python"
            python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(python, 0o755)
        return CommandResult(command=command, returncode=0)


def test_parse_os_release_handles_quotes() -> None:
    assert installer.parse_os_release('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n') == (
        "ubuntu",
        "24.04",
    )


@pytest.mark.parametrize("release", ["22.04", "24.04"])
def test_supported_ubuntu_releases_pass(release: str) -> None:
    report = installer.run_preflight(
        installer.InstallPaths(),
        source=REPO,
        os_release=("ubuntu", release),
        architecture="x86_64",
        python_version=(3, 12),
        euid=0,
        commands=ALL_COMMANDS,
        disk_free=2 * 1024 * 1024 * 1024,
        memory_kb=1024 * 1024,
        ports={},
    )
    assert not report.failed
    assert "Ubuntu" in report.render()


@pytest.mark.parametrize(
    ("release", "reason"),
    [("20.04", "not supported"), ("26.04", "not supported"), ("", "not supported")],
)
def test_unsupported_ubuntu_releases_fail(release: str, reason: str) -> None:
    report = installer.run_preflight(
        installer.InstallPaths(),
        source=REPO,
        os_release=("ubuntu", release),
        architecture="x86_64",
        python_version=(3, 11),
        euid=0,
        commands=ALL_COMMANDS,
        disk_free=2 * 1024 * 1024 * 1024,
        memory_kb=1024 * 1024,
        ports={},
    )
    assert report.failed
    assert reason in report.render()


def test_non_ubuntu_arch_python_and_privilege_fail() -> None:
    report = installer.run_preflight(
        installer.InstallPaths(),
        source=REPO,
        os_release=("amzn", "2023"),
        architecture="i686",
        python_version=(3, 13),
        euid=1000,
        commands={"useradd"},
        disk_free=1024,
        memory_kb=1024,
        ports={22: "listening"},
    )
    failed = {check.name for check in report.checks if check.status is installer.CheckStatus.FAIL}
    assert {
        "operating system",
        "architecture",
        "python",
        "privileges",
        "host commands",
        "disk space",
    } <= failed
    # A listening port is reported, never acted on; it is a warning.
    assert any(
        check.name == "watched ports" and check.status is installer.CheckStatus.WARN
        for check in report.checks
    )


def test_missing_source_is_a_failure(tmp_path: Path) -> None:
    report = installer.run_preflight(
        installer.InstallPaths(),
        source=tmp_path,
        os_release=("ubuntu", "24.04"),
        architecture="x86_64",
        python_version=(3, 12),
        euid=0,
        commands=ALL_COMMANDS,
        disk_free=2 * 1024 * 1024 * 1024,
        memory_kb=1024 * 1024,
        ports={},
    )
    assert report.failed
    assert "src/deizzen" in report.render()


def test_rendered_config_is_valid_yaml_and_keeps_null_domain() -> None:
    import yaml

    parsed = yaml.safe_load(installer.render_config(None, "UTC"))
    assert parsed["primary_domain"] is None
    assert parsed["timezone"] == "UTC"
    assert parsed["dry_run"] is False
    named = yaml.safe_load(installer.render_config("panel.example.com", "Europe/Berlin"))
    assert named["primary_domain"] == "panel.example.com"
    assert "secret" not in installer.render_config("x", "UTC").lower()


def test_install_writes_config_venv_launcher_and_migrates(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="panel.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    assert report.schema == migrations.latest_version()
    assert report.domain == "panel.example.com"
    assert "domain  : panel.example.com" in report.render()
    assert paths.config_file.is_file()
    assert paths.launcher.is_file()
    assert os.access(paths.launcher, os.X_OK)
    assert (paths.app_dir / "venv" / "bin" / "python").exists()
    assert (paths.app_dir / "venv").is_symlink()
    assert paths.secrets_dir.stat().st_mode & 0o777 == 0o700
    assert paths.config_file.stat().st_mode & 0o777 == 0o600
    launcher = paths.launcher.read_text(encoding="utf-8")
    assert str(paths.config_file) in launcher
    assert "exec " in launcher and "-m deizzen" in launcher
    assert Database(paths.database_file).quick_check() == "ok"
    assert installer.verify(paths).failed is False


def test_existing_config_is_preserved_on_upgrade(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    before = paths.config_file.read_text(encoding="utf-8")
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="new.example.com", upgrade=True),
        runner=runner,
        report=good_preflight(),
    )
    assert paths.config_file.read_text(encoding="utf-8") == before
    assert paths.config_file in report.preserved
    assert report.domain == "old.example.com"
    assert "domain  : old.example.com" in report.render()
    assert report.safety_copy is not None and report.safety_copy.is_file()


def test_dry_run_reports_the_domain_it_would_preserve(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True, dry_run=True),
        runner=runner,
        report=good_preflight(),
    )
    assert report.dry_run is True
    assert report.domain == "old.example.com"
    assert "domain  : old.example.com" in report.render()


def test_upgrade_without_configuration_is_refused(tmp_path: Path) -> None:
    with pytest.raises(installer.InstallError, match="without --upgrade"):
        installer.install(
            installer.InstallOptions(source=REPO, paths=temp_paths(tmp_path), upgrade=True),
            runner=FakeInstallRunner(),
            report=good_preflight(),
        )


def test_preflight_failure_blocks_install(tmp_path: Path) -> None:
    failed = installer.run_preflight(
        installer.InstallPaths(),
        source=REPO,
        os_release=("amzn", "2023"),
        architecture="x86_64",
        python_version=(3, 12),
        euid=0,
        commands=ALL_COMMANDS,
        disk_free=2 * 1024 * 1024 * 1024,
        memory_kb=1024 * 1024,
        ports={},
    )
    with pytest.raises(installer.InstallError, match="failed the preflight"):
        installer.install(
            installer.InstallOptions(source=REPO, paths=temp_paths(tmp_path)),
            runner=FakeInstallRunner(),
            report=failed,
        )
    assert not temp_paths(tmp_path).config_file.exists()


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, dry_run=True),
        runner=FakeInstallRunner(),
        report=good_preflight(),
    )
    assert report.dry_run is True
    assert not paths.config_file.exists()
    assert not paths.app_dir.exists()


def test_verify_reports_a_missing_database(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    report = installer.verify(paths)
    assert report.failed
    assert "database" in report.render().lower()


def test_install_does_not_overwrite_a_corrupt_database(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths), runner=runner, report=good_preflight()
    )
    with Database(paths.database_file).session() as connection:
        connection.execute("CREATE TABLE marker (value TEXT)")
        connection.execute("INSERT INTO marker VALUES ('kept')")
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
    )
    with Database(paths.database_file).session() as connection:
        assert connection.execute("SELECT value FROM marker").fetchone()[0] == "kept"


class FailingPipRunner(FakeInstallRunner):
    """Creates the venv but fails the package install once."""

    def __init__(self) -> None:
        super().__init__()
        self.failed = False

    def run(self, command: Command) -> CommandResult:
        if not self.failed and "pip" in command.argv:
            self.failed = True
            self.commands.append(command)
            return CommandResult(command=command, returncode=1, stderr="simulated pip failure")
        return super().run(command)


def test_a_partial_venv_is_not_mistaken_for_an_installation(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    with pytest.raises(installer.InstallError, match="simulated pip failure"):
        installer.install(
            installer.InstallOptions(source=REPO, paths=paths),
            runner=FailingPipRunner(),
            report=good_preflight(),
        )
    assert not (paths.app_dir / "venv" / ".deizzen-installed").exists()
    retry = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths),
        runner=retry,
        report=good_preflight(),
    )
    assert any("pip" in command.argv for command in retry.commands)
    assert (paths.app_dir / "venv" / ".deizzen-installed").is_file()


def test_invalid_domain_is_refused_before_writing(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    with pytest.raises(installer.InstallError, match="invalid primary domain"):
        installer.install(
            installer.InstallOptions(source=REPO, paths=paths, domain="not a domain"),
            runner=FakeInstallRunner(),
            report=good_preflight(),
        )
    assert not paths.config_file.exists()


def test_package_probe_ignores_the_source_tree_on_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    venv = tmp_path / "bare-venv"
    import subprocess
    import sys

    subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(venv)],
        check=True,
        capture_output=True,
    )
    monkeypatch.setenv("PYTHONPATH", str(REPO / "src"))
    assert installer._package_imports(venv) is False
