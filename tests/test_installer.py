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
    assert parsed["dropbear_port"] == 2222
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


def test_slow_install_steps_do_not_inherit_the_short_command_deadline(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths), runner=runner, report=good_preflight()
    )
    slow = [
        command for command in runner.commands if "venv" in command.argv or "pip" in command.argv
    ]
    assert len(slow) == 2
    assert all(command.timeout == installer.INSTALL_COMMAND_TIMEOUT for command in slow)


def test_upgrade_preserves_settings_and_applies_the_supplied_domain(tmp_path: Path) -> None:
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
    after = paths.config_file.read_text(encoding="utf-8")
    assert after != before
    assert 'primary_domain: "new.example.com"' in after
    assert "tunnel_only_accounts: true" in after
    assert paths.config_file in report.preserved
    assert report.domain == "new.example.com"
    assert "domain  : new.example.com" in report.render()
    assert any("primary domain changed" in warning for warning in report.warnings)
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


def test_preflight_imports_without_pyyaml(tmp_path: Path) -> None:
    """The distribution Python has no PyYAML before the venv is created."""
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-S",
            "-c",
            "import sys; sys.path.insert(0, 'src'); import deizzen.installer; print('ok')",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_default_ports_are_kept_when_they_are_free() -> None:
    ports = installer.select_installation_ports({22: "sshd"})
    assert (ports.ssh_ws, ports.ssh_ws_listener) == (80, 10022)
    assert (ports.xray_trojan, ports.xray_vless, ports.xray_vmess) == (8443, 8444, 8445)
    assert ports.xray_api == 10085
    assert ports.dropbear == 2222
    assert not ports.warnings


def test_busy_defaults_are_replaced_and_explained() -> None:
    ports = installer.select_installation_ports(
        {80: "nginx", 10022: "other", 8443: "xray", 10085: "old"}
    )
    assert ports.ssh_ws == 8080
    assert ports.ssh_ws_listener == 10023
    assert ports.xray_trojan == 9443
    assert ports.xray_api == 10086
    assert ports.dropbear == 2222
    assert any("80" in warning and "nginx" in warning for warning in ports.warnings)


def test_a_busy_dropbear_port_is_replaced_and_explained() -> None:
    ports = installer.select_installation_ports({2222: "x-ui"})
    assert ports.dropbear == 2223
    assert any("Dropbear" in warning and "x-ui" in warning for warning in ports.warnings)


def test_an_explicit_busy_dropbear_port_is_refused() -> None:
    with pytest.raises(installer.InstallError, match="already in use by x-ui"):
        installer.select_installation_ports({2222: "x-ui"}, installer.RequestedPorts(dropbear=2222))


def test_an_explicit_busy_port_is_refused() -> None:
    with pytest.raises(installer.InstallError, match="already in use by nginx"):
        installer.select_installation_ports({80: "nginx"}, installer.RequestedPorts(ssh_ws=80))


def test_http01_reserves_port_80_and_chooses_8080() -> None:
    ports = installer.select_installation_ports({}, http_challenge=True)
    assert ports.ssh_ws == 8080
    with pytest.raises(installer.InstallError, match="port 80 must stay free"):
        installer.select_installation_ports(
            {}, installer.RequestedPorts(ssh_ws=80), http_challenge=True
        )


def test_install_writes_selected_ports_and_reports_dns(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="panel.example.com"),
        runner=runner,
        report=good_preflight(),
        listeners={80: "nginx", 8443: "old-xray"},
        host_addresses=("203.0.113.10",),
        dns_lookup=lambda host: ["203.0.113.10"],
    )
    text = paths.config_file.read_text(encoding="utf-8")
    assert "ssh_ws_port: 8080" in text
    assert "ssh_ws_listener_port: 10022" in text
    assert "xray_trojan_port: 9443" in text
    assert "xray_vless_port: 8444" in text
    assert report.dns is not None and report.dns.ok
    assert "203.0.113.10" in report.render()
    assert "8080" in report.render()


def test_a_dns_mismatch_is_a_warning_not_an_install_failure(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="panel.example.com"),
        runner=FakeInstallRunner(),
        report=good_preflight(),
        listeners={},
        host_addresses=("203.0.113.10",),
        dns_lookup=lambda host: ["198.51.100.5"],
    )
    assert report.dns is not None and not report.dns.ok
    assert any("resolves to" in warning for warning in report.warnings)
    assert paths.config_file.is_file()


def test_shell_installer_parses_and_documents_the_component_flags() -> None:
    import subprocess

    syntax = subprocess.run(
        ["bash", "-n", str(REPO / "scripts" / "install.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax.returncode == 0, syntax.stderr
    help_text = subprocess.run(
        ["bash", str(REPO / "scripts" / "install.sh"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_text.returncode == 0
    for flag in ("--with-xray", "--with-relay", "--with-schedule", "--acme-email", "--ssh-ws-port"):
        assert flag in help_text.stdout


def test_upgrade_adds_missing_relay_ports_without_rewriting_the_config(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    legacy = (
        "\n".join(
            line
            for line in paths.config_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith(("ssh_ws_port:", "ssh_ws_listener_port:"))
        )
        + "\n"
    )
    paths.config_file.write_text(legacy, encoding="utf-8")

    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )

    written = paths.config_file.read_text(encoding="utf-8")
    assert written.count("ssh_ws_port:") == 1
    assert written.count("ssh_ws_listener_port:") == 1
    assert "ssh_ws_port: 80\n" in written
    assert "ssh_ws_listener_port: 10022\n" in written
    assert 'primary_domain: "old.example.com"' in written
    assert written.count("timezone:") == 1
    assert report.ports.ssh_ws == 80
    assert report.ports.ssh_ws_listener == 10022
    detail = "\n".join(report.warnings)
    assert "missing ssh_ws_port, ssh_ws_listener_port" in detail
    assert "added ssh_ws_port 80, ssh_ws_listener_port 10022" in detail


def test_upgrade_dry_run_previews_missing_relay_ports_without_writing(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    legacy = (
        "\n".join(
            line
            for line in paths.config_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith("ssh_ws_")
        )
        + "\n"
    )
    paths.config_file.write_text(legacy, encoding="utf-8")

    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True, dry_run=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )

    assert paths.config_file.read_text(encoding="utf-8") == legacy
    assert report.ports.ssh_ws == 80
    assert "would add ssh_ws_port 80, ssh_ws_listener_port 10022" in "\n".join(report.warnings)


def test_upgrade_keeps_existing_relay_ports(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(
            source=REPO,
            paths=paths,
            domain="old.example.com",
            requested_ports=installer.RequestedPorts(ssh_ws=8080, ssh_ws_listener=10023),
        ),
        runner=runner,
        report=good_preflight(),
    )
    before = paths.config_file.read_text(encoding="utf-8")

    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )

    assert paths.config_file.read_text(encoding="utf-8") == before
    assert report.ports.ssh_ws == 8080
    assert report.ports.ssh_ws_listener == 10023
    assert not any("was missing" in warning for warning in report.warnings)


def test_upgrade_explains_a_domain_it_did_not_replace(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="new.example.com", upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )
    detail = "\n".join(report.warnings)
    assert "primary domain changed from old.example.com to new.example.com" in detail
    assert 'primary_domain: "new.example.com"' in paths.config_file.read_text(encoding="utf-8")


def test_upgrade_backfill_uses_a_free_alternative_when_the_preferred_port_is_busy(
    tmp_path: Path,
) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    legacy = (
        "\n".join(
            line
            for line in paths.config_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith(("ssh_ws_port:", "ssh_ws_listener_port:"))
        )
        + "\n"
    )
    paths.config_file.write_text(legacy, encoding="utf-8")

    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={80: "nginx", 8080: "other"},
    )

    assert report.ports.ssh_ws == 2082
    assert "port 80 is already in use" in "\n".join(report.warnings)
    assert "ssh_ws_port: 2082" in paths.config_file.read_text(encoding="utf-8")


def test_upgrade_backfill_refuses_an_explicitly_busy_relay_port(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    legacy = (
        "\n".join(
            line
            for line in paths.config_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith(("ssh_ws_port:", "ssh_ws_listener_port:"))
        )
        + "\n"
    )
    paths.config_file.write_text(legacy, encoding="utf-8")

    with pytest.raises(installer.InstallError, match="already in use"):
        installer.install(
            installer.InstallOptions(
                source=REPO,
                paths=paths,
                upgrade=True,
                requested_ports=installer.RequestedPorts(ssh_ws=80),
            ),
            runner=runner,
            report=good_preflight(),
            listeners={80: "nginx"},
        )


def test_upgrade_backfill_keeps_an_existing_public_port_and_adds_the_listener(
    tmp_path: Path,
) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(
            source=REPO,
            paths=paths,
            domain="old.example.com",
            requested_ports=installer.RequestedPorts(ssh_ws=8081),
        ),
        runner=runner,
        report=good_preflight(),
    )
    legacy = (
        "\n".join(
            line
            for line in paths.config_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith("ssh_ws_listener_port:")
        )
        + "\n"
    )
    paths.config_file.write_text(legacy, encoding="utf-8")

    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )

    written = paths.config_file.read_text(encoding="utf-8")
    assert report.ports.ssh_ws == 8081
    assert report.ports.ssh_ws_listener == 10022
    assert "ssh_ws_port: 8081" in written
    assert "ssh_ws_listener_port: 10022" in written


def test_upgrade_preserves_existing_administrators(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from deizzen.auth import AdminRepository, Role

    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="old.example.com"),
        runner=runner,
        report=good_preflight(),
    )
    database = Database(paths.database_file)
    with database.session() as connection:
        AdminRepository(connection).create(
            "owner", Role.OWNER, "correct-horse", datetime.now(timezone.utc)
        )

    installer.install(
        installer.InstallOptions(source=REPO, paths=paths, upgrade=True),
        runner=runner,
        report=good_preflight(),
        listeners={},
    )

    with database.session() as connection:
        stored = AdminRepository(connection).get("owner")
    assert stored is not None
    assert stored.role is Role.OWNER
    assert stored.password_hash.startswith("scrypt$")
