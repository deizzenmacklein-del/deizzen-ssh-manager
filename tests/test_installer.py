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
    after = paths.config_file.read_text(encoding="utf-8")
    assert after != before
    assert 'primary_domain: "new.example.com"' in after
    assert "ssh_ws_port:" in after and "nginx_enabled:" in after
    assert report.domain == "new.example.com"
    assert "domain  : new.example.com" in report.render()
    assert report.safety_copy is not None and report.safety_copy.is_file()


def test_upgrade_merge_enables_nginx_tls_and_a_loopback_relay() -> None:
    merged = installer._merge_config_text(
        "primary_domain: old.example.com\nssh_ws_port: 80\n"
        "ssh_ws_listener_port: 10022\nnginx_enabled: false\n",
        None,
        installer.InstallPorts(),
    )
    assert "ssh_ws_port: 443" in merged
    assert "ssh_ws_relay_port: 10080" in merged
    assert "ssh_ws_bind: 127.0.0.1" in merged
    assert "nginx_enabled: true" in merged
    assert "nginx_tls_cert: /etc/deizzen/tls/orbit.crt" in merged
    assert "nginx_tls_key: /etc/deizzen/tls/orbit.key" in merged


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
    assert (ports.ssh_ws, ports.ssh_ws_relay, ports.ssh_ws_listener) == (443, 10080, 10022)
    assert (ports.xray_trojan, ports.xray_vless, ports.xray_vmess) == (8443, 8444, 8445)
    assert ports.xray_api == 10085
    assert not ports.warnings


def test_busy_defaults_are_replaced_and_explained() -> None:
    ports = installer.select_installation_ports(
        {443: "nginx", 10080: "old-relay", 10022: "other", 8443: "xray", 10085: "old"}
    )
    assert ports.ssh_ws == 2083
    assert ports.ssh_ws_relay == 10081
    assert ports.ssh_ws_listener == 10023
    assert ports.xray_trojan == 8446
    assert ports.xray_api == 10086
    assert any("443" in warning and "nginx" in warning for warning in ports.warnings)


def test_an_explicit_busy_port_is_refused() -> None:
    with pytest.raises(installer.InstallError, match="already in use by nginx"):
        installer.select_installation_ports({443: "nginx"}, installer.RequestedPorts(ssh_ws=443))


def test_http01_reserves_port_80_and_keeps_tls_on_443() -> None:
    ports = installer.select_installation_ports({}, http_challenge=True)
    assert ports.ssh_ws == 443
    with pytest.raises(installer.InstallError, match="port 80 must stay free"):
        installer.select_installation_ports(
            {}, installer.RequestedPorts(ssh_ws=80), http_challenge=True
        )


def test_rendered_config_enables_nginx_tls_with_loopback_relay() -> None:
    import yaml

    parsed = yaml.safe_load(installer.render_config("panel.example.com", "UTC"))
    assert parsed["nginx_enabled"] is True
    assert parsed["ssh_ws_port"] == 443
    assert parsed["ssh_ws_relay_port"] == 10080
    assert parsed["ssh_ws_bind"] == "127.0.0.1"
    assert parsed["nginx_tls_cert"] == "/etc/deizzen/tls/orbit.crt"
    assert parsed["nginx_tls_key"] == "/etc/deizzen/tls/orbit.key"


def test_install_writes_selected_ports_and_reports_dns(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    runner = FakeInstallRunner()
    report = installer.install(
        installer.InstallOptions(source=REPO, paths=paths, domain="panel.example.com"),
        runner=runner,
        report=good_preflight(),
        listeners={443: "nginx", 10080: "old-relay", 8443: "old-xray"},
        host_addresses=("203.0.113.10",),
        dns_lookup=lambda host: ["203.0.113.10"],
    )
    text = paths.config_file.read_text(encoding="utf-8")
    assert "ssh_ws_port: 2083" in text
    assert "ssh_ws_relay_port: 10081" in text
    assert "ssh_ws_bind: 127.0.0.1" in text
    assert "ssh_ws_listener_port: 10022" in text
    assert "nginx_enabled: true" in text
    assert "xray_trojan_port: 8446" in text
    assert "xray_vless_port: 8444" in text
    assert report.dns is not None and report.dns.ok
    assert "203.0.113.10" in report.render()
    assert "2083" in report.render()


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
    script = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert "provision udpgw" in script
    assert "build-essential" in script and "cmake" in script
