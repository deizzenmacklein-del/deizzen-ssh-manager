"""Nginx site generation, validation and certificate inspection.

The Nginx binary is real; the systemd reload is simulated. This proves the
generated file is accepted by Nginx and that the managed site is included, while
leaving the live Nginx service on the development host untouched.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from deizzen import nginx
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.run import Command, CommandResult, SubprocessRunner

pytestmark = pytest.mark.skipif(
    not Path("/usr/sbin/nginx").is_file(),
    reason="the real Nginx binary is not installed in this environment",
)


@dataclass
class HybridRunner:
    """Run nginx/openssl for real, answer systemd with a stateful stub."""

    commands: list[Command] = field(default_factory=list)
    fail_reload: bool = False
    service_active: bool = True

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if command.argv[0] == "systemctl":
            action = command.argv[1]
            if action == "list-unit-files":
                return CommandResult(
                    command=command, returncode=0, stdout="nginx.service enabled\n"
                )
            if action == "is-active":
                return CommandResult(
                    command=command,
                    returncode=0 if self.service_active else 3,
                    stdout="active\n" if self.service_active else "inactive\n",
                )
            if action == "is-failed":
                return CommandResult(command=command, returncode=1, stdout="inactive\n")
            if action == "reload":
                if self.fail_reload or not self.service_active:
                    return CommandResult(command=command, returncode=1, stderr="reload failed")
                return CommandResult(command=command, returncode=0)
            if action == "start":
                self.service_active = True
                return CommandResult(command=command, returncode=0)
            return CommandResult(command=command, returncode=0)
        return SubprocessRunner().run(command)


def write_nginx_config(tmp_path: Path, *, include: Path | None = None) -> Path:
    """Write an isolated config that never writes to the host log directory."""
    nginx_config = tmp_path / "nginx.conf"
    included = include if include is not None else tmp_path / "sites-enabled" / "*.conf"
    (tmp_path / "nginx-tmp").mkdir(exist_ok=True)
    nginx_config.write_text(
        "\n".join(
            [
                "worker_processes 1;",
                f"pid {tmp_path / 'nginx.pid'};",
                f"error_log {tmp_path / 'error.log'} notice;",
                "events { worker_connections 64; }",
                "http {",
                # Without these, Nginx opens its compiled-in /var/log/nginx
                # and /var/lib/nginx paths, which an unprivileged CI user
                # cannot write even though the generated site is valid.
                f"    access_log {tmp_path / 'access.log'} combined;",
                f"    client_body_temp_path {tmp_path / 'nginx-tmp' / 'client_body'};",
                f"    proxy_temp_path {tmp_path / 'nginx-tmp' / 'proxy'};",
                f"    fastcgi_temp_path {tmp_path / 'nginx-tmp' / 'fastcgi'};",
                f"    uwsgi_temp_path {tmp_path / 'nginx-tmp' / 'uwsgi'};",
                f"    scgi_temp_path {tmp_path / 'nginx-tmp' / 'scgi'};",
                f"    include {included};",
                "}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return nginx_config


def make_config(config: Config, tmp_path: Path, *, port: int = 8443) -> Config:
    nginx_config = write_nginx_config(tmp_path)
    return replace(
        config,
        primary_domain="panel.example.com",
        nginx_enabled=True,
        nginx_binary=Path("/usr/sbin/nginx"),
        nginx_config=nginx_config,
        nginx_site_dir=tmp_path / "sites-available",
        nginx_enabled_dir=tmp_path / "sites-enabled",
        ssh_ws_port=port,
        nginx_port=port,
        ssh_ws_relay_port=10080,
        ssh_ws_listener_port=10022,
        ssh_ws_bind="127.0.0.1",
        ssh_ws_path="/orbit",
    )


def test_render_exposes_one_path_and_404s_everything_else(config: Config, tmp_path: Path) -> None:
    settings = nginx.NginxSettings.from_config(make_config(config, tmp_path))
    text = nginx.render_site(settings)
    assert "listen 8443;" in text
    assert "server_name panel.example.com;" in text
    assert "location = /orbit {" in text
    assert "proxy_pass http://127.0.0.1:10080;" in text
    assert "proxy_set_header Upgrade $http_upgrade;" in text
    assert "location / {" in text and "return 404;" in text


def test_apply_writes_a_site_that_nginx_accepts_and_includes(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path)
    runner = HybridRunner()
    manager = nginx.NginxManager(configured, runner)
    change = manager.apply()
    settings = manager.settings()
    assert change.changed == (settings.site, settings.enabled)
    assert settings.site.is_file()
    assert settings.enabled.is_symlink()
    assert any(
        command.argv[0].endswith("nginx") and "-t" in command.argv for command in runner.commands
    )
    status = manager.status()
    assert status.config_valid is True
    assert status.included is True
    manager.remove()
    assert not settings.site.exists()
    assert not settings.enabled.exists()


def test_status_reports_a_missing_nginx_binary_as_unavailable(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(config, tmp_path)
    configured = replace(configured, nginx_binary=tmp_path / "missing-nginx")
    status = nginx.NginxManager(configured, HybridRunner()).status()
    assert status.config_valid is False
    assert status.included is False
    assert "not installed" in status.detail
    assert status.state_label != "ACTIVE"


def test_apply_rolls_back_when_the_site_is_not_included(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    # Replace the include with a different directory, so nginx accepts its own
    # configuration but never sees the managed site.
    other = tmp_path / "other"
    other.mkdir()
    write_nginx_config(tmp_path, include=other / "*.conf")
    manager = nginx.NginxManager(configured, HybridRunner())
    with pytest.raises(BackendError, match="not included"):
        manager.apply()
    assert not manager.settings().site.exists()


def test_a_failed_reload_restores_the_previous_site(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path)
    manager = nginx.NginxManager(configured, HybridRunner())
    settings = manager.settings()
    settings.site.parent.mkdir(parents=True, exist_ok=True)
    settings.site.write_text("# previous managed site\n", encoding="utf-8")
    settings.enabled.parent.mkdir(parents=True, exist_ok=True)
    settings.enabled.symlink_to(settings.site)

    failing = nginx.NginxManager(configured, HybridRunner(fail_reload=True))
    with pytest.raises(BackendError, match="reload failed"):
        failing.apply()
    assert settings.site.read_text(encoding="utf-8") == "# previous managed site\n"
    assert settings.enabled.is_symlink()


def test_a_tls_key_that_does_not_match_is_refused(config: Config, tmp_path: Path) -> None:
    configured = make_config(config, tmp_path, port=9443)
    cert, key = make_cert(tmp_path, "server")
    _, other_key = make_cert(tmp_path, "other")
    configured = replace(configured, nginx_tls_cert=cert, nginx_tls_key=other_key)
    manager = nginx.NginxManager(configured, HybridRunner())
    with pytest.raises(ValidationError, match="do not match"):
        manager.apply()
    assert configured.nginx_site_dir.joinpath("deizzen-orbit.conf").exists() is False
    # The unused key is only there to prove the comparison; keep the variable
    # alive for readers of the test.
    assert key.exists()


def test_tls_reading_reports_dates_and_key_match(config: Config, tmp_path: Path) -> None:
    cert, key = make_cert(tmp_path, "server")
    reading = nginx.check_tls(cert, key, HybridRunner())
    assert reading.available is True
    assert reading.not_after is not None
    assert reading.days_remaining is not None and reading.days_remaining >= 1
    assert reading.key_matches is True
    assert "day(s) remaining" in reading.summary()


def test_missing_certificate_is_unavailable_not_zero(config: Config, tmp_path: Path) -> None:
    reading = nginx.check_tls(tmp_path / "missing.pem", tmp_path / "missing.key", HybridRunner())
    assert reading.available is False
    assert "does not exist" in reading.detail


def make_cert(directory: Path, name: str) -> tuple[Path, Path]:
    key = directory / f"{name}.key"
    cert = directory / f"{name}.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "30",
            "-subj",
            f"/CN={name}.example.com",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return cert, key


def test_apply_starts_a_stopped_nginx_before_reloading(config: Config, tmp_path: Path) -> None:
    """A fresh install validates the site before the package service is started.

    ``systemctl reload`` on an inactive unit fails; apply must start it so the
    managed site is actually served instead of reporting a reload failure.
    """
    configured = make_config(config, tmp_path)
    runner = HybridRunner(service_active=False)
    manager = nginx.NginxManager(configured, runner)
    manager.apply()
    actions = [command.argv[1] for command in runner.commands if command.argv[0] == "systemctl"]
    assert "reload" in actions
    assert "start" in actions
    assert actions.index("reload") < actions.index("start")
    assert runner.service_active is True
