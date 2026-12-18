"""ACME issuance and renewal through the host certbot, without a live CA."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deizzen import acme
from deizzen.certificates import CertificateChange
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.nginx import TlsReading
from deizzen.run import Command, CommandResult


class FakeRunner:
    def __init__(self, fail: bool = False) -> None:
        self.commands: list[Command] = []
        self.fail = fail

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if self.fail and command.argv[0] == "certbot":
            return CommandResult(command=command, returncode=1, stderr="certbot failed")
        return CommandResult(command=command, returncode=0, stdout="certbot ok")


def change_for(config: Config, cert: Path, key: Path) -> CertificateChange:
    reading = TlsReading(
        cert,
        key,
        True,
        not_before=datetime.now(timezone.utc) - timedelta(days=1),
        not_after=datetime.now(timezone.utc) + timedelta(days=60),
        key_matches=True,
        chain_ok=True,
    )
    return CertificateChange(cert, key, "both", reading, changed=(config.paths.config_file,))


def test_issue_uses_webroot_and_never_puts_a_secret_on_the_command_line(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = FakeRunner()
    calls: list[tuple[Path, Path]] = []

    def fake_apply(config: Config, runner: FakeRunner, **kwargs: object) -> CertificateChange:
        calls.append((kwargs["cert"], kwargs["key"]))  # type: ignore[arg-type]
        return change_for(config, kwargs["cert"], kwargs["key"])  # type: ignore[arg-type]

    monkeypatch.setattr(acme, "apply_certificate", fake_apply)
    result = acme.issue_certificate(
        config,
        runner,
        email="admin@example.com",
        webroot=tmp_path,
        staging=False,
    )
    assert result.domain == "panel.example.com"
    assert result.change is not None
    assert calls and calls[0][0].name == "fullchain.pem"
    issue = [command for command in runner.commands if "certonly" in command.argv]
    assert issue and "--webroot" in issue[0].argv
    assert str(tmp_path) in issue[0].argv
    assert "--staging" not in issue[0].argv
    assert not any("password" in argument.lower() for argument in issue[0].argv)


def test_staging_does_not_deploy_an_untrusted_certificate(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = FakeRunner()

    def must_not_apply(*args: object, **kwargs: object) -> CertificateChange:
        raise AssertionError("staging must not deploy")

    monkeypatch.setattr(acme, "apply_certificate", must_not_apply)
    result = acme.issue_certificate(
        config, runner, email="admin@example.com", webroot=tmp_path, staging=True
    )
    assert result.staging is True
    assert result.change is None
    assert "staging certificate is not trusted" in result.render()
    issue = [command for command in runner.commands if "certonly" in command.argv]
    assert issue and "--config-dir" in issue[0].argv
    assert str(acme.STAGING_ROOT) in issue[0].argv


def test_dry_run_shows_the_command_without_executing_it(config: Config, tmp_path: Path) -> None:
    runner = FakeRunner()
    result = acme.issue_certificate(
        config, runner, email="admin@example.com", webroot=tmp_path, dry_run=True
    )
    assert result.dry_run is True
    assert runner.commands == []
    assert "certbot certonly" in result.render()


def test_a_missing_certbot_is_a_clear_error(config: Config, tmp_path: Path) -> None:
    runner = FakeRunner(fail=True)
    with pytest.raises(BackendError, match="certbot is not installed"):
        acme.issue_certificate(config, runner, email="admin@example.com", webroot=tmp_path)


def test_invalid_email_and_services_are_refused_before_certbot(
    config: Config, tmp_path: Path
) -> None:
    runner = FakeRunner()
    with pytest.raises(ValidationError, match="email"):
        acme.issue_certificate(config, runner, email="not-an-email", webroot=tmp_path)
    with pytest.raises(ValidationError, match="services"):
        acme.issue_certificate(
            config, runner, email="admin@example.com", webroot=tmp_path, services="wrong"
        )
    assert runner.commands == []


def test_renew_validates_the_expected_pair_before_deploying(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = FakeRunner()
    live = Path("/etc/letsencrypt/live/panel.example.com")
    deployed: list[tuple[Path, Path]] = []

    def fake_apply(config: Config, runner: FakeRunner, **kwargs: object) -> CertificateChange:
        cert = kwargs["cert"]
        key = kwargs["key"]
        assert isinstance(cert, Path) and isinstance(key, Path)
        deployed.append((cert, key))
        return change_for(config, cert, key)

    monkeypatch.setattr(acme, "apply_certificate", fake_apply)
    monkeypatch.setattr(Path, "is_file", lambda self: self.parent == live)
    result = acme.renew_certificate(config, runner)
    assert result.action == "renew"
    assert deployed == [(live / "fullchain.pem", live / "privkey.pem")]
    renew = [command for command in runner.commands if "renew" in command.argv]
    assert renew and "--cert-name" in renew[0].argv


def test_standalone_uses_the_port_80_challenge(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = FakeRunner()
    from deizzen.netcheck import PortCheck

    monkeypatch.setattr(acme, "check_ports", lambda ports: (PortCheck(80, False),))
    monkeypatch.setattr(
        acme,
        "apply_certificate",
        lambda *args, **kwargs: change_for(
            config, Path("/tmp/fullchain.pem"), Path("/tmp/privkey.pem")
        ),
    )
    acme.issue_certificate(
        config,
        runner,
        email="admin@example.com",
        standalone=True,
    )
    issue = [command for command in runner.commands if "certonly" in command.argv]
    assert issue and "--standalone" in issue[0].argv
    assert "--webroot" not in issue[0].argv


def test_standalone_refuses_a_busy_port_80(config: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    from deizzen.netcheck import PortCheck

    monkeypatch.setattr(acme, "check_ports", lambda ports: (PortCheck(80, True, "nginx"),))
    with pytest.raises(BackendError, match="port 80 is already listening"):
        acme.issue_certificate(
            config,
            FakeRunner(),
            email="admin@example.com",
            standalone=True,
        )


def test_webroot_and_standalone_cannot_be_combined(config: Config, tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="not both"):
        acme.issue_certificate(
            config,
            FakeRunner(),
            email="admin@example.com",
            webroot=tmp_path,
            standalone=True,
        )
