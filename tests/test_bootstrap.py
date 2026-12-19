"""The component setup orchestration used by the one-command installer.

The individual commands are already covered by their own tests. These tests pin
the order and the fail-soft behaviour: a failed optional component must be
reported, must not be hidden, and must not prevent an independent component from
being installed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen import bootstrap, commands, installer, udpgw
from deizzen.config import Config
from deizzen.config_writer import write_settings
from deizzen.database import Database
from deizzen.errors import ValidationError
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class NoopRunner:
    def __init__(self) -> None:
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        return CommandResult(command=command, returncode=0, stdout="")


def make_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> commands.AppContext:
    config_file = tmp_path / "etc" / "deizzen.yaml"
    config_file.parent.mkdir(parents=True)
    config_file.write_text(
        "\n".join(
            [
                "primary_domain: panel.example.com",
                "timezone: UTC",
                "environment: lab",
                "ssh_ws_port: 8080",
                "ssh_ws_listener_port: 10022",
                "xray_trojan_port: 8443",
                "xray_vless_port: 8444",
                "xray_vmess_port: 8445",
                "xray_api: 127.0.0.1:10085",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sshd_config = tmp_path / "ssh" / "sshd_config"
    sshd_config.parent.mkdir()
    sshd_config.write_text("# managed by tests\n", encoding="utf-8")
    paths = Paths(
        config_file=config_file,
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        sshd_config=sshd_config,
        secrets_dir=tmp_path / "secrets",
        systemd_dir=tmp_path / "systemd",
    )
    config = Config(
        paths=paths,
        primary_domain="panel.example.com",
        ssh_ws_port=8080,
        ssh_ws_listener_port=10022,
        timezone="UTC",
        environment="lab",
    )
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setenv("DEIZZEN_CONFIG", str(config_file))
    monkeypatch.setenv("DEIZZEN_STATE_DIR", str(paths.state_dir))
    monkeypatch.setenv("DEIZZEN_LOG_DIR", str(paths.log_dir))
    monkeypatch.setenv("DEIZZEN_SECRETS_DIR", str(paths.secrets_dir))
    monkeypatch.setenv("DEIZZEN_SYSTEMD_DIR", str(paths.systemd_dir))
    return commands.AppContext(
        config=config,
        database=Database(paths.database_file),
        runner=NoopRunner(),
        actor="installer",
        now=NOW,
        host_root=tmp_path,
        fixed_time=True,
    )


def fake_commands(monkeypatch: pytest.MonkeyPatch, calls: list[str]) -> None:
    def record(name: str, result: str = "done") -> Callable[..., str]:
        def action(*args: object, **kwargs: object) -> str:
            calls.append(name)
            return result

        return action

    def configure(context: object, cert: Path, key: Path, **kwargs: object) -> str:
        calls.append("tls.configure")
        assert isinstance(context, commands.AppContext)
        write_settings(
            context.config,
            {"xray_tls_cert": str(cert), "xray_tls_key": str(key)},
        )
        return "done"

    def setup_inbound(context: object, protocol: object) -> str:
        calls.append(f"xray.setup.{getattr(protocol, 'value', protocol)}")
        return "ok"

    def add_listener(context: object, port: object) -> str:
        calls.append(f"relay.listener.{port}")
        return "ok"

    def install_relay(context: object) -> str:
        calls.append("relay.install")
        return "ok"

    monkeypatch.setattr(bootstrap, "validate_pair", lambda *args, **kwargs: "valid")

    def self_signed(config: object, runner: object, *, domain: object = None) -> object:
        from deizzen.certificates import CertificatePublication

        assert isinstance(config, Config)
        directory = config.paths.config_file.parent / "tls"
        directory.mkdir(parents=True, exist_ok=True)
        cert = directory / "selfsigned.pem"
        key = directory / "selfsigned-key.pem"
        cert.write_text("certificate", encoding="utf-8")
        key.write_text("key", encoding="utf-8")
        return CertificatePublication(cert, key, warnings=())

    monkeypatch.setattr(bootstrap, "ensure_self_signed", self_signed)
    monkeypatch.setattr(commands, "provision_xray_download", record("xray.install"))
    monkeypatch.setattr(commands, "configure_certificate", configure)
    monkeypatch.setattr(commands, "tls_issue", record("tls.issue"))
    monkeypatch.setattr(commands, "xray_setup", setup_inbound)
    monkeypatch.setattr(commands, "xray_verify", lambda context: ("ok", False))
    monkeypatch.setattr(commands, "ssh_ws_listener_add", add_listener)
    monkeypatch.setattr(commands, "relay_install", install_relay)
    monkeypatch.setattr(commands, "schedule_install", record("schedule.install"))
    monkeypatch.setattr(udpgw.UdpgwManager, "install", lambda self: "udpgw ok")


def test_components_are_configured_in_dependency_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    cert.write_text("certificate", encoding="utf-8")
    key.write_text("key", encoding="utf-8")
    report = bootstrap.run_setup(
        context,
        bootstrap.SetupOptions(
            xray=True,
            relay=True,
            schedule=True,
            certificate=cert,
            key=key,
        ),
    )
    assert not report.failed, report.render()
    assert calls == [
        "xray.install",
        "relay.listener.10022",
        "relay.install",
        "tls.configure",
        "xray.setup.vless",
        "xray.setup.vmess",
        "xray.setup.trojan",
        "schedule.install",
    ]
    assert (context.config.paths.config_file.parent / "tls" / "privkey.pem").is_file()


def test_a_bootstrap_certificate_lets_trojan_start_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True))
    assert calls == [
        "xray.install",
        "tls.configure",
        "xray.setup.vless",
        "xray.setup.vmess",
        "xray.setup.trojan",
    ]
    assert not report.failed, report.render()


def test_a_failed_listener_does_not_start_the_relay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def fail(*args: object, **kwargs: object) -> str:
        calls.append("relay.listener")
        raise ValidationError("sshd reload failed")

    monkeypatch.setattr(commands, "ssh_ws_listener_add", fail)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))
    assert report.failed
    assert "relay.listener" in calls
    assert "relay.install" not in calls


def test_a_failed_xray_download_is_reported_and_timers_still_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def fail(*args: object, **kwargs: object) -> str:
        calls.append("xray.install")
        raise ValidationError("download digest mismatch")

    monkeypatch.setattr(commands, "provision_xray_download", fail)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True, schedule=True))
    assert report.failed
    assert calls == ["xray.install", "schedule.install"]
    assert "download digest mismatch" in report.render()


def test_dry_run_does_not_publish_a_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    context.dry_run_override = True
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    report = bootstrap.run_setup(
        context,
        bootstrap.SetupOptions(acme_email="admin@example.com", acme_standalone=True),
    )
    assert calls == ["tls.issue"]
    assert not (context.config.paths.config_file.parent / "tls").exists()
    assert not report.failed


def test_a_half_supplied_certificate_pair_is_refused() -> None:
    with pytest.raises(ValidationError, match="--tls-cert"):
        bootstrap.SetupOptions(certificate=Path("/tmp/cert.pem"))
    with pytest.raises(ValidationError, match="cannot be combined"):
        bootstrap.SetupOptions(
            acme_webroot=Path("/var/www"),
            acme_standalone=True,
            acme_email="admin@example.com",
        )
    with pytest.raises(ValidationError, match="not both"):
        bootstrap.SetupOptions(
            certificate=Path("/tmp/cert.pem"),
            key=Path("/tmp/key.pem"),
            acme_email="admin@example.com",
        )


def test_an_invalid_pair_is_not_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def reject(*args: object, **kwargs: object) -> str:
        raise ValidationError("certificate and private key do not match")

    monkeypatch.setattr(bootstrap, "validate_pair", reject)
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    cert.write_text("certificate", encoding="utf-8")
    key.write_text("key", encoding="utf-8")
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(certificate=cert, key=key))
    assert report.failed
    assert not (context.config.paths.config_file.parent / "tls").exists()
    assert any("do not match" in step.detail for step in report.steps if step.state == "FAIL")


def _create_admin(context: commands.AppContext, role: str = "owner") -> None:
    from deizzen.auth import AdminRepository, Role

    context.database.migrate()
    with context.database.session() as connection:
        AdminRepository(connection).create("installer-owner", Role(role), "correct-horse", NOW)


def test_an_existing_administrator_blocks_setup_without_a_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    _create_admin(context)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True, schedule=True))

    assert report.failed
    assert calls == []
    step = next(step for step in report.steps if step.name == "Administrator session")
    assert step.state == "FAIL"
    assert "deizzen login" in step.detail
    assert "Next: run 'deizzen login'" in report.render()


def test_an_authenticated_owner_can_still_provision_components(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    _create_admin(context)
    from deizzen import auth

    auth.login(context, "installer-owner", "correct-horse")
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True, schedule=True))

    assert not report.failed, report.render()
    assert calls == [
        "xray.install",
        "tls.configure",
        "xray.setup.vless",
        "xray.setup.vmess",
        "xray.setup.trojan",
        "schedule.install",
    ]


def test_an_operator_role_cannot_provision_components(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    _create_admin(context, role="operator")
    from deizzen import auth

    auth.login(context, "installer-owner", "correct-horse")
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))

    assert report.failed
    assert calls == []
    detail = next(step.detail for step in report.steps if step.name == "Administrator session")
    assert "lacks" in detail


def test_a_plain_root_setup_is_authorized_without_an_installer_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen import auth
    from deizzen.auth import Role

    context = make_context(tmp_path, monkeypatch)
    context.database.migrate()
    with context.database.session() as connection:
        auth.AdminRepository(connection).create("owner", Role.OWNER, "correct horse", NOW)
    monkeypatch.delenv("DEIZZEN_INSTALLER", raising=False)
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))
    assert not report.failed, report.render()
    assert context.actor == "root"
    assert "relay.install" in calls


def test_installer_mode_authorizes_root_without_a_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen import auth
    from deizzen.auth import Role

    context = make_context(tmp_path, monkeypatch)
    context.database.migrate()
    with context.database.session() as connection:
        auth.AdminRepository(connection).create("owner", Role.OWNER, "correct horse", NOW)
    monkeypatch.setenv("DEIZZEN_INSTALLER", "1")
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True), installer_mode=True)
    assert not report.failed, report.render()
    assert context.actor == "root"
    assert "relay.install" in calls


def test_setup_without_a_session_refuses_an_existing_administrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen import auth
    from deizzen.auth import Role

    context = make_context(tmp_path, monkeypatch)
    context.database.migrate()
    with context.database.session() as connection:
        auth.AdminRepository(connection).create("owner", Role.OWNER, "correct horse", NOW)
    monkeypatch.delenv("DEIZZEN_INSTALLER", raising=False)
    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))
    assert report.failed
    assert any(step.name == "Administrator session" for step in report.steps)


def test_setup_backfills_missing_relay_and_xray_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    path = context.config.paths.config_file
    kept = [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if not line.startswith(
            (
                "ssh_ws_port:",
                "ssh_ws_listener_port:",
                "xray_trojan_port:",
                "xray_vless_port:",
                "xray_vmess_port:",
            )
        )
    ]
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    context.config = Config.load(path)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)
    monkeypatch.setattr(installer, "listening_ports_with_owners", lambda runner: {})
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))
    assert not report.failed, report.render()
    written = path.read_text(encoding="utf-8")
    for key in (
        "ssh_ws_port",
        "ssh_ws_listener_port",
        "xray_trojan_port",
        "xray_vless_port",
        "xray_vmess_port",
        "xray_api",
    ):
        assert f"{key}:" in written
    assert context.config.ssh_ws_listener_port is not None
    assert calls[0] == f"relay.listener.{context.config.ssh_ws_listener_port}"


def test_setup_does_not_select_port_80_when_it_is_occupied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    path = context.config.paths.config_file
    kept = [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if not line.startswith(("ssh_ws_port:", "ssh_ws_listener_port:"))
    ]
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    context.config = Config.load(path)
    fake_commands(monkeypatch, [])
    monkeypatch.setattr(
        installer,
        "listening_ports_with_owners",
        lambda runner: {80: "openlitespeed", 8080: "other"},
    )
    report = bootstrap.run_setup(context, bootstrap.SetupOptions(relay=True))
    written = path.read_text(encoding="utf-8")
    assert "ssh_ws_port: 80\n" not in written
    assert "ssh_ws_port: 2082" in written
    assert "port 80 is already in use by openlitespeed; using 2082" in report.render()


def test_a_failed_xray_install_does_not_skip_tls_during_a_full_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, monkeypatch)
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def fail(*args: object, **kwargs: object) -> str:
        calls.append("xray.install")
        raise ValidationError("geoip:private is unavailable")

    monkeypatch.setattr(commands, "provision_xray_download", fail)
    bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True, full=True))
    assert calls[:2] == ["xray.install", "tls.configure"]


def test_an_installed_but_invalid_xray_is_repaired_instead_of_reported_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """File presence is not readiness.

    An interrupted install leaves the binary, config and unit behind with a
    configuration the current engine rejects. Setup must repair that config and
    start the unit rather than print OK and move on.
    """
    context = make_context(tmp_path, monkeypatch)
    binary = tmp_path / "xray"
    config_file = tmp_path / "xray-config.json"
    unit = tmp_path / "systemd" / "deizzen-xray.service"
    for path in (binary, config_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    config_path = context.config.paths.config_file
    with config_path.open("a", encoding="utf-8") as handle:
        handle.write(
            f"xray_binary: {binary}\nxray_config: {config_file}\nxray_unit: deizzen-xray\n"
        )
    context.config = Config.load(config_path)

    class InvalidEngine:
        def validate_text(self, text: str) -> None:
            raise ValidationError("illegal ip rule: geoip:private")

        def port_for(self, protocol: object) -> int:
            return 8444

    context._engine = InvalidEngine()  # type: ignore[assignment]
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def repair(ctx: object) -> str:
        calls.append("xray.repair")
        return "repaired"

    monkeypatch.setattr(commands, "xray_repair", repair)

    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True))
    assert calls[0] == "xray.repair"
    assert not report.failed, report.render()


def test_a_valid_running_xray_is_kept_without_a_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen.services import ServiceSpec, ServiceState, ServiceStatus

    context = make_context(tmp_path, monkeypatch)
    binary = tmp_path / "xray"
    config_file = tmp_path / "xray-config.json"
    unit = tmp_path / "systemd" / "deizzen-xray.service"
    for path in (binary, config_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    config_path = context.config.paths.config_file
    with config_path.open("a", encoding="utf-8") as handle:
        handle.write(
            f"xray_binary: {binary}\nxray_config: {config_file}\nxray_unit: deizzen-xray\n"
        )
    context.config = Config.load(config_path)

    class ValidEngine:
        def validate_text(self, text: str) -> None:
            return None

        def port_for(self, protocol: object) -> int:
            return 8444

    class RunningProbe:
        def status(self, spec: ServiceSpec) -> ServiceStatus:
            return ServiceStatus(spec.unit, spec.display_name, ServiceState.RUNNING)

    context._engine = ValidEngine()  # type: ignore[assignment]
    monkeypatch.setattr(context, "probe", lambda: RunningProbe())
    calls: list[str] = []
    fake_commands(monkeypatch, calls)

    def repair(ctx: object) -> str:
        calls.append("xray.repair")
        return "repaired"

    monkeypatch.setattr(commands, "xray_repair", repair)

    report = bootstrap.run_setup(context, bootstrap.SetupOptions(xray=True))
    assert "xray.repair" not in calls
    assert not report.failed, report.render()


def test_nginx_moves_off_a_port_owned_by_another_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preserved 443 can be re-claimed by OpenLiteSpeed after an upgrade.

    ``nginx -t`` does not bind sockets, so a stopped Nginx accepts the config
    and only the reload fails. Setup must choose a free fallback instead of
    leaving the TLS front end down.
    """
    context = make_context(tmp_path, monkeypatch)
    cert = tmp_path / "tls" / "fullchain.pem"
    key = tmp_path / "tls" / "privkey.pem"
    cert.parent.mkdir(parents=True)
    cert.write_text("certificate", encoding="utf-8")
    key.write_text("key", encoding="utf-8")
    config_path = context.config.paths.config_file
    with config_path.open("a", encoding="utf-8") as handle:
        handle.write(
            f"nginx_tls_cert: {cert}\nnginx_tls_key: {key}\nnginx_enabled: true\nnginx_port: 443\n"
        )
    context.config = Config.load(config_path)

    class StoppedNginx:
        def status(self) -> object:
            return type("Status", (), {"active": False})()

    monkeypatch.setattr(commands, "nginx_manager", lambda ctx: StoppedNginx())
    monkeypatch.setattr("deizzen.netcheck.listening_ports", lambda: {443: "openlitespeed"})
    collector = bootstrap._Collector(dry_run=False)
    updated = bootstrap._ensure_nginx_port(context, collector)
    assert updated.nginx_port == 8446
    assert "443 is already in use" in " ".join(collector.warnings)
    assert "nginx_port: 8446" in config_path.read_text(encoding="utf-8")
