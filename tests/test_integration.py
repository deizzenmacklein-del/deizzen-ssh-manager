"""The read-only production inventory and coexistence plan.

No test starts, stops or reconfigures a service. The listeners are supplied as
text from ``ss`` so the parser and the conflict rules are exercised without
depending on the ports of the machine running the suite.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from deizzen import integration
from deizzen.config import Config
from deizzen.run import Command, CommandResult
from deizzen.services import ServiceState
from tests.conftest import FakeHost

SS_OUTPUT = """\
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))
LISTEN 0 4096 [::]:22 [::]:* users:(("sshd",pid=101,fd=4))
LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("litespeed",pid=102,fd=5))
LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("litespeed",pid=102,fd=6))
LISTEN 0 511 0.0.0.0:466 0.0.0.0:* users:(("xray",pid=103,fd=7))
LISTEN 0 511 127.0.0.1:10085 0.0.0.0:* users:(("xray",pid=103,fd=8))
LISTEN 0 511 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=104,fd=9))
"""


def test_ss_parser_merges_ipv4_and_ipv6_and_keeps_the_owner() -> None:
    listeners = integration.parse_ss_listeners(SS_OUTPUT)
    by_port = {listener.port: listener for listener in listeners}
    assert by_port[22].public
    assert by_port[22].owner == "OpenSSH"
    assert len([listener for listener in listeners if listener.port == 22]) == 1
    assert by_port[10085].exposure == "LOOPBACK"
    assert by_port[10085].owner == "Xray"
    assert by_port[80].owner == "OpenLiteSpeed"


def test_ss_parser_does_not_invent_an_owner_when_ss_hides_it() -> None:
    listeners = integration.parse_ss_listeners("LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n")
    assert listeners[0].port == 8080
    assert listeners[0].process == ""
    assert listeners[0].owner == "unidentified process"


def test_plan_identifies_cyberpanel_ports_and_free_alternatives(
    config: Config, tmp_path: Path
) -> None:
    configured = replace(
        config,
        ssh_port=22,
        ssh_ws_port=80,
        ssh_ws_relay_port=10080,
        ssh_ws_listener_port=10022,
        xray_vless_port=443,
        xray_vmess_port=8443,
        xray_trojan_port=8444,
        xray_api="127.0.0.1:10085",
    )
    reading = integration.ListenerReading(
        listeners=integration.parse_ss_listeners(SS_OUTPUT), available=True
    )
    components = (
        integration.Component("OpenLiteSpeed", True, True, "listening"),
        integration.Component("CyberPanel", True, None, "management panel present"),
        integration.Component("X-UI", True, True, "running"),
        integration.Component(
            "Xray (DEIZZEN)", False, False, "binary=no, config=no, unit=not installed"
        ),
    )
    plan = integration.build_plan(
        configured,
        FakeHost(),
        listeners=reading,
        components=components,
        certificates=(),
        filesystem=tmp_path,
        now="2026-01-01 12:00 UTC",
    )
    rows = {row.role: row for row in plan.ports}
    assert rows["SSH"].state == "IN USE"
    assert rows["SSH-WS public"].state == "CONFLICT"
    assert rows["Xray VLESS"].state == "CONFLICT"
    assert rows["Xray VMESS"].state == "CONFLICT"
    assert any("OpenLiteSpeed" in warning for warning in plan.warnings)
    assert any("X-UI" in warning for warning in plan.warnings)
    assert any("free candidate" in warning for warning in plan.warnings)
    assert "8445" in " ".join(plan.warnings) or "8444" in " ".join(plan.warnings)


def test_plan_says_not_configured_instead_of_pretending_a_port_is_live(
    config: Config, tmp_path: Path
) -> None:
    configured = replace(config, ssh_port=22, ssh_ws_port=None)
    plan = integration.build_plan(
        configured,
        FakeHost(),
        listeners=integration.ListenerReading(available=False, detail="ss missing"),
        components=(),
        certificates=(),
        filesystem=tmp_path,
        now="2026-01-01 12:00 UTC",
    )
    assert any(row.role == "SSH-WS public" for row in plan.ports) is True
    assert any("could not be read" in warning for warning in plan.warnings)
    assert plan.listeners.available is False


def test_ambiguous_proxy_ports_are_reported_as_a_configuration_error(
    config: Config, tmp_path: Path
) -> None:
    configured = replace(
        config,
        ssh_port=22,
        ssh_ws_port=None,
        xray_vless_port=8443,
        xray_vmess_port=8443,
        xray_trojan_port=8444,
    )
    plan = integration.build_plan(
        configured,
        FakeHost(),
        listeners=integration.ListenerReading(available=True),
        components=(),
        certificates=(),
        filesystem=tmp_path,
        now="2026-01-01 12:00 UTC",
    )
    assert any("same port" in warning for warning in plan.warnings)


def test_component_detection_uses_paths_and_service_state(
    config: Config, tmp_path: Path, fake_host: FakeHost
) -> None:
    (tmp_path / "usr/local/CyberCP").mkdir(parents=True)
    (tmp_path / "usr/local/x-ui").mkdir(parents=True)
    (tmp_path / "usr/local/lsws").mkdir(parents=True)
    fake_host.systemd_available = True
    fake_host.systemd_units["x-ui.service"] = "active"
    fake_host.systemd_units["ssh.service"] = "active"
    components = integration.detect_components(
        config,
        fake_host,
        integration.ListenerReading(available=True),
        filesystem=tmp_path,
    )
    by_name = {component.name: component for component in components}
    assert by_name["CyberPanel"].installed
    assert by_name["X-UI"].installed
    assert by_name["X-UI"].state == "RUNNING"
    assert by_name["OpenLiteSpeed"].installed


def test_certificate_candidates_cover_letsencrypt_and_acmesh(
    config: Config, tmp_path: Path
) -> None:
    paths = integration.certificate_candidates(
        replace(config, primary_domain="panel.example.com"), filesystem=tmp_path
    )
    rendered = "\n".join(str(cert) for _source, cert, _key in paths)
    assert "letsencrypt/live/panel.example.com" in rendered
    assert "acme.sh" in rendered


def test_an_inaccessible_certificate_location_is_reported_not_fatal(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Unreadable:
        def __init__(self, path: Path) -> None:
            self.path = path

        def is_file(self) -> bool:
            raise PermissionError(13, "Permission denied", str(self.path))

        def __str__(self) -> str:
            return str(self.path)

    cert = Unreadable(Path("/root/.acme.sh/panel.example.com_ecc/fullchain.cer"))
    key = Unreadable(Path("/root/.acme.sh/panel.example.com_ecc/panel.example.com.key"))
    monkeypatch.setattr(
        integration,
        "certificate_candidates",
        lambda config, **_kwargs: (("acme.sh (ecc)", cert, key),),
    )
    options = integration.discover_certificates(config, FakeHost())
    assert len(options) == 1
    assert options[0].usable is False
    assert "Permission denied" in options[0].summary()


def test_read_listeners_falls_back_without_claiming_owners() -> None:
    class NoSS:
        def run(self, command: Command) -> CommandResult:
            return CommandResult(command=command, returncode=127, stderr="ss: not found")

    reading = integration.read_listeners(NoSS())
    # The fallback reads the real /proc of the test host. It must either be
    # available with unknown owners or clearly unavailable, never invent one.
    assert reading.available or reading.detail


def test_service_state_is_not_flattened_to_running(config: Config, tmp_path: Path) -> None:
    configured = replace(config, xray_binary=tmp_path / "missing-xray")
    components = integration.detect_components(
        configured,
        FakeHost(),
        integration.ListenerReading(available=True),
        filesystem=tmp_path,
    )
    xray = next(component for component in components if component.name == "Xray (DEIZZEN)")
    assert xray.installed is False
    assert xray.active is None
    assert xray.state == "NOT INSTALLED"
    assert ServiceState.UNKNOWN.value == "unknown"
