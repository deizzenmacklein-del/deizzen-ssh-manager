"""Protocol registry and status probing.

The rule under test: a protocol is ACTIVE only when its service really runs.
A missing unit makes it INACTIVE, an unreadable systemd makes it UNKNOWN, and
SSH-WS reports the SSH account list instead of inventing a second one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from deizzen.config import Config
from deizzen.errors import BackendError
from deizzen.models import Protocol
from deizzen.paths import Paths
from deizzen.protocols import (
    REGISTRY,
    UDPGW,
    ProtocolKey,
    port_for,
    probe_protocols,
    probe_service,
)
from deizzen.run import Command, CommandResult
from deizzen.services import ServiceProbe, ServiceState
from tests.test_services import FakeSystemd


class BrokenSystemd:
    def run(self, command: Command) -> CommandResult:
        raise BackendError("systemctl is not installed")


@pytest.fixture
def paths(tmp_path: Path) -> Paths:
    utmp = tmp_path / "utmp"
    utmp.touch()
    return Paths(
        config_file=tmp_path / "deizzen.yaml",
        state_dir=tmp_path,
        log_dir=tmp_path / "log",
        utmp_file=utmp,
    )


def test_registry_covers_the_reported_protocols() -> None:
    assert [spec.key for spec in REGISTRY] == [
        ProtocolKey.SSH,
        ProtocolKey.SSH_WS,
        ProtocolKey.DROPBEAR,
        ProtocolKey.TROJAN,
        ProtocolKey.VLESS,
        ProtocolKey.VMESS,
    ]
    titles = [spec.title for spec in REGISTRY]
    assert titles[1] == "SSH-WS"
    assert titles[2] == "Dropbear"


def test_ssh_and_the_three_xray_families_manage_accounts() -> None:
    managed = [spec.key for spec in REGISTRY if spec.manages_accounts]
    assert managed == [
        ProtocolKey.SSH,
        ProtocolKey.TROJAN,
        ProtocolKey.VLESS,
        ProtocolKey.VMESS,
    ]
    # The proxy families own their rows; SSH-WS shares the SSH family.
    assert REGISTRY[0].account_protocol is Protocol.SSH
    assert REGISTRY[1].account_protocol is None


def test_port_for_ssh_uses_the_detected_port(config: Config) -> None:
    spec = REGISTRY[0]
    reading = port_for(spec, config, ssh_port=2222, ssh_port_source="/etc/ssh/sshd_config")
    assert reading.port == 2222
    assert reading.source == "/etc/ssh/sshd_config"
    assert reading.detected is True
    assert reading.label() == "2222"


def test_port_for_ssh_without_detection_is_reported_as_unknown(config: Config) -> None:
    reading = port_for(REGISTRY[0], config)
    assert reading.port is None
    assert reading.label() == "unknown"


def test_port_for_ssh_ws_prefers_the_configured_value(config: Config) -> None:
    from dataclasses import replace

    configured = replace(config, ssh_ws_port=8080)
    assert port_for(REGISTRY[1], configured).label() == "8080"
    default = port_for(REGISTRY[1], config)
    assert default.port == 80
    assert default.detected is False
    assert default.label() == "80 (default)"


def test_proxy_protocols_report_their_documented_default(config: Config) -> None:
    for key in (ProtocolKey.TROJAN, ProtocolKey.VLESS, ProtocolKey.VMESS):
        spec = next(entry for entry in REGISTRY if entry.key is key)
        reading = port_for(spec, config)
        assert reading.port == spec.default_port
        assert reading.port != 443
        assert reading.detected is False


def test_running_service_makes_a_protocol_active(config: Config) -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    statuses = probe_protocols(config, probe, accounts={ProtocolKey.SSH: 3})
    ssh = statuses[0]
    assert ssh.active is True
    assert ssh.state_label == "ACTIVE"
    assert ssh.accounts == 3
    assert ssh.reason == ""


def test_missing_unit_makes_a_protocol_inactive(config: Config) -> None:
    probe = ServiceProbe(FakeSystemd({}))
    statuses = probe_protocols(config, probe)
    assert all(status.active is False for status in statuses)
    assert statuses[0].state_label == "INACTIVE"
    assert statuses[0].reason


def test_unreadable_systemd_is_unknown_not_inactive(config: Config) -> None:
    probe = ServiceProbe(BrokenSystemd())
    statuses = probe_protocols(config, probe)
    assert [status.state_label for status in statuses] == ["UNKNOWN"] * len(REGISTRY)
    assert statuses[0].active is False


def test_probe_service_accepts_either_ssh_unit_name() -> None:
    # Ubuntu calls the unit "ssh"; Debian style images call it "sshd".
    probe = ServiceProbe(FakeSystemd({"sshd": "active"}))
    status = probe_service(REGISTRY[0], probe)
    assert status.state is ServiceState.RUNNING


def test_proxy_protocols_use_the_configured_xray_unit(config: Config) -> None:
    from dataclasses import replace

    probe = ServiceProbe(FakeSystemd({"xray": "active"}))
    statuses = probe_protocols(replace(config, xray_unit="xray"), probe)
    proxy = {
        status.title: status.active
        for status in statuses
        if status.spec.key in {ProtocolKey.TROJAN, ProtocolKey.VLESS, ProtocolKey.VMESS}
    }
    assert proxy == {"Trojan": True, "VLESS": True, "VMess": True}
    # SSH is still inactive: one engine running says nothing about the other.
    assert statuses[0].active is False


def test_an_unrelated_xray_unit_does_not_make_orbit_proxy_accounts_active(
    config: Config,
) -> None:
    probe = ServiceProbe(FakeSystemd({"xray": "active"}))
    statuses = probe_protocols(config, probe)
    assert all(
        status.active is False
        for status in statuses
        if status.spec.key in {ProtocolKey.TROJAN, ProtocolKey.VLESS, ProtocolKey.VMESS}
    )


def test_status_accounts_default_to_zero(config: Config) -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    statuses = probe_protocols(config, probe)
    assert all(status.accounts == 0 for status in statuses)
    assert all(status.sessions is None for status in statuses)


def test_custom_registry_is_supported(config: Config) -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    only_one = (REGISTRY[0],)
    statuses = probe_protocols(config, probe, registry=only_one)
    assert len(statuses) == 1


def test_a_running_service_without_its_listener_is_not_active(config: Config) -> None:
    probe = ServiceProbe(FakeSystemd({"ssh": "active"}))
    statuses = probe_protocols(
        config,
        probe,
        accounts={ProtocolKey.SSH: 1},
        ssh_port=22,
        ssh_port_source="sshd_config",
        listening={22: "tcp"},
    )
    assert statuses[0].active is True
    missing = probe_protocols(
        config,
        probe,
        accounts={ProtocolKey.SSH: 1},
        ssh_port=22,
        ssh_port_source="sshd_config",
        listening={},
    )
    assert missing[0].active is False
    assert missing[0].state_label == "INACTIVE"
    assert "nothing is listening on port 22" in missing[0].reason


def test_udpgw_is_a_reported_transport_on_its_loopback_port(config: Config) -> None:
    assert UDPGW.title == "UDPGW"
    assert UDPGW.manages_accounts is False
    reading = port_for(UDPGW, config)
    assert reading.port == config.udpgw_port == 7300
    assert reading.detected is True
