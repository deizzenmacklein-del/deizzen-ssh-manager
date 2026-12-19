"""Client configuration files for the Xray account families."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from deizzen.clientconfig import build_client_config, render_client_config
from deizzen.errors import ValidationError
from deizzen.models import Account, AccountStatus, Protocol
from deizzen.receipt import ReceiptContext, build_proxy_receipt
from deizzen.xray import Inbound, XrayCredential


def inbound(protocol: Protocol, network: str = "tcp", security: str = "tls") -> Inbound:
    return Inbound(
        tag=f"deizzen-{protocol.value}",
        protocol=protocol,
        listen="0.0.0.0",
        port=8443,
        security=security,
        network=network,
        path="/orbit" if network == "ws" else "",
        clients=1,
    )


def credential(protocol: Protocol) -> XrayCredential:
    return XrayCredential(
        protocol=protocol,
        email=f"orbit-{protocol.value}-1",
        uuid="11111111-1111-4111-8111-111111111111" if protocol is not Protocol.TROJAN else "",
        password="Trojan-Pass-1" if protocol is Protocol.TROJAN else "",
    )


@pytest.mark.parametrize("protocol", list(Protocol))
def test_the_three_proxy_protocols_produce_a_real_client_file(protocol: Protocol) -> None:
    if protocol is Protocol.SSH:
        with pytest.raises(ValidationError):
            build_client_config(
                protocol, credential(protocol), inbound(protocol), "panel.test", "alice"
            )
        return
    document = build_client_config(
        protocol, credential(protocol), inbound(protocol), "panel.test", "alice"
    )
    assert document["inbounds"][0]["protocol"] == "socks"
    outbound = document["outbounds"][0]
    assert outbound["protocol"] == protocol.value
    assert outbound["streamSettings"]["security"] == "tls"
    assert outbound["streamSettings"]["tlsSettings"]["serverName"] == "panel.test"
    if protocol is Protocol.TROJAN:
        server = outbound["settings"]["servers"][0]
        assert server["password"] == "Trojan-Pass-1"
        assert server["port"] == 8443
    else:
        user = outbound["settings"]["vnext"][0]["users"][0]
        assert user["id"] == credential(protocol).uuid
        assert user["email"] == "alice"
    rendered = render_client_config(
        protocol, credential(protocol), inbound(protocol), "panel.test", "alice"
    )
    assert json.loads(rendered) == document
    assert rendered.endswith("\n")


def test_websocket_transport_carries_the_path_and_host_header() -> None:
    document = build_client_config(
        Protocol.VLESS,
        credential(Protocol.VLESS),
        inbound(Protocol.VLESS, "ws"),
        "panel.test",
        "alice",
    )
    stream = document["outbounds"][0]["streamSettings"]
    assert stream["network"] == "ws"
    assert stream["wsSettings"] == {"path": "/orbit", "headers": {"Host": "panel.test"}}


def test_vmess_uses_alter_id_and_auto_cipher() -> None:
    user = build_client_config(
        Protocol.VMESS,
        credential(Protocol.VMESS),
        inbound(Protocol.VMESS),
        "panel.test",
        "alice",
    )["outbounds"][0]["settings"]["vnext"][0]["users"][0]
    assert user["alterId"] == 0
    assert user["security"] == "auto"


def test_a_credential_from_another_protocol_is_refused() -> None:
    with pytest.raises(ValidationError, match="belongs to vless"):
        build_client_config(
            Protocol.TROJAN,
            credential(Protocol.VLESS),
            inbound(Protocol.TROJAN),
            "panel.test",
            "alice",
        )


def test_a_hostile_or_missing_host_is_refused() -> None:
    with pytest.raises(ValidationError):
        build_client_config(
            Protocol.VLESS, credential(Protocol.VLESS), inbound(Protocol.VLESS), "bad host", "a"
        )
    with pytest.raises(ValidationError):
        build_client_config(
            Protocol.TROJAN,
            XrayCredential(protocol=Protocol.TROJAN, email="e", password=""),
            inbound(Protocol.TROJAN),
            "panel.test",
            "a",
        )


def test_receipt_contains_the_importable_configuration() -> None:
    protocol = Protocol.TROJAN
    real = Account(
        id=1,
        username="alice",
        protocol=protocol,
        status=AccountStatus.ACTIVE,
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        quota_bytes=None,
    )
    text = build_proxy_receipt(
        real,
        credential(protocol),
        inbound(protocol),
        ReceiptContext(host="panel.test", ip_address="203.0.113.10", ssh_port=22),
        ZoneInfo("UTC"),
        datetime(2026, 1, 15, tzinfo=timezone.utc),
    )
    assert "CLIENT CONFIGURATION (JSON)" in text
    assert '"protocol": "trojan"' in text
    assert "Trojan-Pass-1" in text


def test_an_unresolved_domain_uses_the_ip_but_keeps_the_domain_as_sni() -> None:
    protocol = Protocol.VLESS
    document = build_client_config(
        protocol,
        credential(protocol),
        inbound(protocol, network="ws", security="tls"),
        "203.0.113.10",
        "alice",
        server_name="panel.test",
    )
    outbound = document["outbounds"][0]
    assert outbound["settings"]["vnext"][0]["address"] == "203.0.113.10"
    assert outbound["streamSettings"]["tlsSettings"]["serverName"] == "panel.test"
    assert outbound["streamSettings"]["wsSettings"]["headers"]["Host"] == "panel.test"
