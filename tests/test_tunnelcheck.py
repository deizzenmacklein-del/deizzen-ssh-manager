"""Tunnel verification: the post-install Nginx and Xray handshake checks."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from deizzen import tunnelcheck
from deizzen.config import Config


def _configured(config: Config) -> Config:
    return replace(
        config,
        nginx_enabled=True,
        ssh_ws_port=8443,
        ssh_ws_relay_port=10080,
        ssh_ws_listener_port=10022,
        ssh_ws_bind="127.0.0.1",
        ssh_ws_path="/ws",
        xray_vless_port=8444,
        xray_vmess_port=8445,
        xray_trojan_port=8443,
    )


def test_every_managed_path_must_answer_the_upgrade(config: Config) -> None:
    seen: list[tuple[int, str, bool]] = []

    def probe(
        host: str, port: int, path: str, server_name: str | None = None, tls: bool = True
    ) -> tuple[bool, str]:
        seen.append((port, path, tls))
        return True, "HTTP/1.1 101 Switching Protocols"

    report = tunnelcheck.verify_tunnels(_configured(config), probe=probe)
    assert not report.failed, report.render()
    assert ("/ws" in [path for _, path, _ in seen]) is True
    assert (8443, "/trojan", True) in seen
    paths = {check.name for check in report.checks}
    assert {"Relay path /ws", "Xray path /vless", "Xray path /vmess", "Xray path /trojan"} <= paths


def test_a_path_that_does_not_upgrade_fails_the_report(config: Config) -> None:
    def probe(
        host: str, port: int, path: str, server_name: str | None = None, tls: bool = True
    ) -> tuple[bool, str]:
        if path == "/vmess":
            return False, "HTTP/1.1 502 Bad Gateway"
        return True, "HTTP/1.1 101 Switching Protocols"

    report = tunnelcheck.verify_tunnels(_configured(config), probe=probe)
    assert report.failed
    assert "Xray path /vmess" in report.render()


def test_nginx_disabled_is_a_skip_not_a_pass(config: Config) -> None:
    report = tunnelcheck.verify_tunnels(
        replace(config, nginx_enabled=False),
        probe=lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no network call")),
    )
    assert not report.failed
    assert report.checks[0].state == "SKIP"


def test_an_install_without_xray_paths_is_a_skip(config: Config) -> None:
    configured = replace(
        _configured(config), xray_vless_port=0, xray_vmess_port=0, xray_trojan_port=0
    )

    def probe(
        host: str, port: int, path: str, server_name: str | None = None, tls: bool = True
    ) -> tuple[bool, str]:
        return True, "HTTP/1.1 101 Switching Protocols"

    report = tunnelcheck.verify_tunnels(configured, probe=probe)
    assert not report.failed
    assert any(check.state == "SKIP" and "Xray" in check.name for check in report.checks)


def test_websocket_upgrade_reports_a_closed_socket(monkeypatch: Any) -> None:
    import socket

    class Closed:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise OSError("connection refused")

    monkeypatch.setattr(socket, "create_connection", Closed)
    ok, detail = tunnelcheck.websocket_upgrade("127.0.0.1", 443, "/ws")
    assert not ok
    assert "cannot connect" in detail
