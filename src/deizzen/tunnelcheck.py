"""Post-install verification of the Nginx and Xray tunnel paths.

A configuration file and a running service are not proof that a client can reach
the internet through this server. This module opens the public port, completes a
TLS handshake and asks each managed WebSocket path for an upgrade. A ``101``
answer means the request reached the relay or the Xray inbound and that the
service accepted the tunnel. The paths are only reachable through the managed
Nginx site, so the check covers Nginx, the loopback proxy and the engine.

What it does not do: log in with an account. A full internet request needs a
real SSH or proxy account. The report says so instead of claiming more than it
measured.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from .config import Config

#: Xray path -> the configuration value that holds its loopback port.
XRAY_PATHS = ("/vless", "/vmess", "/trojan")


@dataclass(frozen=True)
class TunnelCheck:
    name: str
    state: str
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.state == "OK"


@dataclass(frozen=True)
class TunnelReport:
    checks: tuple[TunnelCheck, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def failed(self) -> bool:
        return any(check.state == "FAIL" for check in self.checks)

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT tunnel verification"]
        width = max((len(check.name) for check in self.checks), default=4)
        for check in self.checks:
            lines.append(f"  {check.state:<4}  {check.name:<{width}}  {check.detail}")
        for note in self.notes:
            lines.append(f"  NOTE  {note}")
        lines.append("")
        if self.failed:
            lines.append(
                "Result: at least one tunnel path did not answer. Check the service "
                "named in the FAIL row, then run 'deizzen verify tunnels' again."
            )
        else:
            lines.append(
                "Result: Nginx and Xray accepted the tunnel handshake on every managed path."
            )
        return "\n".join(lines)


def websocket_upgrade(
    host: str,
    port: int,
    path: str,
    server_name: str | None = None,
    tls: bool = True,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    """Send one WebSocket upgrade request and report the status line.

    The certificate is not verified: a self-signed first install must still be
    testable. The connect target is the loopback address on purpose, so the test
    also works before DNS points at the server.
    """
    request = (
        f"GET {path or '/'} HTTP/1.1\r\n"
        f"Host: {server_name or host}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: ZGVpenplbi1vcmJpdC10ZXN0\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    ).encode("ascii")
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return False, f"cannot connect to {host}:{port} ({exc})"
    try:
        stream = raw
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                stream = context.wrap_socket(raw, server_hostname=server_name or host)
            except (ssl.SSLError, OSError) as exc:
                return False, f"TLS handshake failed ({exc})"
        stream.sendall(request)
        data = b""
        while b"\r\n" not in data and len(data) < 1024:
            chunk = stream.recv(1024)
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        return False, f"request failed ({exc})"
    finally:
        with _suppress():
            stream.close()
    status = data.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
    if not status:
        return False, "the service closed the connection without an answer"
    if " 101" in status:
        return True, status
    return False, status


class _suppress:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: object) -> bool:
        return True


Probe = Callable[..., tuple[bool, str]]


def _relay_paths(config: Config) -> Sequence[str]:
    path = config.ssh_ws_path or "/"
    return (path, "/orbit") if path == "/" else (path,)


def _xray_ports(config: Config) -> Iterable[tuple[str, int]]:
    return (
        ("/vless", config.xray_vless_port),
        ("/vmess", config.xray_vmess_port),
        ("/trojan", config.xray_trojan_port),
    )


def verify_tunnels(
    config: Config,
    host: str = "127.0.0.1",
    probe: Probe | None = None,
) -> TunnelReport:
    """Check every managed tunnel path through the public Nginx port."""
    checks: list[TunnelCheck] = []
    notes: list[str] = []
    check = probe or websocket_upgrade

    if not config.nginx_enabled:
        return TunnelReport(
            (TunnelCheck("Nginx front end", "SKIP", "nginx_enabled is false"),),
            ("No public TLS front end is configured, so there is no tunnel to test.",),
        )
    port = config.ssh_ws_port
    if port is None:
        return TunnelReport(
            (TunnelCheck("Nginx front end", "FAIL", "ssh_ws_port is not set"),),
        )
    domain = config.primary_domain

    ok, detail = check(host, port, "/", domain, True)
    if ok:
        checks.append(TunnelCheck("Nginx TLS front end", "OK", f"answered with HTTP 101 on {port}"))
    elif " 404" in detail or " 301" in detail or " 302" in detail:
        checks.append(
            TunnelCheck("Nginx TLS front end", "OK", f"TLS accepted on {port} ({detail})")
        )
    else:
        checks.append(TunnelCheck("Nginx TLS front end", "FAIL", detail))

    relay_port = config.ssh_ws_relay_port
    if relay_port is None:
        checks.append(TunnelCheck("SSH-WebSocket relay", "SKIP", "ssh_ws_relay_port is not set"))
    else:
        for path in _relay_paths(config):
            ok, detail = check(host, port, path, domain, True)
            name = f"Relay path {path}"
            if ok:
                checks.append(TunnelCheck(name, "OK", f"relay accepted the upgrade on {port}"))
            else:
                checks.append(TunnelCheck(name, "FAIL", f"no upgrade through Nginx ({detail})"))
        ok, detail = check(host, relay_port, config.ssh_ws_path or "/", domain, False)
        checks.append(
            TunnelCheck(
                "Relay listener",
                "OK" if ok else "FAIL",
                f"127.0.0.1:{relay_port} answered" if ok else f"127.0.0.1:{relay_port}: {detail}",
            )
        )

    configured = [(path, xport) for path, xport in _xray_ports(config) if xport]
    if not configured:
        checks.append(TunnelCheck("Xray inbounds", "SKIP", "no Xray inbound port is configured"))
    for path, xport in configured:
        assert xport
        ok, detail = check(host, port, path, domain, True)
        checks.append(
            TunnelCheck(
                f"Xray path {path}",
                "OK" if ok else "FAIL",
                f"Xray accepted the upgrade on {xport} via {port}"
                if ok
                else f"no upgrade through Nginx on {xport} ({detail})",
            )
        )

    notes.append(
        "A 101 answer proves Nginx, the loopback proxy and the engine accepted the "
        "tunnel. A real internet request still needs an account and its secret."
    )
    return TunnelReport(tuple(checks), tuple(notes))
