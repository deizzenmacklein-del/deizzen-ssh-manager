"""A small UDP gateway compatible with the BadVPN ``udpgw`` framing.

SSH clients such as HTTP Custom can tunnel UDP (DNS, calls, games) through a
local UDP gateway. The wire format is the one used by ``badvpn-udpgw``:

* two-byte big-endian length of everything that follows,
* one byte of flags (``0x01`` keepalive, ``0x02`` rebind, ``0x08`` IPv6),
* two-byte connection id,
* an IPv4 or IPv6 address and port; the IPv6 bit selects the 16-byte form,
* the UDP payload. A frame without the keepalive bit is data.

The gateway listens on loopback only. It does not authenticate: the SSH session
that forwards the connection to it is already authenticated, and the listener is
never exposed publicly. A connection id is scoped to one TCP client, so two SSH
users cannot receive each other's datagrams.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import socket
import struct
import sys
import time
from pathlib import Path

from .config import Config
from .errors import DeizzenError
from .logsetup import configure_logging, get_logger
from .run import Command, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState

log = get_logger("udpgw")

DEFAULT_PORT = 7300
MAX_PACKET = 65535
FLAG_KEEPALIVE = 0x01
FLAG_REBIND = 0x02
FLAG_IPV6 = 0x08


class ProtocolError(Exception):
    """The client sent a frame this gateway will not forward."""


def _parse(payload: bytes) -> tuple[int, tuple[str, int] | None, bytes]:
    """Return ``(conid, address_or_None, data)`` from one badvpn body."""
    if len(payload) < 3:
        raise ProtocolError("missing header")
    flags = payload[0]
    conid = struct.unpack("!H", payload[1:3])[0]
    if flags & FLAG_KEEPALIVE:
        return conid, None, b""
    body = payload[3:]
    if flags & FLAG_IPV6:
        if len(body) < 18:
            raise ProtocolError("truncated IPv6 address")
        host = socket.inet_ntop(socket.AF_INET6, body[0:16])
        port = struct.unpack("!H", body[16:18])[0]
        return conid, (host, port), body[18:]
    if len(body) < 6:
        raise ProtocolError("truncated IPv4 address")
    host = socket.inet_ntop(socket.AF_INET, body[0:4])
    port = struct.unpack("!H", body[4:6])[0]
    return conid, (host, port), body[6:]


def _frame(conid: int, data: bytes, address: tuple[str, int] | None = None) -> bytes:
    """Build one server-to-client frame."""
    flags = FLAG_IPV6 if address is not None and ":" in address[0] else 0
    body = bytearray([flags])
    body += struct.pack("!H", conid)
    if address is None:
        body += b"\x00\x00\x00\x00\x00\x00"
    else:
        try:
            packed = socket.inet_pton(socket.AF_INET, address[0])
            body += packed + struct.pack("!H", address[1])
        except OSError:
            packed = socket.inet_pton(socket.AF_INET6, address[0])
            body += packed + struct.pack("!H", address[1])
    body += data
    return struct.pack("!H", len(body)) + bytes(body)


class Gateway:
    """Serve one TCP client with its own UDP sockets and connection ids."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.connections: dict[int, asyncio.DatagramTransport] = {}
        self._closed = False

    async def run(self) -> None:
        try:
            while True:
                header = await self.reader.readexactly(2)
                length = struct.unpack("!H", header)[0]
                if length == 0 or length > MAX_PACKET:
                    raise ProtocolError("invalid packet length")
                body = await self.reader.readexactly(length)
                conid, address, data = _parse(body)
                if address is None:
                    continue
                await self._forward(conid, address, data)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.close()

    async def _forward(self, conid: int, address: tuple[str, int], data: bytes) -> None:
        transport = self.connections.get(conid)
        if transport is None:
            loop = asyncio.get_running_loop()
            protocol = _UdpProtocol(self, conid)
            transport, _ = await loop.create_datagram_endpoint(
                lambda: protocol,
                family=socket.AF_INET6 if ":" in address[0] else socket.AF_INET,
            )
            self.connections[conid] = transport
        transport.sendto(data, address)

    def send(self, conid: int, data: bytes, address: tuple[str, int]) -> None:
        if not self._closed:
            self.writer.write(_frame(conid, data, address))

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for transport in self.connections.values():
            with contextlib.suppress(Exception):
                transport.close()
        with contextlib.suppress(Exception):
            self.writer.close()


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, gateway: Gateway, conid: int) -> None:
        self.gateway = gateway
        self.conid = conid

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.gateway.send(self.conid, data, addr)

    def error_received(self, exc: Exception) -> None:
        log.debug("udp gateway error", extra={"context": {"error": str(exc)}})


async def serve(host: str, port: int, *, stop: asyncio.Event | None = None) -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        gateway = Gateway(reader, writer)
        try:
            await gateway.run()
        finally:
            gateway.close()

    server = await asyncio.start_server(handler, host=host, port=port, reuse_address=True)
    log.info("UDP gateway listening", extra={"context": {"host": host, "port": port}})
    try:
        if stop is None:
            await server.serve_forever()
        else:
            await stop.wait()
    finally:
        server.close()
        await server.wait_closed()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m deizzen.udpgw", description="DEIZZEN ORBIT UDP gateway (udpgw framing)"
    )
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    if not ipaddress.ip_address(args.bind).is_loopback:
        print("deizzen udpgw: the gateway must bind a loopback address", file=sys.stderr)
        return 2
    if not 1 <= args.port <= 65535:
        print("deizzen udpgw: the port must be between 1 and 65535", file=sys.stderr)
        return 2
    configure_logging()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop = asyncio.Event()
    try:
        loop.run_until_complete(serve(args.bind, args.port, stop=stop))
    except OSError as exc:
        print(f"deizzen udpgw: cannot listen: {exc}", file=sys.stderr)
        return 1
    finally:
        loop.close()
    return 0


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())


UNIT = "deizzen-udpgw.service"


def unit_text(port: int, python: str) -> str:
    """The one DEIZZEN-owned UDP gateway unit."""
    executable = _quote(python)
    return "\n".join(
        [
            "[Unit]",
            "Description=DEIZZEN ORBIT UDP gateway (udpgw framing)",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "ProtectControlGroups=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "SystemCallArchitectures=native",
            "UMask=0077",
            f"ExecStart={executable} -m deizzen.udpgw --bind 127.0.0.1 --port {port}",
            "Restart=on-failure",
            "RestartSec=2s",
            "TimeoutStopSec=5s",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


class UdpgwManager:
    """Install, inspect and remove the loopback UDP gateway unit."""

    def __init__(self, config: Config, runner: CommandRunner, systemd_dir: Path) -> None:
        self.port = config.udpgw_port
        self.unit_dir = systemd_dir
        self.runner = runner

    @property
    def unit_path(self) -> Path:
        return self.unit_dir / UNIT

    def status(self) -> tuple[bool, str]:
        probe = ServiceProbe(self.runner)
        status = probe.status(ServiceSpec("deizzen-udpgw", UNIT))
        return status.state is ServiceState.RUNNING, status.detail

    def install(self) -> str:
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        self.unit_path.write_text(unit_text(self.port, sys.executable), encoding="utf-8")
        for action in ("daemon-reload", "enable", "restart"):
            self.runner.run(
                Command.of(
                    "systemctl",
                    action,
                    *([UNIT] if action != "daemon-reload" else []),
                    description=f"systemd {action}",
                )
            )
        from . import netcheck

        for _ in range(50):
            if self.port in netcheck.udp_listening_ports():
                break
            time.sleep(0.1)
        else:
            raise DeizzenError(
                f"{UNIT} was installed but 127.0.0.1:{self.port}/udp is not listening"
            )
        return f"{UNIT} installed on 127.0.0.1:{self.port}"

    def remove(self) -> str:
        self.runner.run(
            Command.of("systemctl", "disable", "--now", UNIT, description="stop the UDP gateway")
        )
        self.unit_path.unlink(missing_ok=True)
        self.runner.run(Command.of("systemctl", "daemon-reload", description="reload systemd"))
        return f"{UNIT} removed"
