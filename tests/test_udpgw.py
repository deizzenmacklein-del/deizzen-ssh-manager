"""The loopback UDP gateway's framing and live forwarding."""

from __future__ import annotations

import asyncio
import socket
import struct
from pathlib import Path

import pytest

from deizzen import udpgw


def _ipv4_body(conid: int, address: tuple[str, int], payload: bytes, flags: int = 0) -> bytes:
    return (
        bytes([flags])
        + struct.pack("!H", conid)
        + socket.inet_pton(socket.AF_INET, address[0])
        + struct.pack("!H", address[1])
        + payload
    )


def test_parse_reads_ipv4_and_ipv6_data_packets() -> None:
    conid, address, payload = udpgw._parse(_ipv4_body(7, ("1.1.1.1", 53), b"dns"))
    assert (conid, address, payload) == (7, ("1.1.1.1", 53), b"dns")
    body = (
        bytes([udpgw.FLAG_IPV6])
        + struct.pack("!H", 8)
        + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        + struct.pack("!H", 443)
        + b"x"
    )
    conid, address, payload = udpgw._parse(body)
    assert conid == 8 and address == ("2001:db8::1", 443) and payload == b"x"


def test_keepalive_has_no_address_and_is_not_forwarded() -> None:
    assert udpgw._parse(bytes([udpgw.FLAG_KEEPALIVE]) + struct.pack("!H", 3)) == (3, None, b"")


def test_frame_round_trips_through_parse() -> None:
    frame = udpgw._frame(9, b"payload", ("203.0.113.5", 53))
    length = struct.unpack("!H", frame[:2])[0]
    assert length == len(frame) - 2
    assert udpgw._parse(frame[2:]) == (9, ("203.0.113.5", 53), b"payload")


def test_gateway_forwards_a_datagram_and_returns_the_answer() -> None:
    asyncio.run(_gateway_forwards_a_datagram_and_returns_the_answer())


async def _gateway_forwards_a_datagram_and_returns_the_answer() -> None:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.setblocking(False)
    udp_port = udp.getsockname()[1]
    gateway_port = _free_port()
    loop = asyncio.get_running_loop()

    def answer() -> None:
        data, peer = udp.recvfrom(2048)
        udp.sendto(b"echo:" + data, peer)

    loop.add_reader(udp.fileno(), answer)
    stop = asyncio.Event()
    task = asyncio.create_task(udpgw.serve("127.0.0.1", gateway_port, stop=stop))
    try:
        for _ in range(100):
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", gateway_port)
                break
            except OSError:
                await asyncio.sleep(0.01)
        else:  # pragma: no cover - the gateway did not start
            raise AssertionError("gateway did not start")
        body = _ipv4_body(1, ("127.0.0.1", udp_port), b"hello")
        writer.write(struct.pack("!H", len(body)) + body)
        await writer.drain()
        length = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))[0]
        conid, address, payload = udpgw._parse(
            await asyncio.wait_for(reader.readexactly(length), 5)
        )
        assert conid == 1 and address == ("127.0.0.1", udp_port)
        assert payload == b"echo:hello"
        writer.close()
        with __import__("contextlib").suppress(Exception):
            await writer.wait_closed()
    finally:
        stop.set()
        task.cancel()
        with __import__("contextlib").suppress(BaseException):
            await task
        loop.remove_reader(udp.fileno())
        udp.close()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_install_verifies_the_udp_socket_not_the_tcp_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen import netcheck
    from deizzen.config import Config
    from deizzen.paths import Paths
    from deizzen.run import Command, CommandResult

    class Runner:
        def run(self, command: Command) -> CommandResult:
            return CommandResult(command=command, returncode=0)

    monkeypatch.setattr(netcheck, "udp_listening_ports", lambda: {7300: "udp"})
    config = Config(paths=Paths(config_file=tmp_path / "deizzen.yaml", state_dir=tmp_path))
    manager = udpgw.UdpgwManager(config, Runner(), Path(tmp_path / "systemd"))
    assert "127.0.0.1:7300" in manager.install()
    assert "deizzen.udpgw --bind 127.0.0.1 --port 7300" in manager.unit_path.read_text()


def test_unit_allows_the_unix_socket_python_asyncio_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deizzen import netcheck
    from deizzen.config import Config
    from deizzen.paths import Paths
    from deizzen.run import Command, CommandResult

    class Runner:
        def run(self, command: Command) -> CommandResult:
            return CommandResult(command=command, returncode=0)

    monkeypatch.setattr(netcheck, "udp_listening_ports", lambda: {7300: "udp"})
    config = Config(paths=Paths(config_file=tmp_path / "deizzen.yaml", state_dir=tmp_path))
    manager = udpgw.UdpgwManager(config, Runner(), Path(tmp_path / "systemd"))
    manager.install()
    text = manager.unit_path.read_text(encoding="utf-8")
    # SelectorEventLoop creates an AF_UNIX self-pipe at startup; without it the
    # unit exits immediately and the UDP port never opens.
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in text
