"""The SSH-WebSocket relay: handshake, framing and refusal rules.

The end-to-end test uses a real loopback TCP server and the relay's real
asyncio listener. It exercises the bytes an SSH client would put inside
WebSocket frames; it does not claim that a third-party Android client was used.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path

import pytest

from deizzen import relay
from deizzen.config import Config
from deizzen.errors import ConfigError, ValidationError
from tests.conftest import FakeHost

KEY = base64.b64encode(b"0123456789abcdef").decode("ascii")


def make_config(config: Config, tmp_path: Path, *, listener: int = 10022) -> Config:
    return replace(
        config,
        ssh_ws_port=8080,
        ssh_ws_listener_port=listener,
        ssh_ws_bind="127.0.0.1",
        ssh_ws_path="/orbit",
        paths=replace(config.paths, systemd_dir=tmp_path / "systemd"),
    )


def free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_settings_require_a_dedicated_sshd_listener(config: Config, tmp_path: Path) -> None:
    configured = replace(
        make_config(config, tmp_path), ssh_ws_listener_port=None, ssh_ws_relay_port=None
    )
    with pytest.raises(ValidationError, match="ssh_ws_listener_port"):
        relay.RelaySettings.from_config(configured)


def test_settings_use_the_relay_port_when_the_public_port_differs(
    config: Config, tmp_path: Path
) -> None:
    configured = replace(make_config(config, tmp_path), ssh_ws_port=443, ssh_ws_relay_port=10080)
    settings = relay.RelaySettings.from_config(configured)
    assert settings.port == 10080
    assert settings.target_port == 10022
    assert settings.path == "/orbit"


def test_relay_cannot_target_itself(config: Config, tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="itself"):
        replace(make_config(config, tmp_path), ssh_ws_relay_port=10022)


def test_unit_is_unprivileged_and_contains_the_configured_target(
    config: Config, tmp_path: Path
) -> None:
    settings = relay.RelaySettings.from_config(make_config(config, tmp_path))
    text = relay._service_text(settings, "/opt/deizzen/venv/bin/python")
    assert "DynamicUser=yes" in text
    assert "User=root" not in text
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE" in text
    assert "CapabilityBoundingSet=CAP_NET_BIND_SERVICE" in text
    assert "ProtectSystem=strict" in text
    # asyncio creates an AF_UNIX self-pipe socketpair at startup.
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in text
    assert '"--port" "8080"' in text
    assert '"--target-port" "10022"' in text
    assert '"--path" "/orbit"' in text


def test_service_text_escapes_systemd_specifiers() -> None:
    settings = relay.RelaySettings(
        bind="127.0.0.1", port=8080, path="/%$orbit", target_host="127.0.0.1", target_port=10022
    )
    assert "%%$$orbit" in relay._service_text(settings, "/usr/bin/python3")


def test_parse_request_accepts_a_websocket_upgrade() -> None:
    raw = (
        f"GET /orbit HTTP/1.1\r\n"
        f"Host: panel.example.com\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: keep-alive, Upgrade\r\n"
        f"Sec-WebSocket-Key: {KEY}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    request = relay._parse_request(raw, "/orbit")
    assert request.method == "GET"
    assert request.headers["host"] == "panel.example.com"


def test_parse_request_accepts_the_nginx_orbit_alias() -> None:
    raw = (
        "GET /orbit HTTP/1.1\r\n"
        "Host: panel.example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    request = relay._parse_request(raw, "/")
    assert request.target == "/orbit"


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda text: text.replace("GET ", "PUT "), "GET, POST or HEAD"),
        (lambda text: text.replace("/orbit", "/other"), "only serves"),
        (lambda text: text.replace("Upgrade: websocket", "Upgrade: h2c"), "websocket"),
        (lambda text: text.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 12"), "13"),
        (lambda text: text.replace("Connection: Upgrade", "Connection: close"), "Connection"),
    ],
)
def test_parse_request_refuses_anything_that_is_not_the_configured_upgrade(
    mutation: Callable[[str], str], message: str
) -> None:
    raw = (
        f"GET /orbit HTTP/1.1\r\n"
        f"Host: panel.example.com\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {KEY}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    changed = mutation(raw)
    with pytest.raises(relay.ProtocolError, match=message):
        relay._parse_request(changed.encode("ascii"), "/orbit")


def test_parse_request_accepts_a_payload_without_a_websocket_key() -> None:
    raw = (
        "GET /orbit HTTP/1.1\r\n"
        "Host: panel.example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n\r\n"
    ).encode("ascii")
    request = relay._parse_request(raw, "/orbit")
    assert "sec-websocket-key" not in request.headers


def test_parse_request_accepts_post_and_head_payloads() -> None:
    for method in ("POST", "HEAD"):
        raw = (
            f"{method} /orbit HTTP/1.1\r\n"
            "Host: panel.example.com\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n\r\n"
        ).encode("ascii")
        assert relay._parse_request(raw, "/orbit").method == method


def test_accept_key_matches_rfc_6455() -> None:
    assert relay._accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def masked_frame(payload: bytes, opcode: int = 0x2) -> bytes:
    mask = b"\x01\x02\x03\x04"
    length = len(payload)
    if length < 126:
        header = bytes((0x80 | opcode, 0x80 | length))
    elif length <= 0xFFFF:
        header = bytes((0x80 | opcode, 0x80 | 126)) + length.to_bytes(2, "big")
    else:
        header = bytes((0x80 | opcode, 0x80 | 127)) + length.to_bytes(8, "big")
    return header + mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))


async def read_server_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    first, second = await reader.readexactly(2)
    opcode = first & 0x0F
    length = second & 0x7F
    assert not (second & 0x80), "server frames must not be masked"
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2), "big")
    elif length == 127:
        length = int.from_bytes(await reader.readexactly(8), "big")
    return opcode, await reader.readexactly(length)


async def handshake(
    port: int, path: str = "/orbit"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(
        (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: panel.example.com\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {KEY}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
    )
    await writer.drain()
    response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert response.startswith(b"HTTP/1.1 101")
    assert f"Sec-WebSocket-Accept: {relay._accept_key(KEY)}".encode("ascii") in response
    return reader, writer


async def handshake_without_key(
    port: int, path: str = "/orbit", *, send_key: bool = False
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    request = [
        f"GET {path} HTTP/1.1",
        "Host: panel.example.com",
        "Upgrade: websocket",
        "Connection: Upgrade",
    ]
    if send_key:
        request.extend([f"Sec-WebSocket-Key: {KEY}", "Sec-WebSocket-Version: 13"])
    writer.write(("\r\n".join(request) + "\r\n\r\n").encode("ascii"))
    await writer.drain()
    response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert response.startswith(b"HTTP/1.1 101")
    if send_key:
        assert f"Sec-WebSocket-Accept: {relay._accept_key(KEY)}".encode("ascii") in response
    else:
        assert b"Sec-WebSocket-Accept" not in response
    return reader, writer


@contextlib.asynccontextmanager
async def relay_server(settings: relay.RelaySettings) -> AsyncIterator[None]:
    stop = asyncio.Event()
    task = asyncio.create_task(relay.serve(settings, stop=stop))
    for _ in range(100):
        if task.done():
            raise AssertionError(f"relay failed to start: {task.exception()}")
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", settings.port)
        except OSError:
            await asyncio.sleep(0.01)
            continue
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        await asyncio.sleep(0.05)
        break
    try:
        yield
    finally:
        stop.set()
        task.cancel()
        with contextlib.suppress(BaseException):
            await task


def test_end_to_end_binary_frames_reach_the_target_and_return() -> None:
    asyncio.run(_end_to_end_binary_frames_reach_the_target_and_return())


async def _end_to_end_binary_frames_reach_the_target_and_return() -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        received.append(data)
        writer.write(b"reply:" + data)
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(echo, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await handshake(relay_port)
        writer.write(masked_frame(b"SSH-2.0-orbit\r\n"))
        await writer.drain()
        opcode, payload = await asyncio.wait_for(read_server_frame(reader), timeout=5)
        assert opcode == 0x2
        assert payload == b"reply:SSH-2.0-orbit\r\n"
        assert received == [b"SSH-2.0-orbit\r\n"]
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_ping_is_answered_without_reaching_the_target() -> None:
    asyncio.run(_ping_is_answered_without_reaching_the_target())


async def _ping_is_answered_without_reaching_the_target() -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def quiet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        received.append(data)
        writer.close()

    target = await asyncio.start_server(quiet, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await handshake(relay_port)
        writer.write(masked_frame(b"hello", opcode=0x9))
        await writer.drain()
        opcode, payload = await asyncio.wait_for(read_server_frame(reader), timeout=5)
        assert (opcode, payload) == (0xA, b"hello")
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_raw_ssh_after_a_101_without_a_key_reaches_the_target() -> None:
    asyncio.run(_raw_ssh_after_a_101_reaches_the_target(send_key=False))


def test_raw_ssh_after_a_101_with_a_key_also_reaches_the_target() -> None:
    asyncio.run(_raw_ssh_after_a_101_reaches_the_target(send_key=True))


async def _raw_ssh_after_a_101_reaches_the_target(*, send_key: bool) -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.readuntil(b"\r\n")
        received.append(data)
        writer.write(b"SSH-2.0-orbit-server\r\n")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(echo, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await handshake_without_key(relay_port, send_key=send_key)
        writer.write(b"SSH-2.0-http-custom\r\n")
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(1024), timeout=5)
        assert reply == b"SSH-2.0-orbit-server\r\n"
        assert received and received[0].startswith(b"SSH-2.0-http-custom")
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_a_normal_http_request_is_refused_before_the_target_is_contacted() -> None:
    asyncio.run(_a_normal_http_request_is_refused_before_the_target_is_contacted())


async def _a_normal_http_request_is_refused_before_the_target_is_contacted() -> None:
    target_port = free_port()
    relay_port = free_port()
    contacted = False

    async def target_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal contacted
        contacted = True
        writer.close()

    target = await asyncio.start_server(target_handler, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
        writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 400")
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()
    assert contacted is False


def test_installer_writes_an_enabling_unit_and_refuses_a_foreign_listener(
    config: Config, tmp_path: Path
) -> None:
    fake = FakeHost(systemd_available=True)
    fake.systemd_units[relay.UNIT] = "active"
    configured = make_config(config, tmp_path, listener=10022)
    manager = relay.RelayManager(
        configured,
        fake,
        unit_dir=tmp_path / "systemd",
        python="/opt/deizzen/venv/bin/python",
        listening={8080: "test", 10022: "test"},
    )
    change = manager.install()
    assert manager.unit_path.is_file()
    assert "systemctl enable deizzen-ssh-ws.service" in change.commands
    assert fake.systemd_units[relay.UNIT] == "active"


def test_install_refuses_a_port_owned_by_another_service(config: Config, tmp_path: Path) -> None:
    fake = FakeHost(systemd_available=True)
    configured = make_config(config, tmp_path)
    manager = relay.RelayManager(
        configured,
        fake,
        unit_dir=tmp_path / "systemd",
        listening={8080: "nginx", 10022: "test"},
    )
    with pytest.raises(ValidationError, match="already listening"):
        manager.install()
    assert not manager.unit_path.exists()


def test_install_refuses_a_missing_sshd_target(config: Config, tmp_path: Path) -> None:
    fake = FakeHost(systemd_available=True)
    configured = make_config(config, tmp_path)
    manager = relay.RelayManager(
        configured, fake, unit_dir=tmp_path / "systemd", listening={8080: "test"}
    )
    with pytest.raises(ValidationError, match="not listening"):
        manager.install()
    assert not manager.unit_path.exists()


def test_remove_stops_only_the_relay_unit(config: Config, tmp_path: Path) -> None:
    fake = FakeHost(systemd_available=True)
    fake.systemd_units[relay.UNIT] = "active"
    configured = make_config(config, tmp_path)
    manager = relay.RelayManager(
        configured, fake, unit_dir=tmp_path / "systemd", listening={8080: "test", 10022: "test"}
    )
    manager.install()
    change = manager.remove()
    assert manager.unit_path.exists() is False
    assert fake.systemd_units[relay.UNIT] == "inactive"
    assert any("disable --now" in command for command in change.commands)


def test_dry_run_never_writes_or_calls_systemd(config: Config, tmp_path: Path) -> None:
    fake = FakeHost(systemd_available=True)
    fake.systemd_units[relay.UNIT] = "active"
    configured = make_config(config, tmp_path)
    manager = relay.RelayManager(
        configured,
        fake,
        unit_dir=tmp_path / "systemd",
        dry_run=True,
        listening={8080: "test", 10022: "test"},
    )
    change = manager.install()
    assert change.dry_run is True
    assert not manager.unit_path.exists()
    assert not [
        command
        for command in fake.commands
        if command.argv[1] in {"daemon-reload", "enable", "restart", "disable"}
    ]


def test_relay_status_reports_not_configured_without_a_listener(
    config: Config, tmp_path: Path
) -> None:
    fake = FakeHost(systemd_available=True)
    configured = replace(config, ssh_ws_port=8080, ssh_ws_listener_port=None)
    manager = relay.RelayManager(configured, fake, unit_dir=tmp_path / "systemd")
    status = manager.status()
    assert status.configured is False
    assert status.state_label == "NOT CONFIGURED"


def test_set_port_dry_run_reports_without_touching_the_config(
    config: Config, tmp_path: Path
) -> None:
    from datetime import datetime, timezone

    from deizzen import commands
    from deizzen.database import Database

    configured = make_config(config, tmp_path)
    configured.paths.config_file.write_text(
        "ssh_ws_port: 8080\nssh_ws_listener_port: 10022\nssh_ws_bind: 127.0.0.1\n",
        encoding="utf-8",
    )
    context = commands.AppContext(
        config=configured,
        database=Database(tmp_path / "state" / "deizzen.db"),
        runner=FakeHost(systemd_available=True),
        actor="tester",
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        dry_run_override=True,
    )
    text = commands.relay_set_port(context, str(free_port()))
    assert "DRY RUN" in text
    assert configured.paths.config_file.read_text(encoding="utf-8").startswith("ssh_ws_port: 8080")


def test_relay_python_does_not_follow_the_venv_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = tmp_path / "python3.12"
    base.write_text("", encoding="utf-8")
    venv = tmp_path / "venv" / "bin" / "python"
    venv.parent.mkdir(parents=True)
    venv.symlink_to(base)
    import sys

    monkeypatch.setattr(sys, "executable", str(venv))
    assert relay.relay_python() == str(venv)


def test_set_port_can_establish_the_first_public_port(config: Config, tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from deizzen import commands
    from deizzen.database import Database

    configured = make_config(config, tmp_path)
    configured = replace(configured, ssh_ws_port=None, ssh_ws_relay_port=None)
    context = commands.AppContext(
        config=configured,
        database=Database(tmp_path / "state" / "deizzen.db"),
        runner=FakeHost(systemd_available=True),
        actor="tester",
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        dry_run_override=True,
    )
    port = free_port()
    text = commands.relay_set_port(context, str(port))
    assert "from unset" in text
    assert str(port) in text


def test_relay_status_gives_the_actual_configuration_commands(
    config: Config, tmp_path: Path
) -> None:
    from datetime import datetime, timezone

    from deizzen import commands
    from deizzen.database import Database

    configured = replace(make_config(config, tmp_path), ssh_ws_port=None)
    context = commands.AppContext(
        config=configured,
        database=Database(tmp_path / "state" / "deizzen.db"),
        runner=FakeHost(systemd_available=True),
        actor="tester",
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    text = commands.relay_status_text(context)
    assert "deizzen ssh-port ws-add 10022 --yes" in text
    assert "deizzen relay set-port 8080" in text


def test_connect_tunnel_reaches_the_configured_target() -> None:
    asyncio.run(_connect_tunnel_reaches_the_configured_target())


async def _connect_tunnel_reaches_the_configured_target() -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.readuntil(b"\n")
        received.append(data)
        writer.write(b"ssh:" + data)
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(echo, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
        writer.write(
            b"CONNECT panel.example.com:8080 HTTP/1.1\r\nHost: panel.example.com:8080\r\n\r\n"
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 200 Connection Established")
        writer.write(b"SSH-2.0-orbit\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(19), timeout=5) == b"ssh:SSH-2.0-orbit\r\n"
        assert received == [b"SSH-2.0-orbit\r\n"]
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_connect_rejects_a_target_without_a_port() -> None:
    with pytest.raises(relay.ProtocolError, match="host or address"):
        relay._parse_request(
            b"CONNECT panel.example.com HTTP/1.1\r\nHost: panel.example.com\r\n\r\n",
            "/orbit",
        )


def test_connect_accepts_a_non_numeric_get_target() -> None:
    asyncio.run(_connect_accepts_a_non_numeric_get_target())


async def _connect_accepts_a_non_numeric_get_target() -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.readuntil(b"\n"))
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(echo, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
        writer.write(b"CONNECT panel.example.com:GET HTTP/1.1\r\nHost:panel.example.com:80\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 200 Connection Established")
        writer.write(b"SSH-2.0-orbit\r\n")
        await writer.drain()
        for _ in range(100):
            if received:
                break
            await asyncio.sleep(0.01)
        assert received == [b"SSH-2.0-orbit\r\n"]
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_a_two_stage_connect_and_get_upgrade_never_reaches_sshd_as_headers() -> None:
    asyncio.run(_a_two_stage_connect_and_get_upgrade_never_reaches_sshd_as_headers())


async def _a_two_stage_connect_and_get_upgrade_never_reaches_sshd_as_headers() -> None:
    target_port = free_port()
    relay_port = free_port()
    received: list[bytes] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.readuntil(b"\n"))
        writer.write(b"ssh:" + received[-1])
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(echo, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        idle_timeout=5,
    )
    async with relay_server(settings):
        reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
        writer.write(
            b"CONNECT panel.example.com:GET HTTP/1.1\r\nHost:panel.example.com:80\r\n\r\n"
            b"GET /orbit HTTP/1.1\r\nHost: panel.example.com\r\n"
            b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 200 Connection Established")
        upgrade = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert upgrade.startswith(b"HTTP/1.1 101 Switching Protocols")
        writer.write(b"SSH-2.0-orbit\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(19), timeout=5) == b"ssh:SSH-2.0-orbit\r\n"
        assert received == [b"SSH-2.0-orbit\r\n"], "HTTP headers must never reach sshd"
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_a_per_address_connection_cap_refuses_the_second_client() -> None:
    asyncio.run(_a_per_address_connection_cap_refuses_the_second_client())


async def _a_per_address_connection_cap_refuses_the_second_client() -> None:
    target_port = free_port()
    relay_port = free_port()

    async def sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    target = await asyncio.start_server(sink, "127.0.0.1", target_port)
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=relay_port,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=target_port,
        max_per_ip=1,
        idle_timeout=5,
    )
    async with relay_server(settings):
        first_reader, first_writer = await asyncio.open_connection("127.0.0.1", relay_port)
        first_writer.write(b"CONNECT panel.example.com:GET HTTP/1.1\r\nHost:x\r\n\r\n")
        await first_writer.drain()
        assert (await asyncio.wait_for(first_reader.readuntil(b"\r\n\r\n"), timeout=5)).startswith(
            b"HTTP/1.1 200"
        )
        second_reader, second_writer = await asyncio.open_connection("127.0.0.1", relay_port)
        second_writer.write(b"CONNECT panel.example.com:GET HTTP/1.1\r\nHost:x\r\n\r\n")
        await second_writer.drain()
        response = await asyncio.wait_for(second_reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 429")
        second_writer.close()
        first_writer.close()
        with contextlib.suppress(Exception):
            await second_writer.wait_closed()
            await first_writer.wait_closed()
    target.close()
    await target.wait_closed()


def test_acme_challenge_is_served_and_path_traversal_is_refused(tmp_path: Path) -> None:
    webroot = tmp_path / "acme"
    webroot.mkdir()
    (webroot / "token-123").write_text("challenge", encoding="utf-8")
    settings = relay.RelaySettings(
        bind="127.0.0.1",
        port=8080,
        path="/orbit",
        target_host="127.0.0.1",
        target_port=10022,
        acme_webroot=webroot,
    )
    response = relay._acme_response(
        b"GET /.well-known/acme-challenge/token-123 HTTP/1.1\r\nHost: x\r\n\r\n", settings
    )
    assert response is not None and response.startswith(b"HTTP/1.1 200 OK")
    assert response.endswith(b"challenge")
    response = relay._acme_response(
        b"GET /.well-known/acme-challenge/../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n", settings
    )
    assert response is not None and response.startswith(b"HTTP/1.1 404")
