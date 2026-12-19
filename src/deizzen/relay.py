"""SSH over a restricted WebSocket or CONNECT relay.

The relay is deliberately small: it accepts a WebSocket upgrade on one configured
path, or an HTTP ``CONNECT host:port`` request, connects to one local TCP port,
and copies bytes in both directions. It is not a general HTTP proxy: a CONNECT
target is validated but never dialled, so the client cannot choose the
forwarding destination. There is no DNS lookup and no redirect. A request that
is not one of those two forms is rejected before any connection to sshd is made.

Framing rules that matter for SSH clients
-----------------------------------------
Clients send masked binary frames; servers send unmasked frames. The relay
unmasks client frames, accepts fragmented data frames (SSH itself is a byte
stream, so a frame boundary has no meaning), answers ping with pong and closes
cleanly on a close frame. A control frame larger than 125 bytes, a reserved bit,
an oversized data frame, an unmasked client frame or an invalid handshake is a
protocol error and the connection is closed.

The relay is installed as ``deizzen-ssh-ws.service``. It runs under a dynamic
system user with only ``CAP_NET_BIND_SERVICE``, so it can listen on port 80 or
443 without running as root. Its only job is the listener: no database, no
configuration directory and no credential store is present in its unit.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import contextlib
import hashlib
import ipaddress
import os
import re
import signal
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import netcheck
from .config import Config
from .errors import BackendError, ValidationError
from .logsetup import configure_logging, get_logger
from .run import Command, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus

log = get_logger("relay")

UNIT = "deizzen-ssh-ws.service"
UNIT_NAME = "deizzen-ssh-ws"
DEFAULT_PATH = "/"
MAX_HEADER_BYTES = 16 * 1024
MAX_FRAME_BYTES = 1024 * 1024
MAX_CONNECTIONS = 256
DEFAULT_IDLE_TIMEOUT = 3600.0
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@dataclass(frozen=True)
class RelaySettings:
    """One validated relay listener."""

    bind: str
    port: int
    path: str
    target_host: str
    target_port: int
    max_connections: int = MAX_CONNECTIONS
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT
    max_per_ip: int = 24
    acme_webroot: Path = Path("/var/lib/deizzen/acme")

    @classmethod
    def from_config(cls, config: Config) -> RelaySettings:
        if config.ssh_ws_port is None:
            raise ValidationError(
                "no SSH-WebSocket port is configured; set ssh_ws_port in deizzen.yaml"
            )
        if config.ssh_ws_listener_port is None:
            raise ValidationError(
                "no dedicated sshd listener is configured; set ssh_ws_listener_port so the "
                "relay has a loopback target and SSH-WS bytes can be separated from SSH"
            )
        return cls(
            bind=config.ssh_ws_bind,
            port=config.ssh_ws_relay_port or config.ssh_ws_port,
            path=config.ssh_ws_path,
            target_host="127.0.0.1",
            target_port=config.ssh_ws_listener_port,
            acme_webroot=config.acme_webroot,
        )

    def __post_init__(self) -> None:
        try:
            ipaddress.ip_address(self.bind)
        except ValueError as exc:
            raise ValidationError(f"ssh_ws_bind must be an IP address, not {self.bind!r}") from exc
        if not 1 <= self.port <= 65535:
            raise ValidationError("the relay port must be between 1 and 65535")
        if not 1 <= self.target_port <= 65535:
            raise ValidationError("the relay target port must be between 1 and 65535")
        if self.port == self.target_port:
            raise ValidationError(
                "the relay port and the sshd listener port must differ; pointing the relay "
                "at itself is a loop"
            )
        if not self.path.startswith("/") or any(char.isspace() for char in self.path):
            raise ValidationError("ssh_ws_path must start with '/' and contain no spaces")
        if "?" in self.path or "#" in self.path or len(self.path) > 128:
            raise ValidationError("ssh_ws_path must be a plain path, at most 128 characters")
        if self.max_connections < 1:
            raise ValidationError("the relay connection limit must be positive")
        if self.max_per_ip < 1:
            raise ValidationError("the per-address connection limit must be positive")
        if self.idle_timeout < 1:
            raise ValidationError("the relay idle timeout must be positive")
        if not self.acme_webroot.is_absolute() or any(
            char.isspace() for char in str(self.acme_webroot)
        ):
            raise ValidationError("the ACME webroot must be an absolute path without whitespace")

    @property
    def target(self) -> str:
        return f"{self.target_host}:{self.target_port}"

    def label(self) -> str:
        return f"{self.bind}:{self.port}{self.path} -> {self.target}"


@dataclass(frozen=True)
class RelayStatus:
    """What the unit and the listening socket actually say."""

    configured: bool
    settings: RelaySettings | None
    service: ServiceStatus | None
    listening: netcheck.PortCheck | None
    detail: str = ""

    @property
    def running(self) -> bool:
        return bool(
            self.service
            and self.service.state is ServiceState.RUNNING
            and self.listening
            and self.listening.in_use
        )

    @property
    def state_label(self) -> str:
        if not self.configured:
            return "NOT CONFIGURED"
        if self.service is None:
            return "UNKNOWN"
        if self.service.state is ServiceState.RUNNING:
            return "ACTIVE" if self.listening and self.listening.in_use else "LISTENER MISSING"
        if self.service.state is ServiceState.UNKNOWN:
            return "UNKNOWN"
        return "INACTIVE"


@dataclass(frozen=True)
class RelayChange:
    """Result of an install, restart or remove request."""

    action: str
    unit_path: Path | None = None
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dry_run: bool = False

    def summary(self) -> str:
        lines = ["DRY RUN: no relay unit or service was changed."] if self.dry_run else []
        if self.unit_path is not None:
            lines.append(f"Unit     : {self.unit_path}")
        for command in self.commands:
            lines.append(f"systemd  : {command}")
        lines.extend(f"note     : {note}" for note in self.notes)
        if not lines:
            lines.append(f"{self.action}: nothing to do")
        return "\n".join(lines)


def _service_text(settings: RelaySettings, python: str, module: str = "deizzen.relay") -> str:
    arguments = [
        python,
        "-m",
        module,
        "--bind",
        settings.bind,
        "--port",
        str(settings.port),
        "--path",
        settings.path,
        "--target-host",
        settings.target_host,
        "--target-port",
        str(settings.target_port),
        "--max-connections",
        str(settings.max_connections),
        "--max-per-ip",
        str(settings.max_per_ip),
        "--idle-timeout",
        str(int(settings.idle_timeout)),
        "--acme-webroot",
        str(settings.acme_webroot),
    ]
    exec_start = " ".join(_quote(argument) for argument in arguments)
    return "\n".join(
        [
            "[Unit]",
            "Description=DEIZZEN ORBIT SSH-WebSocket relay",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            "DynamicUser=yes",
            # The relay has no filesystem, database or credential needs. A
            # dynamic user with one capability is enough to bind port 80/443.
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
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
            f"ExecStart={exec_start}",
            "Restart=on-failure",
            "RestartSec=2s",
            "TimeoutStopSec=5s",
            "KillSignal=SIGTERM",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _quote(value: str) -> str:
    """Quote one systemd argument; systemd expands ``%`` and ``$`` even in quotes."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def relay_python(executable: str | None = None) -> str:
    """Interpreter for the unit: the venv Python that is running this code.

    ``Path.resolve()`` must not be used here. A virtual environment's
    ``bin/python`` is normally a symlink to the distribution interpreter, and
    following it loses the venv's site-packages, so the service starts with
    ``ModuleNotFoundError: deizzen``. ``sys.executable`` already names the venv
    path; keep it.
    """
    if executable:
        return executable
    return str(Path(sys.executable))


class RelayManager:
    """Install, restart and remove the one DEIZZEN-owned relay unit."""

    def __init__(
        self,
        config: Config,
        runner: CommandRunner,
        *,
        dry_run: bool = False,
        unit_dir: Path | None = None,
        python: str | None = None,
        listening: dict[int, str] | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.dry_run = dry_run
        self.unit_dir = unit_dir or config.paths.systemd_dir
        self.python = relay_python(python)
        self.listening = listening

    @property
    def unit_path(self) -> Path:
        return self.unit_dir / UNIT

    def settings(self) -> RelaySettings:
        return RelaySettings.from_config(self.config)

    def _probe(self) -> ServiceProbe:
        return ServiceProbe(self.runner)

    def status(self) -> RelayStatus:
        try:
            settings = self.settings()
        except ValidationError as exc:
            return RelayStatus(False, None, None, None, str(exc))
        service = self._probe().status(ServiceSpec(UNIT, "SSH-WebSocket relay"))
        port = netcheck.check_ports([settings.port], self.listening)[0]
        return RelayStatus(True, settings, service, port)

    def install(self, *, enable: bool = True) -> RelayChange:
        settings = self.settings()
        target = netcheck.check_ports([settings.target_port], self.listening)[0]
        if not target.in_use:
            raise ValidationError(
                f"the relay target 127.0.0.1:{settings.target_port} is not listening. Add "
                "the dedicated sshd listener first: deizzen ssh-port ws-add "
                f"{settings.target_port}"
            )
        status = self.status()
        if (
            status.service is not None
            and status.service.state is not ServiceState.RUNNING
            and status.listening is not None
            and status.listening.in_use
        ):
            raise ValidationError(
                f"port {settings.port} is already listening; DEIZZEN will not replace the "
                "service that owns it. Stop it or choose another ssh_ws_port."
            )
        text = _service_text(settings, self.python)
        if self.dry_run:
            return RelayChange(
                "install",
                self.unit_path,
                commands=(
                    "systemctl daemon-reload",
                    f"systemctl enable {UNIT}",
                    f"systemctl restart {UNIT}",
                ),
                dry_run=True,
            )
        previous = self.unit_path.read_text(encoding="utf-8") if self.unit_path.is_file() else None
        commands: list[str] = []
        try:
            self.unit_dir.mkdir(parents=True, exist_ok=True)
            self._write_atomic(self.unit_path, text)
            self._systemctl(("daemon-reload",), commands)
            if enable:
                self._systemctl(("enable", UNIT), commands)
            self._systemctl(("restart", UNIT), commands)
            self._verify_listening(settings)
        except Exception:
            self._restore(previous)
            raise
        return RelayChange("install", self.unit_path, commands=tuple(commands))

    def restart(self) -> RelayChange:
        settings = self.settings()
        if self.dry_run:
            return RelayChange(
                "restart", self.unit_path, commands=(f"systemctl restart {UNIT}",), dry_run=True
            )
        commands: list[str] = []
        self._systemctl(("restart", UNIT), commands)
        self._verify_listening(settings)
        return RelayChange("restart", self.unit_path, commands=tuple(commands))

    def remove(self) -> RelayChange:
        if self.dry_run:
            return RelayChange(
                "remove",
                self.unit_path,
                commands=(f"systemctl disable --now {UNIT}", "systemctl daemon-reload"),
                dry_run=True,
            )
        commands: list[str] = []
        notes: list[str] = []
        try:
            self._systemctl(("disable", "--now", UNIT), commands)
        except BackendError as exc:
            notes.append(f"the unit could not be stopped: {exc}")
        try:
            self.unit_path.unlink(missing_ok=True)
        except OSError as exc:
            raise BackendError(f"cannot remove {self.unit_path}: {exc}") from exc
        try:
            self._systemctl(("daemon-reload",), commands)
        except BackendError as exc:
            notes.append(f"systemd reload failed: {exc}")
        return RelayChange("remove", self.unit_path, commands=tuple(commands), notes=tuple(notes))

    # -- internals --------------------------------------------------------- #

    def _write_atomic(self, path: Path, text: str) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                dir=str(path.parent), prefix=".deizzen-relay-", suffix=".tmp"
            )
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text)
                os.chmod(temporary, 0o644)
                os.replace(temporary, path)
            except Exception:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as exc:
            raise BackendError(f"cannot write {path}: {exc}") from exc

    def _systemctl(self, arguments: tuple[str, ...], transcript: list[str]) -> None:
        result = self.runner.run(
            Command.of(
                "systemctl",
                *arguments,
                description=f"relay {arguments[0]}",
                env={"LC_ALL": "C"},
            )
        )
        transcript.append("systemctl " + " ".join(arguments))
        if not result.ok:
            raise BackendError(
                f"systemctl {' '.join(arguments)} failed: "
                f"{result.output() or 'no output from systemctl'}"
            )

    def _verify_listening(self, settings: RelaySettings) -> None:
        # The service was just started; give the socket a moment to appear.
        for _ in range(20):
            reading = netcheck.check_ports([settings.port], self.listening)[0]
            if reading.in_use:
                return
            if self.dry_run:
                return
            import time

            time.sleep(0.25)
        raise BackendError(
            f"the relay unit started but no listener appeared on {settings.bind}:{settings.port}; "
            "check 'journalctl -u deizzen-ssh-ws'"
        )

    def _restore(self, previous: str | None) -> None:
        """Best-effort rollback of a unit file after a failed install."""
        with contextlib.suppress(OSError):
            if previous is None:
                self.unit_path.unlink(missing_ok=True)
            else:
                self._write_atomic(self.unit_path, previous)
            self.runner.run(Command.of("systemctl", "daemon-reload", description="relay rollback"))


# --------------------------------------------------------------------------- #
# Server
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Request:
    method: str
    target: str
    version: str
    headers: dict[str, str]


class ProtocolError(Exception):
    """The client sent a request or frame the relay refuses to forward."""


def _response(status: str, detail: str = "") -> bytes:
    body = (detail or status).encode("utf-8")
    return (
        f"HTTP/1.1 {status}\r\n"
        "Connection: close\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode("ascii") + body


def _acme_response(raw: bytes, settings: RelaySettings) -> bytes | None:
    """Serve an HTTP-01 challenge file, or return ``None`` for a normal request."""
    if not raw.startswith(b"GET /.well-known/acme-challenge/"):
        return None
    first = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first.split(" ")
    if len(parts) != 3:
        return _response("400 Bad Request", "malformed challenge request")
    token = parts[1].rsplit("/", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", token):
        return _response("404 Not Found", "unknown challenge")
    try:
        body = (settings.acme_webroot / token).read_bytes()
    except OSError:
        return _response("404 Not Found", "unknown challenge")
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + body
    )


def _parse_request(raw: bytes, path: str) -> Request:
    try:
        text = raw.decode("latin-1")
    except UnicodeDecodeError as exc:  # pragma: no cover - latin-1 decodes every byte
        raise ProtocolError("the request is not valid HTTP") from exc
    if not text.endswith("\r\n\r\n"):
        raise ProtocolError("incomplete HTTP request")
    lines = text[:-4].split("\r\n")
    if not lines or len(lines[0].split(" ")) != 3:
        raise ProtocolError("malformed request line")
    method, target, version = lines[0].split(" ")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or line[0] in " \t":
            raise ProtocolError("header folding is not accepted")
        name, separator, value = line.partition(":")
        if not separator:
            raise ProtocolError("malformed header")
        key = name.strip().lower()
        if key in headers:
            # CDNs and HTTP Custom chains may repeat a header. Connection is
            # merged because proxies often send "keep-alive" and "Upgrade" on
            # separate lines; every other repeated header keeps its first value.
            if key == "connection":
                headers[key] = f"{headers[key]}, {value.strip()}"
            continue
        if any(char in value for char in "\r\n"):
            raise ProtocolError("invalid header value")
        headers[key] = value.strip()
    request = Request(method, target, version, headers)
    if version not in {"HTTP/1.0", "HTTP/1.1"}:
        raise ProtocolError("HTTP/1.0 or HTTP/1.1 is required")
    if method == "CONNECT":
        # The CONNECT target is accepted for client compatibility but never
        # dialled: the relay always forwards to its configured loopback target,
        # so it cannot be turned into an open proxy.
        _validate_connect_target(target)
        return request
    # HTTP Custom and HTTP Injector payloads commonly use GET, but some send
    # POST or HEAD before switching the connection to a raw SSH byte stream.
    # The request body is irrelevant; only the upgrade headers and path count.
    if method not in {"GET", "POST", "HEAD"}:
        raise ProtocolError("only a WebSocket GET, POST or HEAD request or CONNECT is accepted")
    target = request.target.split("?", 1)[0]
    # The managed Nginx site publishes both the configured path and /orbit;
    # accepting the alias here keeps that route working when ssh_ws_path is "/".
    if target not in {path, "/orbit"}:
        raise ProtocolError(f"this relay only serves {path} or /orbit")
    if headers.get("upgrade", "").lower() != "websocket":
        raise ProtocolError("Upgrade: websocket is required")
    connection_tokens = {
        token.strip().lower() for token in headers.get("connection", "").split(",")
    }
    if "connection" in headers and "upgrade" not in connection_tokens:
        raise ProtocolError("Connection: Upgrade is required when Connection is sent")
    websocket_key = headers.get("sec-websocket-key")
    if websocket_key is not None:
        _validate_key(websocket_key)
        websocket_version = headers.get("sec-websocket-version")
        if websocket_version is not None and websocket_version != "13":
            raise ProtocolError("only WebSocket version 13 is supported")
    return request


def _validate_connect_target(value: str) -> None:
    """Validate the shape of a CONNECT target without ever dialling it.

    HTTP Custom and HTTP Injector send literals such as
    ``CONNECT host:GET HTTP/1.1``. The port part is deliberately not
    required to be numeric: the relay ignores it and always forwards to its
    configured loopback SSH listener.
    """
    host, separator, port = value.rpartition(":")
    if not separator or not host or not port:
        raise ProtocolError("CONNECT requires a host or address followed by ':'")
    if any(char.isspace() for char in value):
        raise ProtocolError("the CONNECT target must not contain whitespace")


def _accept_key(key: str) -> str:
    digest = hashlib.sha1((key + WEBSOCKET_GUID).encode("ascii")).digest()  # noqa: S324 - RFC 6455
    return base64.b64encode(digest).decode("ascii")


def _validate_key(value: str) -> None:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("Sec-WebSocket-Key is not valid base64") from exc
    if len(decoded) != 16:
        raise ProtocolError("Sec-WebSocket-Key must decode to 16 bytes")


async def _read_websocket_frame(
    reader: _ReplayReader, *, max_payload: int = MAX_FRAME_BYTES
) -> tuple[int, bool, bytes]:
    header = await reader.readexactly(2)
    first, second = header[0], header[1]
    fin = bool(first & 0x80)
    rsv = first & 0x70
    opcode = first & 0x0F
    if rsv:
        raise ProtocolError("reserved WebSocket bits are set")
    masked = bool(second & 0x80)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if opcode >= 0x8:
        if not fin:
            raise ProtocolError("a control frame cannot be fragmented")
        if length > 125:
            raise ProtocolError("a control frame is too large")
    if length > max_payload:
        raise ProtocolError("WebSocket frame is too large")
    if not masked:
        raise ProtocolError("client WebSocket frames must be masked")
    mask = await reader.readexactly(4)
    payload = await reader.readexactly(length) if length else b""
    if payload:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return opcode, fin, payload


def _frame(opcode: int, payload: bytes = b"") -> bytes:
    first = 0x80 | opcode
    length = len(payload)
    if length < 126:
        return bytes((first, length)) + payload
    if length <= 0xFFFF:
        return bytes((first, 126)) + struct.pack("!H", length) + payload
    return bytes((first, 127)) + struct.pack("!Q", length) + payload


async def _pump_client_to_target(
    reader: _ReplayReader,
    target: asyncio.StreamWriter,
    websocket: asyncio.StreamWriter,
    idle_timeout: float,
) -> None:
    while True:
        opcode, _fin, payload = await asyncio.wait_for(
            _read_websocket_frame(reader), timeout=idle_timeout
        )
        if opcode == 0x8:  # close
            with contextlib.suppress(Exception):
                target.write_eof()
                await target.drain()
            return
        if opcode == 0x9:  # ping
            # The relay, not sshd, owns the WebSocket control channel.
            websocket.write(_frame(0xA, payload))
            await websocket.drain()
            continue
        if opcode == 0xA:  # pong
            continue
        if opcode not in (0x0, 0x1, 0x2):
            raise ProtocolError("unknown WebSocket opcode")
        if payload:
            target.write(payload)
            await target.drain()


async def _raw_pump(
    reader: asyncio.StreamReader | _ReplayReader,
    writer: asyncio.StreamWriter,
    idle_timeout: float,
) -> None:
    while True:
        chunk = await asyncio.wait_for(reader.read(65536), timeout=idle_timeout)
        if not chunk:
            with contextlib.suppress(Exception):
                writer.write_eof()
                await writer.drain()
            return
        writer.write(chunk)
        await writer.drain()


async def _pump_target_to_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    idle_timeout: float,
) -> None:
    while True:
        chunk = await asyncio.wait_for(reader.read(65536), timeout=idle_timeout)
        if not chunk:
            with contextlib.suppress(Exception):
                writer.write(_frame(0x8, struct.pack("!H", 1000)))
                await writer.drain()
            return
        writer.write(_frame(0x2, chunk))
        await writer.drain()


async def _client_speaks_raw_ssh(
    reader: asyncio.StreamReader | _ReplayReader, *, key_present: bool, timeout: float = 2.0
) -> tuple[bool, _ReplayReader]:
    """Whether the bytes after the 101 belong to a raw SSH stream.

    Clients that send ``Sec-WebSocket-Key`` are normally RFC 6455 framed, but
    HTTP Custom payloads may also include the key for a CDN and then send the
    plain ``SSH-2.0-...`` identification string. The initial bytes are read
    once and replayed into the chosen pump, so no byte is lost. With no key,
    the connection is raw by definition and no wait is needed.
    """
    if not key_present:
        return True, _ReplayReader(reader, b"")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    prefix = b"SSH-"
    data = b""
    while loop.time() < deadline and len(data) < len(prefix):
        remaining = deadline - loop.time()
        try:
            chunk = await asyncio.wait_for(reader.read(len(prefix) - len(data)), remaining)
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        data += chunk
        if not prefix.startswith(data):
            return False, _ReplayReader(reader, data)
    # A framed client may legitimately wait for the server banner first, so a
    # timeout keeps the RFC 6455 path rather than guessing raw.
    return data.startswith(prefix), _ReplayReader(reader, data)


class _ReplayReader:
    """Replay bytes already read before delegating to the socket reader."""

    def __init__(self, reader: asyncio.StreamReader | _ReplayReader, prefix: bytes) -> None:
        self._reader = reader
        self._prefix = prefix

    async def read(self, n: int = -1) -> bytes:
        if self._prefix:
            if n < 0 or n >= len(self._prefix):
                data, self._prefix = self._prefix, b""
                return data
            data, self._prefix = self._prefix[:n], self._prefix[n:]
            return data
        return await self._reader.read(n)

    async def readexactly(self, n: int) -> bytes:
        if len(self._prefix) >= n:
            data, self._prefix = self._prefix[:n], self._prefix[n:]
            return data
        prefix, self._prefix = self._prefix, b""
        return prefix + await self._reader.readexactly(n - len(prefix))


async def _second_upgrade(
    reader: asyncio.StreamReader, settings: RelaySettings
) -> tuple[Request | None, _ReplayReader]:
    """Consume an optional ``GET ... Upgrade: websocket`` after CONNECT.

    Some HTTP Custom configurations put a CONNECT request and a WebSocket GET
    in the same payload. Those headers must be answered here; forwarding them to
    sshd would corrupt the SSH banner. When the first bytes are not ``GET`` the
    bytes are replayed into the raw tunnel.
    """
    try:
        prefix = await asyncio.wait_for(reader.read(4), timeout=0.25)
    except asyncio.TimeoutError:
        return None, _ReplayReader(reader, b"")
    if not prefix.startswith(b"GET "):
        return None, _ReplayReader(reader, prefix)
    try:
        rest = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
        return None, _ReplayReader(reader, prefix)
    raw = prefix + rest
    try:
        request = _parse_request(raw, settings.path)
    except ProtocolError:
        return None, _ReplayReader(reader, raw)
    return request, _ReplayReader(reader, b"")


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    settings: RelaySettings,
    *,
    semaphore: asyncio.Semaphore,
    connection_id: int,
) -> None:
    if semaphore.locked():
        client_writer.write(
            _response("503 Service Unavailable", "relay is at its connection limit")
        )
        with contextlib.suppress(Exception):
            await client_writer.drain()
        client_writer.close()
        with contextlib.suppress(Exception):
            await client_writer.wait_closed()
        return
    async with semaphore:
        target_writer: asyncio.StreamWriter | None = None
        try:
            raw = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            return
        if len(raw) > MAX_HEADER_BYTES:
            client_writer.write(_response("431 Request Header Fields Too Large"))
            with contextlib.suppress(Exception):
                await client_writer.drain()
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            return
        challenge = _acme_response(raw, settings)
        if challenge is not None:
            client_writer.write(challenge)
            with contextlib.suppress(Exception):
                await client_writer.drain()
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            return
        try:
            request = _parse_request(raw, settings.path)
        except ProtocolError as exc:
            client_writer.write(_response("400 Bad Request", str(exc)))
            with contextlib.suppress(Exception):
                await client_writer.drain()
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            return

        try:
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(settings.target_host, settings.target_port),
                timeout=5.0,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            log.warning(
                "relay target unavailable",
                extra={"context": {"connection": connection_id, "error": str(exc)}},
            )
            client_writer.write(
                _response("502 Bad Gateway", "the local SSH listener is not accepting connections")
            )
            with contextlib.suppress(Exception):
                await client_writer.drain()
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            return

        if request.method == "CONNECT":
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            upgrade, replay = await _second_upgrade(client_reader, settings)
            if upgrade is not None:
                key = upgrade.headers.get("sec-websocket-key")
                response = [
                    "HTTP/1.1 101 Switching Protocols",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                ]
                if key is not None:
                    response.append(f"Sec-WebSocket-Accept: {_accept_key(key)}")
                client_writer.write(("\r\n".join(response) + "\r\n\r\n").encode("ascii"))
                await client_writer.drain()
                raw_stream, replay = await _client_speaks_raw_ssh(
                    replay, key_present=key is not None
                )
                if raw_stream:
                    upstream = asyncio.create_task(
                        _raw_pump(replay, target_writer, settings.idle_timeout)
                    )
                    downstream = asyncio.create_task(
                        _raw_pump(target_reader, client_writer, settings.idle_timeout)
                    )
                    transport = "CONNECT + raw WebSocket upgrade"
                else:
                    upstream = asyncio.create_task(
                        _pump_client_to_target(
                            replay, target_writer, client_writer, settings.idle_timeout
                        )
                    )
                    downstream = asyncio.create_task(
                        _pump_target_to_client(target_reader, client_writer, settings.idle_timeout)
                    )
                    transport = "CONNECT + WebSocket"
            else:
                upstream = asyncio.create_task(
                    _raw_pump(replay, target_writer, settings.idle_timeout)
                )
                downstream = asyncio.create_task(
                    _raw_pump(target_reader, client_writer, settings.idle_timeout)
                )
                transport = "CONNECT tunnel"
        else:
            key = request.headers.get("sec-websocket-key")
            response = [
                "HTTP/1.1 101 Switching Protocols",
                "Upgrade: websocket",
                "Connection: Upgrade",
            ]
            if key is not None:
                response.append(f"Sec-WebSocket-Accept: {_accept_key(key)}")
            client_writer.write(("\r\n".join(response) + "\r\n\r\n").encode("ascii"))
            await client_writer.drain()
            raw_stream, replay = await _client_speaks_raw_ssh(
                client_reader, key_present=key is not None
            )
            if raw_stream:
                upstream = asyncio.create_task(
                    _raw_pump(replay, target_writer, settings.idle_timeout)
                )
                downstream = asyncio.create_task(
                    _raw_pump(target_reader, client_writer, settings.idle_timeout)
                )
                transport = "raw SSH over WebSocket upgrade"
            else:
                upstream = asyncio.create_task(
                    _pump_client_to_target(
                        replay, target_writer, client_writer, settings.idle_timeout
                    )
                )
                downstream = asyncio.create_task(
                    _pump_target_to_client(target_reader, client_writer, settings.idle_timeout)
                )
                transport = "WebSocket"
        log.info(
            "relay connection opened",
            extra={
                "context": {
                    "connection": connection_id,
                    "target": settings.target,
                    "transport": transport,
                }
            },
        )
        try:
            done, pending = await asyncio.wait(
                {upstream, downstream}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
            for task in done:
                failure = task.exception()
                if failure is not None and not isinstance(
                    failure, (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError)
                ):
                    log.info(
                        "relay connection closed",
                        extra={"context": {"connection": connection_id, "error": str(failure)}},
                    )
        finally:
            for task in (upstream, downstream):
                task.cancel()
            for writer in (client_writer, target_writer):
                with contextlib.suppress(Exception):
                    writer.close()
                    await writer.wait_closed()
            log.info(
                "relay connection finished",
                extra={"context": {"connection": connection_id}},
            )


async def serve(settings: RelaySettings, *, stop: asyncio.Event | None = None) -> None:
    """Run the relay until cancelled or ``stop`` is set."""
    semaphore = asyncio.Semaphore(settings.max_connections)
    counter = 0
    per_ip: dict[str, int] = {}

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal counter
        counter += 1
        peer = writer.get_extra_info("peername")
        address = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        if per_ip.get(address, 0) >= settings.max_per_ip:
            writer.write(
                _response("429 Too Many Requests", "too many connections from this address")
            )
            with contextlib.suppress(Exception):
                await writer.drain()
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        per_ip[address] = per_ip.get(address, 0) + 1
        try:
            await _handle_client(
                reader, writer, settings, semaphore=semaphore, connection_id=counter
            )
        except (ConnectionError, asyncio.TimeoutError):
            pass
        except Exception as exc:  # noqa: BLE001 - one client must not stop the listener
            log.warning(
                "relay connection failed",
                extra={"context": {"connection": counter, "error": str(exc)}},
            )
        finally:
            per_ip[address] = max(per_ip.get(address, 1) - 1, 0)
            if per_ip[address] == 0:
                per_ip.pop(address, None)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    server = await asyncio.start_server(
        handler,
        host=settings.bind,
        port=settings.port,
        limit=MAX_HEADER_BYTES,
        reuse_address=True,
    )
    sockets = ", ".join(str(sock.getsockname()) for sock in (server.sockets or []))
    log.info(
        "relay listening",
        extra={"context": {"sockets": sockets, "target": settings.target}},
    )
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
        prog="python -m deizzen.relay", description="DEIZZEN ORBIT SSH-WebSocket relay"
    )
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--path", default=DEFAULT_PATH)
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--max-connections", type=int, default=MAX_CONNECTIONS)
    parser.add_argument("--max-per-ip", type=int, default=24)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_IDLE_TIMEOUT)
    parser.add_argument("--acme-webroot", type=Path, default=Path("/var/lib/deizzen/acme"))
    args = parser.parse_args(argv)
    configure_logging()
    try:
        settings = RelaySettings(
            bind=args.bind,
            port=args.port,
            path=args.path,
            target_host=args.target_host,
            target_port=args.target_port,
            max_connections=args.max_connections,
            max_per_ip=args.max_per_ip,
            idle_timeout=args.idle_timeout,
            acme_webroot=args.acme_webroot,
        )
    except ValidationError as exc:
        print(f"deizzen relay: {exc}", file=sys.stderr)
        return 2
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(signum, stop.set)
    try:
        loop.run_until_complete(serve(settings, stop=stop))
    except OSError as exc:
        print(f"deizzen relay: cannot listen: {exc}", file=sys.stderr)
        return 1
    except ValidationError as exc:  # pragma: no cover - validated above
        print(f"deizzen relay: {exc}", file=sys.stderr)
        return 2
    finally:
        loop.close()
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised as a module
    raise SystemExit(main())
