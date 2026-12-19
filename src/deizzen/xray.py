"""Xray engine integration.

DEIZZEN manages three proxy account families on one Xray engine. It owns the
mapping from an ORBIT account to one engine identity (the client ``email``),
stages and validates the engine configuration, and uses Xray's loopback-only
gRPC API for live changes and per-user traffic counters.

Why the API and not a restart for every account
-----------------------------------------------
Restarting Xray disconnects every proxy client. The HandlerService can add and
remove one user while the engine runs, and the StatsService reports cumulative
per-user byte counters. Both are reached through the official ``xray api``
command: no Python gRPC dependency, no parsing of human log lines, and the same
version-matched client that ships with the engine. The configuration file is
still updated and validated first, so a restart brings the same state back.

Safety rules
------------
* Every candidate configuration is validated with ``xray run -test`` before it
  replaces the live file; the previous file is kept as a backup.
* An API change is verified by reading the inbound user back. "Added 0 users"
  with exit status 0 is a failure, not a success.
* The API address must be loopback. :class:`~deizzen.config.Config` rejects
  anything else.
* Credentials never appear in argv or in the database. They live in the
  root-only secret store and in the engine configuration.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast
from typing import Protocol as TypingProtocol

from .config import Config
from .errors import BackendError, ValidationError, VerificationError
from .logsetup import get_logger
from .models import Protocol
from .run import Command, CommandResult, CommandRunner
from .validation import validate_password

log = get_logger("xray")

PROXY_PROTOCOLS: tuple[Protocol, ...] = (Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS)

#: Public WebSocket paths that Nginx forwards to each managed inbound.
WS_PATHS: dict[Protocol, str] = {
    Protocol.VLESS: "/vless",
    Protocol.VMESS: "/vmess",
    Protocol.TROJAN: "/trojan",
}


def ws_path_for(protocol: Protocol) -> str:
    """Return the Nginx-matched WebSocket path for one managed protocol."""
    try:
        return WS_PATHS[protocol]
    except KeyError as exc:
        raise ValidationError(f"{protocol.value} is not managed by Xray") from exc


def client_inbound(inbound: Inbound, config: Config) -> Inbound:
    """Return the public connection endpoint a client must use.

    With Nginx in front, Xray listens on a loopback WebSocket port without TLS.
    Clients connect to the public Nginx port with TLS and the same path.
    """
    if not config.nginx_enabled or inbound.network != "ws":
        return inbound
    return Inbound(
        tag=inbound.tag,
        protocol=inbound.protocol,
        listen=inbound.listen,
        port=config.ssh_ws_port or inbound.port,
        security="tls",
        network=inbound.network,
        path=inbound.path or ws_path_for(inbound.protocol),
        clients=inbound.clients,
    )


_EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,96}$")
_SECRET_FILE_SUFFIX = ".json"


# --------------------------------------------------------------------------- #
# Credentials and their protected store
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class XrayCredential:
    """The secret an Xray client authenticates with.

    ``uuid`` is used by VLESS and VMess, ``password`` by Trojan. The other field
    is empty. ``email`` is not secret: it is the stable statistics identity.
    """

    protocol: Protocol
    email: str
    uuid: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    def secret(self) -> str:
        return self.uuid or self.password

    def redacted(self) -> str:
        return "********" if self.secret() else ""


def new_credential(protocol: Protocol, password: str | None = None) -> XrayCredential:
    """Generate one engine credential for a protocol's real authentication model."""
    if protocol not in PROXY_PROTOCOLS:
        raise ValidationError(f"{protocol.value} is not an Xray proxy protocol")
    email = f"orbit-{protocol.value}-{secrets.token_hex(8)}"
    if protocol is Protocol.TROJAN:
        if not password:
            raise ValidationError("a Trojan account needs a password")
        validate_password(password, email)
        return XrayCredential(protocol=protocol, email=email, password=password)
    return XrayCredential(protocol=protocol, email=email, uuid=str(uuid.uuid4()))


class XrayCredentialStore:
    """Root-only storage for proxy credentials.

    The database stores the engine identity, never the secret. Files are written
    atomically with mode 0600 inside a 0700 directory, so a credential can be
    read back for a later activation without appearing in SQLite, a log line or
    a receipt after it has scrolled away.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _ensure(self) -> None:
        created = not self.directory.exists()
        try:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if created:
                os.chmod(self.directory, 0o700)
            elif not self.directory.is_dir():
                raise BackendError(f"{self.directory} is not a directory")
        except OSError as exc:
            raise BackendError(f"cannot create the Xray secret directory: {exc}") from exc

    def _path(self, email: str) -> Path:
        if not _EMAIL_PATTERN.match(email):
            raise ValidationError("invalid Xray identity name")
        return self.directory / f"{email}{_SECRET_FILE_SUFFIX}"

    def save(self, credential: XrayCredential) -> None:
        self._ensure()
        payload = {
            "protocol": credential.protocol.value,
            "email": credential.email,
            "uuid": credential.uuid,
            "password": credential.password,
        }
        _atomic_write(
            self._path(credential.email),
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def load(self, email: str) -> XrayCredential:
        path = self._path(email)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise BackendError(
                f"the Xray credential for {email} is missing from {self.directory}"
            ) from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise BackendError(f"cannot read the Xray credential for {email}: {exc}") from exc
        try:
            return XrayCredential(
                protocol=Protocol(data["protocol"]),
                email=str(data["email"]),
                uuid=str(data.get("uuid") or ""),
                password=str(data.get("password") or ""),
            )
        except (KeyError, ValueError) as exc:
            raise BackendError(f"the Xray credential for {email} is malformed") from exc

    def remove(self, email: str) -> None:
        path = self._path(email)
        try:
            path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise BackendError(f"cannot remove the Xray credential for {email}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Configuration documents
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Inbound:
    """One inbound selected from the engine configuration."""

    tag: str
    protocol: Protocol
    listen: str
    port: int
    security: str
    network: str
    path: str
    clients: int


@dataclass(frozen=True)
class ConfigTransaction:
    """A validated candidate configuration, not yet active."""

    path: Path
    previous_text: str
    new_text: str
    backup_path: Path

    @property
    def changed(self) -> bool:
        return self.previous_text != self.new_text


@dataclass(frozen=True)
class XrayStats:
    """Per-identity cumulative counters from the StatsService."""

    available: bool
    counters: dict[str, tuple[int, int]]
    detail: str = ""
    version: str = ""
    #: Identifies one engine process. Xray counters restart from zero when the
    #: engine does, so a changed identity makes the collector count from zero.
    engine_id: str = ""

    def for_email(self, email: str) -> tuple[int, int] | None:
        return self.counters.get(email)


@dataclass(frozen=True)
class XrayOnlineIP:
    """One source address the engine reports as online for a client identity."""

    address: str
    last_seen: datetime | None = None


@dataclass(frozen=True)
class XrayOnline:
    """Online state of one engine identity, or why it could not be read."""

    available: bool
    email: str = ""
    count: int = 0
    ips: tuple[XrayOnlineIP, ...] = ()
    detail: str = ""

    @property
    def addresses(self) -> tuple[str, ...]:
        return tuple(entry.address for entry in self.ips)


@dataclass(frozen=True)
class XrayOnlineUsers:
    """Every identity the StatsService currently reports as online."""

    available: bool
    users: Mapping[str, tuple[XrayOnlineIP, ...]] = field(default_factory=dict)
    detail: str = ""


@dataclass(frozen=True)
class XrayStatus:
    """What this host actually has, for screens and diagnostics."""

    binary: Path
    binary_present: bool
    config: Path
    config_present: bool
    api: str
    version: str = ""
    api_available: bool = False
    detail: str = ""

    @property
    def installed(self) -> bool:
        return self.binary_present and self.config_present

    def label(self) -> str:
        if not self.binary_present:
            return "not installed (binary missing)"
        if not self.config_present:
            return "installed, no managed configuration"
        if not self.version:
            return "installed, version unavailable"
        return self.version


class XrayBackend(TypingProtocol):
    """The engine operations the proxy account service needs.

    :class:`XrayEngine` is the production implementation; tests use a simulated
    engine so no test needs a running Xray process.
    """

    def tag_for(self, protocol: Protocol) -> str: ...

    def port_for(self, protocol: Protocol) -> int: ...

    def status(self) -> XrayStatus: ...

    def inbound(self, protocol: Protocol) -> Inbound: ...

    def inbound_client(self, protocol: Protocol, email: str) -> dict[str, Any] | None: ...

    def stats(self) -> XrayStats: ...

    def online_all(self) -> XrayOnlineUsers: ...

    def online_count(self, email: str) -> int | None: ...

    def online(self, email: str) -> XrayOnline: ...

    def stage_add_user(
        self, protocol: Protocol, credential: XrayCredential
    ) -> ConfigTransaction: ...

    def stage_remove_user(self, protocol: Protocol, email: str) -> ConfigTransaction: ...

    def commit(self, transaction: ConfigTransaction) -> None: ...

    def restore(self, transaction: ConfigTransaction) -> None: ...

    def add_user(self, protocol: Protocol, credential: XrayCredential) -> None: ...

    def remove_user(self, protocol: Protocol, email: str) -> None: ...

    def add_inbound_live(self, protocol: Protocol) -> None: ...

    def remove_inbound_live(self, protocol: Protocol) -> None: ...

    def user_exists(self, protocol: Protocol, email: str) -> bool: ...


class XrayEngine:
    """Read and safely change the managed Xray engine."""

    def __init__(self, config: Config, runner: CommandRunner) -> None:
        self._config = config
        self._runner = runner

    # -- paths and discovery ------------------------------------------------ #

    @property
    def binary(self) -> Path:
        return self._config.xray_binary

    @property
    def config_file(self) -> Path:
        return self._config.xray_config

    @property
    def api(self) -> str:
        return self._config.xray_api

    @property
    def backup_file(self) -> Path:
        return self.config_file.with_name(self.config_file.name + ".deizzen-backup")

    def tag_for(self, protocol: Protocol) -> str:
        if protocol is Protocol.TROJAN:
            return self._config.xray_trojan_tag
        if protocol is Protocol.VLESS:
            return self._config.xray_vless_tag
        if protocol is Protocol.VMESS:
            return self._config.xray_vmess_tag
        raise ValidationError(f"{protocol.value} is not managed by Xray")

    def port_for(self, protocol: Protocol) -> int:
        if protocol is Protocol.TROJAN:
            return self._config.xray_trojan_port
        if protocol is Protocol.VLESS:
            return self._config.xray_vless_port
        if protocol is Protocol.VMESS:
            return self._config.xray_vmess_port
        raise ValidationError(f"{protocol.value} is not managed by Xray")

    def status(self) -> XrayStatus:
        binary_present = self.binary.is_file()
        config_present = self.config_file.is_file()
        version = ""
        detail = ""
        api_available = False
        if binary_present:
            try:
                result = self._runner.run(
                    Command.of(
                        str(self.binary),
                        "version",
                        description="read the Xray version",
                        env={"LC_ALL": "C"},
                    )
                )
                if result.ok:
                    lines = (result.stdout or result.stderr).splitlines()
                    version = lines[0].strip() if lines else "unknown"
                else:
                    detail = result.output() or "xray version failed"
            except BackendError as exc:
                detail = str(exc)
        else:
            detail = f"{self.binary} does not exist"
        if binary_present and config_present:
            stats = self.stats()
            api_available = stats.available
            if not stats.available and stats.detail:
                detail = stats.detail
        return XrayStatus(
            binary=self.binary,
            binary_present=binary_present,
            config=self.config_file,
            config_present=config_present,
            api=self.api,
            version=version,
            api_available=api_available,
            detail=detail,
        )

    # -- configuration reads ----------------------------------------------- #

    def load(self) -> dict[str, Any]:
        if self.config_file.is_symlink():
            raise BackendError(
                f"{self.config_file} is a symbolic link; DEIZZEN refuses to replace it"
            )
        try:
            text = self.config_file.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise BackendError(
                f"no Xray configuration at {self.config_file}; run 'deizzen xray setup <protocol>'"
            ) from exc
        except OSError as exc:
            raise BackendError(f"cannot read {self.config_file}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BackendError(f"{self.config_file} is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise BackendError(f"{self.config_file} must contain a JSON object")
        return data

    def inbounds(self, document: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        data = self.load() if document is None else document
        raw = data.get("inbounds", [])
        if not isinstance(raw, list):
            raise BackendError("the Xray 'inbounds' setting must be a list")
        return [item for item in raw if isinstance(item, dict)]

    def managed_inbounds(self) -> tuple[Inbound, ...]:
        document = self.load()
        found: list[Inbound] = []
        for protocol in PROXY_PROTOCOLS:
            raw = self._find_inbound(document, self.tag_for(protocol))
            if raw is None:
                continue
            found.append(_inbound_summary(raw, protocol))
        return tuple(found)

    def inbound(self, protocol: Protocol) -> Inbound:
        raw = self._find_inbound(self.load(), self.tag_for(protocol))
        if raw is None:
            raise BackendError(
                f"the managed {protocol.value} inbound '{self.tag_for(protocol)}' is not "
                f"configured in {self.config_file}; run 'deizzen xray setup {protocol.value}'"
            )
        return _inbound_summary(raw, protocol)

    def inbound_client(self, protocol: Protocol, email: str) -> dict[str, Any] | None:
        raw = self._find_inbound(self.load(), self.tag_for(protocol))
        if raw is None:
            return None
        for client in _clients(raw):
            if str(client.get("email", "")) == email:
                return client
        return None

    def inbound_tls(self, protocol: Protocol) -> tuple[Path, Path] | None:
        """The certificate/key pair a managed inbound actually uses, if any."""
        raw = self._require_inbound(self.load(), protocol)
        stream = raw.get("streamSettings")
        if not isinstance(stream, dict) or str(stream.get("security", "")) != "tls":
            return None
        tls = stream.get("tlsSettings")
        if not isinstance(tls, dict):
            return None
        certificates = tls.get("certificates")
        if not isinstance(certificates, list) or not certificates:
            return None
        first = certificates[0]
        if not isinstance(first, dict):
            return None
        cert = first.get("certificateFile")
        key = first.get("keyFile")
        if not isinstance(cert, str) or not isinstance(key, str) or not cert or not key:
            return None
        return Path(cert), Path(key)

    # -- validation and staging -------------------------------------------- #

    def validate_text(self, text: str) -> CommandResult:
        """Validate a candidate document with the engine's own test mode."""
        if not self.binary.is_file():
            raise BackendError(
                f"the Xray binary is not installed at {self.binary}; install Xray first"
            )
        temporary = self._temporary_config(text)
        try:
            result = self._runner.run(
                Command.of(
                    str(self.binary),
                    "run",
                    "-test",
                    "-config",
                    str(temporary),
                    description="validate the Xray configuration",
                    env={"LC_ALL": "C"},
                )
            )
        finally:
            temporary.unlink(missing_ok=True)
        if not result.ok:
            output = _redact_secrets(result.output(), _config_secrets(text))
            raise BackendError(
                "the Xray configuration did not validate: "
                f"{output or 'no output from xray run -test'}"
            )
        return result

    def stage_add_user(self, protocol: Protocol, credential: XrayCredential) -> ConfigTransaction:
        document = self.load()
        raw = self._require_inbound(document, protocol)
        if self._find_client(raw, credential.email) is not None:
            raise BackendError(f"Xray already has a client named {credential.email}")
        _clients(raw).append(_client_entry(protocol, credential, _shared_flow(raw)))
        return self._stage(document)

    def stage_remove_user(self, protocol: Protocol, email: str) -> ConfigTransaction:
        document = self.load()
        raw = self._require_inbound(document, protocol)
        clients = _clients(raw)
        remaining = [client for client in clients if str(client.get("email", "")) != email]
        if len(remaining) == len(clients):
            raise BackendError(f"Xray has no client named {email}")
        raw["settings"]["clients"] = remaining
        return self._stage(document)

    def stage_setup(self, protocol: Protocol, port: int | None = None) -> ConfigTransaction:
        """Create or repair the managed inbound (and the API plumbing).

        ``port`` moves an existing managed inbound in the same validated
        transaction. A port already used by another inbound is refused before
        anything is written.
        """
        if port is not None and not 1 <= port <= 65535:
            raise ValidationError("the inbound port must be between 1 and 65535")
        if self.config_file.exists():
            document = self.load()
        else:
            document = {"inbounds": [], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        self._ensure_api(document)
        raw = self._find_inbound(document, self.tag_for(protocol))
        if raw is None:
            raw = self._new_inbound(protocol, document, port)
            document.setdefault("inbounds", []).append(raw)
        else:
            if str(raw.get("protocol", "")).lower() != protocol.value:
                raise BackendError(
                    f"inbound '{self.tag_for(protocol)}' is {raw.get('protocol')!r}, "
                    f"not {protocol.value!r}"
                )
            if port is not None and raw.get("port") != port:
                self._check_port_available(document, port, self.tag_for(protocol))
                raw["port"] = port
            self._apply_managed_transport(raw, protocol)
        self._align_managed_inbounds(document)
        return self._stage(document)

    def stage_repair_managed(self) -> ConfigTransaction | None:
        """Align existing managed inbounds with the saved settings.

        Returns ``None`` when nothing needs to change. The candidate is still
        validated by the engine before it can replace the live file.
        """
        if not self.config_file.exists():
            return None
        document = self.load()
        before = json.dumps(document, sort_keys=True)
        self._align_managed_inbounds(document)
        if json.dumps(document, sort_keys=True) == before:
            return None
        return self._stage(document)

    def _align_managed_inbounds(self, document: dict[str, Any]) -> None:
        """Bring existing managed inbounds in line with the saved settings.

        Xray validates the whole document. An older inbound that names a
        certificate file which no longer exists, or that still carries TLS on a
        loopback WebSocket, blocks every later repair. Aligning the managed
        inbounds first makes the candidate valid before it is checked.
        """
        cert = self._config.xray_tls_cert
        key = self._config.xray_tls_key
        for protocol in PROXY_PROTOCOLS:
            raw = self._find_inbound(document, self.tag_for(protocol))
            if raw is None or str(raw.get("protocol", "")).lower() != protocol.value:
                continue
            if self._config.nginx_enabled:
                self._apply_managed_transport(raw, protocol)
                continue
            if cert is None or key is None:
                continue
            stream = raw.get("streamSettings")
            if not isinstance(stream, dict) or stream.get("security") != "tls":
                continue
            tls = stream.get("tlsSettings")
            if not isinstance(tls, dict):
                tls = {}
            tls["certificates"] = [{"certificateFile": str(cert), "keyFile": str(key)}]
            stream["tlsSettings"] = tls
            raw["streamSettings"] = stream

    def stage_api(self) -> ConfigTransaction:
        """Create the loopback API and statistics plumbing without an inbound.

        Installers use this to write a valid first configuration before the
        administrator chooses Trojan, VLESS or VMess. It is validated like any
        other candidate and does not add a proxy listener.
        """
        if self.config_file.exists():
            document = self.load()
        else:
            document = {"inbounds": [], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        self._ensure_api(document)
        return self._stage(document)

    def stage_set_tls(self, protocol: Protocol, cert: Path, key: Path) -> ConfigTransaction:
        """Point one managed inbound at a certificate without changing its port."""
        return self.stage_set_tls_many((protocol,), cert, key)

    def stage_set_tls_many(
        self, protocols: tuple[Protocol, ...], cert: Path, key: Path
    ) -> ConfigTransaction:
        """Point several managed inbounds at one certificate in a single transaction.

        Staging each protocol separately would snapshot the same pre-change
        document every time, so committing them in sequence would leave only the
        last change. This method loads once, applies every change, and validates
        the combined candidate before it can replace the live file.
        """
        document = self.load()
        for protocol in protocols:
            raw = self._require_inbound(document, protocol)
            stream = raw.get("streamSettings")
            if not isinstance(stream, dict):
                stream = {}
            tls = stream.get("tlsSettings")
            if not isinstance(tls, dict):
                tls = {}
            tls["certificates"] = [{"certificateFile": str(cert), "keyFile": str(key)}]
            stream["security"] = "tls"
            stream["tlsSettings"] = tls
            raw["streamSettings"] = stream
        return self._stage(document)

    def commit(self, transaction: ConfigTransaction) -> None:
        if not transaction.changed:
            return
        try:
            if transaction.previous_text:
                _atomic_write(transaction.backup_path, transaction.previous_text, mode=0o600)
            mode, uid, gid = _metadata_for(transaction.path)
            _atomic_write(transaction.path, transaction.new_text, mode=mode, uid=uid, gid=gid)
        except OSError as exc:
            raise BackendError(f"cannot write the Xray configuration: {exc}") from exc

    def restore(self, transaction: ConfigTransaction) -> None:
        """Put the previous file back after a failed activation."""
        try:
            if transaction.previous_text:
                mode, uid, gid = _metadata_for(transaction.path)
                _atomic_write(
                    transaction.path, transaction.previous_text, mode=mode, uid=uid, gid=gid
                )
            else:
                transaction.path.unlink(missing_ok=True)
        except OSError as exc:
            raise BackendError(f"cannot restore the previous Xray configuration: {exc}") from exc

    # -- engine API --------------------------------------------------------- #

    def stats(self) -> XrayStats:
        if not self.binary.is_file():
            return XrayStats(False, {}, f"the Xray binary is not installed at {self.binary}")
        result = self._run_api("statsquery", "--server", self.api, "-pattern", "user>>>")
        if not result.ok:
            return XrayStats(False, {}, result.output() or "xray api statsquery failed")
        try:
            counters = _parse_stats(result.stdout)
        except (ValueError, TypeError, KeyError) as exc:
            return XrayStats(False, {}, f"cannot parse Xray statistics: {exc}")
        engine_id = ""
        system = self._run_api("statssys", "--server", self.api)
        if system.ok:
            uptime = _parse_uptime(system.stdout)
            if uptime is not None:
                engine_id = str(int(time.time()) - uptime)
        return XrayStats(True, counters, engine_id=engine_id)

    def online_all(self) -> XrayOnlineUsers:
        """Online identities and source addresses from the StatsService."""
        if not self.binary.is_file():
            return XrayOnlineUsers(
                False, detail=f"the Xray binary is not installed at {self.binary}"
            )
        if not self.config_file.is_file():
            return XrayOnlineUsers(False, detail=f"no Xray configuration at {self.config_file}")
        try:
            document = self.load()
        except BackendError as exc:
            return XrayOnlineUsers(False, detail=str(exc))
        if not _online_policy_enabled(document):
            return XrayOnlineUsers(
                False,
                detail=(
                    "Xray statsUserOnline is not enabled for level 0; re-run "
                    "'deizzen xray setup <protocol>' and restart the engine"
                ),
            )
        result = self._run_api("statsonlineiplist", "--server", self.api, "-all")
        if not result.ok:
            return XrayOnlineUsers(
                False, detail=result.output() or "xray api statsonlineiplist failed"
            )
        try:
            users = _parse_online_users(result.stdout)
        except (ValueError, TypeError) as exc:
            return XrayOnlineUsers(False, detail=f"cannot parse Xray online sessions: {exc}")
        return XrayOnlineUsers(True, users)

    def online_count(self, email: str) -> int | None:
        """Active session count for one identity; ``None`` when not readable."""
        try:
            document = self.load()
        except BackendError:
            return None
        if not _online_policy_enabled(document):
            return None
        result = self._run_api("statsonline", "--server", self.api, "-email", email)
        if not result.ok:
            output = result.output()
            if "not found" in output.lower():
                return 0
            return None
        try:
            return _parse_online_count(result.stdout)
        except (ValueError, TypeError):
            return None

    def online(self, email: str) -> XrayOnline:
        users = self.online_all()
        if not users.available:
            return XrayOnline(False, email=email, detail=users.detail)
        ips = users.users.get(email, ())
        if not ips:
            return XrayOnline(True, email=email)
        count = self.online_count(email)
        if count is None:
            return XrayOnline(
                False,
                email=email,
                ips=ips,
                detail="the engine reported online addresses but not a session count",
            )
        return XrayOnline(True, email=email, count=count, ips=ips)

    def add_user(self, protocol: Protocol, credential: XrayCredential) -> None:
        # The API builds the user from a full inbound definition. Copy the real
        # one so an existing transport, port and TLS setting is used unchanged;
        # replace only the client list, or every existing client would be added
        # again by the same call.
        raw = self._require_inbound(self.load(), protocol)
        stub = json.loads(json.dumps(raw))
        settings = stub.setdefault("settings", {})
        if not isinstance(settings, dict):
            raise BackendError(f"inbound '{raw.get('tag', '')}' has no settings object")
        settings["clients"] = [_client_entry(protocol, credential, _shared_flow(raw))]
        document = {"inbounds": [stub]}
        payload = self._temporary_json(document)
        try:
            result = self._run_api("adu", "--server", self.api, str(payload))
        finally:
            payload.unlink(missing_ok=True)
        if not result.ok:
            output = _redact_secrets(result.output(), (credential.secret(),))
            raise BackendError(
                f"Xray refused the new {protocol.value} user: {output or 'xray api adu failed'}"
            )
        if not self.user_exists(protocol, credential.email):
            raise VerificationError(
                f"Xray did not report the new {protocol.value} user {credential.email}"
            )

    def remove_user(self, protocol: Protocol, email: str) -> None:
        tag = self.tag_for(protocol)
        result = self._run_api("rmu", "--server", self.api, "-tag", tag, email)
        if not result.ok:
            raise BackendError(
                f"Xray refused to remove the user {email}: "
                f"{result.output() or 'xray api rmu failed'}"
            )
        if self.user_exists(protocol, email):
            raise VerificationError(f"Xray still reports the user {email} after removal")

    def add_inbound_live(self, protocol: Protocol) -> None:
        """Add the managed inbound to the running engine, without a restart.

        Xray's HandlerService supports ``adi``, so a new listener can go live
        while every existing proxy client keeps its connection. The
        configuration file was already written, so a later restart to the same
        file is idempotent. The API is asked for the inbound list afterwards;
        exit status 0 alone is not proof that the listener exists.
        """
        tag = self.tag_for(protocol)
        raw = self._require_inbound(self.load(), protocol)
        payload = self._temporary_json({"inbounds": [raw]})
        try:
            result = self._run_api("adi", "--server", self.api, str(payload))
        finally:
            payload.unlink(missing_ok=True)
        if not result.ok:
            raise BackendError(
                f"Xray refused the new {protocol.value} inbound: "
                f"{result.output() or 'xray api adi failed'}"
            )
        listing = self._run_api("lsi", "--server", self.api)
        if not listing.ok:
            raise VerificationError(
                f"the {protocol.value} inbound was added but the engine would not list it: "
                f"{listing.output() or 'xray api lsi failed'}"
            )
        try:
            data = json.loads(listing.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise VerificationError(f"cannot parse the Xray inbound list: {exc}") from exc
        tags = {
            str(item.get("tag", ""))
            for item in (data.get("inbounds", []) if isinstance(data, dict) else [])
            if isinstance(item, dict)
        }
        if tag not in tags:
            raise VerificationError(f"Xray did not report the new {protocol.value} inbound {tag}")

    def remove_inbound_live(self, protocol: Protocol) -> None:
        """Best-effort removal of an inbound that was just added live."""
        result = self._run_api("rmi", "--server", self.api, self.tag_for(protocol))
        if not result.ok:
            raise BackendError(
                f"Xray refused to remove inbound {self.tag_for(protocol)}: "
                f"{result.output() or 'xray api rmi failed'}"
            )

    def user_exists(self, protocol: Protocol, email: str) -> bool:
        tag = self.tag_for(protocol)
        result = self._run_api("inbounduser", "--server", self.api, "-tag", tag, "-email", email)
        if not result.ok:
            raise BackendError(
                f"cannot read the Xray user list: {result.output() or 'xray api failed'}"
            )
        try:
            data = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise BackendError(f"cannot parse the Xray user list: {exc}") from exc
        users = data.get("users", []) if isinstance(data, dict) else []
        return any(str(user.get("email", "")) == email for user in users if isinstance(user, dict))

    # -- internals ---------------------------------------------------------- #

    def _run_api(self, *arguments: str) -> CommandResult:
        return self._runner.run(
            Command.of(
                str(self.binary),
                "api",
                *arguments,
                description="call the loopback Xray API",
                env={"LC_ALL": "C"},
            )
        )

    def _stage(self, document: dict[str, Any]) -> ConfigTransaction:
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
        self.validate_text(text)
        previous = ""
        if self.config_file.exists():
            try:
                previous = self.config_file.read_text(encoding="utf-8")
            except OSError as exc:
                raise BackendError(f"cannot read {self.config_file}: {exc}") from exc
        return ConfigTransaction(
            path=self.config_file,
            previous_text=previous,
            new_text=text,
            backup_path=self.backup_file,
        )

    def _temporary_config(self, text: str) -> Path:
        try:
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            descriptor, name = tempfile.mkstemp(
                dir=str(self.config_file.parent), prefix=".deizzen-validate-", suffix=".json"
            )
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(name, 0o600)
            return Path(name)
        except OSError as exc:
            raise BackendError(f"cannot stage an Xray configuration: {exc}") from exc

    def _temporary_json(self, document: dict[str, Any]) -> Path:
        try:
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            descriptor, name = tempfile.mkstemp(
                dir=str(self.config_file.parent), prefix=".deizzen-api-", suffix=".json"
            )
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(document, handle)
            os.chmod(name, 0o600)
            return Path(name)
        except OSError as exc:
            raise BackendError(f"cannot stage an Xray API request: {exc}") from exc

    def _find_inbound(self, document: dict[str, Any], tag: str) -> dict[str, Any] | None:
        for raw in self.inbounds(document):
            if str(raw.get("tag", "")) == tag:
                return raw
        return None

    def _require_inbound(self, document: dict[str, Any], protocol: Protocol) -> dict[str, Any]:
        raw = self._find_inbound(document, self.tag_for(protocol))
        if raw is None:
            raise BackendError(
                f"the managed {protocol.value} inbound '{self.tag_for(protocol)}' is not "
                f"configured in {self.config_file}; run 'deizzen xray setup {protocol.value}'"
            )
        declared = str(raw.get("protocol", "")).lower()
        if declared != protocol.value:
            raise BackendError(
                f"inbound '{self.tag_for(protocol)}' is {declared!r}, not {protocol.value!r}"
            )
        return raw

    def _find_client(self, inbound: dict[str, Any], email: str) -> dict[str, Any] | None:
        for client in _clients(inbound):
            if str(client.get("email", "")) == email:
                return client
        return None

    def _check_port_available(self, document: dict[str, Any], port: int, tag: str) -> None:
        for inbound in self.inbounds(document):
            if inbound.get("tag") == tag:
                continue
            if inbound.get("port") == port:
                raise ValidationError(
                    f"port {port} is already used by inbound '{inbound.get('tag', '')}'; "
                    f"choose another xray_{tag.rsplit('-', 1)[-1]}_port"
                )

    def _new_inbound(
        self, protocol: Protocol, document: dict[str, Any], port: int | None = None
    ) -> dict[str, Any]:
        port = self.port_for(protocol) if port is None else port
        self._check_port_available(document, port, self.tag_for(protocol))
        if (
            protocol is Protocol.TROJAN
            and not self._config.nginx_enabled
            and not (self._config.xray_tls_cert and self._config.xray_tls_key)
        ):
            raise ValidationError(
                "a Trojan inbound needs TLS: set xray_tls_cert and xray_tls_key, or "
                "configure the Trojan inbound yourself"
            )
        return {
            "tag": self.tag_for(protocol),
            "listen": "127.0.0.1" if self._config.nginx_enabled else "0.0.0.0",
            "port": port,
            "protocol": protocol.value,
            "settings": _settings_for(protocol, []),
            "streamSettings": _stream_settings_for(protocol, self._config),
        }

    def _apply_managed_transport(self, raw: dict[str, Any], protocol: Protocol) -> None:
        """Repair a managed inbound so Nginx reaches it over loopback WebSocket."""
        if not self._config.nginx_enabled:
            return
        stream = raw.get("streamSettings")
        if not isinstance(stream, dict):
            stream = {}
        stream["network"] = "ws"
        stream["security"] = "none"
        stream.pop("tlsSettings", None)
        ws = stream.get("wsSettings")
        if not isinstance(ws, dict):
            ws = {}
        ws["path"] = ws_path_for(protocol)
        stream["wsSettings"] = ws
        raw["streamSettings"] = stream
        raw["listen"] = "127.0.0.1"

    def _ensure_api_routing(self, document: dict[str, Any], tag: str) -> None:
        """Route the API inbound to Xray's built-in API outbound.

        Xray builds the outbound named after the API tag, but it still needs a
        routing rule. Without that rule the gRPC traffic falls through to the
        freedom outbound and dials the API port in a loop, so ``xray api``
        reports that the API is not reachable even while Xray runs.
        """
        routing = document.get("routing")
        if routing is None:
            routing = {}
            document["routing"] = routing
        if not isinstance(routing, dict):
            raise BackendError("the Xray 'routing' setting must be an object")
        rules = routing.get("rules")
        if rules is None:
            rules = []
            routing["rules"] = rules
        if not isinstance(rules, list):
            raise BackendError("the Xray routing 'rules' setting must be a list")
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            inbound_tags = rule.get("inboundTag")
            if (
                isinstance(inbound_tags, list)
                and tag in inbound_tags
                and rule.get("outboundTag") == tag
            ):
                return
        rules.insert(0, {"type": "field", "inboundTag": [tag], "outboundTag": tag})

    def _ensure_api(self, document: dict[str, Any]) -> None:
        """Add the loopback API and stats plumbing when it is absent.

        An existing API is reused only when its tag is the one we expect. A
        different tag is left alone and reported, because silently rerouting an
        administrator's API would be a change outside the requested protocol.
        """
        api = document.get("api")
        if api is None:
            api = {"tag": "api", "services": ["StatsService", "HandlerService"]}
            document["api"] = api
        if not isinstance(api, dict):
            raise BackendError("the Xray 'api' setting must be an object")
        tag = str(api.get("tag") or "api")
        if tag != "api":
            raise BackendError(
                f"this configuration uses API tag {tag!r}; DEIZZEN expects 'api'. "
                "Rename it or configure the API manually."
            )
        services = api.get("services", [])
        if not isinstance(services, list):
            raise BackendError("the Xray API 'services' setting must be a list")
        for service in ("StatsService", "HandlerService"):
            if service not in services:
                services.append(service)
        api["services"] = services
        document["api"] = api
        if not isinstance(document.get("stats"), dict):
            document["stats"] = {}
        self._ensure_policy(document)
        api_host = _address_host(self.api)
        if self._find_inbound(document, tag) is None:
            document.setdefault("inbounds", []).append(
                {
                    "tag": tag,
                    "listen": api_host,
                    "port": _address_port(self.api),
                    "protocol": "dokodemo-door",
                    "settings": {"address": api_host},
                }
            )
        else:
            existing = self._find_inbound(document, tag) or {}
            if existing.get("listen") not in {"127.0.0.1", "::1", "localhost"}:
                raise BackendError(
                    f"the API inbound '{tag}' listens on {existing.get('listen')!r}; "
                    "the Xray API must stay on loopback"
                )
            if existing.get("port") != _address_port(self.api):
                raise BackendError(
                    f"the API inbound listens on port {existing.get('port')} but xray_api "
                    f"says {self.api}; correct one of them"
                )
            existing_host = str(existing.get("listen"))
            equivalent = (
                {api_host, "127.0.0.1", "localhost"} if api_host == "127.0.0.1" else {api_host}
            )
            if existing_host not in equivalent:
                raise BackendError(
                    f"the API inbound listens on {existing_host!r} but xray_api "
                    f"expects {api_host!r}; correct one of them"
                )
        self._ensure_api_routing(document, tag)
        outbounds = document.setdefault("outbounds", [])
        if not isinstance(outbounds, list):
            raise BackendError("the Xray 'outbounds' setting must be a list")
        freedom = next(
            isinstance(item, dict) and item.get("protocol") == "freedom" for item in outbounds
        )

        if not freedom:
            outbounds.insert(
                0,
                {
                    "protocol": "freedom",
                    "tag": "direct",
                    "settings": {"domainStrategy": "UseIPv4"},
                },
            )
        else:
            for item in outbounds:
                if isinstance(item, dict) and item.get("protocol") == "freedom":
                    settings = item.setdefault("settings", {})
                    if isinstance(settings, dict):
                        settings.setdefault("domainStrategy", "UseIPv4")
        if not any(isinstance(item, dict) and item.get("tag") == "blocked" for item in outbounds):
            outbounds.append({"protocol": "blackhole", "tag": "blocked"})
        if not any(isinstance(item, dict) and item.get("tag") == "api" for item in outbounds):
            outbounds.append({"protocol": "blackhole", "tag": "api"})
        routing = document.setdefault("routing", {})
        if not isinstance(routing, dict):
            raise BackendError("the Xray 'routing' setting must be an object")
        routing.setdefault("domainStrategy", "AsIs")
        rules = routing.setdefault("rules", [])
        if not isinstance(rules, list):
            raise BackendError("the Xray routing 'rules' setting must be a list")
        if not any(
            isinstance(rule, dict)
            and rule.get("outboundTag") == "api"
            and tag in (rule.get("inboundTag") or [])
            for rule in rules
        ):
            rules.append({"type": "field", "inboundTag": [tag], "outboundTag": "api"})
        # SSRF protection: clients may never reach loopback, link-local or
        # private networks through the engine (API, databases, metadata).
        private_ranges = [
            "geoip:private",
            "127.0.0.0/8",
            "::1/128",
            "169.254.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ]
        if not any(
            isinstance(rule, dict) and rule.get("outboundTag") == "blocked" for rule in rules
        ):
            rules.append(
                {
                    "type": "field",
                    "ip": private_ranges,
                    "outboundTag": "blocked",
                }
            )

    def _ensure_policy(self, document: dict[str, Any]) -> None:
        policy = document.setdefault("policy", {})
        if not isinstance(policy, dict):
            raise BackendError("the Xray 'policy' setting must be an object")
        levels = policy.setdefault("levels", {})
        if not isinstance(levels, dict):
            raise BackendError("the Xray policy 'levels' setting must be an object")
        level = levels.setdefault("0", {})
        if not isinstance(level, dict):
            raise BackendError("the Xray policy level '0' must be an object")
        level["statsUserUplink"] = True
        level["statsUserDownlink"] = True
        # Needed for the session screen and for targeted disconnect. Without it
        # the online counters/maps are absent; DEIZZEN then reports UNKNOWN.
        level["statsUserOnline"] = True


def _address_port(address: str) -> int:
    _, _, port = address.rpartition(":")
    return int(port)


def _address_host(address: str) -> str:
    host = address.rpartition(":")[0].strip("[]")
    if host in {"", "localhost"}:
        return "127.0.0.1"
    return host


def _metadata_for(path: Path) -> tuple[int, int | None, int | None]:
    """The mode and owner/group a replaced configuration must keep.

    The managed unit runs as ``deizzen-xray`` and reads a root-owned,
    group-readable configuration. A plain ``os.replace`` would create a new
    root-owned 0600 inode and break the next engine start.
    """
    try:
        status = path.stat()
    except FileNotFoundError:
        return 0o600, None, None
    return status.st_mode & 0o777, status.st_uid, status.st_gid


def _atomic_write(
    path: Path, text: str, mode: int, uid: int | None = None, gid: int | None = None
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=str(path.parent), prefix=".deizzen-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(name, mode)
        if uid is not None and gid is not None:
            os.chown(name, uid, gid)
        os.replace(name, path)
    except Exception:
        Path(name).unlink(missing_ok=True)
        raise


def _inbound_summary(raw: dict[str, Any], protocol: Protocol) -> Inbound:
    stream = (
        cast(dict[str, Any], raw.get("streamSettings"))
        if isinstance(raw.get("streamSettings"), dict)
        else {}
    )
    network = str(stream.get("network") or "tcp")
    path = ""
    if network == "ws":
        ws = (
            cast(dict[str, Any], stream.get("wsSettings"))
            if isinstance(stream.get("wsSettings"), dict)
            else {}
        )
        path = str(ws.get("path") or "")
    return Inbound(
        tag=str(raw.get("tag") or ""),
        protocol=protocol,
        listen=str(raw.get("listen") or "0.0.0.0"),
        port=int(raw.get("port") or 0),
        security=str(stream.get("security") or "none"),
        network=network,
        path=path,
        clients=len(_clients(raw)),
    )


def _clients(inbound: dict[str, Any]) -> list[dict[str, Any]]:
    settings = inbound.get("settings")
    if not isinstance(settings, dict):
        raise BackendError(f"inbound '{inbound.get('tag', '')}' has no settings object")
    clients = settings.setdefault("clients", [])
    if not isinstance(clients, list):
        raise BackendError(f"inbound '{inbound.get('tag', '')}' has a non-list clients setting")
    if not all(isinstance(client, dict) for client in clients):
        raise BackendError(f"inbound '{inbound.get('tag', '')}' has a malformed client entry")
    return cast(list[dict[str, Any]], clients)


def _shared_flow(inbound: dict[str, Any]) -> str:
    """Use the flow an existing VLESS inbound already gives its clients.

    A managed inbound that uses XTLS Vision needs the same flow on every client;
    an empty flow on a new client would authenticate but not match the inbound.
    If existing clients disagree, no safe value exists, so the operation is
    refused rather than silently changing the inbound's policy.
    """
    flows = {
        str(client.get("flow") or "")
        for client in _clients(inbound)
        if str(client.get("flow") or "")
    }
    if len(flows) > 1:
        raise ValidationError(
            f"inbound '{inbound.get('tag', '')}' has clients with different flows; "
            "cannot choose a safe flow for a new client"
        )
    return next(iter(flows)) if flows else ""


def _client_entry(protocol: Protocol, credential: XrayCredential, flow: str = "") -> dict[str, Any]:
    if protocol in {Protocol.VLESS, Protocol.VMESS}:
        if not credential.uuid:
            raise ValidationError("an Xray UUID protocol needs a UUID")
        entry: dict[str, Any] = {"id": credential.uuid, "email": credential.email}
        if protocol is Protocol.VMESS:
            entry["alterId"] = 0
        else:
            entry["flow"] = flow
        return entry
    if protocol is Protocol.TROJAN:
        if not credential.password:
            raise ValidationError("a Trojan account needs a password")
        return {"password": credential.password, "email": credential.email}
    raise ValidationError(f"{protocol.value} is not managed by Xray")


def _settings_for(protocol: Protocol, clients: list[dict[str, Any]]) -> dict[str, Any]:
    settings: dict[str, Any] = {"clients": clients}
    if protocol is Protocol.VLESS:
        settings["decryption"] = "none"
    return settings


def _stream_settings_for(protocol: Protocol, config: Config) -> dict[str, Any]:
    if config.nginx_enabled:
        # Loopback WebSocket inbound. Nginx terminates TLS on the public port
        # and forwards the matching path, so Xray itself needs no certificate.
        return {
            "network": "ws",
            "security": "none",
            "wsSettings": {"path": ws_path_for(protocol)},
        }
    stream: dict[str, Any] = {"network": "tcp", "security": "none"}
    if config.xray_tls_cert and config.xray_tls_key:
        stream = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "certificates": [
                    {
                        "certificateFile": str(config.xray_tls_cert),
                        "keyFile": str(config.xray_tls_key),
                    }
                ]
            },
        }
    if protocol is Protocol.TROJAN and stream["security"] != "tls":
        raise ValidationError("a Trojan inbound requires TLS certificate paths")
    return stream


def _config_secrets(text: str) -> tuple[str, ...]:
    """Credential values in a candidate configuration, for error redaction."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return ()
    found: set[str] = set()

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in {"id", "password", "uuid"} and isinstance(child, str) and len(child) >= 4:
                    found.add(child)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(document)
    return tuple(found)


def _redact_secrets(text: str, secrets: tuple[str, ...]) -> str:
    for secret in secrets:
        text = text.replace(secret, "<redacted>")
    return text


def _parse_uptime(text: str) -> int | None:
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    value = data.get("Uptime")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(int(value), 0)


def _optional_timestamp(value: object) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    epoch = int(value)
    if epoch <= 0:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _online_policy_enabled(document: dict[str, Any]) -> bool:
    policy = document.get("policy")
    if not isinstance(policy, dict):
        return False
    levels = policy.get("levels")
    if not isinstance(levels, dict):
        return False
    level = levels.get("0")
    if not isinstance(level, dict):
        return False
    return level.get("statsUserOnline") is True


def _parse_online_users(text: str) -> dict[str, tuple[XrayOnlineIP, ...]]:
    """Parse ``xray api statsonlineiplist -all`` output."""
    data = json.loads(text or "{}")
    if not isinstance(data, dict):
        raise ValueError("online reply is not an object")
    raw_users = data.get("users", [])
    if not isinstance(raw_users, list):
        raise ValueError("online 'users' is not a list")
    users: dict[str, tuple[XrayOnlineIP, ...]] = {}
    for item in raw_users:
        if not isinstance(item, dict):
            continue
        email = str(item.get("email", "")).strip()
        if not email:
            continue
        raw_ips = item.get("ips", [])
        if not isinstance(raw_ips, list):
            continue
        entries: list[XrayOnlineIP] = []
        for entry in raw_ips:
            if not isinstance(entry, dict):
                continue
            address = str(entry.get("ip", "")).strip()
            if not address:
                continue
            entries.append(
                XrayOnlineIP(
                    address=address,
                    last_seen=_optional_timestamp(entry.get("lastSeen")),
                )
            )
        users[email] = tuple(entries)
    return users


def _parse_online_count(text: str) -> int:
    """Parse the ``value`` of ``xray api statsonline``; absent means zero."""
    data = json.loads(text or "{}")
    if not isinstance(data, dict):
        raise ValueError("online count reply is not an object")
    stat = data.get("stat", {})
    if not isinstance(stat, dict):
        raise ValueError("online count 'stat' is not an object")
    value = stat.get("value", 0)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("online count value is not a number")
    return max(int(value), 0)


def _parse_stats(text: str) -> dict[str, tuple[int, int]]:
    data = json.loads(text or "{}")
    if not isinstance(data, dict):
        raise ValueError("statistics reply is not an object")
    raw_stats = data.get("stat", [])
    if not isinstance(raw_stats, list):
        raise ValueError("statistics 'stat' is not a list")
    values: dict[str, list[int]] = {}
    for item in raw_stats:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", ""))
        parts = name.split(">>>")
        if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
            continue
        email, direction = parts[1], parts[3]
        if direction not in {"uplink", "downlink"}:
            continue
        bucket = values.setdefault(email, [0, 0])
        bucket[0 if direction == "downlink" else 1] = int(item.get("value") or 0)
    return {email: (counts[0], counts[1]) for email, counts in values.items()}


__all__ = [
    "ConfigTransaction",
    "Inbound",
    "PROXY_PROTOCOLS",
    "XrayBackend",
    "XrayCredential",
    "XrayCredentialStore",
    "XrayEngine",
    "XrayOnline",
    "XrayOnlineIP",
    "XrayOnlineUsers",
    "XrayStats",
    "XrayStatus",
    "WS_PATHS",
    "client_inbound",
    "new_credential",
    "ws_path_for",
]
