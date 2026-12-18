"""Read-only production integration inventory and coexistence plan.

ORBIT can only be as honest as its view of the host. This module answers the
questions an administrator asks before installing anything on an existing VPS:

* which of SSH, OpenLiteSpeed/CyberPanel, X-UI, Nginx, Xray, Dropbear and the
  relay are
  actually present;
* who owns each listening port;
* whether ORBIT's configured public and internal ports collide with them;
* which certificate files already exist for the configured domain.

Nothing here writes a file, starts a service, stops a service or changes a
firewall. The plan is deliberately a report: a production VPS often already has
another control panel, and choosing how to coexist with it is an owner decision.
The explicit provisioning commands live in :mod:`deizzen.xray_install` and the
existing relay/Nginx menus.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from .config import Config
from .errors import BackendError
from .netcheck import listening_ports
from .nginx import TlsReading, check_tls
from .run import Command, CommandRunner
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus
from .ssh_manager import resolve_ssh_port
from .timeutil import format_local
from .xray import PROXY_PROTOCOLS, Inbound, XrayEngine

_SS_LISTEN = re.compile(r"^LISTEN\s+\d+\s+\d+\s+(?P<local>\S+)\s+\S+(?:\s+(?P<users>.*))?$")
_SS_PROCESS = re.compile(r'\("(?P<name>[^"]+)",pid=(?P<pid>\d+)')
_PORTABLE_PROCESS = {
    "sshd": "OpenSSH",
    "litespeed": "OpenLiteSpeed",
    "lshttpd": "OpenLiteSpeed",
    "nginx": "Nginx",
    "xray": "Xray",
    "python": "Python process",
    "python3": "Python process",
}


@dataclass(frozen=True)
class Listener:
    """One listening TCP port and, when visible, its owning process."""

    port: int
    address: str
    process: str = ""

    @property
    def public(self) -> bool:
        host = self.address.strip("[]")
        return host in {"*", "0.0.0.0", "::", ""}

    @property
    def exposure(self) -> str:
        if self.public:
            return "PUBLIC"
        try:
            address = ipaddress.ip_address(self.address.strip("[]"))
        except ValueError:
            return "LOCAL"
        return "LOOPBACK" if address.is_loopback else "ADDRESS"

    @property
    def owner(self) -> str:
        if self.process:
            return _PORTABLE_PROCESS.get(self.process, self.process)
        return "unidentified process"

    def label(self) -> str:
        where = "public" if self.public else "local"
        owner = self.owner
        return f"{self.port} ({where}, {owner})"


@dataclass(frozen=True)
class ListenerReading:
    """All listeners, or why they could not be read."""

    listeners: tuple[Listener, ...] = ()
    available: bool = False
    detail: str = ""

    def by_port(self) -> dict[int, Listener]:
        return {listener.port: listener for listener in self.listeners}

    def for_port(self, port: int | None) -> Listener | None:
        return None if port is None else self.by_port().get(port)


def _split_address(value: str) -> tuple[str, int]:
    text = value.strip()
    if text.startswith("["):
        host, _, port = text.rpartition("]:")
        host = host.lstrip("[")
    else:
        host, _, port = text.rpartition(":")
    if not port:
        raise ValueError(f"not an address: {value!r}")
    return host or "*", int(port)


def parse_ss_listeners(text: str) -> tuple[Listener, ...]:
    """Parse ``ss -H -ltnp`` output.

    An unprivileged ``ss`` omits the ``users:`` field; that is not a failure, it
    simply means the owner is unknown. The same port may appear for IPv4 and
    IPv6, so entries are merged by port and a public binding wins.
    """
    merged: dict[int, Listener] = {}
    for raw in text.splitlines():
        match = _SS_LISTEN.match(raw.strip())
        if match is None:
            continue
        try:
            address, port = _split_address(match.group("local"))
        except (TypeError, ValueError):
            continue
        user = _SS_PROCESS.search(match.group("users") or "")
        process = user.group("name") if user else ""
        existing = merged.get(port)
        if existing is None:
            merged[port] = Listener(port=port, address=address, process=process)
            continue
        merged[port] = replace(
            existing,
            address=address if _is_public(address) and not existing.public else existing.address,
            process=existing.process or process,
        )
    return tuple(sorted(merged.values(), key=lambda listener: listener.port))


def _is_public(address: str) -> bool:
    return address.strip("[]") in {"*", "0.0.0.0", "::", ""}


def read_listeners(runner: CommandRunner) -> ListenerReading:
    """Ask ``ss`` for listening TCP sockets; fall back to ``/proc``.

    ``ss -p`` needs root to see another user's process. The fallback still
    reports the occupied port, with an unknown owner, instead of pretending the
    port is free.
    """
    try:
        result = runner.run(
            Command.of(
                "ss",
                "-H",
                "-ltnp",
                description="list listening TCP sockets and their owners",
                env={"LC_ALL": "C"},
            )
        )
    except BackendError as exc:
        return _proc_fallback(str(exc))
    if not result.ok:
        return _proc_fallback(result.output() or "ss failed")
    listeners = parse_ss_listeners(result.stdout)
    return ListenerReading(listeners=listeners, available=True)


def _proc_fallback(detail: str) -> ListenerReading:
    ports = listening_ports()
    listeners = tuple(Listener(port=port, address="unknown", process="") for port in sorted(ports))
    if not listeners:
        return ListenerReading(available=False, detail=detail)
    return ListenerReading(
        listeners=listeners,
        available=True,
        detail=f"ss unavailable ({detail}); owner is unknown, port occupancy is from /proc",
    )


@dataclass(frozen=True)
class Component:
    """A service or control panel that already exists on the host."""

    name: str
    installed: bool
    active: bool | None
    detail: str
    owned_by_orbit: bool = False
    #: False when a component could be installed but the probe could not tell
    #: (for example, systemd is not reachable and no file was found).
    presence_known: bool = True

    @property
    def state(self) -> str:
        if not self.installed:
            return "NOT INSTALLED" if self.presence_known else "UNKNOWN"
        if self.active is True:
            return "RUNNING"
        if self.active is False:
            return "STOPPED"
        return "UNKNOWN"


def _unit_is_known(state: ServiceState) -> bool:
    return state not in {ServiceState.NOT_INSTALLED, ServiceState.UNKNOWN}


def _service_detail(status: ServiceStatus) -> str:
    return f"{status.state.value} ({status.detail or 'no detail'})"


def detect_components(
    config: Config,
    runner: CommandRunner,
    listeners: ListenerReading | None = None,
    *,
    filesystem: Path = Path("/"),
) -> tuple[Component, ...]:
    """Detect every component that could share a port with ORBIT.

    Detection never treats a file as proof that a service is running. A unit
    state of ``unknown`` is kept as unknown, not turned into "missing".
    """
    probe = ServiceProbe(runner)
    reading = listeners or read_listeners(runner)

    def service(unit: str, display: str) -> ServiceStatus:
        name = unit if unit.endswith((".service", ".socket", ".timer")) else f"{unit}.service"
        return probe.status(ServiceSpec(name, display, required=False))

    ssh = service("ssh", "OpenSSH")
    if ssh.state is ServiceState.NOT_INSTALLED:
        ssh = service("sshd", "OpenSSH")
    ols_dir = filesystem / "usr/local/lsws"
    cp_dir = filesystem / "usr/local/CyberCP"
    xui_dir = filesystem / "usr/local/x-ui"
    ols_listener = any(item.process in {"litespeed", "lshttpd"} for item in reading.listeners)
    ols = Component(
        "OpenLiteSpeed",
        installed=ols_dir.is_dir() or ols_listener,
        active=True if ols_listener else None,
        detail=(
            "listening"
            if ols_listener
            else "directory present"
            if ols_dir.is_dir()
            else "not found"
        ),
    )
    cyberpanel = Component(
        "CyberPanel",
        installed=cp_dir.is_dir(),
        active=None,
        detail="management panel present; its listeners are reported below"
        if cp_dir.is_dir()
        else "not found",
    )
    xui = service("x-ui", "X-UI")
    xui_known = _unit_is_known(xui.state)
    xui_component = Component(
        "X-UI",
        installed=xui_dir.is_dir() or xui_known,
        active=xui.state is ServiceState.RUNNING if xui_known else None,
        detail=(
            _service_detail(xui)
            if xui_known
            else "directory present; unit state unknown"
            if xui_dir.is_dir()
            else "not found"
        ),
    )
    xray = service(config.xray_unit, "DEIZZEN Xray")
    if xray.state is ServiceState.NOT_INSTALLED:
        xray = service("xray", "Xray")
    xray_config = config.xray_config.is_file()
    xray_binary = config.xray_binary.is_file()
    xray_known = _unit_is_known(xray.state)
    xray_component = Component(
        "Xray (DEIZZEN)",
        installed=xray_binary or xray_config or xray_known,
        active=xray.state is ServiceState.RUNNING if xray_known else None,
        detail=(
            f"binary={'yes' if xray_binary else 'no'}, config={'yes' if xray_config else 'no'}, "
            f"unit={_service_detail(xray)}"
        ),
        owned_by_orbit=True,
    )
    nginx = service("nginx", "Nginx")
    nginx_known = _unit_is_known(nginx.state)
    nginx_binary = config.nginx_binary.is_file()
    nginx_component = Component(
        "Nginx",
        installed=nginx_binary or nginx_known,
        active=nginx.state is ServiceState.RUNNING if nginx_known else None,
        presence_known=nginx_binary or nginx_known,
        detail=(
            _service_detail(nginx)
            if nginx_known
            else f"binary present at {config.nginx_binary}; unit state unknown"
            if nginx_binary
            else "not found"
        ),
    )
    relay = service("deizzen-ssh-ws", "SSH-WebSocket relay")
    relay_known = _unit_is_known(relay.state)
    relay_component = Component(
        "SSH-WebSocket relay",
        installed=relay_known,
        active=relay.state is ServiceState.RUNNING if relay_known else None,
        detail=_service_detail(relay) if relay_known else "not installed",
        owned_by_orbit=True,
    )
    dropbear_service = service(config.dropbear_unit, "Dropbear SSH server")
    dropbear_known = _unit_is_known(dropbear_service.state)
    dropbear_component = Component(
        "Dropbear SSH",
        installed=dropbear_known,
        active=dropbear_service.state is ServiceState.RUNNING if dropbear_known else None,
        detail=_service_detail(dropbear_service) if dropbear_known else "not installed",
        owned_by_orbit=True,
    )
    ssh_known = _unit_is_known(ssh.state)
    ssh_listener = any(item.process == "sshd" for item in reading.listeners)
    ssh_component = Component(
        "OpenSSH",
        installed=ssh_known or ssh_listener,
        active=ssh.state is ServiceState.RUNNING if ssh_known else None,
        presence_known=ssh_known or ssh_listener,
        detail=(
            _service_detail(ssh)
            if ssh_known
            else "sshd listener present; unit state unknown"
            if ssh_listener
            else "unit state unknown"
        ),
    )
    return (
        ssh_component,
        ols,
        cyberpanel,
        xui_component,
        xray_component,
        nginx_component,
        relay_component,
        dropbear_component,
    )


@dataclass(frozen=True)
class CertificateOption:
    """One certificate/key pair found on disk, with its actual reading."""

    source: str
    cert: Path
    key: Path
    reading: TlsReading | None = None

    @property
    def usable(self) -> bool:
        if self.reading is None or not self.reading.available:
            return False
        if self.reading.key_matches is False:
            return False
        days = self.reading.days_remaining
        return days is None or days >= 0

    def summary(self) -> str:
        if self.reading is None:
            return f"{self.source}: {self.cert} (not validated)"
        if not self.reading.available:
            return f"{self.source}: {self.cert} (unavailable: {self.reading.detail})"
        days = self.reading.days_remaining
        state = "usable" if self.usable else "not usable"
        return (
            f"{self.source}: {self.cert} ({state}, {days} day(s) remaining, "
            f"key match={self.reading.key_matches})"
        )


def certificate_candidates(
    config: Config, *, filesystem: Path = Path("/")
) -> tuple[tuple[str, Path, Path], ...]:
    """Every known certificate location, without assuming one ACME layout."""
    domain = config.primary_domain
    pairs: list[tuple[str, Path, Path]] = []
    if config.nginx_tls_cert and config.nginx_tls_key:
        pairs.append(("configured (nginx)", config.nginx_tls_cert, config.nginx_tls_key))
    if config.xray_tls_cert and config.xray_tls_key:
        pairs.append(("configured (xray)", config.xray_tls_cert, config.xray_tls_key))
    pairs.append(
        (
            "DEIZZEN store",
            filesystem / "etc/deizzen/tls/fullchain.pem",
            filesystem / "etc/deizzen/tls/privkey.pem",
        )
    )
    if domain:
        letsencrypt = filesystem / "etc/letsencrypt/live"
        pairs.extend(
            [
                (
                    "Let's Encrypt",
                    letsencrypt / domain / "fullchain.pem",
                    letsencrypt / domain / "privkey.pem",
                ),
                (
                    "Let's Encrypt (ecc)",
                    letsencrypt / f"{domain}_ecc" / "fullchain.pem",
                    letsencrypt / f"{domain}_ecc" / "privkey.pem",
                ),
                (
                    "acme.sh (ecc)",
                    filesystem / "root/.acme.sh" / f"{domain}_ecc" / "fullchain.cer",
                    filesystem / "root/.acme.sh" / f"{domain}_ecc" / f"{domain}.key",
                ),
                (
                    "acme.sh (rsa)",
                    filesystem / "root/.acme.sh" / domain / "fullchain.cer",
                    filesystem / "root/.acme.sh" / domain / f"{domain}.key",
                ),
            ]
        )
    unique: list[tuple[str, Path, Path]] = []
    seen: set[tuple[str, str]] = set()
    for item in pairs:
        marker = (str(item[1]), str(item[2]))
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(item)
    return tuple(unique)


def _inspect_candidate(cert: Path, key: Path) -> tuple[bool, str]:
    """Whether a pair is present, or why it could not be inspected.

    ``Path.is_file`` raises ``PermissionError`` when a parent directory cannot
    be traversed, which is the normal state of ``/root/.acme.sh`` for an
    unprivileged process. Discovery is read-only: an inaccessible location must
    be reported as unavailable, never abort the whole inventory.
    """
    try:
        return cert.is_file() and key.is_file(), ""
    except OSError as exc:
        return False, f"cannot inspect the pair: {exc}"


def discover_certificates(
    config: Config,
    runner: CommandRunner,
    *,
    filesystem: Path = Path("/"),
) -> tuple[CertificateOption, ...]:
    """Find and validate existing certificate pairs for the configured domain."""
    found: list[CertificateOption] = []
    for source, cert, key in certificate_candidates(config, filesystem=filesystem):
        present, detail = _inspect_candidate(cert, key)
        if not present:
            if detail:
                found.append(
                    CertificateOption(
                        source, cert, key, TlsReading(cert, key, False, detail=detail)
                    )
                )
            continue
        found.append(CertificateOption(source, cert, key, check_tls(cert, key, runner)))
    return tuple(found)


@dataclass(frozen=True)
class PortRow:
    """One port ORBIT uses, or wants to use."""

    role: str
    port: int | None
    exposure: str
    expected: str
    state: str
    detail: str = ""

    def label(self) -> str:
        return f"{self.port}" if self.port is not None else "unset"


def _expected_process(expected: str) -> frozenset[str]:
    if expected == "sshd":
        return frozenset({"sshd"})
    if expected == "xray":
        return frozenset({"xray"})
    if expected == "nginx":
        return frozenset({"nginx"})
    if expected == "relay":
        return frozenset({"python", "python3", "deizzen"})
    if expected == "dropbear":
        return frozenset({"dropbear"})
    return frozenset()


def _port_row(
    role: str,
    port: int | None,
    exposure: str,
    expected: str,
    listener: Listener | None,
    detail: str = "",
) -> PortRow:
    if port is None:
        return PortRow(role, None, exposure, expected, "NOT CONFIGURED", detail)
    if listener is None:
        return PortRow(role, port, exposure, expected, "FREE", detail)
    process = listener.process.lower()
    if not process:
        return PortRow(
            role,
            port,
            exposure,
            expected,
            "IN USE (owner unknown)",
            f"{listener.address} (run as root to identify the process)",
        )
    matches = process in _expected_process(expected) or (
        expected == "relay" and process.startswith(("python", "deizzen"))
    )
    if matches:
        return PortRow(role, port, exposure, expected, "IN USE", listener.address)
    return PortRow(
        role,
        port,
        exposure,
        expected,
        "CONFLICT",
        f"{listener.owner} owns {listener.address}",
    )


def _first_free(preferred: Iterable[int], occupied: set[int]) -> int | None:
    for port in preferred:
        if port not in occupied:
            return port
    return None


def read_inbounds(config: Config, runner: CommandRunner) -> dict[str, Inbound]:
    """Read managed Xray inbounds without requiring a running engine."""
    if not config.xray_config.is_file():
        return {}
    try:
        return {
            inbound.protocol.value: inbound
            for inbound in XrayEngine(config, runner).managed_inbounds()
        }
    except BackendError:
        return {}


@dataclass(frozen=True)
class IntegrationPlan:
    """The complete read-only picture shown to the administrator."""

    domain: str | None
    components: tuple[Component, ...]
    listeners: ListenerReading
    ports: tuple[PortRow, ...]
    certificates: tuple[CertificateOption, ...]
    warnings: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    generated_at: str = ""

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT production integration plan", ""]
        lines.append(f"Domain      : {self.domain or 'not configured'}")
        if self.generated_at:
            lines.append(f"Generated   : {self.generated_at}")
        lines.append("")
        lines.append("COMPONENTS")
        for component in self.components:
            marker = "orbit" if component.owned_by_orbit else "host "
            lines.append(
                f"  {marker}  {component.name:<22} {component.state:<13} {component.detail}"
            )
        lines.append("")
        lines.append("LISTENERS")
        if not self.listeners.available:
            lines.append(f"  unavailable: {self.listeners.detail or 'ss not available'}")
        elif not self.listeners.listeners:
            lines.append("  none")
        else:
            for listener in self.listeners.listeners:
                lines.append(
                    f"  {listener.port:<6} {listener.exposure:<9} {listener.owner:<18} "
                    f"{listener.address}"
                )
        lines.append("")
        lines.append("ORBIT PORTS")
        lines.append(f"  {'ROLE':<26} {'PORT':<7} {'EXPOSURE':<10} {'STATE':<22} DETAIL")
        for row in self.ports:
            lines.append(
                f"  {row.role:<26} {row.label():<7} {row.exposure:<10} {row.state:<22} {row.detail}"
            )
        lines.append("")
        lines.append("CERTIFICATES")
        if not self.certificates:
            lines.append("  no certificate/key pair found for the configured domain")
        else:
            for option in self.certificates:
                lines.append(f"  {option.summary()}")
        if self.warnings:
            lines.append("")
            lines.append("WARNINGS")
            lines.extend(f"  ! {warning}" for warning in self.warnings)
        if self.actions:
            lines.append("")
            lines.append("NEXT ACTIONS")
            lines.extend(f"  $ {action}" for action in self.actions)
        return "\n".join(lines)


def _default_actions(config: Config) -> tuple[str, ...]:
    actions = [
        "deizzen provision xray --download",
        f"deizzen xray setup vless --port {config.xray_vless_port}",
        f"deizzen xray setup vmess --port {config.xray_vmess_port}",
        "deizzen provision tls --cert <fullchain.pem> --key <privkey.pem>",
        f"deizzen xray setup trojan --port {config.xray_trojan_port}",
        "deizzen xray verify",
        "deizzen ssh-port ws-add 10022 --yes",
        "deizzen relay set-port 8080",
        "deizzen nginx apply",
    ]
    if config.primary_domain is None:
        actions.insert(0, "deizzen domain set <your-domain>")
    return tuple(actions)


def build_plan(
    config: Config,
    runner: CommandRunner,
    *,
    listeners: ListenerReading | None = None,
    components: tuple[Component, ...] | None = None,
    certificates: tuple[CertificateOption, ...] | None = None,
    filesystem: Path = Path("/"),
    now: str | None = None,
) -> IntegrationPlan:
    """Build the plan from actual listeners and files, never from wishful defaults."""
    reading = listeners or read_listeners(runner)
    component_list = components or detect_components(config, runner, reading, filesystem=filesystem)
    certs = (
        certificates
        if certificates is not None
        else discover_certificates(config, runner, filesystem=filesystem)
    )
    by_port = reading.by_port()
    ssh_reading = resolve_ssh_port(
        config.paths.sshd_config,
        exclude=(config.ssh_ws_listener_port,) if config.ssh_ws_listener_port else (),
    )
    ssh_port = config.ssh_port or ssh_reading.port or 22
    ssh_source = "configured" if config.ssh_port else ssh_reading.source or "default"
    inbounds = read_inbounds(config, runner)
    rows: list[PortRow] = [
        _port_row(
            "SSH",
            ssh_port,
            "PUBLIC",
            "sshd",
            by_port.get(ssh_port),
            f"from {ssh_source}",
        )
    ]
    public_owner = "nginx" if config.nginx_enabled else "relay"
    rows.append(
        _port_row(
            "SSH-WS public",
            config.ssh_ws_port,
            "PUBLIC",
            public_owner,
            by_port.get(config.ssh_ws_port) if config.ssh_ws_port is not None else None,
            "Nginx front end"
            if config.nginx_enabled
            else "relay listener"
            if config.ssh_ws_port is not None
            else "set ssh_ws_port",
        )
    )
    rows.append(
        _port_row(
            "SSH-WS relay",
            config.ssh_ws_relay_port,
            "LOOPBACK" if config.ssh_ws_bind in {"127.0.0.1", "::1"} else "PUBLIC",
            "relay",
            by_port.get(config.ssh_ws_relay_port) if config.ssh_ws_relay_port is not None else None,
            config.ssh_ws_bind if config.ssh_ws_relay_port is not None else "set ssh_ws_relay_port",
        )
    )
    rows.append(
        _port_row(
            "Dropbear",
            config.dropbear_port,
            "PUBLIC",
            "dropbear",
            by_port.get(config.dropbear_port),
        )
    )
    rows.append(
        _port_row(
            "SSH-WS sshd listener",
            config.ssh_ws_listener_port,
            "LOOPBACK",
            "sshd",
            by_port.get(config.ssh_ws_listener_port)
            if config.ssh_ws_listener_port is not None
            else None,
            "dedicated sshd listener"
            if config.ssh_ws_listener_port is not None
            else "run 'deizzen ssh-port ws-add <port>'",
        )
    )
    for protocol in PROXY_PROTOCOLS:
        inbound = inbounds.get(protocol.value)
        port = inbound.port if inbound is not None else None
        if port is None:
            if protocol.value == "trojan":
                port = config.xray_trojan_port
            elif protocol.value == "vless":
                port = config.xray_vless_port
            else:
                port = config.xray_vmess_port
        rows.append(
            _port_row(
                f"Xray {protocol.label}",
                port,
                "PUBLIC",
                "xray",
                by_port.get(port),
                f"managed inbound {inbound.tag}" if inbound else "not configured yet",
            )
        )
    api_port = int(config.xray_api.rpartition(":")[2])
    rows.append(
        _port_row(
            "Xray API",
            api_port,
            "LOOPBACK",
            "xray",
            by_port.get(api_port),
            "loopback only",
        )
    )

    occupied = set(by_port)
    warnings: list[str] = []
    if not reading.available:
        warnings.append(f"listening ports could not be read: {reading.detail}")
    conflicts = [row for row in rows if row.state == "CONFLICT"]
    for row in conflicts:
        warnings.append(
            f"{row.role} wants port {row.port}, but {row.detail}; no service was changed"
        )
    if config.ssh_ws_port == 443 and not config.nginx_enabled:
        warnings.append(
            "SSH-WS on 443 needs the managed Nginx TLS site; a plain relay on 443 carries "
            "no TLS and will confuse HTTP Custom clients"
        )
    if any(
        component.name == "OpenLiteSpeed" and component.installed for component in component_list
    ):
        warnings.append(
            "OpenLiteSpeed/CyberPanel already owns its public listener(s). Do not bind "
            "ORBIT to the same port; use a free public port or add a reverse-proxy route "
            "inside OpenLiteSpeed deliberately."
        )
    if any(component.name == "X-UI" and component.installed for component in component_list):
        warnings.append(
            "X-UI is installed. ORBIT never edits X-UI's config or unit. Its separate "
            "engine and paths must stay separate from deizzen-xray."
        )
    if not any(
        component.name == "Xray (DEIZZEN)" and component.installed for component in component_list
    ):
        warnings.append(
            "the managed Xray binary/config/unit are absent; install them explicitly "
            "before any Trojan, VLESS or VMess account can work"
        )
    if not certs:
        warnings.append(
            "no usable certificate pair was found; Trojan needs TLS and VLESS/VMess need "
            "it for the intended TLS transport. Point nginx_tls_* / xray_tls_* at an "
            "existing certificate or issue one with your ACME client."
        )
    elif not any(option.usable for option in certs):
        warnings.append("certificate material exists but none of it is currently usable")
    proxy_ports = [
        row.port for row in rows if row.role.startswith("Xray ") and row.role != "Xray API"
    ]
    if len(set(proxy_ports)) < len(proxy_ports):
        warnings.append(
            "two or more managed proxy protocols are configured on the same port; one "
            "listener cannot serve two inbounds. Give each protocol its own free port."
        )
    free_ws = _first_free((8080, 2082, 2052, 8880, 8081), occupied)
    if any(row.role == "SSH-WS public" and row.state == "CONFLICT" for row in rows):
        warnings.append(
            f"the SSH-WS public port is taken; a free candidate is {free_ws}"
            if free_ws is not None
            else "the SSH-WS public port is taken and no nearby candidate is free"
        )
    free_proxy = _first_free((8443, 8444, 8445, 2053, 2083, 2087, 2096), occupied)
    if any(
        row.role.startswith("Xray ") and row.role != "Xray API" and row.state == "CONFLICT"
        for row in rows
    ):
        warnings.append(
            f"an Xray inbound port is taken; free candidates start at {free_proxy}"
            if free_proxy is not None
            else "an Xray inbound port is taken and no nearby candidate is free"
        )
    if any(
        option.reading is not None
        and option.reading.days_remaining is not None
        and option.reading.days_remaining <= 30
        for option in certs
    ):
        warnings.append(
            "at least one certificate expires within 30 days; renew it before deployment"
        )
    actions = list(_default_actions(config))
    if certs:
        actions.insert(
            0,
            "deizzen provision tls --cert <fullchain.pem> --key <privkey.pem> "
            "(then 'deizzen nginx apply' if Nginx is enabled)",
        )
    return IntegrationPlan(
        domain=config.primary_domain,
        components=component_list,
        listeners=reading,
        ports=tuple(rows),
        certificates=certs,
        warnings=tuple(warnings),
        actions=tuple(actions),
        generated_at=format_local(datetime.now().astimezone(), config.tz) if now is None else now,
    )
