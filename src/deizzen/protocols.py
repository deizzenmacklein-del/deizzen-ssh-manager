"""The protocol families DEIZZEN ORBIT reports on.

Two different questions need two different vocabularies, so they are kept apart:

* :class:`~deizzen.models.Protocol` is the value stored on an account row - the
  account family that owns the credential;
* :class:`ProtocolKey` is what the dashboard shows, which also includes
  SSH-WebSocket. SSH-WS is a *transport* for the same Linux account, not a second
  account: the relay authenticates against the same user, so creating a separate
  record would be a database entry without a matching Linux account.

A protocol is reported as ``ACTIVE`` only when its service is really running on
this host. A configuration file on disk is not evidence, and a protocol engine
that this release cannot manage is reported as ``INACTIVE`` with the reason.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

from .config import Config
from .models import Protocol
from .services import ServiceProbe, ServiceSpec, ServiceState, ServiceStatus


class ProtocolKey(str, Enum):
    """Protocol and transport rows shown on the dashboard."""

    SSH = "ssh"
    SSH_WS = "ssh-ws"
    UDPGW = "udpgw"
    DROPBEAR = "dropbear"
    TROJAN = "trojan"
    VLESS = "vless"
    VMESS = "vmess"

    @property
    def label(self) -> str:
        return self.value.upper()


@dataclass(frozen=True)
class ProtocolSpec:
    """Everything DEIZZEN knows about one protocol row."""

    key: ProtocolKey
    title: str
    #: Account family whose rows this row counts, or ``None`` when it shares
    #: another family's accounts.
    account_protocol: Protocol | None
    default_port: int
    #: systemd units that prove the engine is installed and running.
    service_units: tuple[str, ...]
    #: Whether this release can create, suspend and delete accounts for it.
    manages_accounts: bool
    #: How online sessions for this row are observed, in plain words.
    session_source: str
    note: str = ""

    @property
    def accounts_shared_with(self) -> str | None:
        if self.account_protocol is not None:
            return None
        return "SSH"


SSH = ProtocolSpec(
    key=ProtocolKey.SSH,
    title="SSH",
    account_protocol=Protocol.SSH,
    default_port=22,
    service_units=("ssh", "sshd"),
    manages_accounts=True,
    session_source="who",
    note="Linux accounts with a real login shell",
)

SSH_WS = ProtocolSpec(
    key=ProtocolKey.SSH_WS,
    title="SSH-WS",
    account_protocol=None,
    default_port=80,
    service_units=("deizzen-ssh-ws",),
    manages_accounts=False,
    session_source="shared with SSH",
    note="SSH over a WebSocket relay; same credentials as SSH",
)

UDPGW = ProtocolSpec(
    key=ProtocolKey.UDPGW,
    title="UDPGW",
    account_protocol=None,
    default_port=7300,
    service_units=("deizzen-udpgw",),
    manages_accounts=False,
    session_source="shared with SSH",
    note="loopback UDP gateway used by SSH clients for UDP forwarding",
)


DROPBEAR = ProtocolSpec(
    key=ProtocolKey.DROPBEAR,
    title="Dropbear",
    account_protocol=None,
    default_port=2222,
    service_units=("deizzen-dropbear",),
    manages_accounts=False,
    session_source="Dropbear handler process tree",
    note="second SSH daemon on its own port; same Linux accounts as SSH",
)

TROJAN = ProtocolSpec(
    key=ProtocolKey.TROJAN,
    title="Trojan",
    account_protocol=Protocol.TROJAN,
    default_port=8443,
    service_units=("deizzen-xray", "xray"),
    manages_accounts=True,
    session_source="Xray StatsService online map",
    note="Xray client identity in the managed Trojan inbound",
)

VLESS = ProtocolSpec(
    key=ProtocolKey.VLESS,
    title="VLESS",
    account_protocol=Protocol.VLESS,
    default_port=8444,
    service_units=("deizzen-xray", "xray"),
    manages_accounts=True,
    session_source="Xray StatsService online map",
    note="Xray client identity in the managed VLESS inbound",
)

VMESS = ProtocolSpec(
    key=ProtocolKey.VMESS,
    title="VMess",
    account_protocol=Protocol.VMESS,
    default_port=8445,
    service_units=("deizzen-xray", "xray"),
    manages_accounts=True,
    session_source="Xray StatsService online map",
    note="Xray client identity in the managed VMess inbound",
)

#: Protocol rows in dashboard order.
REGISTRY: tuple[ProtocolSpec, ...] = (SSH, SSH_WS, DROPBEAR, TROJAN, VLESS, VMESS)

_XRAY_KEYS = frozenset({ProtocolKey.TROJAN, ProtocolKey.VLESS, ProtocolKey.VMESS})


@dataclass(frozen=True)
class PortReading:
    """A service port and where the number came from."""

    port: int | None
    source: str

    @property
    def detected(self) -> bool:
        return self.source not in {"default", "unconfigured"}

    def label(self) -> str:
        if self.port is None:
            return "unknown"
        return str(self.port) if self.detected else f"{self.port} (default)"


@dataclass(frozen=True)
class ProtocolStatus:
    """Probed state of one protocol row."""

    spec: ProtocolSpec
    service: ServiceStatus
    accounts: int
    port: PortReading
    active: bool
    sessions: int | None = None
    sessions_detail: str = ""
    #: A specific reason from a protocol-specific verification (currently the
    #: Dropbear banner), which is more precise than the generic port wording.
    inactive_reason: str = ""

    @property
    def title(self) -> str:
        return self.spec.title

    @property
    def state_label(self) -> str:
        if self.active:
            return "ACTIVE"
        if self.service.state is ServiceState.UNKNOWN:
            # The probe could not ask systemd, so DEIZZEN must not claim the
            # service is down either.
            return "UNKNOWN"
        return "INACTIVE"

    @property
    def reason(self) -> str:
        """Why the row is inactive, in words an administrator can act on."""
        if self.active:
            return ""
        if self.inactive_reason:
            return self.inactive_reason
        if self.service.state is ServiceState.RUNNING and self.port.port is not None:
            return (
                f"the service is running but nothing is listening on port {self.port.port}; "
                "the configured listener was not started"
            )
        if self.spec.account_protocol is None and not self.spec.manages_accounts:
            return f"{self.service.detail or self.service.state.value}; {self.spec.note}"
        return self.service.detail or self.service.state.value


def port_for(
    spec: ProtocolSpec,
    config: Config,
    ssh_port: int | None = None,
    ssh_port_source: str = "",
) -> PortReading:
    """Resolve the port a protocol listens on, and say how it was resolved."""
    if spec.key is ProtocolKey.SSH:
        if ssh_port is not None:
            return PortReading(port=ssh_port, source=ssh_port_source or "sshd_config")
        return PortReading(port=None, source="unconfigured")
    if spec.key is ProtocolKey.SSH_WS:
        if config.ssh_ws_port is not None:
            return PortReading(port=config.ssh_ws_port, source="config")
        return PortReading(port=spec.default_port, source="unconfigured")
    if spec.key is ProtocolKey.UDPGW:
        return PortReading(port=config.udpgw_port, source="config")
    if spec.key is ProtocolKey.DROPBEAR:
        return PortReading(port=config.dropbear_port, source="config")
    return PortReading(port=spec.default_port, source="default")


def probe_service(
    spec: ProtocolSpec,
    probe: ServiceProbe,
    service_units: tuple[str, ...] | None = None,
) -> ServiceStatus:
    """Status of the first unit DEIZZEN finds for this protocol.

    ``service_units`` lets the caller probe the configured managed unit instead
    of the built-in aliases. For Xray that matters: an unrelated ``xray.service``
    belongs to another installation and must not make ORBIT's accounts look
    active.
    """
    units = service_units or spec.service_units
    statuses = [probe.status(ServiceSpec(unit, spec.title, required=True)) for unit in units]
    for status in statuses:
        if status.state is ServiceState.RUNNING:
            return status
    for status in statuses:
        if status.state is not ServiceState.NOT_INSTALLED:
            return status
    return statuses[0]


def probe_protocols(
    config: Config,
    probe: ServiceProbe,
    accounts: Mapping[ProtocolKey, int] | None = None,
    ssh_port: int | None = None,
    ssh_port_source: str = "",
    registry: Sequence[ProtocolSpec] = REGISTRY,
    ports: Mapping[ProtocolKey, PortReading] | None = None,
    listening: Mapping[int, str] | None = None,
) -> tuple[ProtocolStatus, ...]:
    """Probe every protocol row. Nothing here changes the host.

    When ``listening`` is supplied, a running unit is not enough: the configured
    port must also be in the host's LISTEN table. A process that is up but
    serving nothing is INACTIVE with the reason, not ACTIVE by wishful thinking.
    """
    counts = accounts or {}
    overrides = ports or {}
    statuses: list[ProtocolStatus] = []
    for spec in registry:
        units = (config.xray_unit,) if spec.key in _XRAY_KEYS else None
        service = probe_service(spec, probe, units)
        port = overrides.get(spec.key) or port_for(spec, config, ssh_port, ssh_port_source)
        listening_now = listening is None or port.port is None or port.port in listening
        statuses.append(
            ProtocolStatus(
                spec=spec,
                service=service,
                accounts=counts.get(spec.key, 0),
                port=port,
                active=service.state is ServiceState.RUNNING and listening_now,
            )
        )
    return tuple(statuses)


def ssh_account_count(
    counts: Mapping[Protocol, int],
) -> int:
    """Accounts that share the SSH family, used by the SSH-WS row."""
    return counts.get(Protocol.SSH, 0)
