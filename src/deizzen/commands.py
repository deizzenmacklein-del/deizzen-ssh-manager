"""Application operations shared by the CLI and the interactive menu.

Both front ends call these functions, so a menu entry and a CLI verb can never
drift apart into two different implementations of the same action.
"""

from __future__ import annotations

import contextlib
import getpass
import os
import sys
import time
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from functools import partial
from pathlib import Path

from . import (
    auth,
    console,
    dropbear,
    migrations,
    nginx,
    protocols,
    quotas,
    relay,
    scheduler,
    usage,
    welcome,
)
from .accounts import XrayAccountMapRepository
from .acme import issue_certificate, renew_certificate
from .audit import AuditLog, OperationLog
from .auth import Admin, AuthError, Permission, Role
from .backup import BackupEntry, BackupManager, BackupResult, RestoreResult, Verification
from .certificates import (
    CertificateChange,
    apply_certificate,
    publish_certificate,
    validate_pair,
)
from .clientconfig import DEFAULT_SOCKS_PORT, render_client_config
from .config import Config
from .config_writer import write_setting, write_settings
from .dashboard import DashboardData, DatabaseInfo, render_dashboard
from .database import Database
from .diagnostics import (
    Check,
    CheckStatus,
    format_checks,
    has_failures,
    run_diagnostics,
    summarise,
)
from .errors import BackendError, DeizzenError, PrivilegeError, ValidationError, VerificationError
from .expiry import expire_due, expire_proxy_due, merge_reports
from .integration import build_plan, discover_certificates
from .logsetup import get_logger
from .models import Account, AccountStatus, Protocol
from .netcheck import check_domain, check_ports, listening_ports, udp_listening_ports
from .protocols import PortReading, ProtocolKey, ProtocolStatus
from .provisioning import SshAccountService
from .proxy_provisioning import ProxyAccountRequest, XrayAccountService
from .proxy_sessions import (
    ProxySessionsReading,
    ProxySessionTerminator,
    TerminationOutcome,
    online_counts,
    read_proxy_sessions,
)
from .proxy_usage import XrayUsageOutcome, record_xray_sample
from .receipt import (
    ReceiptContext,
    account_lines,
    build_proxy_receipt,
    build_ssh_receipt,
)
from .run import Command, CommandRunner, SubprocessRunner
from .services import ServiceProbe, ServiceSpec, ServiceState
from .sessions import SessionReading, read_sessions
from .ssh_manager import (
    PROC_ROOT,
    LookupFn,
    SshdPortManager,
    dropbear_session_owners,
    passwd_lookup,
    read_session_process,
    resolve_ssh_port,
)
from .system_monitor import (
    SystemSnapshot,
    collect_snapshot,
    external_interfaces,
    primary_ip,
    primary_ipv6,
)
from .timeutil import format_local, human_duration, parse_timestamp, utcnow
from .traffic import TrafficSummary, record_sample
from .traffic import summarise as summarise_traffic
from .usage import SampleOutcome, UsageOverview
from .validation import (
    AccountRequest,
    format_bytes,
    parse_connections,
    parse_expiry,
    parse_quota_input,
    validate_domain,
)
from .xray import PROXY_PROTOCOLS, XrayEngine, XrayStatus
from .xray_install import XrayInstallResult
from .xray_install import provision_xray as _install_xray_engine
from .xray_install import provision_xray_release as _install_xray_release
from .xray_install import remove_unit as _remove_xray_unit

log = get_logger("commands")


def resolve_actor() -> str:
    """Best available identity of the administrator running the command."""
    for variable in ("SUDO_USER", "USER", "LOGNAME"):
        value = os.environ.get(variable)
        if value:
            return value
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - no user database
        return "unknown"


@dataclass
class AppContext:
    """Everything a command needs, assembled once."""

    config: Config
    database: Database
    runner: CommandRunner
    actor: str
    now: datetime
    lookup: LookupFn = passwd_lookup
    #: Where process identities are read from; a test seam, ``/proc`` in production.
    proc_root: Path = PROC_ROOT
    #: Root of the host filesystem used by read-only inventory commands; a test
    #: seam, ``/`` in production.
    host_root: Path = Path("/")
    dry_run_override: bool = False
    #: True when the caller supplied a fixed clock, which tests do and the menu
    #: does not: the interactive dashboard must show the real time.
    fixed_time: bool = False
    #: The authenticated administrator for this process, when one has logged in.
    admin: Admin | None = None
    #: A timer invocation is the root-owned systemd service identity, not a human
    #: session; it is allowed to run the scheduled jobs without a login file.
    service_mode: bool = False
    _service: SshAccountService | None = field(default=None, repr=False)
    _proxy_service: XrayAccountService | None = field(default=None, repr=False)
    _engine: XrayEngine | None = field(default=None, repr=False)

    @classmethod
    def build(
        cls,
        config_path: Path | None = None,
        dry_run: bool = False,
        runner: CommandRunner | None = None,
        actor: str | None = None,
        clock: datetime | None = None,
        lookup: LookupFn = passwd_lookup,
        proc_root: Path = PROC_ROOT,
        host_root: Path = Path("/"),
    ) -> AppContext:
        config = Config.load(config_path)
        effective_runner: CommandRunner = runner or SubprocessRunner()
        return cls(
            config=config,
            database=Database(config.db_file),
            runner=effective_runner,
            actor=actor or resolve_actor(),
            now=clock or utcnow(),
            lookup=lookup,
            proc_root=proc_root,
            host_root=host_root,
            dry_run_override=dry_run,
            fixed_time=clock is not None,
        )

    @property
    def dry_run(self) -> bool:
        return self.dry_run_override or self.config.dry_run

    def refresh_time(self) -> datetime:
        """Move ``now`` to the real current time unless a test pinned it."""
        if not self.fixed_time:
            self.now = utcnow()
        return self.now

    def service(self) -> SshAccountService:
        """One service per context, so the commands of the last operation stay readable."""
        if self._service is None:
            self._service = SshAccountService(
                config=self.config,
                database=self.database,
                runner=self.runner,
                actor=self.actor,
                lookup=self.lookup,
                clock=lambda: self.now,
                dry_run=self.dry_run,
                proc_root=self.proc_root,
            )
        return self._service

    def probe(self) -> ServiceProbe:
        return ServiceProbe(self.runner)

    def engine(self) -> XrayEngine:
        if self._engine is None:
            self._engine = XrayEngine(self.config, self.runner)
        return self._engine

    def proxy_service(self) -> XrayAccountService:
        if self._proxy_service is None:
            self._proxy_service = XrayAccountService(
                config=self.config,
                database=self.database,
                engine=self.engine(),
                actor=self.actor,
                clock=lambda: self.now,
                dry_run=self.dry_run,
                terminator=ProxySessionTerminator(self.engine(), self.runner, dry_run=self.dry_run),
            )
        return self._proxy_service

    def migrate(self) -> None:
        latest = migrations.latest_version()
        current = self.database.version() if self.database.path.exists() else 0
        if current < latest:
            # A pending schema change is a write, even when it is triggered by a
            # read-only screen. Bootstrap/pre-migration and the timer service
            # path are still allowed by auth.require.
            self.require_permission(Permission.MAINTENANCE_WRITE)
        self.database.migrate()

    def require_privileges(
        self, permission: Permission | None = None, *, service: bool = False
    ) -> None:
        """Refuse a host change when the process cannot make one.

        When a permission is given, the administrator model is checked too. The
        order matters: without root there is nothing to authorize, and with a
        dry run nothing is changed, so neither needs a login.
        """
        if self.dry_run:
            return
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            if permission is not None:
                self.require_permission(permission, service=service)
            return
        raise PrivilegeError(
            "changing Linux accounts requires root; re-run with sudo, "
            "or add --dry-run to see the commands that would be executed"
        )

    def require_permission(self, permission: Permission, *, service: bool = False) -> None:
        """Check the administrator role in the backend, not in the menu."""
        from . import auth

        auth.require(self, permission, service=service or self.service_mode)


# --------------------------------------------------------------------------- #
# Dashboard and diagnostics
# --------------------------------------------------------------------------- #


def database_info(context: AppContext) -> DatabaseInfo:
    latest = migrations.latest_version()
    if not context.database.path.exists():
        return DatabaseInfo(
            path=context.database.path, schema_version=0, latest_version=latest, healthy=False
        )
    return DatabaseInfo(
        path=context.database.path,
        schema_version=context.database.version(),
        latest_version=latest,
        healthy=context.database.quick_check() == "ok",
    )


def dashboard_data(context: AppContext) -> DashboardData:
    """Collect every input the dashboard and the report screens need."""
    context.migrate()
    snapshot = collect_snapshot(context.runner)
    sessions = scan_sessions(context)
    overview = usage_overview(context)
    accounts = managed_accounts(context)
    address = snapshot.primary_address()
    configured_payload = context.config.effective_payload_host
    payload_host: str | None
    if context.config.payload_host:
        # An explicit payload host (for example a CDN name) is the operator's
        # choice and is used even when the receipt domain is the fallback IP.
        payload_host = context.config.payload_host
    elif configured_payload and _domain_matches_host(context, address, log_mismatch=False):
        payload_host = configured_payload
    else:
        payload_host = address or configured_payload
    return DashboardData(
        snapshot=snapshot,
        protocols=protocol_statuses(context, sessions),
        sessions=sessions,
        traffic=traffic_summary(context, snapshot=snapshot),
        database=database_info(context),
        now=context.now,
        usage=overview,
        quota=quotas.summarise(
            accounts,
            overview,
            warn_percent=context.config.quota_warn_percent,
            alert_percent=context.config.quota_alert_percent,
        ),
        recent_accounts=tuple(
            sorted(
                (account for account in accounts if account.protocol is Protocol.SSH),
                key=lambda account: account.created_at,
                reverse=True,
            )[:5]
        ),
        payload_host=payload_host,
    )


def dashboard_text(
    context: AppContext,
    theme: console.Theme | None = None,
    width: int | None = None,
) -> str:
    """Collect everything the dashboard shows, then render it."""
    data = dashboard_data(context)
    return render_dashboard(
        data,
        context.config,
        theme or console.PLAIN,
        width or console.terminal_width(),
    )


# --------------------------------------------------------------------------- #
# Collection helpers shared by the dashboard, the menu and the reports
# --------------------------------------------------------------------------- #


def resolved_ssh_port(context: AppContext) -> tuple[int | None, str]:
    """The SSH port sshd uses, and where the number came from."""
    if context.config.ssh_port is not None:
        return context.config.ssh_port, "deizzen.yaml"
    excluded = (context.config.ssh_ws_listener_port,) if context.config.ssh_ws_listener_port else ()
    reading = resolve_ssh_port(context.config.paths.sshd_config, exclude=excluded)
    if reading.port is not None:
        return reading.port, reading.source
    # Stock Ubuntu ships no active "Port" line; sshd still listens on its
    # compiled-in default. Ask the daemon instead of showing no port at all.
    effective = SshdPortManager(context.config, context.runner).effective_port(excluded)
    if effective is not None:
        return effective, "sshd -T"
    return None, ""


def scan_sessions(context: AppContext) -> SessionReading:
    """Ask the host who is logged in. Read-only."""
    return read_sessions(context.runner, context.config.tz)


def traffic_summary(
    context: AppContext,
    snapshot: SystemSnapshot | None = None,
    record: bool = True,
) -> TrafficSummary:
    """Sample the interface counters and read the persistent ledger.

    Recording a sample is a database write, not a host change: it is how the
    ledger learns how much traffic moved since the previous sample.
    """
    context.migrate()
    interfaces = snapshot.interfaces if snapshot is not None else tuple(external_interfaces())
    with context.database.session() as connection:
        if record and interfaces:
            record_sample(connection, interfaces, context.now, context.config.tz)
        return summarise_traffic(connection, context.now, context.config.tz)


def managed_accounts(context: AppContext, protocol: Protocol | None = None) -> list[Account]:
    """Every managed account, or the accounts of one protocol."""
    if protocol is Protocol.SSH:
        return context.service().managed_accounts()
    if protocol is not None:
        return context.proxy_service().managed_accounts(protocol)
    accounts = context.service().managed_accounts()
    for member in PROXY_PROTOCOLS:
        accounts.extend(context.proxy_service().managed_accounts(member))
    return accounts


def protocol_ports(context: AppContext) -> dict[ProtocolKey, PortReading]:
    """Ports read from the live engine configuration, when it can be read."""
    ports: dict[ProtocolKey, PortReading] = {}
    for protocol, key, default in (
        (Protocol.TROJAN, ProtocolKey.TROJAN, context.config.xray_trojan_port),
        (Protocol.VLESS, ProtocolKey.VLESS, context.config.xray_vless_port),
        (Protocol.VMESS, ProtocolKey.VMESS, context.config.xray_vmess_port),
    ):
        try:
            inbound = context.engine().inbound(protocol)
        except DeizzenError:
            ports[key] = PortReading(port=default, source="default")
        else:
            ports[key] = PortReading(port=inbound.port, source="xray config")
    return ports


def xray_status(context: AppContext) -> XrayStatus:
    return context.engine().status()


def protocol_statuses(
    context: AppContext,
    sessions: SessionReading | None = None,
) -> tuple[ProtocolStatus, ...]:
    """Probe each protocol row and attach the online counts that are measurable."""
    service = context.service()
    by_protocol = service.counts_by_protocol()
    reading = scan_sessions(context) if sessions is None else sessions
    accounts = by_protocol.get(Protocol.SSH, 0)
    counts = {
        ProtocolKey.SSH: accounts,
        # SSH-WS and Dropbear authenticate against the same Linux users, so they
        # report the same account list instead of inventing a second one.
        ProtocolKey.SSH_WS: accounts,
        ProtocolKey.DROPBEAR: accounts,
        ProtocolKey.TROJAN: by_protocol.get(Protocol.TROJAN, 0),
        ProtocolKey.VLESS: by_protocol.get(Protocol.VLESS, 0),
        ProtocolKey.VMESS: by_protocol.get(Protocol.VMESS, 0),
    }
    port, source = resolved_ssh_port(context)
    statuses = list(
        protocols.probe_protocols(
            context.config,
            context.probe(),
            accounts=counts,
            ssh_port=port,
            ssh_port_source=source,
            ports=protocol_ports(context),
            listening=listening_ports(),
        )
    )
    # UDPGW is a loopback UDP gateway, not an account family. It appears in
    # the dashboard table between the SSH transports and the Xray protocols so
    # operators can see whether the UDP forwarding path is installed.
    udpgw_service = protocols.probe_service(protocols.UDPGW, context.probe())
    udpgw_port = protocols.port_for(protocols.UDPGW, context.config)
    udpgw_bound = udpgw_port.port is not None and udpgw_port.port in udp_listening_ports()
    statuses.insert(
        2,
        ProtocolStatus(
            spec=protocols.UDPGW,
            service=udpgw_service,
            accounts=accounts,
            port=udpgw_port,
            active=udpgw_service.state is ServiceState.RUNNING and udpgw_bound,
        ),
    )
    online = _online_accounts(context, reading) if reading.available else None
    dropbear_online, dropbear_detail = _dropbear_online(context)
    proxy_counts, proxy_errors, proxy_detail = _proxy_online_counts(context)
    key_protocol = {
        ProtocolKey.TROJAN: Protocol.TROJAN,
        ProtocolKey.VLESS: Protocol.VLESS,
        ProtocolKey.VMESS: Protocol.VMESS,
    }
    updated: list[ProtocolStatus] = []
    for status in statuses:
        if status.spec.key is ProtocolKey.SSH and online is not None:
            updated.append(replace(status, sessions=online))
            continue
        if status.spec.key is ProtocolKey.DROPBEAR:
            active = status.active
            manager_status: dropbear.DropbearStatus | None = None
            if dropbear.unit_installed(context.config):
                # A listener is not proof of the daemon behind it, so the row is
                # ACTIVE only when the banner identifies Dropbear.
                manager_status = dropbear.DropbearManager(context.config, context.runner).status()
                active = manager_status.running
            updated.append(
                replace(
                    status,
                    active=active,
                    sessions=dropbear_online,
                    sessions_detail=dropbear_detail,
                    inactive_reason=(
                        "" if active or manager_status is None else manager_status.detail
                    ),
                )
            )
            continue
        protocol = key_protocol.get(status.spec.key)
        if protocol is None:
            updated.append(status)
            continue
        if proxy_detail:
            updated.append(replace(status, sessions=None, sessions_detail=proxy_detail))
        elif protocol in proxy_errors:
            updated.append(replace(status, sessions=None, sessions_detail=proxy_errors[protocol]))
        else:
            updated.append(
                replace(status, sessions=proxy_counts.get(protocol, 0), sessions_detail="")
            )
    return tuple(updated)


def _dropbear_online(context: AppContext) -> tuple[int | None, str]:
    """Dropbear connection handlers mapped to managed Linux accounts.

    A configured unit with no mapped handlers is a real zero. A host without the
    managed unit is ``None`` ("no source"), never a zero.
    """
    if not dropbear.unit_installed(context.config):
        return None, "no managed Dropbear unit"
    with context.database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
    owners = dropbear_session_owners(by_uid, context.proc_root)
    if not owners:
        return 0, ""
    return len(owners), ""


def _proxy_online_counts(
    context: AppContext,
) -> tuple[dict[Protocol, int], dict[Protocol, str], str]:
    """Live Xray session counts per proxy protocol, without inventing a zero."""
    if not context.config.xray_config.exists():
        return {}, {}, "no Xray configuration"
    with context.database.session() as connection:
        mappings = XrayAccountMapRepository(connection).list()
    if not mappings:
        return {}, {}, ""
    return online_counts(
        context.engine(), {mapping.email: mapping.protocol for mapping in mappings}
    )


def _online_accounts(context: AppContext, sessions: SessionReading) -> int:
    """Sessions that belong to a managed SSH account."""
    known = {account.username for account in context.service().managed_accounts()}
    return sum(1 for session in sessions.sessions if session.user in known)


def diagnostics_report(context: AppContext) -> tuple[str, bool]:
    """Return the rendered checks and whether any of them failed."""
    snapshot = collect_snapshot(context.runner, cpu_interval=0.05)
    checks = run_diagnostics(
        context.config, context.database, snapshot, context.probe(), context.runner
    )
    return f"{format_checks(checks)}\n\nSummary: {summarise(checks)}", has_failures(checks)


def run_health_check(context: AppContext, trigger: str = "manual") -> tuple[str, bool]:
    """Run the read-only diagnostics and record the result as a maintenance run."""
    context.migrate()
    run_id: int | None = None
    if not context.dry_run:
        with context.database.session() as connection:
            run_id = scheduler.start_run(connection, scheduler.JOB_HEALTH, context.now, trigger)
    try:
        report, failed = diagnostics_report(context)
    except Exception as exc:
        if run_id is not None:
            with context.database.session() as connection:
                scheduler.finish_run(
                    connection,
                    run_id,
                    scheduler.RUN_FAILED,
                    f"health check could not complete: {exc}",
                    context.now,
                )
        raise
    detail = _health_detail(report)
    if run_id is not None:
        with context.database.session() as connection:
            scheduler.finish_run(
                connection,
                run_id,
                scheduler.RUN_FAILED if failed else scheduler.RUN_SUCCESS,
                detail,
                context.now,
            )
    return report, failed


def _health_detail(report: str) -> str:
    """One compact line for the run record; the full output stays on screen."""
    counts = {"ok": 0, "warn": 0, "fail": 0, "unknown": 0}
    failed_names: list[str] = []
    labels = {"OK": "ok", "WARN": "warn", "FAIL": "fail", "UNKNOWN": "unknown"}
    for line in report.splitlines():
        fields = line.split()
        # format_checks lays out ``NAME  STATUS  DETAIL`` with an uppercase
        # status. A status word is a standalone token, never part of the name.
        status = next((labels[item] for item in fields if item in labels), "")
        if not status:
            continue
        counts[status] += 1
        if status == "fail":
            name = line.split("FAIL", 1)[0].strip()
            if name:
                failed_names.append(name)
    summary = f"{counts['ok']} pass, {counts['warn']} warn, {counts['fail']} fail" + (
        f", {counts['unknown']} unknown" if counts["unknown"] else ""
    )
    if failed_names:
        summary += ": " + ", ".join(failed_names[:4])
    return summary


# --------------------------------------------------------------------------- #
# SSH accounts
# --------------------------------------------------------------------------- #


def _domain_matches_host(
    context: AppContext, address: str | None, *, log_mismatch: bool = True
) -> bool:
    """Whether the configured name currently points at this host.

    A receipt must never hand a customer a host name that resolves elsewhere.
    When the domain is unresolved or mismatched the public address is used
    instead; the configured domain is still shown, with the mismatch visible.
    """
    domain = context.config.receipt_host
    if not domain:
        return False
    expected = [value for value in (address, primary_ipv6(context.runner).value) if value]
    if not expected:
        return False
    reading = check_domain(domain, expected)
    if not reading.ok and log_mismatch:
        log.warning(
            "receipt domain does not resolve to this host",
            extra={"context": {"domain": domain, "detail": reading.summary()}},
        )
    return reading.ok


def receipt_context(context: AppContext) -> ReceiptContext:
    port, source = resolved_ssh_port(context)
    address = primary_ip(context.runner)
    relay = protocols.probe_service(protocols.SSH_WS, context.probe())
    domain_ok = _domain_matches_host(context, address.value)
    # A configured Nginx port is not a working public entrance. Only advertise
    # TLS when the managed site is actually validated, included and running;
    # otherwise a receipt hands the customer a port that refuses every packet.
    nginx_active = False
    if context.config.nginx_enabled:
        try:
            nginx_active = nginx.NginxManager(context.config, context.runner).status().active
        except (DeizzenError, OSError):
            nginx_active = False
    payload_host: str | None
    if context.config.payload_host:
        payload_host = context.config.payload_host
    elif domain_ok:
        payload_host = context.config.effective_payload_host
    else:
        payload_host = address.value
    dropbear_status: dropbear.DropbearStatus | None = None
    if dropbear.unit_installed(context.config):
        dropbear_status = dropbear.DropbearManager(context.config, context.runner).status()
    return ReceiptContext(
        host=context.config.receipt_host,
        ip_address=address.value,
        ssh_port=port,
        ssh_ws_port=context.config.ssh_ws_port,
        payload_host=payload_host,
        host_usable=domain_ok,
        tls_port=context.config.nginx_port if nginx_active else None,
        udpgw_port=context.config.udpgw_port,
        ssh_ws_path=context.config.ssh_ws_path,
        # Only sshd_config is a detection; a port set in deizzen.yaml needs no label.
        ssh_port_source="" if context.config.ssh_port is not None else source,
        ssh_ws_active=relay.state is ServiceState.RUNNING,
        ssh_ws_detail=relay.detail or relay.state.value,
        dropbear_port=context.config.dropbear_port if dropbear_status is not None else None,
        dropbear_active=dropbear_status.running if dropbear_status is not None else None,
        dropbear_detail=dropbear_status.detail if dropbear_status is not None else "",
    )


def create_ssh_account(
    context: AppContext,
    username: str,
    password: str,
    expiry: str,
    quota: str = "unlimited",
    notes: str = "",
    max_connections: str = "unlimited",
) -> str:
    """Create an SSH account and return the receipt to display."""
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    today = context.now.astimezone(context.config.tz).date()
    request = AccountRequest.build(
        username,
        password,
        expiry,
        quota,
        notes,
        today=today,
        max_connections=max_connections,
    )
    result = context.service().create(request)
    if result.dry_run or result.account is None:
        preview = Account(
            id=0,
            username=request.username,
            protocol=Protocol.SSH,
            status=AccountStatus.PENDING,
            created_at=context.now,
            quota_bytes=request.quota_bytes,
            max_connections=request.max_connections,
            expires_on=request.expires_on,
            notes=request.notes,
        )
        return build_ssh_receipt(
            preview,
            password,
            receipt_context(context),
            context.config.tz,
            context.now,
            dry_run=True,
            theme=console.stream_theme(),
        )
    return build_ssh_receipt(
        result.account,
        password,
        receipt_context(context),
        context.config.tz,
        context.now,
        theme=console.stream_theme(),
    )


def list_ssh_accounts(context: AppContext, statuses: list[AccountStatus] | None = None) -> str:
    context.migrate()
    if statuses is None:
        # A deleted account is history, not a managed account; ask for that
        # status explicitly to see the records that were kept for the audit trail.
        statuses = [status for status in AccountStatus if status is not AccountStatus.DELETED]
    service = context.service()
    accounts = service.list_accounts(statuses)
    if not accounts:
        return "No SSH accounts recorded."
    overview = usage_overview(context, record=False, accounts=accounts)
    readings = quotas.readings(
        accounts,
        overview,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
    )
    width = max(len("USERNAME"), *(len(account.username) for account in accounts))
    lines = [
        f"{'USERNAME':<{width}}  {'STATUS':<10}  {'EXPIRES':<12}  {'QUOTA':<12}  "
        f"{'USED':<12}  {'LEFT':<12}  {'USED%':<8}  MAX"
    ]
    for account in accounts:
        reading = readings[account.id]
        expires = account.expires_on.isoformat() if account.expires_on else "never"
        lines.append(
            f"{account.username:<{width}}  {account.status.value:<10}  {expires:<12}  "
            f"{account.quota_label:<12}  {account.used_label:<12}  "
            f"{reading.remaining_label():<12}  {reading.percent_label():<8}  "
            f"{account.connections_label}"
        )
    return "\n".join(lines)


def create_proxy_account(
    context: AppContext,
    protocol: Protocol,
    username: str,
    password: str | None = None,
    expiry: str = "never",
    quota: str = "unlimited",
    notes: str = "",
) -> str:
    """Create one Xray-backed account and return its receipt."""
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    today = context.now.astimezone(context.config.tz).date()
    request = ProxyAccountRequest.build(
        protocol,
        username,
        password=password,
        expiry=expiry,
        quota=quota,
        notes=notes,
        today=today,
    )
    result = context.proxy_service().create(request)
    if result.account is None or result.credential is None:
        raise ValidationError("the proxy account operation returned no account")
    inbound = result.inbound or context.engine().inbound(protocol)
    return build_proxy_receipt(
        result.account,
        result.credential,
        inbound,
        receipt_context(context),
        context.config.tz,
        context.now,
        dry_run=result.dry_run,
        theme=console.stream_theme(),
    )


def renew_proxy_account(
    context: AppContext, protocol: Protocol, username: str, expiry: str
) -> Account:
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    today = context.now.astimezone(context.config.tz).date()
    expires_on = _expiry_or_raise(expiry, today)
    return context.proxy_service().renew(username, protocol, expires_on)


def suspend_proxy_account(context: AppContext, protocol: Protocol, username: str) -> Account:
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    return context.proxy_service().suspend(username, protocol)


def activate_proxy_account(context: AppContext, protocol: Protocol, username: str) -> Account:
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    return context.proxy_service().activate(username, protocol)


def delete_proxy_account(context: AppContext, protocol: Protocol, username: str) -> Account:
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    return context.proxy_service().delete(username, protocol)


def list_proxy_accounts(
    context: AppContext,
    protocol: Protocol,
    statuses: list[AccountStatus] | None = None,
) -> str:
    context.migrate()
    if statuses is None:
        statuses = [status for status in AccountStatus if status is not AccountStatus.DELETED]
    accounts = context.proxy_service().list_accounts(protocol, statuses)
    if not accounts:
        return f"No {protocol.label} accounts recorded."
    overview = usage_overview(context, record=False, accounts=accounts)
    readings = quotas.readings(
        accounts,
        overview,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
    )
    measured = overview.protocol_measured(protocol)
    width = max(len("USERNAME"), *(len(account.username) for account in accounts))
    lines = [
        f"{'USERNAME':<{width}}  {'STATUS':<10}  {'EXPIRES':<12}  {'QUOTA':<12}  "
        f"{'USED':<12}  {'LEFT':<12}  {'USED%':<8}  ENGINE IDENTITY"
    ]
    for account in accounts:
        reading = readings[account.id]
        expires = account.expires_on.isoformat() if account.expires_on else "never"
        used = format_bytes(reading.used_bytes) if measured else "not measured"
        link = context.proxy_service().link(account)
        lines.append(
            f"{account.username:<{width}}  {account.status.value:<10}  {expires:<12}  "
            f"{account.quota_label:<12}  {used:<12}  {reading.remaining_label():<12}  "
            f"{reading.percent_label():<8}  {link.email}"
        )
    return "\n".join(lines)


def proxy_connection_info(context: AppContext, protocol: Protocol, username: str) -> str:
    """Show the client fields and share link for an existing proxy account."""
    context.require_permission(Permission.SECRET_READ)
    context.migrate()
    service = context.proxy_service()
    account = service.get_account(username, protocol)
    credential = service.credential(account)
    inbound = context.engine().inbound(protocol)
    return build_proxy_receipt(
        account,
        credential,
        inbound,
        receipt_context(context),
        context.config.tz,
        context.now,
        heading=f"🔎 {protocol.label} CONNECTION INFORMATION - {account.username.upper()}",
        theme=console.stream_theme(),
    )


def export_proxy_config(
    context: AppContext,
    protocol: Protocol,
    username: str,
    output: Path | None = None,
    *,
    force: bool = False,
    socks_port: int = DEFAULT_SOCKS_PORT,
) -> str:
    """Generate a client configuration and optionally save it as a 0600 file.

    The returned text is sensitive: it contains the credential. Printing it is
    an explicit administrator action, not a side effect of listing accounts.
    """
    context.require_permission(Permission.SECRET_READ)
    context.migrate()
    service = context.proxy_service()
    account = service.get_account(username, protocol)
    credential = service.credential(account)
    inbound = context.engine().inbound(protocol)
    receipt = receipt_context(context)
    host = receipt.quick_host
    if not host:
        raise ValidationError(
            "no primary domain or public address is available; set a domain with "
            "'deizzen domain set <domain>' before exporting a client configuration"
        )
    server_name = receipt.host or host
    text = render_client_config(
        protocol, credential, inbound, host, account.username, socks_port, server_name
    )
    header = [
        f"{protocol.label} CLIENT CONFIGURATION - {account.username.upper()}",
        f"Server: {host}",
        *([f"SNI: {server_name}"] if inbound.security == "tls" else []),
        f"Port: {inbound.port}",
        f"Transport: {inbound.network}",
        f"Security: {inbound.security}",
    ]
    if inbound.path:
        header.append(f"Path: {inbound.path}")
    if output is None:
        return "\n".join([*header, "", text])

    target = Path(output).expanduser()
    if target.exists() and not force:
        raise ValidationError(f"{target} already exists; pass --force to replace it")
    if target.is_symlink():
        raise ValidationError(f"{target} is a symbolic link; choose a regular file")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise ValidationError(f"cannot write {target}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
    finally:
        with contextlib.suppress(OSError):
            os.chmod(target, 0o600)
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="proxy.config_export",
            target=f"{protocol.value}:{account.username}",
            outcome="success",
            detail=f"wrote {target}",
            when=context.now,
        )
    return "\n".join(
        [
            *header,
            "",
            f"Configuration file: {target} (mode 0600)",
            f"Local SOCKS listener: 127.0.0.1:{socks_port}",
            "The file contains the account secret. Move it through a secure channel and "
            "delete it when it is no longer needed.",
        ]
    )


def proxy_account_detail(context: AppContext, protocol: Protocol, username: str) -> str:
    context.migrate()
    service = context.proxy_service()
    account = service.get_account(username, protocol)
    link = service.link(account)
    rows = [
        (
            label,
            "not supported by Xray" if label == "Max connections" else value,
        )
        for label, value in account_lines(account, context.config.tz, context.now)
    ]
    rows.append(("Engine identity", link.email))
    rows.append(("Inbound", link.inbound_tag))
    try:
        inbound = context.engine().inbound(protocol)
    except DeizzenError as exc:
        rows.append(("Engine inbound", f"unavailable ({exc})"))
    else:
        rows.append(
            (
                "Engine inbound",
                f"{inbound.tag}, port {inbound.port}, {inbound.network}/{inbound.security}",
            )
        )
    overview = usage_overview(context, record=False, accounts=[account])
    account_usage = overview.for_account(account.id)
    reading = quotas.reading_for(
        account,
        account_usage,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
        measurable=overview.has_measurements,
        protocol_measured=overview.protocol_measured(account.protocol),
    )
    rows.append(("Quota state", f"{reading.state.label} ({reading.percent_label()})"))
    rows.append(("Remaining quota", reading.remaining_label()))
    if account_usage is not None and overview.protocol_measured(account.protocol):
        rows.append(("Used today", format_bytes(account_usage.today.total_bytes)))
        rows.append(("Used this month", format_bytes(account_usage.month.total_bytes)))
        rows.append(("Lifetime measured", format_bytes(account_usage.lifetime.total_bytes)))
        rows.append(
            (
                "Last measured",
                format_local(account_usage.last_sampled_at, context.config.tz)
                if account_usage.last_sampled_at
                else "no traffic measured yet",
            )
        )
    else:
        rows.append(("Usage", "not measured yet - run 'deizzen usage sample'"))
    width = max(len(label) for label, _ in rows)
    body = "\n".join(f"{label:<{width}}  {value}" for label, value in rows)
    return f"👤 ACCOUNT DETAILS — {account.username}\n\n{body}"


def proxy_session_entries(context: AppContext) -> list[tuple[Account, str]]:
    """Every managed proxy account with its stable engine identity."""
    service = context.proxy_service()
    entries: list[tuple[Account, str]] = []
    for protocol in PROXY_PROTOCOLS:
        for account in service.managed_accounts(protocol):
            try:
                link = service.link(account)
            except DeizzenError:
                continue
            entries.append((account, link.email))
    return entries


def proxy_sessions(context: AppContext) -> ProxySessionsReading:
    """Read the engine's online identities and their session counts."""
    context.migrate()
    return read_proxy_sessions(context.engine(), proxy_session_entries(context))


def disconnect_proxy_account(
    context: AppContext, protocol: Protocol, username: str
) -> TerminationOutcome:
    """Close established sessions of one proxy account, leaving its record alone."""
    context.require_privileges(Permission.PROXY_WRITE)
    context.migrate()
    return context.proxy_service().disconnect(username, protocol)


def account_detail(context: AppContext, username: str, protocol: Protocol = Protocol.SSH) -> str:
    if protocol is not Protocol.SSH:
        return proxy_account_detail(context, protocol, username)
    context.migrate()
    service = context.service()
    account = service.get_account(username)
    rows = account_lines(account, context.config.tz, context.now)
    host_user = service.host_user(username)
    if host_user is None:
        rows.append(("Linux account", "missing on this host - run a diagnostic"))
    else:
        rows.append(("Linux account", f"uid {host_user.uid} gid {host_user.gid} {host_user.shell}"))
        rows.append(("Home directory", host_user.home))
    overview = usage_overview(context, record=False, accounts=[account])
    account_usage = overview.for_account(account.id)
    reading = quotas.reading_for(
        account,
        account_usage,
        warn_percent=context.config.quota_warn_percent,
        alert_percent=context.config.quota_alert_percent,
        measurable=overview.has_measurements,
    )
    source = usage.source_for(account.protocol)
    rows.append(("Quota state", f"{reading.state.label} ({reading.percent_label()})"))
    rows.append(("Remaining quota", reading.remaining_label()))
    if account_usage is not None and source is not None and source.measured:
        rows.append(("Used today", format_bytes(account_usage.today.total_bytes)))
        rows.append(("Used this month", format_bytes(account_usage.month.total_bytes)))
        rows.append(("Lifetime measured", format_bytes(account_usage.lifetime.total_bytes)))
        rows.append(
            (
                "Last measured",
                format_local(account_usage.last_sampled_at, context.config.tz)
                if account_usage.last_sampled_at
                else "no session measured yet",
            )
        )
    else:
        rows.append(("Usage", (source.source if source else "not measured") + " - no figure shown"))
    width = max(len(label) for label, _ in rows)
    return "\n".join(f"{label:<{width}}  {value}" for label, value in rows)


def renew_ssh_account(context: AppContext, username: str, expiry: str) -> Account:
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    today = context.now.astimezone(context.config.tz).date()
    expires_on = _expiry_or_raise(expiry, today)
    return context.service().renew(username, expires_on)


def suspend_ssh_account(context: AppContext, username: str) -> Account:
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    return context.service().suspend(username)


def activate_ssh_account(context: AppContext, username: str) -> Account:
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    return context.service().activate(username)


def change_ssh_password(context: AppContext, username: str, password: str) -> None:
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    context.service().change_password(username, password)


def delete_ssh_account(context: AppContext, username: str, remove_home: bool = True) -> Account:
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    return context.service().delete(username, remove_home=remove_home)


def set_connection_limit(context: AppContext, username: str, limit: str | int | None) -> Account:
    """Change one account's simultaneous-login limit, on the host and in the record."""
    context.require_privileges(Permission.ACCOUNT_WRITE)
    context.migrate()
    account = context.service().set_connection_limit(username, parse_connections(limit))
    return account


def run_expiry_sweep(context: AppContext, trigger: str = "manual") -> str:
    """Revoke every due account and record the run, including a failure.

    The sweep itself is idempotent; this wrapper only adds the run record that
    lets the schedule screen distinguish a successful daily run from one that
    never reported a result.
    """
    context.require_privileges(
        Permission.MAINTENANCE_RUN, service=trigger == "timer" and context.service_mode
    )
    context.migrate()
    run_id = None
    if not context.dry_run:
        with context.database.session() as connection:
            run_id = scheduler.start_run(
                connection, scheduler.JOB_EXPIRY, context.now, source=trigger
            )
    try:
        report = expire_due(context.service(), now=context.now, tz=context.config.tz)
        report = merge_reports(
            report,
            expire_proxy_due(context.proxy_service(), now=context.now, tz=context.config.tz),
        )
        if context.dry_run:
            # Nothing was changed on the host, so the report must not claim it was.
            lines = [f"Expiry sweep (dry run, nothing changed): {report.summary()}"]
            lines.extend(f"  would revoke {username}" for username in report.expired)
        else:
            lines = [f"Expiry sweep: {report.summary()}"]
            lines.extend(f"  revoked {username}" for username in report.expired)
        for failure in report.failures:
            lines.append(f"  FAILED {failure.username}: {failure.reason}")
        text = "\n".join(lines)
        if run_id is not None:
            detail = report.summary()
            if report.failures:
                detail += " | " + "; ".join(
                    f"{failure.username}: {failure.reason}" for failure in report.failures
                )
            with context.database.session() as connection:
                scheduler.finish_run(
                    connection,
                    run_id,
                    scheduler.RUN_SUCCESS if report.ok else scheduler.RUN_FAILED,
                    detail,
                    context.now,
                )
        return text
    except Exception as exc:
        if run_id is not None:
            with context.database.session() as connection:
                scheduler.finish_run(
                    connection,
                    run_id,
                    scheduler.RUN_FAILED,
                    f"expiry sweep failed: {exc}",
                    context.now,
                )
        raise


# --------------------------------------------------------------------------- #
# Per-account usage and quotas
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class UsageRun:
    """What one measurement run read, recorded and enforced."""

    sampled_at: datetime
    available: bool = False
    detail: str = ""
    attributed: int = 0
    foreign: int = 0
    unmeasured: int = 0
    sample: SampleOutcome | None = None
    xray: XrayUsageOutcome | None = None
    quotas: quotas.QuotaReport | None = None
    #: A dry run measures and records, but no account is changed.
    dry_run: bool = False
    #: Another sampler held the process lock, so this run recorded nothing.
    busy: bool = False
    #: A gap in the run history that this run cannot reconstruct.
    gap: str = ""

    def summary(self) -> str:
        if not self.available and (self.xray is None or not self.xray.available):
            text = f"Usage sampling unavailable: {self.detail}"
            return f"{text}\n  {self.gap}" if self.gap else text
        lines: list[str] = []
        if self.gap:
            lines.append(f"  {self.gap}")
        if not self.available:
            lines.append(f"SSH usage unavailable: {self.detail}")
        elif self.sample is None:
            lines.append("Usage sampling recorded nothing.")
        elif self.sample.duplicate:
            lines.append("Usage sample already recorded; nothing was added.")
        else:
            lines.append(
                f"Usage sample at {self.sampled_at.isoformat(timespec='seconds')}: "
                f"{self.attributed} account connection(s) measured, "
                f"{format_bytes(self.sample.total_bytes)} attributed"
                + (
                    f" ({self.foreign} connection(s) outside managed accounts)"
                    if self.foreign
                    else ""
                )
            )
            if self.unmeasured:
                lines.append(f"  {self.unmeasured} connection(s) reported no byte counters")
            for delta in self.sample.deltas:
                lines.append(
                    f"  {delta.username}: down {format_bytes(delta.down_bytes)}, "
                    f"up {format_bytes(delta.up_bytes)}"
                )
        if self.xray is not None:
            lines.append(self.xray.summary())
        if self.quotas is not None:
            lines.append(self.quotas.summary())
            if self.dry_run:
                lines.append("  (dry run: no account was changed)")
            for username in self.quotas.suspended:
                verb = "would lock" if self.dry_run else "locked"
                lines.append(f"  {verb} {username}: quota exhausted")
            for username in self.quotas.already_suspended:
                lines.append(f"  {username} was already suspended")
            for username in self.quotas.warnings:
                lines.append(f"  {username} is near its quota")
            for username, reason in self.quotas.failures:
                lines.append(f"  FAILED to lock {username}: {reason}")
        return "\n".join(lines)


def sample_usage(context: AppContext) -> UsageRun:
    """Take one measurement snapshot and record it.

    This is a database write, not a host change: it is how the ledger learns how
    much traffic each connection moved since the previous sample. It never locks
    an account - that is :func:`collect_usage`.
    """
    context.migrate()
    port, _ = resolved_ssh_port(context)
    reading = usage.read_sockets(context.runner)
    if not reading.available or reading.snapshot is None:
        return UsageRun(
            sampled_at=context.now, available=False, detail=reading.detail, dry_run=context.dry_run
        )
    # Only an active managed unit makes the port a trustworthy transport label.
    # This checks systemd, not the socket, so sampling does not open a new SSH
    # connection (and a stale unit file cannot label another daemon's bytes).
    dropbear_port = None
    if dropbear.unit_installed(context.config):
        dropbear_manager = dropbear.DropbearManager(context.config, context.runner)
        if dropbear_manager.service_running():
            dropbear_port = context.config.dropbear_port
    with context.database.session() as connection:
        by_uid = usage.accounts_by_uid(connection)
        owners = dropbear_session_owners(by_uid, context.proc_root) if dropbear_port else {}
        attributed = usage.attribute(
            reading.snapshot,
            by_uid,
            ssh_port=port,
            owner=partial(read_session_process, proc_root=context.proc_root),
            ssh_ws_listener_port=context.config.ssh_ws_listener_port,
            dropbear_port=dropbear_port,
            dropbear_owners=owners,
        )
        outcome = usage.record_sample(
            connection,
            attributed.sockets,
            sampled_at=context.now,
            tz=context.config.tz,
            boot_id=usage.read_boot_id(),
            # Every socket in the snapshot keeps its baseline fresh, even when it
            # could not be attributed or reported no counters: a live connection
            # must never be relabelled as new traffic.
            seen_connections=tuple(socket.connection for socket in reading.sockets),
        )
    return UsageRun(
        sampled_at=context.now,
        available=True,
        detail=attributed.detail,
        attributed=attributed.attributed,
        foreign=attributed.foreign,
        unmeasured=attributed.unmeasured,
        sample=outcome,
        dry_run=context.dry_run,
    )


def sample_proxy_usage(context: AppContext) -> XrayUsageOutcome:
    """Read the Xray StatsService and record the per-account increase."""
    context.migrate()
    engine = context.engine()
    if not context.config.xray_config.exists():
        return XrayUsageOutcome(
            sampled_at=context.now,
            available=False,
            detail=f"no Xray configuration at {context.config.xray_config}",
        )
    with context.database.session() as connection:
        return record_xray_sample(
            connection,
            engine,
            sampled_at=context.now,
            tz=context.config.tz,
        )


def sample_all_usage(context: AppContext) -> UsageRun:
    """Measure SSH and Xray in one run, keeping each failure separate.

    A process lock serialises this against another DEIZZEN process. systemd will
    not start a second copy of an active oneshot service, but the dashboard and
    a manual command can overlap the timer; without the lock both could read the
    same baseline and count the same bytes twice.
    """
    lock = scheduler.SamplingLock(context.config.paths.state_dir)
    with lock.hold() as acquired:
        if not acquired:
            return UsageRun(
                sampled_at=context.now,
                available=False,
                busy=True,
                detail="another usage sampling run is already in progress; nothing was recorded",
                dry_run=context.dry_run,
            )
        return _sample_all_usage(context)


def _sample_all_usage(context: AppContext) -> UsageRun:
    run = sample_usage(context)
    return replace(run, xray=sample_proxy_usage(context))


def usage_overview(
    context: AppContext,
    record: bool = True,
    accounts: list[Account] | None = None,
) -> UsageOverview:
    """Measured per-account usage, taking a sample first unless told not to."""
    managed = managed_accounts(context) if accounts is None else accounts
    run = sample_all_usage(context) if record else None
    available = None
    detail = ""
    if run is not None:
        xray_available = run.xray is not None and run.xray.available
        available = run.available or xray_available
        detail = run.detail
        if not available and run.xray is not None:
            detail = run.xray.detail or detail
    ssh_ws_available = context.config.ssh_ws_listener_port is not None
    ssh_ws_detail = (
        f"dedicated sshd listener on port {context.config.ssh_ws_listener_port}"
        if ssh_ws_available
        else (
            "not separable: the relay has no dedicated ssh_ws_listener_port, so an "
            "SSH-WebSocket login is counted as SSH"
        )
    )
    dropbear_available = dropbear.unit_installed(context.config)
    dropbear_detail = (
        f"managed listener on port {context.config.dropbear_port}"
        if dropbear_available
        else "no managed Dropbear unit is installed"
    )
    with context.database.session() as connection:
        return usage.overview(
            connection,
            managed,
            context.now,
            context.config.tz,
            collector_available=available,
            collector_detail=detail,
            ssh_ws_available=ssh_ws_available,
            ssh_ws_detail=ssh_ws_detail,
            dropbear_available=dropbear_available,
            dropbear_detail=dropbear_detail,
        )


def collect_usage(context: AppContext, enforce: bool = True, trigger: str = "manual") -> UsageRun:
    """Measure per-account traffic, record it, then enforce quotas.

    Safe to repeat: the byte baselines make a second run add nothing that was
    already counted, and an account that is already locked for its quota is
    reported rather than touched again. Each non-dry run is also recorded in
    ``maintenance_runs`` so the schedule screen can show a real last success and
    last failure, including a run that could not measure anything.
    """
    if enforce:
        context.require_privileges(
            Permission.MAINTENANCE_RUN, service=trigger == "timer" and context.service_mode
        )
    context.migrate()
    run_id = None
    if not context.dry_run:
        with context.database.session() as connection:
            run_id = scheduler.start_run(
                connection, scheduler.JOB_USAGE, context.now, source=trigger
            )
    try:
        with context.database.session() as connection:
            previous_sample = usage.last_sample(connection)
        gap = ""
        if previous_sample is not None:
            elapsed = context.now - previous_sample
            threshold = timedelta(seconds=context.config.sampling_interval_seconds * 2 + 60)
            if elapsed > threshold:
                gap = (
                    f"measurement gap of {human_duration(elapsed)} since the last recorded "
                    "sample; traffic from closed connections in that gap cannot be reconstructed"
                )
        run = sample_all_usage(context)
        if gap:
            run = replace(run, gap=gap)
        if run.busy:
            _finish_usage_run(context, run_id, scheduler.RUN_SKIPPED, run.summary())
            return run
        measured = run.available or (run.xray is not None and run.xray.available)
        if not measured or not enforce:
            _finish_usage_run(
                context,
                run_id,
                scheduler.RUN_SUCCESS if measured else scheduler.RUN_FAILED,
                run.summary(),
            )
            return run
        # The accounts are read *after* the sample: the quota reading has to include
        # the traffic this run just recorded, or enforcement would lag a whole cycle.
        accounts = managed_accounts(context)
        overview = usage_overview(context, record=False, accounts=accounts)
        report = quotas.enforce(
            accounts,
            overview,
            _AccountQuotaEnforcer(context),
            warn_percent=context.config.quota_warn_percent,
            alert_percent=context.config.quota_alert_percent,
            enabled=context.config.quota_enforcement,
            sampled_at=run.sampled_at,
            previous_sample_at=previous_sample,
        )
        result = replace(run, quotas=report)
        _finish_usage_run(context, run_id, _usage_outcome(context, result), result.summary())
        return result
    except Exception as exc:
        _finish_usage_run(context, run_id, scheduler.RUN_FAILED, f"usage sample failed: {exc}")
        raise


def _usage_outcome(context: AppContext, run: UsageRun) -> str:
    """Whether this run measured every deployed source.

    A missing Xray configuration means the proxy engine is not deployed, not that
    a running engine failed. When a configuration exists but its API cannot be
    read, the run is a failure so the next diagnostic does not hide it.
    """
    proxy_expected = context.config.xray_config.exists()
    proxy_failed = proxy_expected and run.xray is not None and not run.xray.available
    if not run.available or proxy_failed:
        return scheduler.RUN_FAILED
    if run.quotas is not None and run.quotas.failures:
        return scheduler.RUN_FAILED
    return scheduler.RUN_SUCCESS


def _finish_usage_run(context: AppContext, run_id: int | None, outcome: str, detail: str) -> None:
    if run_id is None or context.dry_run:
        return
    with context.database.session() as connection:
        scheduler.finish_run(connection, run_id, outcome, detail, context.now)


@dataclass(frozen=True)
class AutomationReport:
    """Live schedule state plus the recorded runs behind it."""

    schedule: scheduler.ScheduleStatus
    usage_runs: tuple[scheduler.ScheduleRun, ...] = ()
    expiry_runs: tuple[scheduler.ScheduleRun, ...] = ()
    health_runs: tuple[scheduler.ScheduleRun, ...] = ()
    last_usage_success: datetime | None = None
    last_usage_failure: datetime | None = None
    last_expiry_success: datetime | None = None
    last_expiry_failure: datetime | None = None
    last_health_success: datetime | None = None
    last_health_failure: datetime | None = None
    last_usage_sample: datetime | None = None
    usage_sample_count: int = 0


def automation_report(context: AppContext) -> AutomationReport:
    """Everything the automation screen needs, without changing the host."""
    context.migrate()
    installer = scheduler.ScheduleInstaller(context.config, context.runner)
    status = installer.status()
    with context.database.session() as connection:
        usage_runs = scheduler.recent_runs(connection, scheduler.JOB_USAGE, 10)
        expiry_runs = scheduler.recent_runs(connection, scheduler.JOB_EXPIRY, 10)
        health_runs = scheduler.recent_runs(connection, scheduler.JOB_HEALTH, 10)
        usage_success = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_SUCCESS)
        usage_failure = scheduler.last_run(connection, scheduler.JOB_USAGE, scheduler.RUN_FAILED)
        expiry_success = scheduler.last_run(connection, scheduler.JOB_EXPIRY, scheduler.RUN_SUCCESS)
        expiry_failure = scheduler.last_run(connection, scheduler.JOB_EXPIRY, scheduler.RUN_FAILED)
        health_success = scheduler.last_run(connection, scheduler.JOB_HEALTH, scheduler.RUN_SUCCESS)
        health_failure = scheduler.last_run(connection, scheduler.JOB_HEALTH, scheduler.RUN_FAILED)
        last_sample = usage.last_sample(connection)
        sample_count = int(
            connection.execute("SELECT COUNT(*) AS total FROM usage_samples").fetchone()["total"]
        )
    return AutomationReport(
        schedule=status,
        usage_runs=usage_runs,
        expiry_runs=expiry_runs,
        health_runs=health_runs,
        last_usage_success=usage_success.started_at if usage_success else None,
        last_usage_failure=usage_failure.started_at if usage_failure else None,
        last_expiry_success=expiry_success.started_at if expiry_success else None,
        last_expiry_failure=expiry_failure.started_at if expiry_failure else None,
        last_health_success=health_success.started_at if health_success else None,
        last_health_failure=health_failure.started_at if health_failure else None,
        last_usage_sample=last_sample,
        usage_sample_count=sample_count,
    )


def _schedule_installer(context: AppContext) -> scheduler.ScheduleInstaller:
    return scheduler.ScheduleInstaller(
        context.config,
        context.runner,
        dry_run=context.dry_run,
    )


def _record_schedule_audit(
    context: AppContext, action: str, target: str, outcome: str, detail: str
) -> None:
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action=action,
            target=target,
            outcome=outcome,
            detail=detail,
            when=context.now,
        )


def schedule_install(context: AppContext) -> str:
    """Write the DEIZZEN-owned units and enable the configured timers."""
    context.require_privileges(Permission.MAINTENANCE_WRITE)
    context.migrate()
    try:
        result = _schedule_installer(context).install()
    except DeizzenError as exc:
        _record_schedule_audit(context, "schedule.install", "systemd", "failed", str(exc))
        raise
    _record_schedule_audit(context, "schedule.install", "systemd", "success", result.summary())
    return result.summary()


def schedule_remove(context: AppContext) -> str:
    """Stop and remove only DEIZZEN's units; the database and accounts stay."""
    context.require_privileges(Permission.MAINTENANCE_WRITE)
    context.migrate()
    try:
        result = _schedule_installer(context).remove()
    except DeizzenError as exc:
        _record_schedule_audit(context, "schedule.remove", "systemd", "failed", str(exc))
        raise
    _record_schedule_audit(context, "schedule.remove", "systemd", "success", result.summary())
    return result.summary()


def schedule_set_enabled(context: AppContext, enabled: bool) -> str:
    """Enable or stop automatic sampling, keeping configuration and timer aligned."""
    context.require_privileges(Permission.MAINTENANCE_WRITE)
    context.migrate()
    previous = context.config.sampling_enabled
    changed = previous != enabled
    try:
        if changed:
            if not context.dry_run:
                write_setting(context.config, "sampling_enabled", enabled)
            context.config = replace(context.config, sampling_enabled=enabled)
        installer = _schedule_installer(context)
        result = installer.set_sampling_enabled(enabled)
    except DeizzenError as exc:
        if changed and not context.dry_run:
            try:
                write_setting(context.config, "sampling_enabled", previous)
                context.config = replace(context.config, sampling_enabled=previous)
            except DeizzenError as revert_exc:
                log.error("could not restore sampling_enabled=%s: %s", previous, revert_exc)
        _record_schedule_audit(
            context,
            "schedule.enable" if enabled else "schedule.disable",
            scheduler.COLLECTOR_TIMER,
            "failed",
            str(exc),
        )
        raise
    _record_schedule_audit(
        context,
        "schedule.enable" if enabled else "schedule.disable",
        scheduler.COLLECTOR_TIMER,
        "success",
        result.summary() or ("enabled" if enabled else "disabled"),
    )
    state = "enabled" if enabled else "disabled"
    lines = [f"Automatic sampling is {state}."]
    if result.summary():
        lines.append(result.summary())
    if enabled and not _schedule_installer(context).path_for(scheduler.COLLECTOR_TIMER).is_file():
        lines.append("The timer is not installed yet; run 'deizzen schedule install'.")
    return "\n".join(lines)


def schedule_set_interval(context: AppContext, value: str | int) -> str:
    """Change the sampling interval and refresh an installed timer."""
    context.require_privileges(Permission.MAINTENANCE_WRITE)
    context.migrate()
    interval = scheduler.parse_interval(value)
    previous = context.config.sampling_interval_seconds
    changed = previous != interval
    try:
        if changed:
            if not context.dry_run:
                write_setting(context.config, "sampling_interval_seconds", interval)
            context.config = replace(context.config, sampling_interval_seconds=interval)
        installer = _schedule_installer(context)
        installed = installer.path_for(scheduler.COLLECTOR_TIMER).is_file()
        result = scheduler.InstallResult()
        if installed:
            result = installer.install(restart=True)
    except DeizzenError as exc:
        if changed and not context.dry_run:
            try:
                write_setting(context.config, "sampling_interval_seconds", previous)
                context.config = replace(context.config, sampling_interval_seconds=previous)
            except DeizzenError as revert_exc:
                log.error(
                    "could not restore sampling_interval_seconds=%s: %s", previous, revert_exc
                )
        _record_schedule_audit(
            context,
            "schedule.interval",
            scheduler.COLLECTOR_TIMER,
            "failed",
            str(exc),
        )
        raise
    _record_schedule_audit(
        context,
        "schedule.interval",
        scheduler.COLLECTOR_TIMER,
        "success",
        f"interval changed from {previous} to {interval} seconds",
    )
    lines = [f"Sampling interval is {scheduler.interval_label(interval)}."]
    if installed:
        if context.config.sampling_enabled:
            lines.append("The installed timer was updated and restarted.")
        else:
            lines.append("The installed timer was updated; automatic sampling remains disabled.")
        if result.summary():
            lines.append(result.summary())
    else:
        lines.append("The timer is not installed; run 'deizzen schedule install' to activate it.")
    return "\n".join(lines)


class _AccountQuotaEnforcer:
    """Dispatch a quota suspension to the service that owns the account."""

    def __init__(self, context: AppContext) -> None:
        self._context = context

    def suspend_for_quota(self, account: Account, detail: str) -> Account:
        if account.protocol is Protocol.SSH:
            return self._context.service().suspend_for_quota(account.username, detail)
        return self._context.proxy_service().suspend_for_quota(account, detail)


def set_account_quota(
    context: AppContext,
    username: str,
    quota: str,
    protocol: Protocol = Protocol.SSH,
) -> Account:
    """Change one account's bandwidth quota.

    ``0``, a blank value and the word ``unlimited`` all remove the quota, which
    is the convention the account form uses. Any other value is parsed strictly,
    so a zero-byte quota can never be mistaken for an unlimited one.
    """
    context.require_privileges(Permission.QUOTA_WRITE)
    context.migrate()
    parsed = parse_quota_input(quota)
    if protocol is Protocol.SSH:
        return context.service().set_quota(username, parsed)
    return context.proxy_service().set_quota(username, protocol, parsed)


def reset_account_usage(
    context: AppContext, username: str, protocol: Protocol = Protocol.SSH
) -> Account:
    """Clear the quota counters of one account, keeping the daily history."""
    context.require_privileges(Permission.QUOTA_WRITE)
    context.migrate()
    if protocol is Protocol.SSH:
        return context.service().reset_usage(username)
    return context.proxy_service().reset_usage(username, protocol)


# --------------------------------------------------------------------------- #
# Xray engine setup and status
# --------------------------------------------------------------------------- #


def xray_status_text(context: AppContext) -> str:
    """What the engine actually is, and which managed inbounds exist."""
    context.migrate()
    engine = context.engine()
    status = engine.status()
    lines = [
        f"Binary     : {status.binary} ({'present' if status.binary_present else 'missing'})",
        f"Version    : {status.version or 'unavailable'}",
        f"Config     : {status.config} ({'present' if status.config_present else 'missing'})",
        f"API        : {status.api} ({'reachable' if status.api_available else 'not reachable'})",
    ]
    if status.detail:
        lines.append(f"Detail     : {status.detail}")
    if status.config_present:
        try:
            inbounds = engine.managed_inbounds()
        except DeizzenError as exc:
            lines.append(f"Inbounds   : unreadable ({exc})")
        else:
            if inbounds:
                listening = listening_ports()
                lines.append("Managed inbounds:")
                for inbound in inbounds:
                    socket_state = "listening" if inbound.port in listening else "NOT listening"
                    lines.append(
                        f"  {inbound.protocol.label:<7} tag={inbound.tag} port={inbound.port} "
                        f"{inbound.network}/{inbound.security} clients={inbound.clients} "
                        f"({socket_state})"
                    )
            else:
                lines.append("Managed inbounds: none; run 'deizzen xray setup <protocol>'.")
    else:
        lines.append("Managed inbounds: none; no configuration exists yet.")
    return "\n".join(lines)


def integration_plan_text(context: AppContext) -> str:
    """Show the read-only coexistence plan for the real host."""
    plan = build_plan(
        context.config,
        context.runner,
        filesystem=context.host_root,
        now=format_local(context.now, context.config.tz),
    )
    return plan.render()


def certificate_discovery_text(context: AppContext) -> str:
    """List certificate locations found for the configured domain."""
    options = discover_certificates(context.config, context.runner, filesystem=context.host_root)
    lines = ["🛡 DEIZZEN ORBIT certificate discovery"]
    if context.config.primary_domain is None:
        lines.append("No primary domain is configured; set one before looking for a certificate.")
    if not options:
        lines.append("No certificate/key pair was found in the known locations.")
        lines.append(
            "Point nginx_tls_cert/nginx_tls_key and xray_tls_cert/xray_tls_key at an "
            "existing pair, or issue one with 'deizzen tls issue'."
        )
        return "\n".join(lines)
    for option in options:
        lines.append(f"  {option.summary()}")
    lines.append("")
    lines.append(
        "Use 'deizzen provision tls --cert <path> --key <path>' to validate and save a pair."
    )
    return "\n".join(lines)


def provision_xray_engine(
    context: AppContext,
    archive: str | os.PathLike[str],
    sha256: str,
    *,
    install_unit: bool = True,
    force: bool = False,
) -> str:
    """Install a checksum-verified Xray binary through the managed unit."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    result: XrayInstallResult = _install_xray_engine(
        context.config,
        context.runner,
        archive=Path(archive),
        sha256=sha256,
        install_unit=install_unit,
        force=force,
        dry_run=context.dry_run,
    )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="xray.install",
                target=str(result.binary),
                outcome="success",
                detail=f"version={result.version}; unit={result.unit or 'none'}",
                when=context.now,
            )
    return result.render()


def provision_xray_download(
    context: AppContext,
    *,
    version: str = "",
    sha256: str = "",
    install_unit: bool = True,
    force: bool = False,
) -> str:
    """Download a pinned release, verify it, then install it through the unit."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    result: XrayInstallResult = _install_xray_release(
        context.config,
        context.runner,
        version=version,
        sha256=sha256,
        install_unit=install_unit,
        force=force,
        dry_run=context.dry_run,
    )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="xray.install",
                target=str(result.binary),
                outcome="success",
                detail=f"version={result.version}; unit={result.unit or 'none'}; downloaded",
                when=context.now,
            )
    return result.render()


def xray_repair(context: AppContext) -> str:
    """Repair an installed engine's configuration and make sure it is running.

    ``setup`` used to treat the presence of the binary, configuration and unit
    as proof that the engine was ready. An interrupted install can leave all
    three behind with a configuration the current Xray release rejects (the old
    ``geoip:private`` rule is the common case), and the unit can be stopped.
    This command rewrites the managed API/routing section through the validated
    transaction path, starts the unit, and never downloads or replaces the
    binary. A missing binary or unit is reported instead of guessed at.
    """
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    engine = context.engine()
    if not engine.binary.is_file():
        raise ValidationError(
            f"the Xray binary is not installed at {engine.binary}; run "
            "'deizzen provision xray --download'"
        )
    if not engine.config_file.is_file():
        raise ValidationError(
            f"no Xray configuration at {engine.config_file}; run "
            "'deizzen provision xray --download'"
        )
    if context.dry_run:
        return (
            f"DRY RUN: would validate and repair {engine.config_file}, then start "
            f"{context.config.xray_unit}"
        )
    transaction = engine.stage_api()
    engine.commit(transaction)
    # ``enable --now`` is a no-op on an already-active unit, which would leave
    # the running engine on the old configuration it accepted. Repair must
    # restart so the validated file is the one actually being served.
    for action in ("enable", "restart"):
        result = context.runner.run(
            Command.of(
                "systemctl",
                action,
                context.config.xray_unit,
                description=f"{action} the managed Xray unit",
                env={"LC_ALL": "C"},
            )
        )
        if not result.ok:
            raise BackendError(
                f"the Xray configuration was repaired but {context.config.xray_unit} could "
                f"not {action}: {result.output() or f'systemctl {action} failed'}"
            )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="xray.repair",
                target=str(engine.config_file),
                outcome="success",
                detail="configuration validated and managed unit restarted",
                when=context.now,
            )
    return f"Xray configuration is valid and {context.config.xray_unit} is running"


def xray_uninstall(context: AppContext) -> str:
    """Stop and remove only the DEIZZEN Xray unit, keeping accounts and usage."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    text = _remove_xray_unit(context.config, context.runner, dry_run=context.dry_run)
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="xray.uninstall",
                target=context.config.xray_unit,
                outcome="success",
                detail="unit removed; binary, configuration, accounts and usage kept",
                when=context.now,
            )
    return text


def configure_certificate(
    context: AppContext,
    cert: str | os.PathLike[str],
    key: str | os.PathLike[str],
    *,
    services: str = "both",
    restart: bool = False,
) -> str:
    """Validate and save one certificate pair for Nginx and/or Xray.

    The managed Xray unit runs as an unprivileged service account. Certbot and
    CyberPanel keep their private keys root-only, so a pair used by the engine
    is first copied into DEIZZEN's own store with a group-readable key. Nginx
    alone keeps the original paths, because its master process is root.
    """
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    source_cert = Path(cert)
    source_key = Path(key)
    publication_warnings: tuple[str, ...] = ()
    if services in {"both", "xray"} and not context.dry_run:
        validate_pair(source_cert, source_key, context.runner)
        publication = publish_certificate(context.config, source_cert, source_key)
        source_cert, source_key = publication.cert, publication.key
        publication_warnings = publication.warnings
    change: CertificateChange = apply_certificate(
        context.config,
        context.runner,
        cert=source_cert,
        key=source_key,
        services=services,
        restart=restart,
        dry_run=context.dry_run,
    )
    if publication_warnings:
        change = replace(
            change,
            warnings=tuple(dict.fromkeys((*change.warnings, *publication_warnings))),
        )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="tls.configure",
                target=str(change.cert),
                outcome="success",
                detail=(
                    f"services={change.services}; inbounds="
                    f"{','.join(change.updated_inbounds) or 'none'}"
                ),
                when=context.now,
            )
        context.config = Config.load(context.config.paths.config_file)
    return change.render()


def xray_verify(context: AppContext) -> tuple[str, bool]:
    """Operational checks against the real engine, service and API.

    A configuration file is not proof that the engine is running or that its
    statistics work. This report separates those facts and never turns an
    unavailable measurement into a pass.
    """
    context.migrate()
    engine = context.engine()
    status = engine.status()
    checks: list[Check] = [
        Check(
            "engine binary",
            CheckStatus.OK if status.binary_present else CheckStatus.FAIL,
            str(status.binary),
        )
    ]
    if status.binary_present:
        checks.append(Check("engine version", CheckStatus.OK, status.version or "unavailable"))
    else:
        checks.append(Check("engine version", CheckStatus.UNKNOWN, "binary missing"))

    checks.append(
        Check(
            "managed configuration",
            CheckStatus.OK if status.config_present else CheckStatus.FAIL,
            str(status.config),
        )
    )
    if status.config_present:
        try:
            text = status.config.read_text(encoding="utf-8")
            result = engine.validate_text(text)
        except (OSError, DeizzenError) as exc:
            checks.append(Check("configuration test", CheckStatus.FAIL, str(exc)))
        else:
            checks.append(
                Check(
                    "configuration test",
                    CheckStatus.OK if result.ok else CheckStatus.FAIL,
                    "xray run -test accepted the file"
                    if result.ok
                    else (result.output() or "xray run -test failed"),
                )
            )
        try:
            inbounds = engine.managed_inbounds()
        except DeizzenError as exc:
            checks.append(Check("managed inbounds", CheckStatus.FAIL, str(exc)))
            inbounds = ()
        if inbounds:
            summary = ", ".join(
                f"{item.protocol.value}:{item.port} ({item.clients})" for item in inbounds
            )
            checks.append(Check("managed inbounds", CheckStatus.OK, summary))
        else:
            checks.append(
                Check(
                    "managed inbounds",
                    CheckStatus.WARN,
                    "none; run 'deizzen xray setup <protocol>'",
                )
            )
        if inbounds:
            ports = [item.port for item in inbounds]
            readings = check_ports(ports)
            listening = [f"{item.port}" for item in readings if item.in_use]
            missing = [str(item.port) for item in readings if not item.in_use]
            checks.append(
                Check(
                    "inbound listeners",
                    CheckStatus.OK if not missing else CheckStatus.WARN,
                    ("listening (owner not identified): " + ", ".join(listening))
                    if listening and not missing
                    else ("not listening: " + ", ".join(missing)),
                )
            )
        for inbound in inbounds:
            try:
                pair = engine.inbound_tls(inbound.protocol)
            except DeizzenError as exc:
                checks.append(
                    Check(
                        f"TLS {inbound.protocol.value}",
                        CheckStatus.FAIL,
                        f"cannot read the inbound TLS settings: {exc}",
                    )
                )
                continue
            if pair is None:
                checks.append(
                    Check(
                        f"TLS {inbound.protocol.value}",
                        CheckStatus.WARN,
                        "no TLS configured on this inbound",
                    )
                )
                continue
            reading = nginx.check_tls(pair[0], pair[1], context.runner)
            if not reading.available:
                checks.append(
                    Check(f"TLS {inbound.protocol.value}", CheckStatus.FAIL, reading.detail)
                )
            elif reading.key_matches is False:
                checks.append(
                    Check(
                        f"TLS {inbound.protocol.value}",
                        CheckStatus.FAIL,
                        "the certificate and private key do not match",
                    )
                )
            elif reading.days_remaining is not None and reading.days_remaining < 0:
                checks.append(
                    Check(
                        f"TLS {inbound.protocol.value}",
                        CheckStatus.FAIL,
                        "the certificate has expired",
                    )
                )
            else:
                days = reading.days_remaining
                checks.append(
                    Check(
                        f"TLS {inbound.protocol.value}",
                        CheckStatus.OK,
                        f"{pair[0]} ({days} day(s) remaining)"
                        if days is not None
                        else str(pair[0]),
                    )
                )

    else:
        checks.append(Check("configuration test", CheckStatus.UNKNOWN, "no configuration to test"))
        checks.append(
            Check(
                "managed inbounds",
                CheckStatus.UNKNOWN,
                "no configuration; run 'deizzen xray setup <protocol>'",
            )
        )

    stats = engine.stats()
    checks.append(
        Check(
            "statistics API",
            CheckStatus.OK if stats.available else CheckStatus.FAIL,
            status.api if stats.available else (stats.detail or "not reachable"),
        )
    )
    unit = context.probe().status(
        ServiceSpec(context.config.xray_unit, "Xray engine", required=False)
    )
    if unit.state is ServiceState.RUNNING:
        checks.append(Check("service unit", CheckStatus.OK, unit.unit))
    elif unit.state is ServiceState.FAILED:
        checks.append(Check("service unit", CheckStatus.FAIL, unit.unit + " failed"))
    elif unit.state is ServiceState.UNKNOWN:
        checks.append(Check("service unit", CheckStatus.UNKNOWN, "systemd cannot be queried"))
    else:
        checks.append(Check("service unit", CheckStatus.WARN, f"{unit.unit} is not running"))
    failed_any = has_failures(checks)
    return f"{format_checks(checks)}\n\nSummary: {summarise(checks)}", failed_any


def _xray_unit_state(context: AppContext) -> ServiceState:
    """The managed unit's real state, without changing anything."""
    status = context.probe().status(
        ServiceSpec(context.config.xray_unit, "Xray engine", required=False)
    )
    return status.state


def _wait_for_listener(port: int, attempts: int = 10) -> bool:
    for attempt in range(attempts):
        if check_ports([port])[0].in_use:
            return True
        if attempt + 1 < attempts:
            time.sleep(0.2)
    return False


def xray_setup(
    context: AppContext,
    protocol: Protocol,
    restart: bool = False,
    port: int | None = None,
) -> str:
    """Create or repair a managed inbound and make it live.

    A new inbound is added to the running engine through the loopback
    HandlerService, so existing proxy clients keep their connections. A port
    change needs a restart, and a restart is also used when the API is not
    reachable. Either path verifies the listener; a failure restores the
    previous configuration and, when there was one, the previous running engine.
    """
    if protocol not in PROXY_PROTOCOLS:
        raise ValidationError(f"{protocol.value} is not managed by Xray")
    if port is not None and not 1 <= port <= 65535:
        raise ValidationError("the inbound port must be between 1 and 65535")
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    engine = context.engine()
    tag = engine.tag_for(protocol)
    try:
        existing = engine.inbound(protocol)
    except DeizzenError:
        existing = None
    configured_port = engine.port_for(protocol)
    target_port = port if port is not None else (existing.port if existing else configured_port)
    changing_port = existing is not None and existing.port != target_port
    unit_state = _xray_unit_state(context)
    if restart and unit_state is ServiceState.NOT_INSTALLED:
        raise ValidationError(
            f"{context.config.xray_unit} is not installed; install the engine first "
            "with 'deizzen provision xray --download'"
        )
    if not context.dry_run and (existing is None or changing_port):
        reading = check_ports([target_port])[0]
        if reading.in_use:
            raise ValidationError(
                f"port {target_port} is already listening; DEIZZEN will not add an inbound "
                "that conflicts with an existing service. Choose another port with "
                f"'deizzen xray setup {protocol.value} --port <free-port>'."
            )
    if context.dry_run:
        action = "move" if changing_port else "add"
        return (
            f"DRY RUN: would {action} inbound {tag} on port {target_port} for "
            f"{protocol.label}; no configuration was written and no service was restarted."
        )
    transaction = engine.stage_setup(protocol, port)
    setting_key = f"xray_{protocol.value}_port"
    wrote_setting = False
    if port is not None and port != configured_port:
        write_setting(context.config, setting_key, port)
        wrote_setting = True
    try:
        engine.commit(transaction)
    except Exception:
        if wrote_setting:
            with contextlib.suppress(Exception):
                write_setting(context.config, setting_key, configured_port)
        raise
    activated = ""
    try:
        unchanged_and_running = (
            existing is not None
            and not transaction.changed
            and unit_state is ServiceState.RUNNING
            and check_ports([target_port])[0].in_use
        )
        if unchanged_and_running:
            # The file is already what setup would write and the listener is
            # live. Restarting here would disconnect every proxy client for no
            # change at all.
            activated = "already configured and listening; nothing changed"
        elif unit_state is ServiceState.RUNNING and not changing_port and existing is None:
            try:
                engine.add_inbound_live(protocol)
            except DeizzenError as exc:
                # The API is not reachable or the engine refused the live add.
                # A restart is the fallback; it is reported, never hidden.
                log.warning("live inbound add failed, restarting instead: %s", exc)
            else:
                activated = (
                    "added to the running engine through the API; no client was disconnected"
                )
        if not activated and (unit_state is ServiceState.RUNNING or restart):
            result = context.runner.run(
                Command.of(
                    "systemctl",
                    "restart",
                    context.config.xray_unit,
                    description="activate the validated Xray configuration",
                    env={"LC_ALL": "C"},
                )
            )
            if not result.ok:
                raise BackendError(
                    f"the configuration was valid but {context.config.xray_unit} did not "
                    f"restart: {result.output() or 'systemctl restart failed'}"
                )
            state = _xray_unit_state(context)
            if state is not ServiceState.RUNNING:
                raise BackendError(
                    f"{context.config.xray_unit} is {state.value} after the restart; "
                    "the new configuration was not activated"
                )
            activated = f"activated by restarting {context.config.xray_unit}"
        if not activated and unit_state is ServiceState.NOT_INSTALLED:
            activated = (
                "configuration saved, but the engine is not installed; install it with "
                "'deizzen provision xray --download'"
            )
        elif not activated:
            activated = (
                "configuration saved; the engine is not running. Start it with "
                f"'systemctl start {context.config.xray_unit}'"
            )
        if activated.startswith(("added", "activated")) and not _wait_for_listener(target_port):
            raise VerificationError(
                f"the configuration was applied but nothing is listening on port {target_port}; "
                "the inbound was rolled back"
            )
    except Exception:
        # Put the previous file and the previous engine back. A failed activation
        # must not leave the database or the running service on a half-applied
        # configuration.
        with contextlib.suppress(Exception):
            if activated.startswith("added to the running engine"):
                engine.remove_inbound_live(protocol)
        with contextlib.suppress(Exception):
            engine.restore(transaction)
        if wrote_setting:
            with contextlib.suppress(Exception):
                write_setting(context.config, setting_key, configured_port)
        with contextlib.suppress(Exception):
            # A unit that this command started must also be restored: the
            # pre-change state alone is not enough.
            if (
                unit_state is ServiceState.RUNNING
                or _xray_unit_state(context) is ServiceState.RUNNING
            ):
                context.runner.run(
                    Command.of(
                        "systemctl",
                        "restart",
                        context.config.xray_unit,
                        description="restore the previous Xray configuration",
                        env={"LC_ALL": "C"},
                    )
                )
        raise
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action=f"xray.setup.{protocol.value}",
            target=tag,
            outcome="success",
            detail=f"inbound {tag} on port {target_port}; {activated}",
            when=context.now,
        )
    if wrote_setting:
        context.config = Config.load(context.config.paths.config_file)
    lines = [
        f"{protocol.label} inbound {tag} is configured on port {target_port} and validated.",
        activated,
    ]
    if port is not None:
        lines.append(f"xray_{protocol.value}_port is now {port}.")
    lines.append(
        "Verify the live listener and statistics with 'deizzen xray verify'."
        if not activated.startswith("configuration saved")
        else "Run 'deizzen xray verify' after the engine starts."
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Settings and records
# --------------------------------------------------------------------------- #


def domain_show(context: AppContext) -> str:
    return context.config.primary_domain or "No primary domain configured."


# --------------------------------------------------------------------------- #
# Backup and restore
# --------------------------------------------------------------------------- #


def backup_manager(context: AppContext) -> BackupManager:
    return BackupManager(
        config=context.config,
        database=context.database,
        clock=lambda: context.now,
        actor=context.actor,
    )


def create_backup(
    context: AppContext,
    label: str = "",
    include_secrets: bool = True,
) -> BackupResult | str:
    """Write a backup; a dry run says what would be written instead."""
    if context.dry_run:
        return (
            "DRY RUN: no backup was written. It would contain the database, "
            f"configuration{', protocol credentials' if include_secrets else ''}, "
            "managed Xray configuration and DEIZZEN systemd units."
        )
    context.require_privileges(Permission.BACKUP_CREATE)
    context.migrate()
    return backup_manager(context).create(label=label, include_secrets=include_secrets)


def list_backups(context: AppContext) -> str:
    entries = backup_manager(context).list_entries()
    if not entries:
        return f"No DEIZZEN backups in {backup_manager(context).directory}."
    lines = [f"{'BACKUP':<34}  {'CREATED':<20}  {'SIZE':<10}  {'SCHEMA':<6}  {'SECRETS':<8}  STATE"]
    for entry in entries:
        created = format_local(entry.created_at, context.config.tz) if entry.created_at else "-"
        lines.append(
            f"{entry.path.name:<34}  {created:<20}  {_size_label(entry.size_bytes):<10}  "
            f"{entry.schema_version:<6}  {('yes' if entry.includes_secrets else 'no'):<8}  "
            f"{entry.problem or 'valid'}"
        )
    return "\n".join(lines)


def _size_label(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"  # pragma: no cover - unreachable


def verify_backup(context: AppContext, selector: str | None = None) -> Verification:
    return backup_manager(context).verify(selector)


def restore_backup(
    context: AppContext,
    selector: str | None = None,
    *,
    database_only: bool = False,
    safety: bool = True,
) -> RestoreResult | str:
    """Restore a verified archive; the caller is responsible for confirmation."""
    if context.dry_run:
        verification = verify_backup(context, selector)
        return (
            "DRY RUN: the archive is valid and nothing was restored.\n"
            + verification.summary()
            + "\nA real restore replaces live files and keeps a safety copy first."
        )
    context.require_privileges(Permission.BACKUP_RESTORE)
    result = backup_manager(context).restore(selector, database_only=database_only, safety=safety)
    missing = _missing_linux_accounts(context)
    if missing:
        result = replace(
            result,
            notes=result.notes
            + (
                "active SSH accounts without a Linux user after this restore: "
                + ", ".join(missing)
                + "; recreate or remove them deliberately",
            ),
        )
    return result


def _missing_linux_accounts(context: AppContext) -> list[str]:
    """Managed SSH accounts whose Linux user is absent from the host."""
    with context.database.session() as connection:
        rows = connection.execute(
            "SELECT username FROM accounts WHERE protocol = 'ssh' AND status = 'active'"
        ).fetchall()
    missing: list[str] = []
    for row in rows:
        username = str(row["username"])
        try:
            if context.lookup(username) is None:
                missing.append(username)
        except Exception:  # noqa: BLE001 - a lookup failure is not proof of absence
            continue
    return sorted(missing)


def backup_entry(context: AppContext, selector: str | None = None) -> BackupEntry:
    manager = backup_manager(context)
    return manager.entry(manager.resolve(selector))


def welcome_manager(context: AppContext) -> welcome.WelcomeManager:
    return welcome.WelcomeManager(
        context.config,
        context.runner,
        dry_run=context.dry_run,
    )


def welcome_status_text(context: AppContext) -> str:
    status = welcome_manager(context).status()
    lines = ["💬 SSH WELCOME BANNER"]
    configured = "yes" if status.configured else "no (set one with 'deizzen welcome set')"
    lines.append(f"Configured : {configured}")
    lines.append(f"Drop-in    : {status.drop_in_present and 'present' or 'absent'}")
    lines.append(f"Banner file: {status.banner_present and 'present' or 'absent'}")
    lines.append(f"Effective  : {status.effective_banner or 'not reported'}")
    if status.active:
        lines.append("State      : ACTIVE for SSH logins")
    elif status.detail:
        lines.append(f"State      : UNKNOWN ({status.detail})")
    else:
        lines.append("State      : INACTIVE")
    lines.append(
        "Scope      : SSH logins only. VLESS, VMess and Trojan clients do not display "
        "an SSH banner."
    )
    return "\n".join(lines)


def welcome_preview(context: AppContext, message: str | None = None) -> str:
    rendered = welcome_manager(context).preview(message)
    return (
        "SSH WELCOME PREVIEW (shown by sshd before authentication)\n"
        + rendered
        + "\n\nThis is the static SSH banner. Proxy clients do not display it."
    )


def welcome_set(context: AppContext, message: str, path: Path | None = None) -> str:
    """Apply a validated banner first, then save the message."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = welcome_manager(context)
    previous = context.config.welcome_message
    change = manager.apply(message)
    if context.dry_run:
        return change.summary()
    try:
        write_setting(context.config, "welcome_message", message.strip("\n"), path=path)
        context.config = replace(context.config, welcome_message=message.strip("\n") or None)
    except Exception:
        # Do not leave the host showing a message the configuration does not
        # record. Removing the managed files is the safe rollback.
        with contextlib.suppress(DeizzenError):
            manager.disable()
        raise
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="welcome.apply",
            target=str(manager.paths.banner),
            outcome="success",
            detail=f"previous message {'present' if previous else 'absent'}",
            when=context.now,
        )
    return change.summary() + "\nSaved the message in deizzen.yaml."


def welcome_disable(context: AppContext) -> str:
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    change = welcome_manager(context).disable()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="welcome.disable",
                target=str(welcome_manager(context).paths.drop_in),
                outcome="success",
                detail="managed SSH banner removed; saved message kept",
                when=context.now,
            )
    return change.summary()


def welcome_clear(context: AppContext, path: Path | None = None) -> str:
    """Remove the banner and forget the saved message."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = welcome_manager(context)
    change = manager.disable()
    if context.dry_run:
        return change.summary() + " DRY RUN: the saved message would also be cleared."
    write_setting(context.config, "welcome_message", None, path=path)
    context.config = replace(context.config, welcome_message=None)
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="welcome.clear",
            target=str(manager.paths.drop_in),
            outcome="success",
            detail="managed SSH banner removed and saved message cleared",
            when=context.now,
        )
    return change.summary() + "\nCleared the saved welcome message."


def domain_set(context: AppContext, domain: str, path: Path | None = None) -> str:
    """Save a new primary domain and compare it with the host address.

    DEIZZEN resolves the name for a report, never changes a DNS record.
    """
    value = validate_domain(domain)
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    previous = context.config.primary_domain or "(none)"
    write_setting(context.config, "primary_domain", value, path=path)
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="config.domain_set",
            target=value,
            outcome="success",
            detail=f"primary domain changed from {previous} to {value}",
            when=context.now,
        )
    context.config = Config.load(context.config.paths.config_file)
    ipv4 = primary_ip(context.runner)
    ipv6 = primary_ipv6(context.runner)
    expected = [value for value in (ipv4.value, ipv6.value) if value]
    lines = [f"Primary domain set to {value}."]
    if expected:
        lines.append("Local address(es): " + ", ".join(expected) + ".")
        result = check_domain(value, expected)
        lines.append(result.summary())
        if result.answer.value == "unresolved":
            lines.append(
                "The domain may take time to propagate. DEIZZEN does not change DNS; "
                "check 'deizzen domain check' after creating the record."
            )
    else:
        lines.append("Could not determine the local primary address; check DNS manually.")
    return "\n".join(lines)


def domain_check(context: AppContext) -> str:
    """Resolve the configured domain and compare it with this host's address."""
    domain = context.config.primary_domain
    if not domain:
        return "No primary domain configured; run 'deizzen domain set <name>' first."
    ipv4 = primary_ip(context.runner)
    ipv6 = primary_ipv6(context.runner)
    expected = [value for value in (ipv4.value, ipv6.value) if value]
    result = check_domain(domain, expected)
    return result.summary()


def nginx_manager(context: AppContext) -> nginx.NginxManager:
    return nginx.NginxManager(context.config, context.runner, dry_run=context.dry_run)


def nginx_status_text(context: AppContext) -> str:
    status = nginx_manager(context).status()
    lines = ["🛡 NGINX TLS FRONT END"]
    if not status.configured or status.settings is None:
        lines.append(f"State       : NOT CONFIGURED ({status.detail})")
        lines.append(
            "Set nginx_enabled, ssh_ws_port, ssh_ws_relay_port and a primary domain, "
            "then run 'deizzen nginx apply'."
        )
        return "\n".join(lines)
    settings = status.settings
    lines.extend(
        [
            f"State       : {status.state_label}",
            f"Site        : {settings.site}",
            f"Enabled     : {'yes' if status.enabled_present else 'no'}",
            f"Public port : {settings.public_port}{' (TLS)' if settings.tls else ' (plain HTTP)'}",
            f"Relay       : {settings.relay_host}:{settings.relay_port}{settings.path}",
            f"Server name : {settings.domain}",
            f"Config test : {'accepted' if status.config_valid else 'rejected'}",
            f"Included    : {'yes' if status.included else 'no'}",
        ]
    )
    if status.service is not None:
        lines.append(f"Service     : {status.service.state.value}")
    if status.detail:
        lines.append(f"Detail      : {status.detail}")
    if settings.tls:
        tls = status.tls or nginx.check_tls(settings.cert, settings.key, context.runner)
        lines.extend(["", *tls.summary().splitlines()])
    else:
        lines.append("TLS         : not configured; traffic is plain HTTP")
    return "\n".join(lines)


def nginx_apply(context: AppContext) -> str:
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = nginx_manager(context)
    change = manager.apply()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="nginx.apply",
                target=str(manager.settings().site),
                outcome="success",
                detail=f"public {manager.settings().public_port} -> relay "
                f"{manager.settings().relay_host}:{manager.settings().relay_port}",
                when=context.now,
            )
    return change.summary()


def nginx_remove(context: AppContext) -> str:
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = nginx_manager(context)
    change = manager.remove()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="nginx.remove",
                target=str(manager.settings().site),
                outcome="success",
                detail="managed site and symlink removed; no other site was changed",
                when=context.now,
            )
    return change.summary()


def tls_issue(
    context: AppContext,
    *,
    domain: str | None = None,
    email: str = "",
    webroot: Path | None = None,
    services: str = "both",
    staging: bool = False,
    standalone: bool = False,
) -> str:
    """Issue one ACME certificate through the host's certbot installation."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    result = issue_certificate(
        context.config,
        context.runner,
        domain=domain,
        email=email,
        webroot=webroot,
        services=services,
        staging=staging,
        dry_run=context.dry_run,
        standalone=standalone,
    )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="tls.issue",
                target=result.domain,
                outcome="success",
                detail=f"certificate={result.cert}; services={services}",
                when=context.now,
            )
    return result.render()


def tls_renew(
    context: AppContext,
    *,
    domain: str | None = None,
    services: str = "both",
) -> str:
    """Renew one ACME certificate and deploy it through the validated path."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    result = renew_certificate(
        context.config,
        context.runner,
        domain=domain,
        services=services,
        dry_run=context.dry_run,
    )
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="tls.renew",
                target=result.domain,
                outcome="success",
                detail=f"certificate={result.cert}; services={services}",
                when=context.now,
            )
    return result.render()


def tls_status_text(context: AppContext) -> str:
    cert = context.config.nginx_tls_cert
    key = context.config.nginx_tls_key
    if cert is None or key is None:
        return (
            "No Nginx TLS certificate is configured.\n"
            "Issue one with 'deizzen tls issue --email <address> --webroot <dir>' (certbot "
            "must be installed), or set nginx_tls_cert and nginx_tls_key for an existing pair."
        )
    reading = nginx.check_tls(cert, key, context.runner)
    return reading.summary() + (
        "\nDEIZZEN reports certificate state and deploys the paths through the managed "
        "Nginx site. Renew with 'deizzen tls renew' or your existing ACME automation."
    )


def dropbear_manager(context: AppContext) -> dropbear.DropbearManager:
    """The managed Dropbear daemon for this installation."""
    return dropbear.DropbearManager(
        context.config,
        context.runner,
        dry_run=context.dry_run,
        unit_dir=context.config.paths.systemd_dir,
    )


def dropbear_status_text(context: AppContext) -> str:
    """Read-only status of the second SSH daemon and its honest limits."""
    return dropbear.status_text(context.config, dropbear_manager(context))


def dropbear_install(context: AppContext) -> str:
    """Install or update the managed Dropbear unit after validating its port."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = dropbear_manager(context)
    port, _ = resolved_ssh_port(context)
    change = manager.install(ssh_port=port)
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="dropbear.install",
                target=manager.settings().unit,
                outcome="success",
                detail=manager.settings().label(),
                when=context.now,
            )
    return change.summary()


def dropbear_restart(context: AppContext) -> str:
    """Restart the managed Dropbear unit and prove its banner comes back."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = dropbear_manager(context)
    change = manager.restart()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="dropbear.restart",
                target=manager.settings().unit,
                outcome="success",
                detail=manager.settings().label(),
                when=context.now,
            )
    return change.summary()


def dropbear_set_port(context: AppContext, value: str) -> str:
    """Change the Dropbear port with a unit and configuration rollback."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("the Dropbear port must be a number between 1 and 65535") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("the Dropbear port must be between 1 and 65535")
    config = context.config
    old_port = config.dropbear_port
    if port == old_port:
        return f"Dropbear already uses port {port}; nothing changed."
    proposed = replace(config, dropbear_port=port)
    # Validate the role conflicts and the listener before writing anything.
    dropbear.DropbearSettings.from_config(proposed)
    if context.dry_run:
        return (
            f"DRY RUN: would set dropbear_port from {old_port} to {port}, rewrite the "
            "managed unit and restart the daemon; no file or service was changed."
        )
    manager = dropbear.DropbearManager(
        proposed,
        context.runner,
        unit_dir=config.paths.systemd_dir,
    )
    change = manager.install(ssh_port=resolved_ssh_port(context)[0])
    try:
        write_setting(config, "dropbear_port", port)
    except Exception:
        with contextlib.suppress(Exception):
            previous = dropbear.DropbearManager(
                config,
                context.runner,
                unit_dir=config.paths.systemd_dir,
            )
            previous.install()
        raise
    with context.database.session() as connection:
        AuditLog(connection, config.environment).record(
            actor=context.actor,
            action="dropbear.set_port",
            target=str(port),
            outcome="success",
            detail=f"Dropbear port changed from {old_port} to {port}",
            when=context.now,
        )
    context.config = Config.load(config.paths.config_file)
    return change.summary() + f"\nDropbear port changed from {old_port} to {port}."


def dropbear_remove(context: AppContext) -> str:
    """Stop and remove only the DEIZZEN-owned Dropbear unit, keeping keys."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = dropbear_manager(context)
    change = manager.remove()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="dropbear.remove",
                target=manager.settings().unit,
                outcome="success",
                detail="unit and environment file removed; host keys kept",
                when=context.now,
            )
    return change.summary()


def relay_manager(context: AppContext) -> relay.RelayManager:
    """The relay manager for this installation, with the configured ports."""
    return relay.RelayManager(
        context.config,
        context.runner,
        dry_run=context.dry_run,
        unit_dir=context.config.paths.systemd_dir,
        python=relay.relay_python(),
    )


def relay_status_text(context: AppContext) -> str:
    """Real unit and listener state, without touching either."""
    status = relay_manager(context).status()
    lines = ["🔌 SSH-WEBSOCKET RELAY"]
    if not status.configured or status.settings is None:
        lines.append(f"State       : NOT CONFIGURED ({status.detail})")
        lines.append("To configure it without guessing at port ownership:")
        lines.append("  1. deizzen ssh-port ws-add 10022 --yes   # loopback sshd listener")
        lines.append("  2. deizzen relay set-port 8080           # public port + managed unit")
        lines.append("  3. deizzen relay status")
        return "\n".join(lines)
    settings = status.settings
    lines.extend(
        [
            f"State       : {status.state_label}",
            f"Unit        : {relay.UNIT}",
            f"Listen      : {settings.bind}:{settings.port}{settings.path}",
            f"Target      : {settings.target}",
            f"Public port : {context.config.ssh_ws_port}",
        ]
    )
    if status.service is not None:
        lines.append(f"Service     : {status.service.state.value} ({status.service.detail})")
    if status.listening is not None:
        lines.append(f"Socket      : {status.listening.summary()}")
    target = check_ports([settings.target_port])[0]
    lines.append(f"Target      : {target.summary()}")
    if not status.running:
        lines.append(
            "The relay is not active. SSH-WS payloads are reference text until it is running."
        )
    return "\n".join(lines)


def relay_install(context: AppContext) -> str:
    """Install or update the relay unit after validating its settings."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = relay_manager(context)
    change = manager.install()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="relay.install",
                target=relay.UNIT,
                outcome="success",
                detail=manager.settings().label(),
                when=context.now,
            )
    return change.summary()


def relay_restart(context: AppContext) -> str:
    """Restart the relay and prove its listener came back."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = relay_manager(context)
    change = manager.restart()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="relay.restart",
                target=relay.UNIT,
                outcome="success",
                detail=manager.settings().label(),
                when=context.now,
            )
    return change.summary()


def relay_configure(
    context: AppContext,
    *,
    port: str | int | None = None,
    listener_port: str | int | None = None,
    bind: str | None = None,
    path: str | None = None,
) -> str:
    """Set the relay ports, bind address and path in one validated change.

    All four values belong together: changing the target listener without the
    unit (or the path without a restart) leaves a relay that answers on the old
    URL. The unit is rewritten only when it already exists; a failed apply puts
    the previous configuration and sshd listener back and reinstalls the old
    unit, so a partial change cannot be left behind.
    """
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    if port is None and listener_port is None and bind is None and path is None:
        raise ValidationError(
            "nothing to configure; pass at least one of --port, --listener-port, --bind or --path"
        )
    config = context.config

    def number(value: str | int | None, label: str, current: int | None) -> int | None:
        if value is None:
            return current
        try:
            parsed = int(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"{label} must be a number between 1 and 65535") from exc
        if not 1 <= parsed <= 65535:
            raise ValidationError(f"{label} must be between 1 and 65535")
        return parsed

    public = number(port, "the relay port", config.ssh_ws_port)
    listener = number(listener_port, "the relay listener port", config.ssh_ws_listener_port)
    selected_bind = bind if bind is not None else config.ssh_ws_bind
    selected_path = path if path is not None else config.ssh_ws_path
    if public is None or listener is None:
        raise ValidationError(
            "the relay needs both ssh_ws_port and ssh_ws_listener_port; supply the missing "
            "value with --port and --listener-port"
        )
    old_public = config.ssh_ws_port
    old_listener = config.ssh_ws_listener_port
    old_relay = config.ssh_ws_relay_port
    old_values: dict[str, object] = {
        "ssh_ws_port": old_public,
        "ssh_ws_listener_port": old_listener,
        "ssh_ws_bind": config.ssh_ws_bind,
        "ssh_ws_path": config.ssh_ws_path,
        "ssh_ws_relay_port": old_relay,
    }
    if config.nginx_enabled and public != old_public:
        raise ValidationError(
            "Nginx owns the public port while nginx_enabled is true; change its listen "
            "port and ssh_ws_port together, then run 'deizzen nginx apply'"
        )
    if public != old_public and old_relay is not None and old_relay != old_public:
        raise ValidationError(
            f"the relay listens on ssh_ws_relay_port {old_relay}, not the public port "
            f"{old_public}; change ssh_ws_relay_port in deizzen.yaml and reinstall the "
            "relay before changing the public port"
        )
    if public == old_public:
        new_relay = old_relay
    elif old_relay is None or old_relay == old_public:
        new_relay = public
    else:  # pragma: no cover - guarded above
        new_relay = old_relay
    proposed = replace(
        config,
        ssh_ws_port=public,
        ssh_ws_listener_port=listener,
        ssh_ws_bind=selected_bind,
        ssh_ws_path=selected_path,
        ssh_ws_relay_port=new_relay,
    )
    relay.RelaySettings.from_config(proposed)
    if public != old_public and check_ports([public])[0].in_use:
        raise ValidationError(
            f"port {public} is already listening; stop the service that owns it or choose "
            "another port"
        )
    listener_changed = listener != old_listener
    if listener_changed and check_ports([listener])[0].in_use:
        raise ValidationError(
            f"listener port {listener} is already listening; stop that service or choose "
            "another port"
        )
    unit_exists = (config.paths.systemd_dir / relay.UNIT).is_file()
    if context.dry_run:
        changes = []
        for label, before, after in (
            ("public port", old_public, public),
            ("listener port", old_listener, listener),
            ("bind", config.ssh_ws_bind, selected_bind),
            ("path", config.ssh_ws_path, selected_path),
        ):
            if before != after:
                changes.append(f"{label} {before} -> {after}")
        return (
            "DRY RUN: would set "
            + "; ".join(changes)
            + (", rewrite and restart the relay unit" if unit_exists else ", save deizzen.yaml")
        )

    manager = ssh_port_manager(context)
    values: dict[str, object] = {
        "ssh_ws_port": public,
        "ssh_ws_listener_port": listener,
        "ssh_ws_bind": selected_bind,
        "ssh_ws_path": selected_path,
    }
    if public != old_public and new_relay != old_relay:
        values["ssh_ws_relay_port"] = new_relay
    config_written = False

    def restore() -> None:
        if listener_changed:
            with contextlib.suppress(Exception):
                if old_listener is None:
                    manager.remove_ws_listener(listener)
                else:
                    manager.add_ws_listener(old_listener)
        if config_written:
            with contextlib.suppress(Exception):
                write_settings(config, old_values)
        if unit_exists:
            with contextlib.suppress(Exception):
                relay.RelayManager(
                    config,
                    context.runner,
                    unit_dir=config.paths.systemd_dir,
                    python=relay.relay_python(),
                ).install()

    try:
        if listener_changed:
            manager.add_ws_listener(listener)
        write_settings(config, values)
        config_written = True
        context.config = Config.load(config.paths.config_file)
        if unit_exists:
            relay_install(context)
    except Exception:
        restore()
        context.config = Config.load(config.paths.config_file)
        raise
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="relay.configure",
            target=relay.UNIT,
            outcome="success",
            detail=(
                f"public={public}; listener=127.0.0.1:{listener}; "
                f"bind={selected_bind}; path={selected_path}"
            ),
            when=context.now,
        )
    context.config = Config.load(config.paths.config_file)
    return (
        f"Relay configuration saved: public {public}, listener 127.0.0.1:{listener}, "
        f"bind {selected_bind}, path {selected_path}."
        + (
            " The unit was rewritten and restarted."
            if unit_exists
            else " Install it with 'deizzen relay install'."
        )
    )


def relay_set_port(context: AppContext, value: str) -> str:
    """Change the public SSH-WS port with a configuration and unit rollback."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("the relay port must be a number between 1 and 65535") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("the relay port must be between 1 and 65535")
    config = context.config
    if config.nginx_enabled:
        raise ValidationError(
            "Nginx owns the public port while nginx_enabled is true; change ssh_ws_port "
            "and nginx's listen port together, then run 'deizzen nginx apply'"
        )
    old_port = config.ssh_ws_port
    old_relay = config.ssh_ws_relay_port
    if port == old_port:
        return f"The relay already uses port {port}; nothing changed."
    if old_relay is not None and old_relay != old_port:
        raise ValidationError(
            f"the relay listens on ssh_ws_relay_port {old_relay}, not the public port "
            f"{old_port}; change ssh_ws_relay_port in deizzen.yaml and reinstall the relay "
            "before changing the public port"
        )
    if check_ports([port])[0].in_use:
        raise ValidationError(
            f"port {port} is already listening; stop the service that owns it or choose "
            "another port"
        )
    new_relay = old_relay
    if old_relay is None or old_relay == old_port:
        new_relay = port
    proposed = replace(config, ssh_ws_port=port, ssh_ws_relay_port=new_relay)
    relay.RelaySettings.from_config(proposed)
    if context.dry_run:
        return (
            f"DRY RUN: would set ssh_ws_port from {old_port or 'unset'} to {port}, rewrite "
            "the relay unit and restart deizzen-ssh-ws.service; no file or service was changed."
        )
    manager = relay.RelayManager(
        proposed,
        context.runner,
        unit_dir=config.paths.systemd_dir,
        python=relay.relay_python(),
    )
    change = manager.install()
    # Persist only after the unit has started and its listener was seen.
    wrote_public = False
    try:
        write_setting(config, "ssh_ws_port", port)
        wrote_public = True
        if new_relay != old_relay:
            write_setting(config, "ssh_ws_relay_port", new_relay)
    except Exception:
        # A half-written pair would leave the public port and the relay port
        # disagreeing, so restore both settings before the old unit is rebuilt.
        with contextlib.suppress(Exception):
            if wrote_public:
                write_setting(config, "ssh_ws_port", old_port)
            if new_relay != old_relay:
                write_setting(config, "ssh_ws_relay_port", old_relay)
        previous = relay.RelayManager(
            config,
            context.runner,
            unit_dir=config.paths.systemd_dir,
            python=relay.relay_python(),
        )
        with contextlib.suppress(Exception):
            previous.install()
        raise
    who = context.actor
    with context.database.session() as connection:
        AuditLog(connection, config.environment).record(
            actor=who,
            action="relay.set_port",
            target=str(port),
            outcome="success",
            detail=f"public SSH-WS port changed from {old_port} to {port}",
            when=context.now,
        )
    context.config = Config.load(config.paths.config_file)
    return change.summary() + f"\nRelay public port changed from {old_port} to {port}."


def relay_remove(context: AppContext) -> str:
    """Stop and remove only the DEIZZEN-owned relay unit."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = relay_manager(context)
    change = manager.remove()
    if not context.dry_run:
        with context.database.session() as connection:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="relay.remove",
                target=relay.UNIT,
                outcome="success",
                detail="unit stopped and removed; accounts and usage records were kept",
                when=context.now,
            )
    return change.summary()


def ssh_port_manager(context: AppContext) -> SshdPortManager:
    return SshdPortManager(context.config, context.runner, dry_run=context.dry_run)


def ssh_port_status_text(context: AppContext) -> str:
    status = ssh_port_manager(context).status()
    lines = ["🔑 SSH LISTENER"]
    lines.append(f"Port       : {status.port if status.port is not None else 'not detected'}")
    lines.append(f"Source     : {status.source}")
    lines.append(f"Service    : {status.service_unit or 'not found'}")
    lines.append(f"State      : {status.state_label}")
    if status.detail:
        lines.append(f"Detail     : {status.detail}")
    lines.append("")
    lines.append(
        "Change it with 'deizzen ssh-port set <port>' or More Actions -> SSH SERVICE & PORT. "
        "The current SSH session is not terminated by the reload."
    )
    return "\n".join(lines)


def ssh_set_port(context: AppContext, value: str) -> str:
    """Change the SSH listener with validation, backup and automatic rollback."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    manager = ssh_port_manager(context)
    change = manager.change(value)
    if context.dry_run or change.old_port == change.new_port:
        return change.summary()
    if context.config.ssh_port is not None:
        try:
            write_settings(context.config, {"ssh_port": change.new_port})
        except Exception as exc:
            # Do not leave receipts pointing at a port sshd no longer uses. The
            # manager can still reach the old port because the new one just
            # started, so put the daemon back before reporting the write error.
            with contextlib.suppress(Exception):
                manager.change(change.old_port)
            raise DeizzenError(
                f"the SSH port was changed but deizzen.yaml could not be updated ({exc}); "
                "the previous port was restored"
            ) from exc
        context.config = Config.load(context.config.paths.config_file)
    with context.database.session() as connection:
        backup = str(change.backup_dir) if change.backup_dir else "none"
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="ssh.set_port",
            target=str(change.new_port),
            outcome="success",
            detail=(
                f"SSH port changed from {change.old_port} to {change.new_port}; "
                f"backup={backup}; reloaded={change.reloaded_unit or 'none'}"
            ),
            when=context.now,
        )
    return change.summary()


def ssh_ws_listener_status_text(context: AppContext) -> str:
    """State of the dedicated sshd listener the relay forwards to."""
    configured = context.config.ssh_ws_listener_port
    lines = ["🌐 SSH-WEBSOCKET SSHD LISTENER"]
    if configured is None:
        lines.append("State      : NOT CONFIGURED")
        lines.append(
            "Set ssh_ws_listener_port and run 'deizzen ssh-port ws-add <port>' to create the "
            "second loopback listener. The relay cannot separate SSH-WS bytes without it."
        )
        return "\n".join(lines)
    reading = check_ports([configured])[0]
    base, source = resolved_ssh_port(context)
    lines.extend(
        [
            f"Port       : {configured}",
            f"State      : {'LISTENING' if reading.in_use else 'NOT LISTENING'}",
            f"Direct SSH : {base if base is not None else 'unknown'} ({source or 'not detected'})",
            f"Socket     : {reading.summary()}",
        ]
    )
    if context.config.ssh_ws_port is not None:
        lines.append(f"Relay public port: {context.config.ssh_ws_port}")
    lines.append("")
    lines.append(
        "Add it with 'deizzen ssh-port ws-add <port>'; remove it with "
        "'deizzen ssh-port ws-remove'. The direct SSH listener is never changed by either action."
    )
    return "\n".join(lines)


def ssh_ws_listener_add(context: AppContext, value: str) -> str:
    """Create the dedicated relay listener with sshd validation and rollback."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("the SSH-WS listener port must be a number") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("the SSH-WS listener port must be between 1 and 65535")
    if context.config.ssh_ws_listener_port not in (None, port):
        raise ValidationError(
            "ssh_ws_listener_port already names a different port; update deizzen.yaml "
            "before changing the listener"
        )
    manager = ssh_port_manager(context)
    change = manager.add_ws_listener(port)
    if context.dry_run:
        return change.summary()
    if context.config.ssh_ws_listener_port is None:
        try:
            write_settings(context.config, {"ssh_ws_listener_port": port})
        except Exception as exc:
            with contextlib.suppress(Exception):
                manager.remove_ws_listener(port)
            raise DeizzenError(
                f"the listener was added but deizzen.yaml could not be updated ({exc}); "
                "the listener change was rolled back"
            ) from exc
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="ssh.ws_listener_add",
            target=str(port),
            outcome="success",
            detail=f"dedicated SSH-WS listener added; backup={change.backup_dir or 'none'}",
            when=context.now,
        )
    context.config = Config.load(context.config.paths.config_file)
    return change.summary()


def ssh_ws_listener_remove(context: AppContext) -> str:
    """Remove only the managed relay listener and clear its setting."""
    context.require_privileges(Permission.SETTINGS_WRITE)
    context.migrate()
    port = context.config.ssh_ws_listener_port
    if port is None:
        return "No SSH-WebSocket listener is configured; nothing changed."
    manager = ssh_port_manager(context)
    change = manager.remove_ws_listener(port)
    if context.dry_run:
        return change.summary()
    try:
        write_settings(context.config, {"ssh_ws_listener_port": None})
    except Exception as exc:
        with contextlib.suppress(Exception):
            manager.add_ws_listener(port)
        raise DeizzenError(
            f"the listener was removed but deizzen.yaml could not be updated ({exc}); "
            "the listener was restored"
        ) from exc
    with context.database.session() as connection:
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="ssh.ws_listener_remove",
            target=str(port),
            outcome="success",
            detail=f"dedicated SSH-WS listener removed; backup={change.backup_dir or 'none'}",
            when=context.now,
        )
    context.config = Config.load(context.config.paths.config_file)
    return change.summary()


def port_report(context: AppContext) -> str:
    """Report the ports DEIZZEN cares about, without stopping anything."""
    wanted = {
        "SSH": resolved_ssh_port(context)[0] or 22,
        "SSH-WS relay": context.config.ssh_ws_port or 80,
        "Xray Trojan": context.config.xray_trojan_port,
        "Xray VLESS": context.config.xray_vless_port,
        "Xray VMess": context.config.xray_vmess_port,
    }
    if context.config.nginx_enabled:
        wanted["Nginx TLS"] = context.config.nginx_port
    if context.config.dropbear_port:
        wanted["Dropbear"] = context.config.dropbear_port
    checks = check_ports(wanted.values())
    lines = ["Port   Service        State"]
    for (label, port), reading in zip(wanted.items(), checks, strict=True):
        lines.append(f"{port:<6} {label:<14} {reading.summary().split(': ', 1)[1]}")
    used = [check for check in checks if check.in_use]
    lines.append("")
    if used:
        lines.append(
            "Ports already listening are owned by an existing service. DEIZZEN did not "
            "stop or change it."
        )
    else:
        lines.append("No conflict was detected on these ports.")
    return "\n".join(lines)


def recent_audit(context: AppContext, limit: int = 20) -> str:
    context.migrate()
    with context.database.session() as connection:
        events = AuditLog(connection, context.config.environment).recent(limit)
    if not events:
        return "No administrative actions recorded yet."
    lines = [f"{'WHEN':<20}  {'ACTOR':<12}  {'ACTION':<22}  {'TARGET':<16}  RESULT"]
    for event in events:
        lines.append(
            f"{format_local(event.occurred_at, context.config.tz):<20}  {event.actor:<12}  "
            f"{event.action:<22}  {event.target:<16}  {event.outcome}"
        )
    return "\n".join(lines)


def recent_operations(context: AppContext, limit: int = 20) -> str:
    """The per-attempt records written by every account operation."""
    context.migrate()
    with context.database.session() as connection:
        rows = OperationLog(connection).recent(limit)
    if not rows:
        return "No account operations recorded yet."
    lines = [f"{'WHEN':<20}  {'ACCOUNT':<14}  {'ACTION':<16}  {'RESULT':<10}  DETAIL"]
    for row in rows:
        when = format_local(parse_timestamp(str(row["started_at"])), context.config.tz)
        marker = " (dry-run)" if row["dry_run"] else ""
        lines.append(
            f"{when:<20}  {row['username']:<14}  {row['action']:<16}  "
            f"{row['result']:<10}  {marker}{row['detail']}"
        )
    return "\n".join(lines)


def migration_status(context: AppContext) -> str:
    existing = context.database.version() if context.database.path.exists() else 0
    latest = migrations.latest_version()
    state = "up to date" if existing == latest else "migration required"
    return f"Database {context.database.path}: schema {existing}/{latest} ({state})"


def migrate(context: AppContext) -> str:
    context.require_privileges(Permission.MAINTENANCE_WRITE)
    report = context.database.migrate()
    if not report.changed:
        return f"Database already at schema version {report.version}; nothing to do."
    applied = ", ".join(str(version) for version in report.applied)
    return f"Applied migration(s) {applied}; schema is now version {report.version}."


def _expiry_or_raise(expiry: str, today: date | None = None) -> date | None:
    reference = today or date.today()
    value = parse_expiry(expiry, reference)
    if value is not None and value <= reference:
        raise ValidationError("expiry date must be in the future")
    return value


# --------------------------------------------------------------------------- #
# Administrators and login
# --------------------------------------------------------------------------- #


def login(context: AppContext, username: str, password: str) -> Admin:
    """Verify one administrator and start a short-lived session."""
    return auth.login(context, username, password)


def logout(context: AppContext) -> str:
    auth.logout(context)
    return "Logged out."


def current_admin(context: AppContext) -> Admin | None:
    return auth.current(context)


def login_status(context: AppContext) -> str:
    if not auth.configured(context):
        return (
            "No DEIZZEN administrator is configured. Host sudo access is the only gate. "
            "Create the first one with 'deizzen admin add <name> --role owner'."
        )
    admin = current_admin(context)
    if admin is None:
        return "No active administrator session for this actor; run 'deizzen login'."
    return f"Signed in as {admin.label()}; the session expires after {auth.SESSION_TTL}."


def list_admins(context: AppContext) -> str:
    context.migrate()
    auth.require(context, Permission.DIAGNOSE)
    connection = context.database.connect()
    try:
        admins = auth.AdminRepository(connection).list()
    finally:
        connection.close()
    if not admins:
        return "No DEIZZEN administrators configured."
    lines = [f"{'ADMIN':<20}  {'ROLE':<10}  {'STATE':<9}  {'LAST LOGIN':<20}  CREATED"]
    for admin in admins:
        last = format_local(admin.last_login_at, context.config.tz) if admin.last_login_at else "-"
        lines.append(
            f"{admin.username:<20}  {admin.role.value:<10}  "
            f"{'disabled' if admin.disabled else 'enabled':<9}  {last:<20}  "
            f"{format_local(admin.created_at, context.config.tz)}"
        )
    return "\n".join(lines)


def add_admin(context: AppContext, username: str, role: str, password: str) -> Admin:
    """Create an administrator; the first one is the only bootstrap command."""
    context.migrate()
    context.require_privileges(Permission.ADMIN_MANAGE)
    try:
        parsed = Role(role)
    except ValueError as exc:
        raise ValidationError(
            f"unknown role {role!r}; use owner, admin, operator or viewer"
        ) from exc
    connection = context.database.connect()
    try:
        repository = auth.AdminRepository(connection)
        admin = repository.create(username, parsed, password, context.now)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="admin.create",
            target=username,
            outcome="success",
            detail=f"role={parsed.value}",
            when=context.now,
        )
        connection.commit()
    finally:
        connection.close()
    return admin


def change_admin_password(context: AppContext, username: str, password: str) -> Admin:
    context.migrate()
    admin = current_admin(context)
    if admin is None or admin.username != username:
        context.require_privileges(Permission.ADMIN_MANAGE)
    connection = context.database.connect()
    try:
        repository = auth.AdminRepository(connection)
        updated = repository.set_password(username, password, context.now)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="admin.password",
            target=username,
            outcome="success",
            when=context.now,
        )
        connection.commit()
    finally:
        connection.close()
    return updated


def set_admin_role(context: AppContext, username: str, role: str) -> Admin:
    context.migrate()
    context.require_privileges(Permission.ADMIN_MANAGE)
    try:
        parsed = Role(role)
    except ValueError as exc:
        raise ValidationError(
            f"unknown role {role!r}; use owner, admin, operator or viewer"
        ) from exc
    connection = context.database.connect()
    try:
        repository = auth.AdminRepository(connection)
        target = repository.get(username)
        if target is None:
            raise AuthError(f"no administrator named {username!r}")
        if target.role is Role.OWNER and parsed is not Role.OWNER:
            owners = [
                item
                for item in repository.list()
                if item.role is Role.OWNER and not item.disabled and item.username != username
            ]
            if not owners:
                raise AuthError("the last enabled owner cannot be demoted")
        updated = repository.set_role(username, parsed, context.now)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="admin.role",
            target=username,
            outcome="success",
            detail=f"{target.role.value} -> {parsed.value}",
            when=context.now,
        )
        connection.commit()
    finally:
        connection.close()
    return updated


def set_admin_disabled(context: AppContext, username: str, disabled: bool) -> Admin:
    context.migrate()
    context.require_privileges(Permission.ADMIN_MANAGE)
    connection = context.database.connect()
    try:
        repository = auth.AdminRepository(connection)
        target = repository.get(username)
        if target is None:
            raise AuthError(f"no administrator named {username!r}")
        if disabled and target.role is Role.OWNER:
            owners = [
                item
                for item in repository.list()
                if item.role is Role.OWNER and not item.disabled and item.username != username
            ]
            if not owners:
                raise AuthError("the last enabled owner cannot be disabled")
        updated = repository.set_disabled(username, disabled, context.now)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="admin.disable" if disabled else "admin.enable",
            target=username,
            outcome="success",
            when=context.now,
        )
        connection.commit()
    finally:
        connection.close()
    return updated


def remove_admin(context: AppContext, username: str) -> None:
    context.migrate()
    context.require_privileges(Permission.ADMIN_MANAGE)
    connection = context.database.connect()
    try:
        repository = auth.AdminRepository(connection)
        target = repository.get(username)
        if target is None:
            raise AuthError(f"no administrator named {username!r}")
        if target.role is Role.OWNER:
            owners = [
                item
                for item in repository.list()
                if item.role is Role.OWNER and not item.disabled and item.username != username
            ]
            if not owners:
                raise AuthError("the last enabled owner cannot be removed; add another owner first")
        repository.delete(username)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="admin.remove",
            target=username,
            outcome="success",
            when=context.now,
        )
        connection.commit()
    finally:
        connection.close()


def read_password_from_stdin() -> str:
    data = sys.stdin.read().splitlines()
    if not data:
        raise ValidationError("no password was provided on standard input")
    return data[0]


def prompt_password(
    username: str,
    confirm: bool = True,
    visible: bool = False,
) -> str:
    """Read one password from the terminal.

    Account creation asks for the password exactly once and, in the interactive
    menu, shows the characters while they are typed so the administrator can see
    what will be sent to Linux. Administrator credentials keep the hidden prompt
    and a confirmation. With ``visible`` the terminal is never put into
    no-echo mode, so an interrupted operation cannot leave it there.
    """
    try:
        if visible:
            return input(f"Password for {username}: ")
        password = getpass.getpass(f"Password for {username}: ")
        if confirm:
            again = getpass.getpass("Repeat password: ")
            if password != again:
                raise ValidationError("the passwords do not match")
    except EOFError:
        # Same rule as the menu prompts: end of input leaves without guessing.
        raise SystemExit("end of input, no password was entered") from None
    return password
