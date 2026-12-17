"""Application operations shared by the CLI and the interactive menu.

Both front ends call these functions, so a menu entry and a CLI verb can never
drift apart into two different implementations of the same action.
"""

from __future__ import annotations

import getpass
import os
import sys
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from pathlib import Path

from . import console, migrations, protocols
from .audit import AuditLog, OperationLog
from .config import Config
from .config_writer import write_setting
from .dashboard import DashboardData, DatabaseInfo, render_dashboard
from .database import Database
from .diagnostics import (
    format_checks,
    has_failures,
    run_diagnostics,
    summarise,
)
from .errors import PrivilegeError, ValidationError
from .expiry import expire_due
from .models import Account, AccountStatus, Protocol
from .protocols import ProtocolKey, ProtocolStatus
from .provisioning import SshAccountService
from .receipt import ReceiptContext, account_lines, build_ssh_receipt
from .run import CommandRunner, SubprocessRunner
from .services import ServiceProbe, ServiceState
from .sessions import SessionReading, read_sessions
from .ssh_manager import LookupFn, passwd_lookup, resolve_ssh_port
from .system_monitor import (
    SystemSnapshot,
    collect_snapshot,
    external_interfaces,
    primary_ip,
)
from .timeutil import format_local, parse_timestamp, utcnow
from .traffic import TrafficSummary, record_sample
from .traffic import summarise as summarise_traffic
from .validation import AccountRequest, parse_connections, parse_expiry, validate_domain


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
    dry_run_override: bool = False
    #: True when the caller supplied a fixed clock, which tests do and the menu
    #: does not: the interactive dashboard must show the real time.
    fixed_time: bool = False
    _service: SshAccountService | None = field(default=None, repr=False)

    @classmethod
    def build(
        cls,
        config_path: Path | None = None,
        dry_run: bool = False,
        runner: CommandRunner | None = None,
        actor: str | None = None,
        clock: datetime | None = None,
        lookup: LookupFn = passwd_lookup,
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
            )
        return self._service

    def probe(self) -> ServiceProbe:
        return ServiceProbe(self.runner)

    def migrate(self) -> None:
        self.database.migrate()

    def require_privileges(self) -> None:
        """Refuse a host change when the process cannot make one."""
        if self.dry_run:
            return
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            return
        raise PrivilegeError(
            "changing Linux accounts requires root; re-run with sudo, "
            "or add --dry-run to see the commands that would be executed"
        )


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
    return DashboardData(
        snapshot=snapshot,
        protocols=protocol_statuses(context, sessions),
        sessions=sessions,
        traffic=traffic_summary(context, snapshot=snapshot),
        database=database_info(context),
        now=context.now,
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
        width or console.DEFAULT_WIDTH,
    )


# --------------------------------------------------------------------------- #
# Collection helpers shared by the dashboard, the menu and the reports
# --------------------------------------------------------------------------- #


def resolved_ssh_port(context: AppContext) -> tuple[int | None, str]:
    """The SSH port sshd uses, and where the number came from."""
    if context.config.ssh_port is not None:
        return context.config.ssh_port, "deizzen.yaml"
    reading = resolve_ssh_port(context.config.paths.sshd_config)
    return reading.port, (reading.source if reading.port else "")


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
        # SSH-WS authenticates against the same Linux users, so it reports the
        # same account list instead of inventing a second one.
        ProtocolKey.SSH_WS: accounts,
        ProtocolKey.TROJAN: by_protocol.get(Protocol.TROJAN, 0),
        ProtocolKey.VLESS: by_protocol.get(Protocol.VLESS, 0),
        ProtocolKey.VMESS: by_protocol.get(Protocol.VMESS, 0),
    }
    port, source = resolved_ssh_port(context)
    statuses = protocols.probe_protocols(
        context.config,
        context.probe(),
        accounts=counts,
        ssh_port=port,
        ssh_port_source=source,
    )
    online = _online_accounts(context, reading) if reading.available else None
    return tuple(
        replace(status, sessions=online)
        if status.spec.key is ProtocolKey.SSH and online is not None
        else status
        for status in statuses
    )


def _online_accounts(context: AppContext, sessions: SessionReading) -> int:
    """Sessions that belong to a managed SSH account."""
    known = {account.username for account in context.service().managed_accounts()}
    return sum(1 for session in sessions.sessions if session.user in known)


def diagnostics_report(context: AppContext) -> tuple[str, bool]:
    """Return the rendered checks and whether any of them failed."""
    snapshot = collect_snapshot(context.runner, cpu_interval=0.05)
    checks = run_diagnostics(context.config, context.database, snapshot, context.probe())
    return f"{format_checks(checks)}\n\nSummary: {summarise(checks)}", has_failures(checks)


# --------------------------------------------------------------------------- #
# SSH accounts
# --------------------------------------------------------------------------- #


def receipt_context(context: AppContext) -> ReceiptContext:
    port, source = resolved_ssh_port(context)
    address = primary_ip(context.runner)
    relay = protocols.probe_service(protocols.SSH_WS, context.probe())
    return ReceiptContext(
        host=context.config.receipt_host,
        ip_address=address.value,
        ssh_port=port,
        ssh_ws_port=context.config.ssh_ws_port,
        payload_host=context.config.effective_payload_host,
        # Only sshd_config is a detection; a port set in deizzen.yaml needs no label.
        ssh_port_source="" if context.config.ssh_port is not None else source,
        ssh_ws_active=relay.state is ServiceState.RUNNING,
        ssh_ws_detail=relay.detail or relay.state.value,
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
    context.require_privileges()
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
        )
    return build_ssh_receipt(
        result.account,
        password,
        receipt_context(context),
        context.config.tz,
        context.now,
    )


def list_ssh_accounts(context: AppContext, statuses: list[AccountStatus] | None = None) -> str:
    context.migrate()
    if statuses is None:
        # A deleted account is history, not a managed account; ask for that
        # status explicitly to see the records that were kept for the audit trail.
        statuses = [status for status in AccountStatus if status is not AccountStatus.DELETED]
    accounts = context.service().list_accounts(statuses)
    if not accounts:
        return "No SSH accounts recorded."
    width = max(len("USERNAME"), *(len(account.username) for account in accounts))
    lines = [f"{'USERNAME':<{width}}  {'STATUS':<10}  {'EXPIRES':<12}  {'QUOTA':<12}  MAX"]
    for account in accounts:
        expires = account.expires_on.isoformat() if account.expires_on else "never"
        lines.append(
            f"{account.username:<{width}}  {account.status.value:<10}  {expires:<12}  "
            f"{account.quota_label:<12}  {account.connections_label}"
        )
    return "\n".join(lines)


def account_detail(context: AppContext, username: str) -> str:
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
    width = max(len(label) for label, _ in rows)
    return "\n".join(f"{label:<{width}}  {value}" for label, value in rows)


def renew_ssh_account(context: AppContext, username: str, expiry: str) -> Account:
    context.require_privileges()
    context.migrate()
    today = context.now.astimezone(context.config.tz).date()
    expires_on = _expiry_or_raise(expiry, today)
    return context.service().renew(username, expires_on)


def suspend_ssh_account(context: AppContext, username: str) -> Account:
    context.require_privileges()
    context.migrate()
    return context.service().suspend(username)


def activate_ssh_account(context: AppContext, username: str) -> Account:
    context.require_privileges()
    context.migrate()
    return context.service().activate(username)


def change_ssh_password(context: AppContext, username: str, password: str) -> None:
    context.require_privileges()
    context.migrate()
    context.service().change_password(username, password)


def delete_ssh_account(context: AppContext, username: str, remove_home: bool = True) -> Account:
    context.require_privileges()
    context.migrate()
    return context.service().delete(username, remove_home=remove_home)


def set_connection_limit(context: AppContext, username: str, limit: str | int | None) -> Account:
    """Change one account's simultaneous-login limit, on the host and in the record."""
    context.require_privileges()
    context.migrate()
    account = context.service().set_connection_limit(username, parse_connections(limit))
    return account


def run_expiry_sweep(context: AppContext) -> str:
    context.require_privileges()
    context.migrate()
    report = expire_due(context.service(), now=context.now, tz=context.config.tz)
    if context.dry_run:
        # Nothing was changed on the host, so the report must not claim it was.
        lines = [f"Expiry sweep (dry run, nothing changed): {report.summary()}"]
        lines.extend(f"  would revoke {username}" for username in report.expired)
    else:
        lines = [f"Expiry sweep: {report.summary()}"]
        lines.extend(f"  revoked {username}" for username in report.expired)
    for failure in report.failures:
        lines.append(f"  FAILED {failure.username}: {failure.reason}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Settings and records
# --------------------------------------------------------------------------- #


def domain_show(context: AppContext) -> str:
    return context.config.primary_domain or "No primary domain configured."


def domain_set(context: AppContext, domain: str, path: Path | None = None) -> str:
    """Save a new primary domain and report the address it should point at.

    The returned text asks the operator to confirm the DNS A record: DEIZZEN does
    not perform a resolver lookup in this phase.
    """
    value = validate_domain(domain)
    context.require_privileges()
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
    address = primary_ip(context.runner)
    lines = [f"Primary domain set to {value}."]
    if address.available:
        lines.append(f"Local primary address is {address.value}; confirm the DNS A record matches.")
    else:
        lines.append("Could not determine the local primary address; check DNS manually.")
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


def read_password_from_stdin() -> str:
    data = sys.stdin.read().splitlines()
    if not data:
        raise ValidationError("no password was provided on standard input")
    return data[0]


def prompt_password(username: str, confirm: bool = True) -> str:
    try:
        password = getpass.getpass(f"Password for {username}: ")
        if confirm:
            again = getpass.getpass("Repeat password: ")
            if password != again:
                raise ValidationError("the passwords do not match")
    except EOFError:
        # Same rule as the menu prompts: end of input leaves without guessing.
        raise SystemExit("end of input, no password was entered") from None
    return password
