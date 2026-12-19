"""Genuine lifecycle management for Trojan, VLESS and VMess accounts.

An ORBIT proxy account is an Xray client identity: a mapping row in
``xray_account_map``, a credential in the root-only secret store, and a client
entry in the managed inbound. The Linux user database is not involved. Every
change is staged and validated before the engine is asked to apply it, and a
failure puts the previous configuration and the previous record back.

Names are unique per protocol, not globally: ``alice`` may exist as SSH, VLESS
and Trojan accounts, and none of them is allowed to stand in for another.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from zoneinfo import ZoneInfo

from .accounts import AccountRepository, XrayAccountMapRepository, XrayCounterRepository
from .audit import AuditLog, OperationLog, OperationResult
from .config import Config
from .database import Database
from .errors import (
    AccountExistsError,
    AccountNotFoundError,
    BackendError,
    DeizzenError,
    ValidationError,
)
from .logsetup import get_logger
from .models import (
    QUOTA_SUSPEND_REASON,
    Account,
    AccountStatus,
    Protocol,
    XrayAccountLink,
    ensure_transition,
)
from .proxy_sessions import ProxySessionTerminator, TerminationOutcome
from .timeutil import utcnow
from .validation import (
    format_bytes,
    parse_connections,
    parse_expiry,
    parse_quota_input,
    validate_password,
    validate_username,
)
from .xray import (
    PROXY_PROTOCOLS,
    ConfigTransaction,
    Inbound,
    XrayBackend,
    XrayCredential,
    XrayCredentialStore,
    XrayOnline,
    new_credential,
)

log = get_logger("proxy")


@dataclass(frozen=True)
class ProxyAccountRequest:
    """Validated input for creating one proxy account."""

    protocol: Protocol
    username: str
    expires_on: date | None
    quota_bytes: int | None
    password: str | None = None
    notes: str = ""

    @classmethod
    def build(
        cls,
        protocol: Protocol,
        username: str,
        password: str | None = None,
        expiry: str = "never",
        quota: str = "unlimited",
        notes: str = "",
        today: date | None = None,
        max_connections: str | int | None = None,
    ) -> ProxyAccountRequest:
        if protocol not in PROXY_PROTOCOLS:
            raise ValidationError(f"{protocol.value} is not an Xray proxy protocol")
        name = validate_username(username)
        limit = parse_connections(max_connections)
        if limit is not None:
            raise ValidationError(
                "Xray does not provide a per-account simultaneous connection limit; "
                "refusing to store a limit that would not be enforced"
            )
        if protocol is Protocol.TROJAN:
            if not password:
                # Auto-generate the Trojan password; no password prompt is shown.
                password = secrets.token_urlsafe(18)
            validate_password(password, name)
        reference = today or date.today()
        expires_on = parse_expiry(expiry, reference)
        if expires_on is not None and expires_on <= reference:
            raise ValidationError("expiry date must be in the future")
        return cls(
            protocol=protocol,
            username=name,
            expires_on=expires_on,
            quota_bytes=parse_quota_input(quota),
            password=password if protocol is Protocol.TROJAN else None,
            notes=notes.strip(),
        )


@dataclass(frozen=True)
class ProxyProvisioningResult:
    """Outcome of one proxy account operation."""

    account: Account | None
    credential: XrayCredential | None = field(default=None, repr=False)
    inbound_tag: str = ""
    inbound: Inbound | None = None
    dry_run: bool = False


class XrayAccountService:
    """Create, change and remove proxy accounts in Xray."""

    def __init__(
        self,
        config: Config,
        database: Database,
        engine: XrayBackend,
        actor: str,
        clock: Callable[[], datetime] = utcnow,
        dry_run: bool = False,
        credentials: XrayCredentialStore | None = None,
        terminator: ProxySessionTerminator | None = None,
    ) -> None:
        self._config = config
        self._database = database
        self._engine = engine
        self._actor = actor
        self._clock = clock
        self._dry_run = dry_run
        self._credentials = credentials or XrayCredentialStore(config.paths.secrets_dir / "xray")
        self._terminator = terminator

    # -- reads ------------------------------------------------------------- #

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @property
    def timezone(self) -> ZoneInfo:
        return self._config.tz

    def list_accounts(
        self,
        protocol: Protocol | None = None,
        statuses: Sequence[AccountStatus] | None = None,
    ) -> list[Account]:
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            if protocol is not None:
                return repository.list(protocol, statuses)
            accounts = [
                account
                for member in PROXY_PROTOCOLS
                for account in repository.list(member, statuses)
            ]
            return sorted(
                accounts, key=lambda account: (account.created_at, account.id), reverse=True
            )

    def get_account(self, username: str, protocol: Protocol) -> Account:
        with self._database.session() as connection:
            return AccountRepository(connection).require(username, protocol)

    def find_account(self, username: str, protocol: Protocol) -> Account | None:
        with self._database.session() as connection:
            return AccountRepository(connection).get(username, protocol)

    def managed_accounts(self, protocol: Protocol | None = None) -> list[Account]:
        return self.list_accounts(
            protocol,
            [status for status in AccountStatus if status is not AccountStatus.DELETED],
        )

    def link(self, account: Account) -> XrayAccountLink:
        with self._database.session() as connection:
            link = XrayAccountMapRepository(connection).get(account.id)
        if link is None:
            raise AccountNotFoundError(
                f"the {account.protocol.value} account {account.username!r} has no Xray mapping"
            )
        return link

    def credential(self, account: Account) -> XrayCredential:
        """Read the root-only credential for an existing account."""
        return self._credentials.load(self.link(account).email)

    # -- writes ------------------------------------------------------------ #

    def create(self, request: ProxyAccountRequest) -> ProxyProvisioningResult:
        protocol = request.protocol
        existing = self.find_account(request.username, protocol)
        if existing is not None and existing.status is not AccountStatus.DELETED:
            raise AccountExistsError(
                f"a {protocol.value} account named {request.username!r} already exists"
            )
        operation_id = self._start_operation(request.username, "create", protocol)
        credential = new_credential(protocol, request.password)
        if self._dry_run:
            preview = Account(
                id=0,
                username=request.username,
                protocol=protocol,
                status=AccountStatus.PENDING,
                created_at=self._clock(),
                quota_bytes=request.quota_bytes,
                expires_on=request.expires_on,
                notes=request.notes,
            )
            self._record_dry_run(operation_id, request.username, "create", protocol)
            return ProxyProvisioningResult(
                account=preview,
                credential=credential,
                inbound_tag=self._safe_tag(protocol),
                dry_run=True,
            )

        transaction: ConfigTransaction | None = None
        committed = False
        secret_saved = False
        api_attempted = False
        try:
            inbound = self._engine.inbound(protocol)
            status = self._engine.status()
            if not status.api_available:
                raise BackendError(
                    "the Xray API is not reachable at "
                    f"{status.api} ({status.detail or 'no detail'}); an account cannot be "
                    "activated without it"
                )
            if self._engine.inbound_client(protocol, credential.email) is not None:
                raise BackendError(f"Xray already has a client named {credential.email}")
            self._credentials.save(credential)
            secret_saved = True
            transaction = self._engine.stage_add_user(protocol, credential)
            self._engine.commit(transaction)
            committed = True
            api_attempted = True
            self._engine.add_user(protocol, credential)
            account = self._store(request, credential, inbound.tag)
        except Exception as exc:
            self._compensate_create(
                protocol, credential.email, transaction, committed, secret_saved, api_attempted
            )
            self._fail(operation_id, request.username, "create", protocol, str(exc))
            raise
        self._succeed(
            operation_id,
            request.username,
            "create",
            protocol,
            f"Xray identity {credential.email} in inbound {inbound.tag}; "
            f"expires {request.expires_on or 'never'}",
        )
        return ProxyProvisioningResult(
            account=account,
            credential=credential,
            inbound_tag=inbound.tag,
            inbound=inbound,
            dry_run=False,
        )

    def renew(self, username: str, protocol: Protocol, expires_on: date | None) -> Account:
        account = self.get_account(username, protocol)
        operation_id = self._start_operation(username, "renew", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "renew", protocol)
            return replace(account, expires_on=expires_on)
        transaction: ConfigTransaction | None = None
        committed = False
        added = False
        try:
            if account.status is not AccountStatus.ACTIVE:
                ensure_transition(account.status, AccountStatus.ACTIVE)
            # Renewal is a database change, but an active record whose engine
            # client is missing is not active in reality. Ensure the engine
            # accepts the identity before extending its expiry.
            transaction, committed, added = self._ensure_engine_user(account)
            with self._database.session() as connection:
                repository = AccountRepository(connection)
                repository.set_expiry(account.id, expires_on)
                repository.set_status(account.id, AccountStatus.ACTIVE)
                repository.set_suspended_reason(account.id, "")
        except Exception as exc:
            self._compensate_restore(account, protocol, transaction, committed, added)
            self._fail(operation_id, username, "renew", protocol, str(exc))
            raise
        self._succeed(operation_id, username, "renew", protocol, f"expires {expires_on or 'never'}")
        return self.get_account(username, protocol)

    def suspend(self, username: str, protocol: Protocol) -> Account:
        return self._revoke(
            username,
            protocol,
            action="suspend",
            target=AccountStatus.SUSPENDED,
            detail="access revoked",
        )

    def suspend_for_quota(self, account: Account, detail: str) -> Account:
        return self._revoke(
            account.username,
            account.protocol,
            action="quota_suspend",
            target=AccountStatus.SUSPENDED,
            detail=detail,
            reason=QUOTA_SUSPEND_REASON,
        )

    def expire(self, username: str, protocol: Protocol) -> Account:
        return self._revoke(
            username,
            protocol,
            action="expire",
            target=AccountStatus.EXPIRED,
            detail="access revoked after expiry",
        )

    def activate(self, username: str, protocol: Protocol) -> Account:
        account = self.get_account(username, protocol)
        ensure_transition(account.status, AccountStatus.ACTIVE)
        operation_id = self._start_operation(username, "activate", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "activate", protocol)
            return account
        transaction: ConfigTransaction | None = None
        committed = False
        added = False
        try:
            transaction, committed, added = self._ensure_engine_user(account)
            with self._database.session() as connection:
                repository = AccountRepository(connection)
                repository.set_status(account.id, AccountStatus.ACTIVE)
                repository.set_suspended_reason(account.id, "")
        except Exception as exc:
            self._compensate_restore(account, protocol, transaction, committed, added)
            self._fail(operation_id, username, "activate", protocol, str(exc))
            raise
        self._succeed(operation_id, username, "activate", protocol, "Xray identity restored")
        return self.get_account(username, protocol)

    def disconnect(self, username: str, protocol: Protocol) -> TerminationOutcome:
        """Close one account's established sessions without changing its record."""
        account = self.get_account(username, protocol)
        link = self.link(account)
        operation_id = self._start_operation(username, "disconnect", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "disconnect", protocol)
            return TerminationOutcome(
                link.email, True, dry_run=True, detail="dry run: no socket was closed"
            )
        outcome = self._end_sessions(account, link.email)
        if outcome is None:
            outcome = TerminationOutcome(
                link.email, False, detail="no session terminator is configured"
            )
        if outcome.available:
            self._succeed(operation_id, username, "disconnect", protocol, outcome.summary())
        else:
            self._fail(operation_id, username, "disconnect", protocol, outcome.summary())
        return outcome

    def delete(self, username: str, protocol: Protocol) -> Account:
        account = self.get_account(username, protocol)
        ensure_transition(account.status, AccountStatus.DELETED)
        operation_id = self._start_operation(username, "delete", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "delete", protocol)
            return account
        link = self.link(account)
        before = self._online_before(link.email)
        transaction: ConfigTransaction | None = None
        committed = False
        removed = False
        try:
            transaction, committed, removed = self._remove_engine_user(protocol, link.email)
            with self._database.session() as connection:
                repository = AccountRepository(connection)
                repository.set_status(account.id, AccountStatus.DELETED)
                XrayAccountMapRepository(connection).remove(account.id)
                XrayCounterRepository(connection).remove(protocol, link.email)
        except Exception as exc:
            self._compensate_remove(account, protocol, link.email, transaction, committed, removed)
            self._fail(operation_id, username, "delete", protocol, str(exc))
            raise
        secret_error = ""
        try:
            self._credentials.remove(link.email)
        except DeizzenError as exc:
            secret_error = str(exc)
            log.error("could not remove the credential for %s: %s", link.email, exc)
        detail = f"Xray identity {link.email} removed"
        if secret_error:
            detail += f"; credential cleanup needs attention: {secret_error}"
        outcome = self._end_sessions(account, link.email, before)
        if outcome is not None:
            detail += f"; {outcome.summary()}"
        self._succeed(operation_id, username, "delete", protocol, detail)
        return self.get_account(username, protocol)

    def set_quota(self, username: str, protocol: Protocol, quota_bytes: int | None) -> Account:
        account = self.get_account(username, protocol)
        self._require_managed(account)
        operation_id = self._start_operation(username, "quota", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "quota", protocol)
            return replace(account, quota_bytes=quota_bytes)
        try:
            with self._database.session() as connection:
                AccountRepository(connection).set_quota(account.id, quota_bytes)
        except Exception as exc:
            self._fail(operation_id, username, "quota", protocol, f"database write failed: {exc}")
            raise
        detail = "unlimited" if quota_bytes is None else format_bytes(quota_bytes)
        self._succeed(operation_id, username, "quota", protocol, f"quota set to {detail}")
        return self.get_account(username, protocol)

    def reset_usage(self, username: str, protocol: Protocol) -> Account:
        account = self.get_account(username, protocol)
        self._require_managed(account)
        operation_id = self._start_operation(username, "usage_reset", protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "usage_reset", protocol)
            return replace(account, used_bytes=0, used_down_bytes=0, used_up_bytes=0)
        try:
            with self._database.session() as connection:
                AccountRepository(connection).reset_usage(account.id, self._clock())
        except Exception as exc:
            self._fail(
                operation_id, username, "usage_reset", protocol, f"database write failed: {exc}"
            )
            raise
        self._succeed(
            operation_id,
            username,
            "usage_reset",
            protocol,
            f"{format_bytes(account.used_bytes)} of quota usage cleared; history kept",
        )
        return self.get_account(username, protocol)

    # -- internals --------------------------------------------------------- #

    def _store(
        self, request: ProxyAccountRequest, credential: XrayCredential, inbound_tag: str
    ) -> Account:
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            repository.remove_deleted(request.username, request.protocol)
            account = repository.add(
                username=request.username,
                protocol=request.protocol,
                created_at=self._clock(),
                status=AccountStatus.ACTIVE,
                quota_bytes=request.quota_bytes,
                expires_on=request.expires_on,
                notes=request.notes,
            )
            XrayAccountMapRepository(connection).add(
                XrayAccountLink(
                    account_id=account.id,
                    protocol=request.protocol,
                    email=credential.email,
                    inbound_tag=inbound_tag,
                    created_at=self._clock(),
                )
            )
            return account

    def _revoke(
        self,
        username: str,
        protocol: Protocol,
        action: str,
        target: AccountStatus,
        detail: str,
        reason: str = "",
    ) -> Account:
        account = self.get_account(username, protocol)
        ensure_transition(account.status, target)
        operation_id = self._start_operation(username, action, protocol, account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, action, protocol)
            return account
        link = self.link(account)
        before = self._online_before(link.email)
        transaction: ConfigTransaction | None = None
        committed = False
        removed = False
        try:
            transaction, committed, removed = self._remove_engine_user(protocol, link.email)
            with self._database.session() as connection:
                repository = AccountRepository(connection)
                repository.set_status(account.id, target)
                repository.set_suspended_reason(account.id, reason)
        except Exception as exc:
            self._compensate_remove(account, protocol, link.email, transaction, committed, removed)
            self._fail(operation_id, username, action, protocol, str(exc))
            raise
        outcome = self._end_sessions(account, link.email, before)
        if outcome is not None:
            detail = f"{detail}; {outcome.summary()}"
        self._succeed(
            operation_id,
            username,
            action,
            protocol,
            f"{detail}; Xray identity {link.email} removed",
        )
        return self.get_account(username, protocol)

    def _online_before(self, email: str) -> XrayOnline | None:
        """Capture the session state before the engine stops accepting the user."""
        if self._terminator is None:
            return None
        try:
            return self._engine.online(email)
        except Exception as exc:  # a failed read must not block the revocation
            log.error("could not read the online state of %s: %s", email, exc)
            return None

    def _end_sessions(
        self, account: Account, email: str, before: XrayOnline | None = None
    ) -> TerminationOutcome | None:
        """Close established sockets after the engine no longer accepts the user."""
        if self._terminator is None:
            return None
        try:
            port = self._engine.inbound(account.protocol).port
        except DeizzenError:
            try:
                port = self._engine.port_for(account.protocol)
            except DeizzenError as exc:
                return TerminationOutcome(
                    email, False, detail=f"cannot resolve inbound port: {exc}"
                )
        ips = before.ips if before is not None and before.available else None
        expected = before.count if before is not None and before.available else None
        try:
            return self._terminator.terminate(email, port, ips=ips, expected_count=expected)
        except Exception as exc:  # termination must not undo a revocation
            log.error("could not terminate the sessions of %s: %s", email, exc)
            return TerminationOutcome(email, False, detail=str(exc))

    def _ensure_engine_user(self, account: Account) -> tuple[ConfigTransaction | None, bool, bool]:
        """Make the engine accept this account again. Returns (tx, committed, added)."""
        link = self.link(account)
        credential = self._credentials.load(link.email)
        if credential.protocol is not account.protocol:
            raise BackendError(
                f"the stored credential for {link.email} belongs to {credential.protocol.value}"
            )
        if self._engine.user_exists(account.protocol, link.email):
            return None, False, False
        transaction: ConfigTransaction | None = None
        committed = False
        try:
            if self._engine.inbound_client(account.protocol, link.email) is None:
                transaction = self._engine.stage_add_user(account.protocol, credential)
                self._engine.commit(transaction)
                committed = True
            self._engine.add_user(account.protocol, credential)
        except Exception:
            # The outer caller never saw this transaction because this method
            # raised. Put the config back here; otherwise the next Xray restart
            # would reactivate an account the database still calls suspended.
            if transaction is not None and committed:
                try:
                    self._engine.restore(transaction)
                except DeizzenError as exc:
                    log.error("could not restore the Xray configuration: %s", exc)
            raise
        return transaction, committed, True

    def _remove_engine_user(
        self, protocol: Protocol, email: str
    ) -> tuple[ConfigTransaction | None, bool, bool]:
        """Remove one client from the config and the running engine."""
        transaction: ConfigTransaction | None = None
        if self._engine.inbound_client(protocol, email) is not None:
            transaction = self._engine.stage_remove_user(protocol, email)
        present = self._engine.user_exists(protocol, email)
        if present:
            self._engine.remove_user(protocol, email)
        committed = False
        try:
            if transaction is not None:
                self._engine.commit(transaction)
                committed = True
        except Exception:
            # The engine user is already gone but the file still names it. Put
            # the user back so the running engine and the next startup agree.
            if present:
                try:
                    self._engine.add_user(protocol, self._credentials.load(email))
                except DeizzenError as exc:
                    log.error("could not restore the Xray user %s: %s", email, exc)
            raise
        return transaction, committed, present

    def _compensate_create(
        self,
        protocol: Protocol,
        email: str,
        transaction: ConfigTransaction | None,
        committed: bool,
        secret_saved: bool,
        api_attempted: bool,
    ) -> None:
        if api_attempted:
            try:
                if self._engine.user_exists(protocol, email):
                    self._engine.remove_user(protocol, email)
            except DeizzenError as exc:
                log.error("could not remove the failed Xray user %s: %s", email, exc)
        if transaction is not None and committed:
            try:
                self._engine.restore(transaction)
            except DeizzenError as exc:
                log.error("could not restore the Xray configuration: %s", exc)
        if secret_saved:
            try:
                self._credentials.remove(email)
            except DeizzenError as exc:
                log.error("could not remove the failed Xray credential %s: %s", email, exc)

    def _compensate_remove(
        self,
        account: Account,
        protocol: Protocol,
        email: str,
        transaction: ConfigTransaction | None,
        committed: bool,
        removed: bool,
    ) -> None:
        """Undo an engine removal after a database failure."""
        if removed:
            try:
                credential = self._credentials.load(email)
                self._engine.add_user(protocol, credential)
            except DeizzenError as exc:
                log.error("could not restore the Xray user %s: %s", email, exc)
        if transaction is not None and committed:
            try:
                self._engine.restore(transaction)
            except DeizzenError as exc:
                log.error("could not restore the Xray configuration: %s", exc)

    def _compensate_restore(
        self,
        account: Account,
        protocol: Protocol,
        transaction: ConfigTransaction | None,
        committed: bool,
        added: bool,
    ) -> None:
        link = self._safe_link(account)
        if added and link is not None:
            try:
                self._engine.remove_user(protocol, link.email)
            except DeizzenError as exc:
                log.error("could not remove the Xray user %s: %s", link.email, exc)
        if transaction is not None and committed:
            try:
                self._engine.restore(transaction)
            except DeizzenError as exc:
                log.error("could not restore the Xray configuration: %s", exc)

    def _safe_link(self, account: Account) -> XrayAccountLink | None:
        try:
            return self.link(account)
        except DeizzenError:
            return None

    def _safe_tag(self, protocol: Protocol) -> str:
        try:
            return self._engine.tag_for(protocol)
        except DeizzenError:
            return f"deizzen-{protocol.value}"

    def _require_managed(self, account: Account) -> None:
        if account.status is AccountStatus.DELETED:
            raise ValidationError(f"account {account.username!r} has been deleted")

    def _start_operation(
        self, username: str, action: str, protocol: Protocol, account_id: int | None = None
    ) -> int:
        with self._database.session() as connection:
            return OperationLog(connection).start(
                username=username,
                action=f"{protocol.value}.{action}",
                account_id=account_id,
                dry_run=self._dry_run,
                when=self._clock(),
            )

    def _succeed(
        self,
        operation_id: int,
        username: str,
        action: str,
        protocol: Protocol,
        detail: str,
    ) -> None:
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.SUCCEEDED, detail, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"{protocol.value}.{action}",
                target=username,
                outcome="success",
                detail=detail,
                when=self._clock(),
            )
        log.info("%s %s succeeded for %s: %s", protocol.value, action, username, detail)

    def _fail(
        self,
        operation_id: int,
        username: str,
        action: str,
        protocol: Protocol,
        detail: str,
    ) -> None:
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.FAILED, detail, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"{protocol.value}.{action}",
                target=username,
                outcome="failure",
                detail=detail,
                when=self._clock(),
            )
        log.error("%s %s failed for %s: %s", protocol.value, action, username, detail)

    def _record_dry_run(
        self, operation_id: int, username: str, action: str, protocol: Protocol
    ) -> None:
        detail = f"planned {protocol.value} {action}; no engine or database change"
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.SKIPPED, detail, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"{protocol.value}.{action}",
                target=username,
                outcome="dry-run",
                detail=detail,
                when=self._clock(),
            )
        log.info("dry-run %s %s for %s", protocol.value, action, username)


__all__ = [
    "ProxyAccountRequest",
    "ProxyProvisioningResult",
    "XrayAccountService",
]
