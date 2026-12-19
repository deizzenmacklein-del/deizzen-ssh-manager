"""Provisioning orchestration.

This module is where "a database row" and "a working Linux account" are kept in
step. The rules it enforces:

* the Linux account is created first; the database row is only written once the
  host confirms the account exists;
* if the database write fails, the Linux account is removed again, so DEIZZEN
  never leaves an untracked account behind;
* a failed attempt is always recorded in ``operations`` and ``audit_events``;
* every status change goes through the transition table in
  :mod:`deizzen.models`, and every change is re-read from the host before it is
  reported as successful.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from . import tunnel
from .accounts import AccountRepository, SshAccountMapRepository
from .audit import AuditLog, OperationLog, OperationResult
from .config import Config
from .database import Database
from .errors import (
    AccountExistsError,
    DeizzenError,
    LimitEnforcementError,
    ValidationError,
    VerificationError,
)
from .login_limits import LimitSupport, LoginLimitStore
from .logsetup import get_logger
from .models import (
    QUOTA_SUSPEND_REASON,
    Account,
    AccountStatus,
    Protocol,
    SshAccountLink,
    ensure_transition,
)
from .run import CommandRunner, DryRunRunner, RecordingRunner
from .ssh_manager import (
    PROC_ROOT,
    LinuxAccountBackend,
    LinuxUser,
    LookupFn,
    passwd_lookup,
)
from .timeutil import utcnow
from .validation import AccountRequest, format_bytes, validate_password, validate_username

log = get_logger("provisioning")


@dataclass(frozen=True)
class ProvisioningResult:
    """Outcome of one account operation."""

    account: Account | None
    dry_run: bool
    commands: tuple[str, ...] = ()
    host_user: LinuxUser | None = None


class SshAccountService:
    """Create, change and remove SSH accounts on the real host."""

    def __init__(
        self,
        config: Config,
        database: Database,
        runner: CommandRunner,
        actor: str,
        lookup: LookupFn = passwd_lookup,
        clock: Callable[[], datetime] = utcnow,
        dry_run: bool | None = None,
        limit_store: LoginLimitStore | None = None,
        proc_root: Path = PROC_ROOT,
    ) -> None:
        self._config = config
        self._database = database
        self._actor = actor
        self._clock = clock
        self._dry_run = config.dry_run if dry_run is None else dry_run
        self._limits = limit_store or LoginLimitStore(
            config.paths.limits_file,
            config.paths.pam_dir,
            dry_run=self._dry_run,
            utmp_file=config.paths.utmp_file,
        )
        # A dry run must never reach the host, even if the caller supplied a real
        # runner: the commands are recorded instead of executed.
        effective_runner: CommandRunner = DryRunRunner() if self._dry_run else runner
        self._recorder = RecordingRunner(inner=effective_runner)
        self._backend = LinuxAccountBackend(self._recorder, lookup=lookup, proc_root=proc_root)

    # -- reads ------------------------------------------------------------- #

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @property
    def timezone(self) -> ZoneInfo:
        return self._config.tz

    @property
    def last_commands(self) -> tuple[str, ...]:
        """Host commands issued by the most recent operation on this service."""
        return self._recorder.transcript()

    def list_accounts(self, statuses: Sequence[AccountStatus] | None = None) -> list[Account]:
        with self._database.session() as connection:
            return AccountRepository(connection).list(Protocol.SSH, statuses)

    def get_account(self, username: str) -> Account:
        with self._database.session() as connection:
            return AccountRepository(connection).require(username, Protocol.SSH)

    def host_user(self, username: str) -> LinuxUser | None:
        return self._backend.get(username)

    def find_account(self, username: str) -> Account | None:
        with self._database.session() as connection:
            return AccountRepository(connection).get(username, Protocol.SSH)

    def counts(self) -> dict[AccountStatus, int]:
        with self._database.session() as connection:
            return AccountRepository(connection).count_by_status()

    def counts_by_protocol(self) -> dict[Protocol, int]:
        with self._database.session() as connection:
            return AccountRepository(connection).count_by_protocol()

    def connection_limits(self) -> dict[str, int]:
        """The per-user login limits DEIZZEN currently owns on the host."""
        return self._limits.managed()

    def limit_support(self) -> LimitSupport:
        """Whether PAM will enforce the limits DEIZZEN writes."""
        return self._limits.support()

    def managed_accounts(self) -> list[Account]:
        """Every account that is not a deleted tombstone."""
        return self.list_accounts(
            [status for status in AccountStatus if status is not AccountStatus.DELETED]
        )

    # -- writes ------------------------------------------------------------ #

    def create(self, request: AccountRequest) -> ProvisioningResult:
        """Create the Linux account and the DEIZZEN record for it."""
        username = validate_username(request.username)
        existing = self.find_account(username)
        if existing is not None and existing.status is not AccountStatus.DELETED:
            raise AccountExistsError(f"an SSH account named {username!r} already exists")
        if self._backend.get(username) is not None:
            raise AccountExistsError(f"Linux user {username!r} already exists on this host")

        operation_id = self._start_operation(username, "create")
        host_user: LinuxUser | None = None
        try:
            if request.max_connections is not None:
                self._require_limit_support()
            else:
                # A stale entry can survive a failed cleanup from an earlier
                # account with the same name; a new account must not inherit it.
                self._limits.remove(username)
            # In dry-run mode the runner only records the commands, and the
            # post-creation check is skipped because nothing was executed.
            groups: tuple[str, ...] = ()
            if self._config.tunnel_only_accounts and self._config.tunnel_group:
                if not self._dry_run:
                    tunnel.ensure_group(self._recorder, self._config.tunnel_group)
                groups = (self._config.tunnel_group,)
            host_user = self._backend.create(
                username,
                request.password,
                expires_on=request.expires_on,
                verify=not self._dry_run,
                groups=groups,
                shell=self._managed_shell(),
            )
            if request.max_connections is not None:
                self._limits.set(username, request.max_connections)
                if not self._dry_run and self._limits.get(username) != request.max_connections:
                    raise VerificationError(
                        f"the login limit for {username!r} was not written as requested"
                    )
        except DeizzenError as exc:
            # A limit that could not be applied must not leave an untracked
            # Linux account behind.
            if host_user is not None and not self._dry_run:
                self._compensate(username, exc)
            self._fail(operation_id, username, "create", str(exc))
            raise

        if self._dry_run or host_user is None:
            self._record_dry_run(operation_id, username, "create")
            return ProvisioningResult(
                account=None,
                dry_run=True,
                commands=self._all_planned(),
            )

        try:
            account = self._store(username, request, host_user)
        except Exception as exc:
            self._compensate(username, exc)
            self._fail(operation_id, username, "create", f"database write failed: {exc}")
            raise

        self._succeed(operation_id, username, "create", f"expires {request.expires_on or 'never'}")
        return ProvisioningResult(
            account=account,
            dry_run=False,
            commands=self._all_planned(),
            host_user=host_user,
        )

    def suspend(self, username: str) -> Account:
        """Disable an account on operator request."""
        return self._revoke(
            username,
            action="suspend",
            target=AccountStatus.SUSPENDED,
            detail="login disabled",
            reason="",
        )

    def suspend_for_quota(self, username: str, detail: str) -> Account:
        """Lock an account whose measured usage reached its quota.

        The password and shell change stop the next login; the open sessions are
        terminated as well, because an authenticated session keeps transferring
        traffic through the locked account.
        """
        return self._revoke(
            username,
            action="quota_suspend",
            target=AccountStatus.SUSPENDED,
            detail=detail,
            reason=QUOTA_SUSPEND_REASON,
            terminate_sessions=True,
        )

    def expire(self, username: str) -> Account:
        """Revoke access because the account reached its expiry date."""
        return self._revoke(
            username,
            action="expire",
            target=AccountStatus.EXPIRED,
            detail="access revoked after expiry",
            reason="",
        )

    def activate(self, username: str) -> Account:
        account = self.get_account(username)
        ensure_transition(account.status, AccountStatus.ACTIVE)
        operation_id = self._start_operation(username, "activate", account.id)
        try:
            self._backend.activate(
                username, expires_on=account.expires_on, shell=self._managed_shell()
            )
            self._verify_shell(username, expect_login=not self._tunnel_only())
        except DeizzenError as exc:
            self._fail(operation_id, username, "activate", str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, "activate")
            return account
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            repository.set_status(account.id, AccountStatus.ACTIVE)
            repository.set_suspended_reason(account.id, "")
            SshAccountMapRepository(connection).set_shell(
                account.id, self._backend.current_shell(username)
            )
        self._succeed(operation_id, username, "activate", "login restored")
        return self.get_account(username)

    def renew(self, username: str, expires_on: date | None) -> Account:
        account = self.get_account(username)
        operation_id = self._start_operation(username, "renew", account.id)
        try:
            if account.status is AccountStatus.ACTIVE:
                self._backend.set_expiry(username, expires_on)
            else:
                ensure_transition(account.status, AccountStatus.ACTIVE)
                self._backend.activate(username, expires_on=expires_on, shell=self._managed_shell())
                self._verify_shell(username, expect_login=not self._tunnel_only())
            if not self._dry_run and self._backend.read_expiry(username) != expires_on:
                raise VerificationError(
                    f"chage reported a different expiry for {username!r} than requested"
                )
        except DeizzenError as exc:
            self._fail(operation_id, username, "renew", str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, "renew")
            return account
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            repository.set_expiry(account.id, expires_on)
            repository.set_status(account.id, AccountStatus.ACTIVE)
            repository.set_suspended_reason(account.id, "")
            SshAccountMapRepository(connection).set_expiry(account.id, expires_on)
        self._succeed(operation_id, username, "renew", f"expires {expires_on or 'never'}")
        return self.get_account(username)

    def change_password(self, username: str, password: str) -> Account:
        account = self.get_account(username)
        validate_password(password, username)
        operation_id = self._start_operation(username, "change_password", account.id)
        try:
            self._backend.set_password(username, password)
        except DeizzenError as exc:
            self._fail(operation_id, username, "change_password", str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, "change_password")
            return account
        self._succeed(operation_id, username, "change_password", "password replaced")
        return account

    def delete(self, username: str, remove_home: bool = True) -> Account:
        account = self.get_account(username)
        ensure_transition(account.status, AccountStatus.DELETED)
        operation_id = self._start_operation(username, "delete", account.id)
        previous_limit: int | None = None
        try:
            previous_limit = self._limits.get(username)
            if previous_limit is not None:
                self._limits.remove(username)
            if self._backend.get(username) is not None:
                if not self._dry_run:
                    # A quota suspension ends the sshd session but can leave a
                    # child process behind, and userdel refuses to remove a user
                    # that still runs something.
                    ended = self._backend.terminate_user_processes(username)
                    if ended:
                        log.info("stopped %d remaining process(es) of %s", len(ended), username)
                self._backend.delete(username, remove_home=remove_home, verify=not self._dry_run)
        except DeizzenError as exc:
            if previous_limit is not None and not self._dry_run:
                try:
                    self._limits.set(username, previous_limit)
                except DeizzenError as restore_error:
                    log.error(
                        "could not restore the login limit for %s: %s",
                        username,
                        restore_error,
                    )
            self._fail(operation_id, username, "delete", str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, "delete")
            return account
        with self._database.session() as connection:
            AccountRepository(connection).set_status(account.id, AccountStatus.DELETED)
        self._succeed(operation_id, username, "delete", "account removed")
        return self.get_account(username)

    def set_connection_limit(self, username: str, limit: int | None) -> Account:
        """Change the PAM maxlogins entry and the stored limit together."""
        account = self.get_account(username)
        if account.status is AccountStatus.DELETED:
            raise ValidationError(f"account {username!r} has been deleted")
        operation_id = self._start_operation(username, "connection_limit", account.id)
        try:
            if limit is not None:
                self._require_limit_support()
            self._limits.set(username, limit)
            if not self._dry_run and self._limits.get(username) != limit:
                raise VerificationError(
                    f"the login limit for {username!r} was not applied as requested"
                )
        except DeizzenError as exc:
            self._fail(operation_id, username, "connection_limit", str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, "connection_limit")
            # Report the value the operator asked for, not the old stored one.
            return replace(account, max_connections=limit)
        try:
            with self._database.session() as connection:
                AccountRepository(connection).set_connection_limit(account.id, limit)
        except Exception as exc:
            # The host already has the new entry; put the previous one back so
            # the record and the host cannot disagree.
            try:
                self._limits.set(username, account.max_connections)
            except DeizzenError as restore_error:
                log.error("could not restore the login limit for %s: %s", username, restore_error)
            self._fail(operation_id, username, "connection_limit", f"database write failed: {exc}")
            raise
        detail = "unlimited" if limit is None else f"{limit} simultaneous login(s)"
        self._succeed(operation_id, username, "connection_limit", detail)
        return self.get_account(username)

    def set_quota(self, username: str, quota_bytes: int | None) -> Account:
        """Change the stored bandwidth quota.

        Only the record changes: the quota is enforced by the measurement sweep,
        not by a host setting, so an exhausted account stays locked until it is
        activated again. That keeps a quota change from silently restoring access.
        """
        account = self.get_account(username)
        if account.status is AccountStatus.DELETED:
            raise ValidationError(f"account {username!r} has been deleted")
        operation_id = self._start_operation(username, "quota", account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "quota")
            return replace(account, quota_bytes=quota_bytes)
        try:
            with self._database.session() as connection:
                AccountRepository(connection).set_quota(account.id, quota_bytes)
        except Exception as exc:
            self._fail(operation_id, username, "quota", f"database write failed: {exc}")
            raise
        detail = (
            "unlimited"
            if quota_bytes is None
            else f"{format_bytes(quota_bytes)} from "
            f"{format_bytes(account.quota_bytes) if account.quota_bytes else 'unlimited'}"
        )
        self._succeed(operation_id, username, "quota", detail)
        return self.get_account(username)

    def reset_usage(self, username: str) -> Account:
        """Zero the quota counters of one account. The ledger keeps the history."""
        account = self.get_account(username)
        if account.status is AccountStatus.DELETED:
            raise ValidationError(f"account {username!r} has been deleted")
        operation_id = self._start_operation(username, "usage_reset", account.id)
        if self._dry_run:
            self._record_dry_run(operation_id, username, "usage_reset")
            return replace(account, used_bytes=0, used_down_bytes=0, used_up_bytes=0)
        try:
            with self._database.session() as connection:
                AccountRepository(connection).reset_usage(account.id, self._clock())
        except Exception as exc:
            self._fail(operation_id, username, "usage_reset", f"database write failed: {exc}")
            raise
        self._succeed(
            operation_id,
            username,
            "usage_reset",
            f"{format_bytes(account.used_bytes)} of quota usage cleared; "
            "the daily usage history is unchanged",
        )
        return self.get_account(username)

    # -- internals --------------------------------------------------------- #
    def _require_limit_support(self) -> None:
        support = self._limits.support()
        if support.enforced:
            return
        advice = f" {support.remedy}." if support.remedy else ""
        raise LimitEnforcementError(
            "connection limits cannot be enforced on this host: "
            f"{support.detail}.{advice} Or create the account without a connection limit."
        )

    def _all_planned(self) -> tuple[str, ...]:
        """Host commands and limit-file changes issued by the last operation."""
        return (*self._recorder.transcript(), *self._limits.planned_changes)

    def _store(self, username: str, request: AccountRequest, host_user: LinuxUser) -> Account:
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            repository.remove_deleted(username, Protocol.SSH)
            account = repository.add(
                username=username,
                protocol=Protocol.SSH,
                created_at=self._clock(),
                status=AccountStatus.ACTIVE,
                quota_bytes=request.quota_bytes,
                max_connections=request.max_connections,
                expires_on=request.expires_on,
                notes=request.notes,
            )
            SshAccountMapRepository(connection).upsert(
                SshAccountLink(
                    account_id=account.id,
                    linux_uid=host_user.uid,
                    linux_gid=host_user.gid,
                    home_dir=host_user.home,
                    shell=host_user.shell,
                    expiry_applied_on=request.expires_on,
                )
            )
            return account

    def _compensate(self, username: str, cause: Exception) -> None:
        """Remove the Linux account and its limit after a failed database write."""
        log.error("rolling back host account %s after: %s", username, cause)
        try:
            self._limits.remove(username)
        except DeizzenError as exc:
            log.error("could not remove the login limit for %s: %s", username, exc)
        try:
            self._backend.delete(username)
        except DeizzenError as exc:
            log.error("manual cleanup required for %s: %s", username, exc)

    def _revoke(
        self,
        username: str,
        action: str,
        target: AccountStatus,
        detail: str,
        reason: str = "",
        terminate_sessions: bool = False,
    ) -> Account:
        """Lock the Linux account and record the status change.

        Used by ``suspend``, ``expire`` and the quota sweep: the host side is
        identical, only the recorded DEIZZEN status and reason differ.
        """
        account = self.get_account(username)
        ensure_transition(account.status, target)
        operation_id = self._start_operation(username, action, account.id)
        ended = 0
        session_error = ""
        try:
            self._backend.suspend(username)
            self._verify_shell(username, expect_login=False)
            if terminate_sessions:
                # Ending the open sessions is a second step, not the revocation
                # itself: if it fails the account is still locked, so the status
                # change is recorded and the failure is reported in the detail
                # instead of leaving the record out of step with the host.
                try:
                    ended = len(self._backend.terminate_sessions(username))
                except DeizzenError as exc:
                    session_error = str(exc)
                    log.error("could not end the open sessions of %s: %s", username, session_error)
        except DeizzenError as exc:
            self._fail(operation_id, username, action, str(exc))
            raise
        if self._dry_run:
            self._record_dry_run(operation_id, username, action)
            return account
        with self._database.session() as connection:
            repository = AccountRepository(connection)
            repository.set_status(account.id, target)
            repository.set_suspended_reason(account.id, reason)
            SshAccountMapRepository(connection).set_shell(
                account.id, self._backend.current_shell(username)
            )
        if ended:
            detail = f"{detail}; {ended} open session(s) ended"
        if session_error:
            detail = f"{detail}; open sessions could not be ended: {session_error}"
        self._succeed(operation_id, username, action, detail)
        return self.get_account(username)

    def _tunnel_only(self) -> bool:
        return bool(self._config.tunnel_only_accounts and self._config.tunnel_group)

    def _managed_shell(self) -> str | None:
        """Tunnel-only accounts get the managed no-input shell.

        The shell keeps an OpenSSH session channel alive while ForceCommand
        prevents interactive use. A plain ``nologin`` shell is intentionally
        not used: sshd invokes ForceCommand through the login shell, so nologin
        would exit and tear down clients that open a session channel.
        """
        return tunnel.TUNNEL_SHELL if self._tunnel_only() else None

    def _verify_shell(self, username: str, expect_login: bool) -> None:
        if self._dry_run:
            return
        user = self._backend.get(username)
        if user is None:
            raise VerificationError(f"{username!r} is not in the user database")
        if user.is_login_shell != expect_login:
            state = "login shell" if expect_login else "non-login shell"
            raise VerificationError(f"{username!r} does not have the expected {state}")

    def _start_operation(self, username: str, action: str, account_id: int | None = None) -> int:
        self._limits.reset_planned()
        with self._database.session() as connection:
            return OperationLog(connection).start(
                username=username,
                action=action,
                account_id=account_id,
                dry_run=self._dry_run,
                when=self._clock(),
            )

    def _succeed(
        self,
        operation_id: int,
        username: str,
        action: str,
        detail: str,
    ) -> None:
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.SUCCEEDED, detail, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"ssh.{action}",
                target=username,
                outcome="success",
                detail=detail,
                when=self._clock(),
            )
        log.info("%s succeeded for %s: %s", action, username, detail)

    def _fail(
        self,
        operation_id: int,
        username: str,
        action: str,
        detail: str,
    ) -> None:
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.FAILED, detail, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"ssh.{action}",
                target=username,
                outcome="failure",
                detail=detail,
                when=self._clock(),
            )
        log.error("%s failed for %s: %s", action, username, detail)

    def _record_dry_run(self, operation_id: int, username: str, action: str) -> None:
        planned = "; ".join(self._all_planned()) or "no host command required"
        with self._database.session() as connection:
            OperationLog(connection).finish(
                operation_id, OperationResult.SKIPPED, planned, when=self._clock()
            )
            AuditLog(connection, self._config.environment).record(
                actor=self._actor,
                action=f"ssh.{action}",
                target=username,
                outcome="dry-run",
                detail=planned,
                when=self._clock(),
            )
        log.info("dry-run %s for %s planned: %s", action, username, planned)
