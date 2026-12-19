"""Local administrator identities, roles and terminal sessions.

DEIZZEN runs on a single VPS and has no web interface. Authentication is still
needed because root (or sudo) access alone cannot say *which* administrator made
a change, cannot enforce read-only operators, and cannot revoke one person's
ability to delete accounts without changing the system account.

The model is deliberately small:

* an administrator is a row in ``admins`` with a salted scrypt password hash;
* a role is a fixed set of permissions, checked in the backend by
  :func:`require` before any host or database change;
* ``deizzen login`` verifies the password and writes a short-lived, root-only
  session file keyed by the resolved operating-system actor. The password is
  never stored in the session file or passed on a command line;
* systemd timer runs use ``--scheduled`` and are treated as the trusted service
  identity, because the units are root-owned and installed by the operator.

When no administrator exists, the host's existing ``sudo`` control remains the
only gate, exactly as before this feature. Creating the first administrator
turns authorization on; the bootstrap command is refused once one exists.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path

from .audit import AuditLog
from .errors import DeizzenError
from .timeutil import format_timestamp, parse_timestamp, utcnow

SESSION_TTL = timedelta(hours=8)
#: Repeated CLI login failures trigger a persistent cooldown per actor.
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_COOLDOWN = timedelta(minutes=15)
MAX_SCRYPT_N = 2**20
MAX_SCRYPT_R = 32
MAX_SCRYPT_P = 16
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
#: A valid encoded hash used for a missing user, so a failed lookup costs the
#: same time as a wrong password.
_DUMMY_HASH = (
    "scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)


class AuthError(DeizzenError):
    """Authentication or authorization failed."""


class AuthenticationRequired(AuthError):
    """The caller must log in before this action."""


class PermissionDenied(AuthError):
    """The authenticated administrator's role does not allow the action."""


class Role(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"

    @property
    def label(self) -> str:
        return self.value.capitalize()


class Permission(str, Enum):
    ACCOUNT_READ = "account:read"
    ACCOUNT_WRITE = "account:write"
    #: Reading or exporting a credential. A viewer can inspect account records
    #: but must not be able to retrieve a password or client secret.
    SECRET_READ = "secret:read"
    PROXY_WRITE = "proxy:write"
    QUOTA_WRITE = "quota:write"
    MAINTENANCE_RUN = "maintenance:run"
    MAINTENANCE_WRITE = "maintenance:write"
    SETTINGS_WRITE = "settings:write"
    BACKUP_CREATE = "backup:create"
    BACKUP_RESTORE = "backup:restore"
    DIAGNOSE = "diagnose"
    ADMIN_MANAGE = "admin:manage"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.ACCOUNT_READ, Permission.DIAGNOSE}),
    Role.OPERATOR: frozenset(
        {
            Permission.ACCOUNT_READ,
            Permission.ACCOUNT_WRITE,
            Permission.SECRET_READ,
            Permission.PROXY_WRITE,
            Permission.QUOTA_WRITE,
            Permission.MAINTENANCE_RUN,
            Permission.BACKUP_CREATE,
            Permission.DIAGNOSE,
        }
    ),
    Role.ADMIN: frozenset(
        {
            Permission.ACCOUNT_READ,
            Permission.ACCOUNT_WRITE,
            Permission.SECRET_READ,
            Permission.PROXY_WRITE,
            Permission.QUOTA_WRITE,
            Permission.MAINTENANCE_RUN,
            Permission.MAINTENANCE_WRITE,
            Permission.SETTINGS_WRITE,
            Permission.BACKUP_CREATE,
            Permission.BACKUP_RESTORE,
            Permission.DIAGNOSE,
        }
    ),
    Role.OWNER: frozenset(Permission),
}


@dataclass(frozen=True)
class Admin:
    id: int
    username: str
    role: Role
    password_hash: str
    created_at: datetime
    updated_at: datetime
    disabled: bool = False
    last_login_at: datetime | None = None

    def can(self, permission: Permission) -> bool:
        return not self.disabled and permission in ROLE_PERMISSIONS[self.role]

    def label(self) -> str:
        return f"{self.username} ({self.role.label})"


@dataclass(frozen=True)
class Session:
    actor: str
    username: str
    expires_at: datetime
    token: str


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Return an encoded scrypt hash; parameters are stored with the hash."""
    if not password:
        raise AuthError("the password must not be empty")
    if len(password) > 1024:
        raise AuthError("the password is too long (maximum 1024 characters)")
    salt = salt or os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(derived).decode("ascii"),
    )


def verify_password(encoded: str, password: str) -> bool:
    if not password or len(password) > 1024:
        return False
    try:
        scheme, n, r, p, salt_text, hash_text = encoded.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_text.encode("ascii"), validate=True)
        expected = base64.b64decode(hash_text.encode("ascii"), validate=True)
        n_value, r_value, p_value = int(n), int(r), int(p)
        if (
            not 2 <= n_value <= MAX_SCRYPT_N
            or n_value & (n_value - 1)
            or not 1 <= r_value <= MAX_SCRYPT_R
            or not 1 <= p_value <= MAX_SCRYPT_P
            or not 16 <= len(expected) <= 64
        ):
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_value,
            r=r_value,
            p=p_value,
            dklen=len(expected),
        )
    except (ValueError, TypeError, OverflowError):
        return False
    return hmac.compare_digest(derived, expected)


class AdminRepository:
    """Storage for administrator identities."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def count(self) -> int:
        try:
            row = self._connection.execute("SELECT COUNT(*) FROM admins").fetchone()
        except sqlite3.OperationalError as exc:
            # A pre-migration database has no admins table; that is the only
            # error that means "authentication is not configured yet". Once the
            # schema says migration 8 ran, a missing table is corruption and
            # must fail closed instead of skipping auth.
            if "no such table" in str(exc).lower():
                try:
                    version_row = self._connection.execute(
                        "SELECT MAX(version) FROM schema_migrations"
                    ).fetchone()
                    version = int(version_row[0] or 0) if version_row else 0
                except sqlite3.Error:
                    return 0
                if version >= 8:
                    raise AuthError(
                        "the administrator table is missing from a migrated database"
                    ) from exc
                return 0
            raise AuthError(f"cannot read the administrator table: {exc}") from exc
        except sqlite3.Error as exc:
            raise AuthError(f"cannot read the administrator table: {exc}") from exc
        return int(row[0]) if row else 0

    def get(self, username: str) -> Admin | None:
        row = self._connection.execute(
            "SELECT * FROM admins WHERE username = ?", (username,)
        ).fetchone()
        return _row_to_admin(row) if row else None

    def list(self) -> list[Admin]:
        rows = self._connection.execute("SELECT * FROM admins ORDER BY username").fetchall()
        return [_row_to_admin(row) for row in rows]

    def create(self, username: str, role: Role, password: str, when: datetime) -> Admin:
        now = format_timestamp(when)
        try:
            self._connection.execute(
                "INSERT INTO admins "
                "(username, role, password_hash, created_at, updated_at, disabled) "
                "VALUES (?, ?, ?, ?, ?, 0)",
                (username, role.value, hash_password(password), now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise AuthError(f"an administrator named {username!r} already exists") from exc
        admin = self.get(username)
        if admin is None:  # pragma: no cover - insert would have raised
            raise AuthError(f"{username!r} vanished after insert")
        return admin

    def set_role(self, username: str, role: Role, when: datetime) -> Admin:
        self._connection.execute(
            "UPDATE admins SET role = ?, updated_at = ? WHERE username = ?",
            (role.value, format_timestamp(when), username),
        )
        return self._require(username)

    def set_disabled(self, username: str, disabled: bool, when: datetime) -> Admin:
        self._connection.execute(
            "UPDATE admins SET disabled = ?, updated_at = ? WHERE username = ?",
            (1 if disabled else 0, format_timestamp(when), username),
        )
        return self._require(username)

    def set_password(self, username: str, password: str, when: datetime) -> Admin:
        self._connection.execute(
            "UPDATE admins SET password_hash = ?, updated_at = ? WHERE username = ?",
            (hash_password(password), format_timestamp(when), username),
        )
        return self._require(username)

    def delete(self, username: str) -> None:
        self._connection.execute("DELETE FROM admins WHERE username = ?", (username,))

    def record_login(self, username: str, when: datetime) -> None:
        self._connection.execute(
            "UPDATE admins SET last_login_at = ? WHERE username = ?",
            (format_timestamp(when), username),
        )

    def _require(self, username: str) -> Admin:
        admin = self.get(username)
        if admin is None:
            raise AuthError(f"no administrator named {username!r}")
        return admin


def _row_to_admin(row: sqlite3.Row) -> Admin:
    return Admin(
        id=int(row["id"]),
        username=str(row["username"]),
        role=Role(str(row["role"])),
        password_hash=str(row["password_hash"]),
        created_at=parse_timestamp(str(row["created_at"])) or datetime.min,
        updated_at=parse_timestamp(str(row["updated_at"])) or datetime.min,
        disabled=bool(row["disabled"]),
        last_login_at=parse_timestamp(row["last_login_at"]) if row["last_login_at"] else None,
    )


class SessionStore:
    """Short-lived root-only sessions, keyed by the operating-system actor."""

    def __init__(self, directory: Path, clock: Callable[[], datetime] = utcnow) -> None:
        self.directory = directory
        self.clock = clock

    def path_for(self, actor: str) -> Path:
        digest = hashlib.sha256(actor.encode("utf-8")).hexdigest()[:32]
        return self.directory / f"{digest}.json"

    def save(self, actor: str, admin: Admin) -> Session:
        expires = self.clock() + SESSION_TTL
        session = Session(
            actor=actor,
            username=admin.username,
            expires_at=expires,
            token=secrets.token_urlsafe(24),
        )
        try:
            self.directory.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            with contextlib.suppress(OSError):
                os.chmod(self.directory.parent, 0o750)
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.directory, 0o700)
            path = self.path_for(actor)
            temporary = path.with_name(path.name + ".tmp")
            temporary.write_text(
                json.dumps(
                    {
                        "actor": actor,
                        "username": admin.username,
                        "expires_at": format_timestamp(expires),
                        "token": session.token,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
        except OSError as exc:
            raise AuthError(f"cannot write the login session: {exc}") from exc
        return session

    def load(self, actor: str, admins: AdminRepository) -> Admin | None:
        path = self.path_for(actor)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict) or raw.get("actor") != actor:
            return None
        expires = parse_timestamp(str(raw.get("expires_at", "")))
        if expires is None or expires <= self.clock():
            self.clear(actor)
            return None
        username = raw.get("username")
        if not isinstance(username, str):
            return None
        admin = admins.get(username)
        if admin is None or admin.disabled:
            return None
        return admin

    def clear(self, actor: str) -> None:
        with contextlib.suppress(OSError):
            self.path_for(actor).unlink(missing_ok=True)


def _store(context: object) -> SessionStore:  # noqa: F821 - avoids a runtime import cycle
    from .commands import AppContext

    assert isinstance(context, AppContext)
    return SessionStore(context.config.paths.state_dir / "sessions", lambda: context.now)


def _admins(context: object) -> tuple[AdminRepository, sqlite3.Connection]:
    from .commands import AppContext

    assert isinstance(context, AppContext)
    connection = context.database.connect()
    return AdminRepository(connection), connection


def configured(context: object) -> bool:  # noqa: F821 - see _store
    from .commands import AppContext

    assert isinstance(context, AppContext)
    if not context.database.path.exists():
        return False
    repository, connection = _admins(context)
    try:
        return repository.count() > 0
    finally:
        connection.close()


def current(context: object) -> Admin | None:  # noqa: F821 - see _store
    from .commands import AppContext

    assert isinstance(context, AppContext)
    repository, connection = _admins(context)
    try:
        return _store(context).load(context.actor, repository)
    finally:
        connection.close()


def _failures_path(context: object) -> Path:  # noqa: F821
    from .commands import AppContext

    assert isinstance(context, AppContext)
    return context.config.paths.state_dir / "login_failures.json"


def _read_failures(path: Path) -> dict[str, list[str]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {
        str(key): [str(item) for item in value]
        for key, value in raw.items()
        if isinstance(value, list)
    }


def _write_failures(path: Path, data: dict[str, list[str]]) -> None:
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)


def _check_cooldown(context: object, path: Path) -> None:  # noqa: F821
    from .commands import AppContext

    assert isinstance(context, AppContext)
    now = context.now
    data = _read_failures(path)
    recent = [
        stamp
        for stamp in (parse_timestamp(item) for item in data.get(context.actor, []))
        if stamp is not None and now - stamp <= LOGIN_WINDOW
    ]
    if len(recent) >= LOGIN_MAX_FAILURES:
        latest = max(recent)
        remaining = LOGIN_COOLDOWN - (now - latest)
        if remaining.total_seconds() > 0:
            minutes = max(1, int(remaining.total_seconds() // 60) + 1)
            raise AuthError(f"too many failed login attempts; try again in {minutes} minute(s)")


def _record_failure(context: object, path: Path) -> None:  # noqa: F821
    from .commands import AppContext

    assert isinstance(context, AppContext)
    now = context.now
    data = _read_failures(path)
    recent = [
        item
        for item in data.get(context.actor, [])
        if (stamp := parse_timestamp(item)) is not None and now - stamp <= LOGIN_WINDOW
    ]
    recent.append(format_timestamp(now))
    data[context.actor] = recent[-LOGIN_MAX_FAILURES:]
    _write_failures(path, data)


def _clear_failures(context: object, path: Path) -> None:  # noqa: F821
    data = _read_failures(path)
    if data.pop(context.actor, None) is not None:  # type: ignore[attr-defined]
        _write_failures(path, data)


def login(context: object, username: str, password: str) -> Admin:  # noqa: F821
    from .commands import AppContext

    assert isinstance(context, AppContext)
    context.migrate()
    failures = _failures_path(context)
    _check_cooldown(context, failures)
    repository, connection = _admins(context)
    try:
        admin = repository.get(username)
        encoded = admin.password_hash if admin is not None else _DUMMY_HASH
        valid = verify_password(encoded, password)
        if admin is None or not valid or admin.disabled:
            reason = "disabled account" if admin is not None and valid else "invalid credentials"
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="auth.login",
                target=username,
                outcome="failed",
                detail=reason,
                when=context.now,
            )
            connection.commit()
            _record_failure(context, failures)
            raise AuthError("invalid administrator name or password")
        _clear_failures(context, failures)
        repository.record_login(username, context.now)
        AuditLog(connection, context.config.environment).record(
            actor=context.actor,
            action="auth.login",
            target=username,
            outcome="success",
            detail=f"role={admin.role.value}",
            when=context.now,
        )
        connection.commit()
        _store(context).save(context.actor, admin)
        context.admin = admin
        return admin
    finally:
        connection.close()


def logout(context: object) -> None:  # noqa: F821
    from .commands import AppContext

    assert isinstance(context, AppContext)
    repository, connection = _admins(context)
    try:
        admin = _store(context).load(context.actor, repository)
        _store(context).clear(context.actor)
        if admin is not None:
            AuditLog(connection, context.config.environment).record(
                actor=context.actor,
                action="auth.logout",
                target=admin.username,
                outcome="success",
                when=context.now,
            )
            connection.commit()
        context.admin = None
    finally:
        connection.close()


def require(context: object, permission: Permission, *, service: bool = False) -> None:  # noqa: F821
    """Raise unless the active administrator (or the trusted timer) may act."""
    from .commands import AppContext

    assert isinstance(context, AppContext)
    if service:
        return
    # The installer and root setup run as root: audit under root instead of
    # deadlocking on 'deizzen login'. Non-root users never take this path.
    if context.actor == "root" and os.geteuid() == 0:
        return
    if not context.database.path.exists():
        return
    repository, connection = _admins(context)
    try:
        if repository.count() == 0:
            # No administrator is configured yet: the existing sudo control is
            # the only gate, and `deizzen admin add` is still available.
            return
        # Always re-read the session and the admin row: a role change, disable or
        # logout must take effect before the next action in the same process.
        admin = _store(context).load(context.actor, repository)
        if admin is None:
            raise AuthenticationRequired(
                "no authenticated administrator for this session; run 'deizzen login'"
            )
        if admin.disabled:
            raise AuthenticationRequired("this administrator account is disabled")
        if not admin.can(permission):
            raise PermissionDenied(
                f"{admin.username} ({admin.role.label}) may not perform {permission.value}"
            )
        context.admin = admin
    finally:
        connection.close()
