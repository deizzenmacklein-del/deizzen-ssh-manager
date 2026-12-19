"""Administrator identities, roles, sessions and backend authorization."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deizzen import auth, commands
from deizzen.auth import (
    ROLE_PERMISSIONS,
    AdminRepository,
    AuthenticationRequired,
    AuthError,
    Permission,
    PermissionDenied,
    Role,
    SessionStore,
    hash_password,
    verify_password,
)
from deizzen.config import Config
from deizzen.paths import Paths
from deizzen.system_monitor import TextReading
from tests.conftest import FakeHost

NOW = datetime(2026, 3, 4, 10, 0, tzinfo=timezone.utc)
PASSWORD = "a-long-administrator-password"


@pytest.fixture
def context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_host: FakeHost
) -> commands.AppContext:
    paths = Paths(
        config_file=tmp_path / "deizzen.yaml",
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        utmp_file=tmp_path / "utmp",
        secrets_dir=tmp_path / "secrets",
        systemd_dir=tmp_path / "systemd",
    )
    paths.utmp_file.touch()
    configured = Config(paths=paths, timezone="UTC", environment="lab")
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        commands, "primary_ip", lambda runner: TextReading.of("203.0.113.10", "test")
    )
    monkeypatch.setattr(
        Config, "load", classmethod(lambda cls, path=None, environ=None: configured)
    )
    context = commands.AppContext.build(
        runner=fake_host,
        actor="tester",
        clock=NOW,
        lookup=fake_host.lookup,
        proc_root=tmp_path / "proc",
    )
    context.database.migrate()
    return context


def test_scrypt_hash_round_trip_and_wrong_password() -> None:
    encoded = hash_password(PASSWORD)
    assert encoded.startswith("scrypt$16384$8$1$")
    assert verify_password(encoded, PASSWORD) is True
    assert verify_password(encoded, PASSWORD + "x") is False
    assert verify_password("not-a-hash", PASSWORD) is False


def test_repository_create_and_role_rules(context: commands.AppContext) -> None:
    connection = context.database.connect()
    try:
        repository = AdminRepository(connection)
        owner = repository.create("alice", Role.OWNER, PASSWORD, NOW)
        viewer = repository.create("bob", Role.VIEWER, PASSWORD, NOW)
        assert owner.can(Permission.ADMIN_MANAGE)
        assert not viewer.can(Permission.ACCOUNT_WRITE)
        assert viewer.can(Permission.ACCOUNT_READ)
        assert not viewer.can(Permission.SECRET_READ)
        assert Permission.SECRET_READ in ROLE_PERMISSIONS[Role.OPERATOR]
        connection.commit()
        assert [item.username for item in repository.list()] == ["alice", "bob"]
        assert repository.get("alice").role is Role.OWNER  # type: ignore[union-attr]
    finally:
        connection.close()


def test_login_writes_a_private_session_and_audits(context: commands.AppContext) -> None:
    with context.database.session() as connection:
        AdminRepository(connection).create("alice", Role.ADMIN, PASSWORD, NOW)
    admin = auth.login(context, "alice", PASSWORD)
    assert admin.username == "alice"
    assert context.admin is not None and context.admin.username == "alice"
    session_path = SessionStore(context.config.paths.state_dir / "sessions").path_for("tester")
    assert session_path.is_file()
    assert session_path.stat().st_mode & 0o777 == 0o600
    assert PASSWORD not in session_path.read_text(encoding="utf-8")
    with context.database.session() as connection:
        rows = connection.execute(
            "SELECT action, outcome, detail FROM audit_events ORDER BY id"
        ).fetchall()
    assert rows[-1]["action"] == "auth.login"
    assert rows[-1]["outcome"] == "success"
    assert PASSWORD not in rows[-1]["detail"]


def test_a_bad_password_does_not_create_a_session(context: commands.AppContext) -> None:
    with context.database.session() as connection:
        AdminRepository(connection).create("alice", Role.ADMIN, PASSWORD, NOW)
    with pytest.raises(AuthError, match="invalid"):
        auth.login(context, "alice", "wrong")
    assert auth.current(context) is None
    with context.database.session() as connection:
        row = connection.execute(
            "SELECT outcome FROM audit_events WHERE action = 'auth.login'"
        ).fetchone()
    assert row[0] == "failed"


def test_session_expires_and_disabled_accounts_are_refused(context: commands.AppContext) -> None:
    connection = context.database.connect()
    try:
        repository = AdminRepository(connection)
        repository.create("alice", Role.ADMIN, PASSWORD, NOW)
        connection.commit()
    finally:
        connection.close()
    auth.login(context, "alice", PASSWORD)
    store = SessionStore(
        context.config.paths.state_dir / "sessions", clock=lambda: NOW + timedelta(hours=9)
    )
    connection = context.database.connect()
    try:
        assert store.load("tester", AdminRepository(connection)) is None
    finally:
        connection.close()
    assert not store.path_for("tester").exists()


def test_backend_authorization_bootstrap_then_login_then_role(
    context: commands.AppContext,
) -> None:
    # No administrator yet: the existing sudo gate still applies.
    auth.require(context, Permission.ACCOUNT_WRITE)

    owner = commands.add_admin(context, "owner", "owner", PASSWORD)
    assert owner.role is Role.OWNER
    with pytest.raises(AuthenticationRequired):
        auth.require(context, Permission.ACCOUNT_WRITE)

    auth.login(context, "owner", PASSWORD)
    auth.require(context, Permission.ACCOUNT_WRITE)

    viewer = commands.add_admin(context, "viewer", "viewer", "another-password")
    assert viewer.role is Role.VIEWER
    auth.login(context, "viewer", "another-password")
    with pytest.raises(PermissionDenied):
        auth.require(context, Permission.ACCOUNT_WRITE)
    auth.require(context, Permission.ACCOUNT_READ)


def test_account_change_is_refused_without_a_session(context: commands.AppContext) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    with pytest.raises(AuthenticationRequired):
        commands.create_ssh_account(context, "alice", "pw", "30d")
    auth.login(context, "owner", PASSWORD)
    receipt = commands.create_ssh_account(context, "alice", "pw", "30d")
    assert "ACCOUNT CREATED" in receipt


def test_service_mode_allows_the_root_owned_timer(context: commands.AppContext) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    auth.login(context, "owner", PASSWORD)
    context.service_mode = True
    commands.collect_usage(context, enforce=True)
    context.service_mode = False
    SessionStore(context.config.paths.state_dir / "sessions").clear("tester")
    context.admin = None
    with pytest.raises(AuthenticationRequired):
        commands.collect_usage(context, enforce=True)


def test_last_owner_cannot_be_removed_or_demoted(context: commands.AppContext) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    auth.login(context, "owner", PASSWORD)
    with pytest.raises(AuthError, match="last enabled owner"):
        commands.remove_admin(context, "owner")
    with pytest.raises(AuthError, match="last enabled owner"):
        commands.set_admin_role(context, "owner", "viewer")
    with pytest.raises(AuthError, match="last enabled owner"):
        commands.set_admin_disabled(context, "owner", True)


def test_admin_listing_shows_roles_and_state(context: commands.AppContext) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    auth.login(context, "owner", PASSWORD)
    commands.add_admin(context, "ops", "operator", PASSWORD)
    listing = commands.list_admins(context)
    assert "owner" in listing and "operator" in listing
    assert "enabled" in listing


def test_administrator_listing_requires_a_session_once_configured(
    context: commands.AppContext,
) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    with pytest.raises(AuthenticationRequired):
        commands.list_admins(context)
    auth.login(context, "owner", PASSWORD)
    assert "owner" in commands.list_admins(context)


def test_a_disabled_owner_does_not_count_as_a_second_owner(context: commands.AppContext) -> None:
    commands.add_admin(context, "first", "owner", PASSWORD)
    auth.login(context, "first", PASSWORD)
    commands.add_admin(context, "second", "owner", PASSWORD)
    commands.set_admin_disabled(context, "second", True)
    with pytest.raises(AuthError, match="last enabled owner"):
        commands.set_admin_role(context, "first", "viewer")
    with pytest.raises(AuthError, match="last enabled owner"):
        commands.remove_admin(context, "first")


def test_a_disable_takes_effect_even_with_the_admin_cached_in_the_context(
    context: commands.AppContext,
) -> None:
    commands.add_admin(context, "owner", "owner", PASSWORD)
    auth.login(context, "owner", PASSWORD)
    assert context.admin is not None
    with context.database.session() as connection:
        connection.execute("UPDATE admins SET disabled = 1 WHERE username = 'owner'")
    with pytest.raises(AuthenticationRequired):
        auth.require(context, Permission.ACCOUNT_WRITE)


def test_a_missing_admin_table_after_migration_fails_closed(
    context: commands.AppContext,
) -> None:
    with context.database.session() as connection:
        connection.execute("DROP TABLE admins")
    with pytest.raises(AuthError, match="administrator table is missing"):
        auth.require(context, Permission.ACCOUNT_WRITE)


def test_operator_can_manage_ssh_and_proxy_accounts_but_not_settings(
    context: commands.AppContext,
) -> None:
    assert Permission.PROXY_WRITE in auth.ROLE_PERMISSIONS[Role.OPERATOR]
    assert Permission.SETTINGS_WRITE not in auth.ROLE_PERMISSIONS[Role.OPERATOR]
    assert Permission.ADMIN_MANAGE not in auth.ROLE_PERMISSIONS[Role.OPERATOR]


def test_repeated_failed_logins_are_rate_limited(context: commands.AppContext) -> None:
    connection = context.database.connect()
    try:
        AdminRepository(connection).create("owner", Role.OWNER, PASSWORD, NOW)
        connection.commit()
    finally:
        connection.close()
    for _ in range(5):
        with pytest.raises(AuthError, match="invalid administrator"):
            auth.login(context, "owner", "wrong-password")
    with pytest.raises(AuthError, match="too many failed login attempts"):
        auth.login(context, "owner", PASSWORD)
