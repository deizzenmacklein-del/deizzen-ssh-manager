"""Proxy account lifecycle against a simulated Xray engine."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import BackendError, ValidationError
from deizzen.models import QUOTA_SUSPEND_REASON, AccountStatus, Protocol
from deizzen.proxy_provisioning import ProxyAccountRequest, XrayAccountService
from deizzen.proxy_sessions import ProxySessionTerminator
from deizzen.run import Command, CommandResult
from deizzen.xray import (
    ConfigTransaction,
    Inbound,
    XrayCredential,
    XrayCredentialStore,
    XrayOnline,
    XrayOnlineIP,
    XrayOnlineUsers,
    XrayStats,
    XrayStatus,
)

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def inbound_for(protocol: Protocol) -> Inbound:
    return Inbound(
        tag=f"deizzen-{protocol.value}",
        protocol=protocol,
        listen="127.0.0.1",
        port={Protocol.TROJAN: 10003, Protocol.VLESS: 10001, Protocol.VMESS: 10002}[protocol],
        security="tls",
        network="tcp",
        path="",
        clients=0,
    )


class FakeXrayEngine:
    """In-memory engine that implements the operations the service needs."""

    def __init__(self) -> None:
        self.configured: dict[Protocol, Inbound] = {}
        self.config_clients: dict[Protocol, set[str]] = {}
        self.live_clients: dict[Protocol, set[str]] = {}
        self.credentials: dict[tuple[Protocol, str], XrayCredential] = {}
        self.pending: dict[int, tuple[str, Protocol, str]] = {}
        self.committed: dict[int, tuple[str, Protocol, str]] = {}
        self.online_ips: dict[str, tuple[XrayOnlineIP, ...]] = {}
        self.online_counts: dict[str, int] = {}
        self.fail_add = False
        self.fail_remove = False
        self.fail_stage = False
        self.fail_commit = False
        self.host_calls = 0

    def configure(self, protocol: Protocol) -> None:
        self.configured[protocol] = inbound_for(protocol)
        self.config_clients.setdefault(protocol, set())
        self.live_clients.setdefault(protocol, set())

    def tag_for(self, protocol: Protocol) -> str:
        return f"deizzen-{protocol.value}"

    def add_inbound_live(self, protocol: Protocol) -> None:
        return None

    def remove_inbound_live(self, protocol: Protocol) -> None:
        return None

    def port_for(self, protocol: Protocol) -> int:
        return inbound_for(protocol).port

    def status(self) -> XrayStatus:
        return XrayStatus(
            binary=Path("/tmp/xray"),
            binary_present=True,
            config=Path("/tmp/config.json"),
            config_present=True,
            api="127.0.0.1:10085",
            version="Xray test",
            api_available=True,
        )

    def inbound(self, protocol: Protocol) -> Inbound:
        if protocol not in self.configured:
            raise BackendError(f"no inbound for {protocol.value}")
        inbound = self.configured[protocol]
        return replace(inbound, clients=len(self.config_clients.get(protocol, ())))

    def inbound_client(self, protocol: Protocol, email: str) -> dict[str, object] | None:
        return {"email": email} if email in self.config_clients.get(protocol, set()) else None

    def stage_add_user(self, protocol: Protocol, credential: XrayCredential) -> ConfigTransaction:
        self.host_calls += 1
        if self.fail_stage:
            raise BackendError("configuration validation failed")
        if credential.email in self.config_clients.get(protocol, set()):
            raise BackendError("already exists")
        self.credentials[(protocol, credential.email)] = credential
        transaction = ConfigTransaction(
            path=Path("/tmp/config.json"),
            previous_text="previous",
            new_text="candidate",
            backup_path=Path("/tmp/config.json.backup"),
        )
        self.pending[id(transaction)] = ("add", protocol, credential.email)
        return transaction

    def stage_remove_user(self, protocol: Protocol, email: str) -> ConfigTransaction:
        self.host_calls += 1
        if self.fail_stage:
            raise BackendError("configuration validation failed")
        transaction = ConfigTransaction(
            path=Path("/tmp/config.json"),
            previous_text="previous",
            new_text="candidate",
            backup_path=Path("/tmp/config.json.backup"),
        )
        self.pending[id(transaction)] = ("remove", protocol, email)
        return transaction

    def commit(self, transaction: ConfigTransaction) -> None:
        if self.fail_commit:
            raise BackendError("cannot write the configuration")
        action, protocol, email = self.pending.pop(id(transaction))
        self.committed[id(transaction)] = (action, protocol, email)
        if action == "add":
            self.config_clients[protocol].add(email)
        else:
            self.config_clients[protocol].discard(email)

    def restore(self, transaction: ConfigTransaction) -> None:
        action, protocol, email = self.committed.pop(id(transaction), ("", Protocol.SSH, ""))
        if not action:
            return
        if action == "add":
            self.config_clients[protocol].discard(email)
        else:
            self.config_clients[protocol].add(email)

    def add_user(self, protocol: Protocol, credential: XrayCredential) -> None:
        if self.fail_add:
            raise BackendError("engine rejected the user")
        self.live_clients[protocol].add(credential.email)

    def remove_user(self, protocol: Protocol, email: str) -> None:
        if self.fail_remove:
            raise BackendError("engine rejected the removal")
        self.live_clients[protocol].discard(email)

    def user_exists(self, protocol: Protocol, email: str) -> bool:
        return email in self.live_clients.get(protocol, set())

    def stats(self) -> XrayStats:
        return XrayStats(True, {})

    def online_all(self) -> XrayOnlineUsers:
        return XrayOnlineUsers(True, self.online_ips)

    def online_count(self, email: str) -> int | None:
        if email not in self.online_ips:
            return 0
        return self.online_counts.get(email, 1)

    def online(self, email: str) -> XrayOnline:
        if email not in self.online_ips:
            return XrayOnline(True, email=email)
        return XrayOnline(
            True,
            email=email,
            count=self.online_counts.get(email, 1),
            ips=self.online_ips[email],
        )


@pytest.fixture
def proxy_setup(
    config: Config, database: Database, tmp_path: Path
) -> tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore]:
    cfg = replace(
        config,
        paths=replace(config.paths, secrets_dir=tmp_path / "secrets"),
    )
    engine = FakeXrayEngine()
    for protocol in (Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS):
        engine.configure(protocol)
    store = XrayCredentialStore(cfg.paths.secrets_dir / "xray")
    service = XrayAccountService(
        cfg,
        database,
        engine,
        "tester",
        clock=lambda: NOW,
        credentials=store,
    )
    return service, engine, store


def vless_request(username: str = "alice") -> ProxyAccountRequest:
    return ProxyAccountRequest.build(
        Protocol.VLESS, username, expiry="30d", quota="100M", today=NOW.date()
    )


def test_create_stores_the_record_mapping_and_root_only_credential(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, store = proxy_setup
    result = service.create(vless_request())
    assert result.account is not None
    assert result.account.status is AccountStatus.ACTIVE
    assert result.credential is not None
    email = result.credential.email
    link = service.link(result.account)
    assert link.email == email
    assert email in engine.config_clients[Protocol.VLESS]
    assert email in engine.live_clients[Protocol.VLESS]
    assert (store.directory / f"{email}.json").stat().st_mode & 0o777 == 0o600


def test_suspend_removes_both_the_config_entry_and_the_live_user(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, store = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    account = service.suspend("alice", Protocol.VLESS)
    assert account.status is AccountStatus.SUSPENDED
    assert result.credential.email not in engine.config_clients[Protocol.VLESS]
    assert result.credential.email not in engine.live_clients[Protocol.VLESS]
    # The credential survives so an explicit activation can restore exactly it.
    assert store.load(result.credential.email) == result.credential


def test_activate_restores_the_same_identity_and_credential(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    service.suspend("alice", Protocol.VLESS)
    account = service.activate("alice", Protocol.VLESS)
    assert account.status is AccountStatus.ACTIVE
    assert result.credential.email in engine.config_clients[Protocol.VLESS]
    assert result.credential.email in engine.live_clients[Protocol.VLESS]
    assert service.link(account).email == result.credential.email


def test_delete_removes_the_mapping_and_the_credential(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, store = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    account = service.delete("alice", Protocol.VLESS)
    assert account.status is AccountStatus.DELETED
    assert not (store.directory / f"{result.credential.email}.json").exists()
    assert result.credential.email not in engine.config_clients[Protocol.VLESS]
    assert result.credential.email not in engine.live_clients[Protocol.VLESS]
    with pytest.raises(Exception, match="no Xray mapping"):
        service.link(account)


def test_renew_keeps_the_engine_identity_and_updates_the_expiry(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    renewed = service.renew("alice", Protocol.VLESS, NOW.date().replace(year=2027))
    assert renewed.expires_on == NOW.date().replace(year=2027)
    assert service.link(renewed).email == result.credential.email
    assert result.credential.email in engine.live_clients[Protocol.VLESS]


def test_quota_suspension_uses_the_engine_and_is_audited(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    database: Database,
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.account is not None and result.credential is not None
    account = service.suspend_for_quota(result.account, "quota exhausted")
    assert account.status is AccountStatus.SUSPENDED
    assert account.suspended_reason == QUOTA_SUSPEND_REASON
    assert result.credential.email not in engine.live_clients[Protocol.VLESS]
    with database.session() as connection:
        action = connection.execute(
            "SELECT action, outcome FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert action["action"] == "vless.quota_suspend"
    assert action["outcome"] == "success"


def test_a_failed_engine_add_rolls_back_the_config_and_the_secret(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    database: Database,
) -> None:
    service, engine, store = proxy_setup
    engine.fail_add = True
    with pytest.raises(BackendError, match="rejected"):
        service.create(vless_request())
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM xray_account_map").fetchone()[0] == 0
    assert not engine.config_clients[Protocol.VLESS]
    assert not engine.live_clients[Protocol.VLESS]
    assert not list(store.directory.glob("*.json"))


def test_a_database_failure_after_the_engine_change_rolls_everything_back(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, engine, store = proxy_setup

    def fail_store(*args: object, **kwargs: object) -> object:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(service, "_store", fail_store)
    with pytest.raises(RuntimeError, match="database unavailable"):
        service.create(vless_request())
    assert not engine.config_clients[Protocol.VLESS]
    assert not engine.live_clients[Protocol.VLESS]
    assert not list(store.directory.glob("*.json"))


def test_a_failed_activation_restores_the_configuration(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    service.suspend("alice", Protocol.VLESS)
    engine.fail_add = True
    with pytest.raises(BackendError, match="rejected"):
        service.activate("alice", Protocol.VLESS)
    assert result.credential.email not in engine.config_clients[Protocol.VLESS]
    assert service.get_account("alice", Protocol.VLESS).status is AccountStatus.SUSPENDED


def test_a_failed_config_write_after_removal_restores_the_live_user(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    engine.fail_commit = True
    with pytest.raises(BackendError, match="cannot write"):
        service.suspend("alice", Protocol.VLESS)
    assert result.credential.email in engine.live_clients[Protocol.VLESS]
    assert result.credential.email in engine.config_clients[Protocol.VLESS]
    assert service.get_account("alice", Protocol.VLESS).status is AccountStatus.ACTIVE


def test_a_database_failure_restores_a_config_that_a_suspended_engine_lost(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, engine, _ = proxy_setup
    result = service.create(vless_request())
    assert result.credential is not None
    # Simulate a running engine that lost the user but a config that still has it.
    engine.live_clients[Protocol.VLESS].discard(result.credential.email)

    def fail_status(*args: object, **kwargs: object) -> None:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr("deizzen.accounts.AccountRepository.set_status", fail_status)
    with pytest.raises(RuntimeError, match="database unavailable"):
        service.suspend("alice", Protocol.VLESS)
    assert result.credential.email in engine.config_clients[Protocol.VLESS]
    assert service.get_account("alice", Protocol.VLESS).status is AccountStatus.ACTIVE


def test_validation_failure_never_reaches_the_engine(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = proxy_setup
    engine.fail_stage = True
    with pytest.raises(BackendError, match="validation"):
        service.create(vless_request())
    assert engine.live_clients[Protocol.VLESS] == set()


def test_xray_does_not_accept_a_connection_limit_that_it_cannot_enforce() -> None:
    with pytest.raises(ValidationError, match="connection limit"):
        ProxyAccountRequest.build(
            Protocol.VLESS, "alice", expiry="30d", max_connections="2", today=NOW.date()
        )


def test_the_same_username_can_exist_in_different_protocol_families(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, _, _ = proxy_setup
    vless = service.create(vless_request())
    trojan_request = ProxyAccountRequest.build(
        Protocol.TROJAN,
        "alice",
        password="trojan-secret",
        expiry="30d",
        today=NOW.date(),
    )
    trojan = service.create(trojan_request)
    assert vless.account is not None and trojan.account is not None
    assert vless.account.id != trojan.account.id
    assert service.get_account("alice", Protocol.VLESS).protocol is Protocol.VLESS
    assert service.get_account("alice", Protocol.TROJAN).protocol is Protocol.TROJAN


def test_a_deleted_tombstone_does_not_block_reusing_the_label(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, _, _ = proxy_setup
    service.create(vless_request())
    service.delete("alice", Protocol.VLESS)
    again = service.create(vless_request())
    assert again.account is not None
    assert again.account.status is AccountStatus.ACTIVE
    assert again.account.username == "alice"


def test_dry_run_does_not_touch_the_engine_or_the_database(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    database: Database,
) -> None:
    service, engine, store = proxy_setup
    dry = XrayAccountService(
        service._config,
        database,
        engine,
        "tester",
        clock=lambda: NOW,
        dry_run=True,
        credentials=store,
    )
    result = dry.create(vless_request())
    assert result.dry_run is True
    assert result.credential is not None
    assert engine.host_calls == 0
    assert not engine.config_clients[Protocol.VLESS]
    assert not list(store.directory.glob("*.json"))
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0


def test_vmess_share_link_is_base64_json() -> None:
    import base64
    import json
    from zoneinfo import ZoneInfo

    from deizzen.models import Account
    from deizzen.receipt import ReceiptContext, build_proxy_receipt
    from deizzen.xray import XrayCredential

    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.VMESS,
        status=AccountStatus.ACTIVE,
        created_at=NOW,
        expires_on=NOW.date(),
        quota_bytes=1024,
    )
    credential = XrayCredential(
        protocol=Protocol.VMESS,
        email="orbit-vmess-test",
        uuid="11111111-1111-4111-8111-111111111111",
    )
    text = build_proxy_receipt(
        account,
        credential,
        inbound_for(Protocol.VMESS),
        ReceiptContext(host="panel.example.com", ip_address="203.0.113.10", ssh_port=22),
        ZoneInfo("UTC"),
        NOW,
    )
    link = next(line for line in text.splitlines() if line.startswith("vmess://"))
    payload = json.loads(base64.b64decode(link.removeprefix("vmess://")))
    assert payload["add"] == "panel.example.com"
    assert payload["port"] == "10002"
    assert payload["id"] == credential.uuid
    assert payload["net"] == "tcp"


class FakeSsRunner:
    """Answers the two ss calls used by targeted termination."""

    def __init__(self, engine: FakeXrayEngine) -> None:
        self.engine = engine
        self.commands: list[Command] = []
        self.killed: set[str] = set()
        self.fail = False

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if self.fail:
            return CommandResult(command=command, returncode=1, stderr="ss failed")
        argv = list(command.argv)
        address = argv[argv.index("dst") + 1]
        if "-K" in argv:
            self.killed.add(address)
            for email, entries in self.engine.online_ips.items():
                if any(entry.address == address for entry in entries):
                    self.engine.online_counts[email] = 0
            return CommandResult(command=command, returncode=0, stdout="")
        if address in self.killed:
            return CommandResult(command=command, returncode=0, stdout="")
        return CommandResult(
            command=command,
            returncode=0,
            stdout="ESTAB 0 0 10.0.0.5:443 203.0.113.7:50000\n",
        )


def online_for(engine: FakeXrayEngine, email: str, count: int = 1) -> None:
    engine.online_ips[email] = (XrayOnlineIP(address="203.0.113.7"),)
    engine.online_counts[email] = count


def service_with_terminator(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
    fail: bool = False,
) -> tuple[XrayAccountService, FakeXrayEngine, FakeSsRunner]:
    service, engine, _ = proxy_setup
    runner = FakeSsRunner(engine)
    runner.fail = fail
    service._terminator = ProxySessionTerminator(engine, runner)  # noqa: SLF001
    return service, engine, runner


def test_suspending_a_proxy_account_closes_its_established_sessions(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, runner = service_with_terminator(proxy_setup)
    result = service.create(vless_request())
    assert result.account is not None
    email = service.link(result.account).email
    online_for(engine, email)
    service.suspend("alice", Protocol.VLESS)
    assert any("-K" in command.argv for command in runner.commands)
    assert engine.online_counts[email] == 0


def test_quota_suspension_carries_the_measured_overshoot(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = service_with_terminator(proxy_setup)
    result = service.create(vless_request())
    assert result.account is not None
    email = service.link(result.account).email
    online_for(engine, email)
    service.suspend_for_quota(
        result.account,
        "quota exhausted: 1.1 GiB of 1.0 GiB used (102 MiB over quota)",
    )
    with database_rows(service) as connection:
        row = connection.execute(
            "SELECT detail FROM audit_events WHERE action = 'vless.quota_suspend'"
        ).fetchone()
    assert "over quota" in row["detail"]
    assert "1 established socket(s) closed" in row["detail"]


def test_deleting_an_account_closes_its_sessions(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, runner = service_with_terminator(proxy_setup)
    result = service.create(vless_request())
    assert result.account is not None
    email = service.link(result.account).email
    online_for(engine, email)
    service.delete("alice", Protocol.VLESS)
    assert any("-K" in command.argv for command in runner.commands)
    assert engine.online_counts[email] == 0


def test_a_failed_termination_does_not_undo_the_suspension(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, _ = service_with_terminator(proxy_setup, fail=True)
    result = service.create(vless_request())
    assert result.account is not None
    email = service.link(result.account).email
    online_for(engine, email)
    account = service.suspend("alice", Protocol.VLESS)
    assert account.status is AccountStatus.SUSPENDED


def test_activation_does_not_disconnect_a_client(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, runner = service_with_terminator(proxy_setup)
    service.create(vless_request())
    service.suspend("alice", Protocol.VLESS)
    runner.commands.clear()
    service.activate("alice", Protocol.VLESS)
    assert not any("-K" in command.argv for command in runner.commands)


def test_disconnect_closes_sessions_without_changing_the_account(
    proxy_setup: tuple[XrayAccountService, FakeXrayEngine, XrayCredentialStore],
) -> None:
    service, engine, runner = service_with_terminator(proxy_setup)
    result = service.create(vless_request())
    assert result.account is not None
    email = service.link(result.account).email
    online_for(engine, email)
    outcome = service.disconnect("alice", Protocol.VLESS)
    assert outcome.available
    assert outcome.terminated_sockets == 1
    assert service.get_account("alice", Protocol.VLESS).status is AccountStatus.ACTIVE
    assert any("-K" in command.argv for command in runner.commands)


def database_rows(service: XrayAccountService):  # type: ignore[no-untyped-def]
    return service._database.session()  # noqa: SLF001
