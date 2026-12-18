"""Exporting a proxy client configuration file from the command layer."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen.commands import AppContext, export_proxy_config
from deizzen.config import Config
from deizzen.database import Database
from deizzen.errors import ValidationError
from deizzen.models import Account, AccountStatus, Protocol
from deizzen.run import DryRunRunner
from deizzen.xray import Inbound, XrayCredential


class FakeService:
    def __init__(self, account: Account, credential: XrayCredential) -> None:
        self.account = account
        self.credential_value = credential

    def get_account(self, username: str, protocol: Protocol) -> Account:
        assert username == self.account.username and protocol is self.account.protocol
        return self.account

    def credential(self, account: Account) -> XrayCredential:
        assert account is self.account
        return self.credential_value


class FakeEngine:
    def inbound(self, protocol: Protocol) -> Inbound:
        return Inbound(
            tag="deizzen-trojan",
            protocol=protocol,
            listen="0.0.0.0",
            port=8443,
            security="tls",
            network="ws",
            path="/orbit",
            clients=1,
        )


def test_export_writes_a_private_importable_file(
    config: Config, database: Database, tmp_path: Path
) -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.TROJAN,
        status=AccountStatus.ACTIVE,
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    credential = XrayCredential(
        protocol=Protocol.TROJAN, email="orbit-trojan-1", password="Trojan-Pass-1"
    )
    context = AppContext(
        config=config,
        database=database,
        runner=DryRunRunner(),
        actor="tester",
        now=datetime(2026, 1, 15, tzinfo=timezone.utc),
    )
    context._proxy_service = FakeService(account, credential)  # type: ignore[assignment]
    context._engine = FakeEngine()  # type: ignore[assignment]
    target = tmp_path / "clients" / "alice-trojan.json"
    text = export_proxy_config(context, Protocol.TROJAN, "alice", target)
    assert "mode 0600" in text
    assert stat_mode(target) == 0o600
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["outbounds"][0]["protocol"] == "trojan"
    assert document["outbounds"][0]["settings"]["servers"][0]["password"] == "Trojan-Pass-1"
    with database.session() as connection:
        row = connection.execute(
            "select action, target from audit_events order by id desc limit 1"
        ).fetchone()
    assert row["action"] == "proxy.config_export"
    assert row["target"] == "trojan:alice"


def test_export_refuses_to_overwrite_without_force(
    config: Config, database: Database, tmp_path: Path
) -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.VLESS,
        status=AccountStatus.ACTIVE,
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    credential = XrayCredential(protocol=Protocol.VLESS, email="orbit-vless-1", uuid="uuid-1")
    context = AppContext(
        config=config,
        database=database,
        runner=DryRunRunner(),
        actor="tester",
        now=datetime(2026, 1, 15, tzinfo=timezone.utc),
    )
    context._proxy_service = FakeService(account, credential)  # type: ignore[assignment]
    context._engine = FakeEngine()  # type: ignore[assignment]
    target = tmp_path / "client.json"
    target.write_text("keep me", encoding="utf-8")
    with pytest.raises(ValidationError, match="already exists"):
        export_proxy_config(context, Protocol.VLESS, "alice", target)
    assert target.read_text(encoding="utf-8") == "keep me"


def test_export_refuses_a_symbolic_link(config: Config, database: Database, tmp_path: Path) -> None:
    account = Account(
        id=1,
        username="alice",
        protocol=Protocol.VLESS,
        status=AccountStatus.ACTIVE,
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    credential = XrayCredential(protocol=Protocol.VLESS, email="orbit-vless-1", uuid="uuid-1")
    context = AppContext(
        config=config,
        database=database,
        runner=DryRunRunner(),
        actor="tester",
        now=datetime(2026, 1, 15, tzinfo=timezone.utc),
    )
    context._proxy_service = FakeService(account, credential)  # type: ignore[assignment]
    context._engine = FakeEngine()  # type: ignore[assignment]
    victim = tmp_path / "victim"
    victim.write_text("do not overwrite", encoding="utf-8")
    link = tmp_path / "client.json"
    link.symlink_to(victim)
    with pytest.raises(ValidationError, match="symbolic link"):
        export_proxy_config(context, Protocol.VLESS, "alice", link, force=True)
    assert victim.read_text(encoding="utf-8") == "do not overwrite"


def stat_mode(path: Path) -> int:
    return os.stat(path).st_mode & 0o777
