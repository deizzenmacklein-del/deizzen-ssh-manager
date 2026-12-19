"""Xray configuration staging, API handling and credential storage.

These tests use a simulated ``xray`` executable: no engine is installed and no
port is opened. The real-engine integration is recorded separately in
``docs/VERIFICATION.md``; these tests prove the safety rules around it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError, VerificationError
from deizzen.models import Protocol
from deizzen.paths import Paths
from deizzen.run import Command, CommandResult
from deizzen.xray import (
    XrayCredential,
    XrayCredentialStore,
    XrayEngine,
    new_credential,
)

VLESS_ID = "11111111-1111-4111-8111-111111111111"


def config_for(tmp_path: Path, **overrides: object) -> Config:
    binary = tmp_path / "xray-bin"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    paths = Paths(state_dir=tmp_path / "state", secrets_dir=tmp_path / "secrets")
    values: dict[str, object] = {
        "paths": paths,
        "xray_binary": binary,
        "xray_config": tmp_path / "xray" / "config.json",
        "xray_api": "127.0.0.1:10085",
        "xray_trojan_port": 10003,
        "xray_vless_port": 10001,
        "xray_vmess_port": 10002,
    }
    values.update(overrides)
    return Config(**values)  # type: ignore[arg-type]


class FakeXrayRunner:
    """The subset of the xray command line the engine uses."""

    def __init__(self) -> None:
        self.commands: list[Command] = []
        self.users: dict[tuple[str, str], dict[str, object]] = {}
        self.stats: list[dict[str, object]] = []
        self.uptime = 60
        self.validate_ok = True
        self.validation_detail = "invalid configuration"
        self.api_ok = True
        self.fail_add = False
        self.fail_remove = False
        self.online_users: list[dict[str, object]] = []
        self.online_counts: dict[str, int] = {}
        self.live_inbounds: list[dict[str, object]] = [{"tag": "api"}]
        self.lsi_ok = True

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        argv = list(command.argv)
        if argv[1] == "version":
            return CommandResult(command=command, returncode=0, stdout="Xray 26.11.9 test\n")
        if argv[1] == "run" and "-test" in argv:
            if self.validate_ok:
                return CommandResult(command=command, returncode=0, stdout="Configuration OK.")
            return CommandResult(command=command, returncode=23, stderr=self.validation_detail)
        if argv[1] == "api":
            return self._api(command, argv[2:])
        return CommandResult(command=command, returncode=127, stderr="unknown command")

    def _api(self, command: Command, args: list[str]) -> CommandResult:
        if not self.api_ok:
            return CommandResult(command=command, returncode=1, stderr="connection refused")
        if args[0] == "statsquery":
            return CommandResult(
                command=command, returncode=0, stdout=json.dumps({"stat": self.stats})
            )
        if args[0] == "statssys":
            return CommandResult(
                command=command, returncode=0, stdout=json.dumps({"Uptime": self.uptime})
            )
        if args[0] == "statsonlineiplist":
            return CommandResult(
                command=command,
                returncode=0,
                stdout=json.dumps({"users": self.online_users}),
            )
        if args[0] == "statsonline":
            email = args[args.index("-email") + 1]
            if email not in self.online_counts:
                return CommandResult(command=command, returncode=1, stderr=f"{email} not found")
            return CommandResult(
                command=command,
                returncode=0,
                stdout=json.dumps(
                    {
                        "stat": {
                            "name": f"user>>>{email}>>>online",
                            "value": self.online_counts[email],
                        }
                    }
                ),
            )
        if args[0] == "adu":
            if self.fail_add:
                return CommandResult(command=command, returncode=0, stdout="Added 0 user(s)")
            path = Path(args[-1])
            payload = json.loads(path.read_text(encoding="utf-8"))
            for inbound in payload["inbounds"]:
                for client in inbound["settings"]["clients"]:
                    self.users[(inbound["tag"], str(client["email"]))] = client
            return CommandResult(command=command, returncode=0, stdout="Added 1 user(s)")
        if args[0] == "rmu":
            if self.fail_remove:
                return CommandResult(command=command, returncode=0, stdout="removed 0")
            tag = args[args.index("-tag") + 1]
            email = args[-1]
            self.users.pop((tag, email), None)
            return CommandResult(command=command, returncode=0, stdout="removed")
        if args[0] == "adi":
            path = Path(args[-1])
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.live_inbounds.extend(payload.get("inbounds", []))
            return CommandResult(command=command, returncode=0, stdout="adding")
        if args[0] == "lsi":
            if not self.lsi_ok:
                return CommandResult(command=command, returncode=1, stderr="lsi failed")
            return CommandResult(
                command=command,
                returncode=0,
                stdout=json.dumps({"inbounds": self.live_inbounds}),
            )
        if args[0] == "rmi":
            tag = args[-1]
            self.live_inbounds = [
                item for item in self.live_inbounds if str(item.get("tag", "")) != tag
            ]
            return CommandResult(command=command, returncode=0, stdout="removed")
        if args[0] == "inbounduser":
            tag = args[args.index("-tag") + 1]
            email = args[args.index("-email") + 1] if "-email" in args else ""
            users = [
                {"email": found}
                for (found_tag, found), _ in self.users.items()
                if found_tag == tag and (not email or found == email)
            ]
            return CommandResult(command=command, returncode=0, stdout=json.dumps({"users": users}))
        return CommandResult(command=command, returncode=127, stderr="unknown api command")


@pytest.fixture
def engine(tmp_path: Path) -> tuple[XrayEngine, FakeXrayRunner, Config]:
    cfg = config_for(tmp_path)
    runner = FakeXrayRunner()
    return XrayEngine(cfg, runner), runner, cfg


def test_setup_creates_the_api_policy_and_managed_inbound(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    transaction = xray.stage_setup(Protocol.VLESS)
    xray.commit(transaction)
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    assert document["api"]["tag"] == "api"
    assert "StatsService" in document["api"]["services"]
    assert "HandlerService" in document["api"]["services"]
    assert document["policy"]["levels"]["0"]["statsUserUplink"] is True
    assert document["policy"]["levels"]["0"]["statsUserOnline"] is True
    assert any(
        item["tag"] == "api" and item["listen"] == "127.0.0.1" for item in document["inbounds"]
    )
    inbound = xray.inbound(Protocol.VLESS)
    assert inbound.tag == "deizzen-vless"
    assert inbound.port == 10001
    assert inbound.clients == 0


def test_setup_adds_a_freedom_outbound_that_prefers_ipv4(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    freedom = [item for item in document["outbounds"] if item["protocol"] == "freedom"]
    assert freedom == [
        {
            "protocol": "freedom",
            "tag": "direct",
            "settings": {"domainStrategy": "UseIPv4"},
        }
    ]


def test_plain_vless_and_vmess_use_websocket_without_tls(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    xray.commit(xray.stage_setup(Protocol.VMESS))
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    for tag, path in (("deizzen-vless", "/vless"), ("deizzen-vmess", "/vmess")):
        inbound = next(item for item in document["inbounds"] if item["tag"] == tag)
        assert inbound["streamSettings"] == {
            "network": "ws",
            "security": "none",
            "wsSettings": {"path": path},
        }


def test_stage_api_creates_a_valid_engine_without_a_proxy_inbound(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _ = engine
    transaction = xray.stage_api()
    xray.commit(transaction)
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    assert any(item["tag"] == "api" for item in document["inbounds"])
    assert [item["protocol"] for item in document["inbounds"]] == ["dokodemo-door"]


def test_stage_set_tls_updates_only_the_managed_inbound(
    engine: tuple[XrayEngine, FakeXrayRunner, Config], tmp_path: Path
) -> None:
    xray, _runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    xray.commit(xray.stage_set_tls(Protocol.VLESS, cert, key))
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    inbound = next(item for item in document["inbounds"] if item["tag"] == "deizzen-vless")
    tls = inbound["streamSettings"]["tlsSettings"]
    assert tls["certificates"] == [{"certificateFile": str(cert), "keyFile": str(key)}]
    assert xray.inbound_tls(Protocol.VLESS) == (cert, key)


def test_stage_set_tls_many_updates_every_inbound_in_one_transaction(
    engine: tuple[XrayEngine, FakeXrayRunner, Config], tmp_path: Path
) -> None:
    xray, _runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    xray.commit(xray.stage_setup(Protocol.VMESS))
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    transaction = xray.stage_set_tls_many((Protocol.VLESS, Protocol.VMESS), cert, key)
    xray.commit(transaction)
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    for tag in ("deizzen-vless", "deizzen-vmess"):
        inbound = next(item for item in document["inbounds"] if item["tag"] == tag)
        assert inbound["streamSettings"]["tlsSettings"]["certificates"] == [
            {"certificateFile": str(cert), "keyFile": str(key)}
        ]


def test_trojan_setup_requires_tls(tmp_path: Path) -> None:
    xray = XrayEngine(config_for(tmp_path), FakeXrayRunner())
    with pytest.raises(ValidationError, match="TLS"):
        xray.stage_setup(Protocol.TROJAN)


def test_config_is_validated_before_it_replaces_the_live_file(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    before = xray.config_file.read_text(encoding="utf-8")
    runner.validate_ok = False
    credential = new_credential(Protocol.VLESS)
    with pytest.raises(BackendError, match="did not validate"):
        xray.stage_add_user(Protocol.VLESS, credential)
    assert xray.config_file.read_text(encoding="utf-8") == before


def test_a_validation_error_does_not_echo_a_credential(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    credential = XrayCredential(protocol=Protocol.VLESS, email="orbit-vless-a", uuid=VLESS_ID)
    runner.validate_ok = False
    runner.validation_detail = f"bad user id {VLESS_ID}"
    with pytest.raises(BackendError) as raised:
        xray.stage_add_user(Protocol.VLESS, credential)
    assert VLESS_ID not in str(raised.value)
    assert "<redacted>" in str(raised.value)


def test_commit_preserves_the_managed_config_mode_and_owner(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    os.chmod(xray.config_file, 0o640)
    before = xray.config_file.stat()
    credential = new_credential(Protocol.VLESS)
    xray.commit(xray.stage_add_user(Protocol.VLESS, credential))
    after = xray.config_file.stat()
    assert after.st_mode & 0o777 == 0o640
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)


def test_commit_keeps_one_previous_configuration(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    first = xray.config_file.read_text(encoding="utf-8")
    credential = new_credential(Protocol.VLESS)
    xray.commit(xray.stage_add_user(Protocol.VLESS, credential))
    assert xray.backup_file.read_text(encoding="utf-8") == first
    assert "orbit-vless-" in xray.config_file.read_text(encoding="utf-8")


def test_staging_preserves_unrelated_inbounds_and_clients(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _, cfg = engine
    document = {
        "inbounds": [
            {
                "tag": "deizzen-vless",
                "listen": "0.0.0.0",
                "port": 10001,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": VLESS_ID, "email": "hand-made", "flow": ""}],
                    "decryption": "none",
                },
                "streamSettings": {"network": "tcp", "security": "none"},
            },
            {
                "tag": "unrelated",
                "listen": "0.0.0.0",
                "port": 1080,
                "protocol": "socks",
                "settings": {},
            },
        ]
    }
    cfg.xray_config.parent.mkdir(parents=True, exist_ok=True)
    cfg.xray_config.write_text(json.dumps(document), encoding="utf-8")
    credential = XrayCredential(protocol=Protocol.VLESS, email="orbit-vless-test", uuid=VLESS_ID)
    transaction = xray.stage_add_user(Protocol.VLESS, credential)
    xray.commit(transaction)
    updated = json.loads(xray.config_file.read_text(encoding="utf-8"))
    assert [item["tag"] for item in updated["inbounds"]] == ["deizzen-vless", "unrelated"]
    emails = [client["email"] for client in updated["inbounds"][0]["settings"]["clients"]]
    assert emails == ["hand-made", "orbit-vless-test"]


def test_api_add_is_verified_and_a_silent_zero_is_a_failure(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    credential = new_credential(Protocol.VLESS)
    runner.fail_add = True
    with pytest.raises(VerificationError):
        xray.add_user(Protocol.VLESS, credential)


def test_stats_are_parsed_and_an_engine_restart_has_a_new_identity(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    runner.stats = [
        {"name": "user>>>orbit-vless-a>>>traffic>>>uplink", "value": 11},
        {"name": "user>>>orbit-vless-a>>>traffic>>>downlink", "value": 22},
        {"name": "user>>>orbit-vless-b>>>traffic>>>uplink"},
    ]
    runner.uptime = 100
    first = xray.stats()
    assert first.available
    assert first.counters["orbit-vless-a"] == (22, 11)
    assert first.counters["orbit-vless-b"] == (0, 0)
    assert first.engine_id
    runner.uptime = 10
    assert xray.stats().engine_id != first.engine_id


def test_stats_unavailable_when_the_api_is_down(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    runner.api_ok = False
    reading = xray.stats()
    assert not reading.available
    assert "connection refused" in reading.detail


def test_credential_store_is_root_only(tmp_path: Path) -> None:
    store = XrayCredentialStore(tmp_path / "secrets")
    credential = new_credential(Protocol.TROJAN, "trojan-pass")
    store.save(credential)
    path = tmp_path / "secrets" / f"{credential.email}.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "secrets").stat().st_mode & 0o777 == 0o700
    assert store.load(credential.email) == credential
    store.remove(credential.email)
    assert not path.exists()
    with pytest.raises(BackendError):
        store.load(credential.email)


def test_api_refuses_a_non_loopback_address(tmp_path: Path) -> None:
    with pytest.raises(Exception, match="loopback"):
        Config(
            paths=Paths(state_dir=tmp_path, secrets_dir=tmp_path / "secrets"),
            xray_api="0.0.0.0:10085",
        )


def test_vless_and_vmess_use_a_uuid_while_trojan_uses_a_password() -> None:
    vless = new_credential(Protocol.VLESS)
    vmess = new_credential(Protocol.VMESS)
    trojan = new_credential(Protocol.TROJAN, "a-trojan-password")
    assert vless.uuid and not vless.password
    assert vmess.uuid and not vmess.password
    assert trojan.password == "a-trojan-password" and not trojan.uuid
    assert "a-trojan-password" not in repr(trojan)


def test_a_symlinked_config_is_refused(tmp_path: Path) -> None:
    cfg = config_for(tmp_path)
    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    cfg.xray_config.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(real, cfg.xray_config)
    with pytest.raises(BackendError, match="symbolic link"):
        XrayEngine(cfg, FakeXrayRunner()).load()


def test_a_new_vless_client_keeps_the_existing_inbound_flow(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _, cfg = engine
    document = {
        "inbounds": [
            {
                "tag": "deizzen-vless",
                "listen": "0.0.0.0",
                "port": 10001,
                "protocol": "vless",
                "settings": {
                    "clients": [
                        {
                            "id": VLESS_ID,
                            "email": "existing",
                            "flow": "xtls-rprx-vision",
                        }
                    ],
                    "decryption": "none",
                },
                "streamSettings": {"network": "tcp", "security": "tls"},
            }
        ]
    }
    cfg.xray_config.parent.mkdir(parents=True, exist_ok=True)
    cfg.xray_config.write_text(json.dumps(document), encoding="utf-8")
    credential = new_credential(Protocol.VLESS)
    xray.commit(xray.stage_add_user(Protocol.VLESS, credential))
    updated = json.loads(xray.config_file.read_text(encoding="utf-8"))
    added = updated["inbounds"][0]["settings"]["clients"][1]
    assert added["flow"] == "xtls-rprx-vision"


def test_online_all_reads_addresses_and_last_seen(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    runner.online_users = [
        {
            "email": "orbit-vless-a",
            "ips": [{"ip": "203.0.113.7", "lastSeen": 1768478400}],
        }
    ]
    reading = xray.online_all()
    assert reading.available
    assert reading.users["orbit-vless-a"][0].address == "203.0.113.7"
    assert reading.users["orbit-vless-a"][0].last_seen is not None


def test_online_count_is_zero_when_the_engine_says_not_found(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    runner.online_users = []
    assert xray.online_count("orbit-vless-missing") == 0
    assert xray.online("orbit-vless-missing").count == 0


def test_online_reports_a_session_count_and_address(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    runner.online_counts = {"orbit-vless-a": 2}
    runner.online_users = [
        {
            "email": "orbit-vless-a",
            "ips": [{"ip": "203.0.113.7", "lastSeen": 1768478400}],
        }
    ]
    reading = xray.online("orbit-vless-a")
    assert reading.available
    assert reading.count == 2
    assert reading.addresses == ("203.0.113.7",)


def test_an_api_failure_is_not_reported_as_no_sessions(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    runner.api_ok = False
    reading = xray.online_all()
    assert not reading.available
    assert "connection refused" in reading.detail
    assert xray.online_count("orbit-vless-a") is None


def test_online_state_requires_the_policy_flag(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    document["policy"]["levels"]["0"]["statsUserOnline"] = False
    xray.config_file.write_text(json.dumps(document), encoding="utf-8")
    reading = xray.online_all()
    assert not reading.available
    assert "statsUserOnline" in reading.detail
    assert xray.online_count("orbit-vless-a") is None


def test_a_new_inbound_can_be_added_to_the_running_engine(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    xray.add_inbound_live(Protocol.VLESS)
    assert any(item.get("tag") == "deizzen-vless" for item in runner.live_inbounds)
    commands = [list(command.argv) for command in runner.commands]
    assert any("adi" in command for command in commands)
    assert any("lsi" in command for command in commands)


def test_adding_an_inbound_live_fails_when_the_engine_does_not_list_it(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    runner.lsi_ok = False
    with pytest.raises(VerificationError, match="would not list"):
        xray.add_inbound_live(Protocol.VLESS)


def test_setup_can_move_an_existing_inbound_but_refuses_a_duplicate_port(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _ = engine
    xray.commit(xray.stage_setup(Protocol.VLESS))
    xray.commit(xray.stage_setup(Protocol.VMESS))
    moved = xray.stage_setup(Protocol.VLESS, port=10009)
    xray.commit(moved)
    assert xray.inbound(Protocol.VLESS).port == 10009
    with pytest.raises(ValidationError, match="already used"):
        xray.stage_setup(Protocol.VLESS, port=10002)


def test_api_stage_blocks_private_and_metadata_destinations(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _config = engine
    xray.commit(xray.stage_api())
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    tags = {item["tag"] for item in document["outbounds"]}
    assert {"direct", "blocked", "api"} <= tags
    rules = document["routing"]["rules"]
    blocked = next(rule for rule in rules if rule.get("outboundTag") == "blocked")
    for network in (
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    ):
        assert network in blocked["ip"]
    # Current Xray releases do not ship geoip.dat; a geodata rule would make
    # the whole configuration fail validation on a fresh install.
    assert not any(str(entry).startswith("geoip:") for entry in blocked["ip"])
    # 127.0.0.1:7300 is inside 127.0.0.0/8, so its exception must come first.
    udp_index = next(
        index
        for index, rule in enumerate(rules)
        if rule.get("outboundTag") == "direct" and rule.get("port") == "7300"
    )
    assert udp_index < rules.index(blocked)


def test_api_stage_repairs_an_old_geoip_rule_instead_of_failing(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    """An install interrupted before the geodata fix must be repairable."""
    xray, _runner, _config = engine
    xray.config_file.parent.mkdir(parents=True, exist_ok=True)
    xray.config_file.write_text(
        json.dumps(
            {
                "inbounds": [],
                "outbounds": [
                    {"protocol": "freedom", "tag": "direct"},
                    {"protocol": "blackhole", "tag": "blocked"},
                    {"protocol": "blackhole", "tag": "api"},
                ],
                "routing": {
                    "rules": [
                        {
                            "type": "field",
                            "ip": ["geoip:private", "127.0.0.0/8"],
                            "outboundTag": "blocked",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    xray.commit(xray.stage_api())
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    blocked = next(
        rule for rule in document["routing"]["rules"] if rule.get("outboundTag") == "blocked"
    )
    assert "geoip:private" not in blocked["ip"]
    for network in ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "192.168.0.0/16"):
        assert network in blocked["ip"]


def test_api_stage_keeps_private_ranges_blocked_when_a_custom_rule_exists(
    engine: tuple[XrayEngine, FakeXrayRunner, Config],
) -> None:
    xray, _runner, _config = engine
    xray.config_file.parent.mkdir(parents=True, exist_ok=True)
    xray.config_file.write_text(
        json.dumps(
            {
                "inbounds": [],
                "outbounds": [
                    {"protocol": "freedom", "tag": "direct"},
                    {"protocol": "blackhole", "tag": "blocked"},
                ],
                "routing": {
                    "rules": [
                        {
                            "type": "field",
                            "ip": ["198.51.100.0/24"],
                            "outboundTag": "blocked",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    xray.commit(xray.stage_api())
    document = json.loads(xray.config_file.read_text(encoding="utf-8"))
    blocked = [
        rule for rule in document["routing"]["rules"] if rule.get("outboundTag") == "blocked"
    ]
    assert any("127.0.0.0/8" in rule.get("ip", []) for rule in blocked)
    assert any("198.51.100.0/24" in rule.get("ip", []) for rule in blocked)
