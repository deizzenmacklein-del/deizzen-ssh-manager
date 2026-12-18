"""Certificate hand-off: validate, save and update managed inbounds.

OpenSSL is not invoked here; the real command is covered by the Nginx tests. A
reading is supplied so the tests focus on the safety rules: a mismatched or
expired pair is refused, a dry run changes nothing, and an existing managed
inbound receives the new paths.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from deizzen import certificates
from deizzen.config import Config
from deizzen.errors import ValidationError
from deizzen.models import Protocol
from deizzen.nginx import TlsReading
from deizzen.run import Command, CommandResult
from deizzen.xray import XrayEngine


class CertRunner:
    def __init__(self) -> None:
        self.commands: list[Command] = []

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        if command.argv[0].endswith("xray") and "run" in command.argv:
            return CommandResult(command=command, returncode=0, stdout="OK")
        if command.argv[0] == "systemctl":
            return CommandResult(command=command, returncode=0)
        return CommandResult(command=command, returncode=127, stderr="unexpected")


def reading_for(cert: Path, key: Path, days: int = 60, matches: bool = True) -> TlsReading:
    return TlsReading(
        cert,
        key,
        True,
        not_before=datetime.now(timezone.utc) - timedelta(days=1),
        not_after=datetime.now(timezone.utc) + timedelta(days=days),
        key_matches=matches,
        chain_ok=True,
    )


def make_config(tmp_path: Path, config: Config) -> Config:
    configured = replace(
        config,
        xray_binary=tmp_path / "bin" / "xray",
        xray_config=tmp_path / "etc" / "xray" / "config.json",
    )
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_text("#!/bin/sh\n", encoding="utf-8")
    configured.xray_config.parent.mkdir(parents=True)
    configured.xray_config.write_text(
        json.dumps(
            {
                "inbounds": [
                    {
                        "tag": "deizzen-vless",
                        "listen": "0.0.0.0",
                        "port": 8443,
                        "protocol": "vless",
                        "settings": {"clients": [], "decryption": "none"},
                        "streamSettings": {"network": "tcp", "security": "none"},
                    }
                ],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}],
            }
        ),
        encoding="utf-8",
    )
    configured.paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    configured.paths.config_file.write_text("primary_domain: panel.example.com\n", encoding="utf-8")
    return configured


def cert_pair(tmp_path: Path) -> tuple[Path, Path]:
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    cert.write_text("certificate", encoding="utf-8")
    key.write_text("key", encoding="utf-8")
    os.chmod(key, 0o640)
    return cert, key


def test_apply_saves_both_paths_and_updates_an_existing_inbound(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "check_tls", lambda c, k, runner: reading_for(c, k))
    change = certificates.apply_certificate(
        configured, CertRunner(), cert=cert, key=key, services="both"
    )
    assert change.updated_inbounds == ("vless",)
    assert str(cert) in configured.paths.config_file.read_text(encoding="utf-8")
    document = json.loads(configured.xray_config.read_text(encoding="utf-8"))
    tls = document["inbounds"][0]["streamSettings"]["tlsSettings"]
    assert tls["certificates"][0]["certificateFile"] == str(cert)
    assert tls["certificates"][0]["keyFile"] == str(key)
    assert change.reading.key_matches is True
    assert change.backup is not None
    assert "primary_domain" in change.backup.read_text(encoding="utf-8")


def test_apply_updates_every_managed_inbound_not_only_the_last(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    engine = XrayEngine(configured, CertRunner())
    engine.commit(engine.stage_setup(Protocol.VMESS))
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "check_tls", lambda c, k, runner: reading_for(c, k))
    change = certificates.apply_certificate(
        configured, CertRunner(), cert=cert, key=key, services="xray"
    )
    assert set(change.updated_inbounds) == {"vless", "vmess"}
    document = json.loads(configured.xray_config.read_text(encoding="utf-8"))
    for tag in ("deizzen-vless", "deizzen-vmess"):
        inbound = next(item for item in document["inbounds"] if item["tag"] == tag)
        assert inbound["streamSettings"]["tlsSettings"]["certificates"] == [
            {"certificateFile": str(cert), "keyFile": str(key)}
        ]


def test_nginx_only_does_not_change_xray(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    before = configured.xray_config.read_text(encoding="utf-8")
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "check_tls", lambda c, k, runner: reading_for(c, k))
    change = certificates.apply_certificate(
        configured, CertRunner(), cert=cert, key=key, services="nginx"
    )
    assert change.updated_inbounds == ()
    assert configured.xray_config.read_text(encoding="utf-8") == before
    text = configured.paths.config_file.read_text(encoding="utf-8")
    assert "nginx_tls_cert" in text
    assert "xray_tls_cert" not in text


def test_mismatched_certificate_is_refused_before_writing(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    before = configured.paths.config_file.read_text(encoding="utf-8")
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(
        certificates,
        "check_tls",
        lambda c, k, runner: reading_for(c, k, matches=False),
    )
    with pytest.raises(ValidationError, match="do not match"):
        certificates.apply_certificate(configured, CertRunner(), cert=cert, key=key)
    assert configured.paths.config_file.read_text(encoding="utf-8") == before


def test_expired_certificate_is_refused(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(
        certificates,
        "check_tls",
        lambda c, k, runner: reading_for(c, k, days=-1),
    )
    with pytest.raises(ValidationError, match="expired"):
        certificates.apply_certificate(configured, CertRunner(), cert=cert, key=key)


def test_dry_run_does_not_touch_configuration(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    before = configured.paths.config_file.read_text(encoding="utf-8")
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "check_tls", lambda c, k, runner: reading_for(c, k))
    change = certificates.apply_certificate(
        configured, CertRunner(), cert=cert, key=key, dry_run=True
    )
    assert change.dry_run is True
    assert configured.paths.config_file.read_text(encoding="utf-8") == before


def test_unknown_service_is_rejected(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = make_config(tmp_path, config)
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "check_tls", lambda c, k, runner: reading_for(c, k))
    with pytest.raises(ValidationError, match="services"):
        certificates.apply_certificate(
            configured, CertRunner(), cert=cert, key=key, services="everything"
        )


def test_publish_copies_the_pair_where_the_managed_engine_can_read_it(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert, key = cert_pair(tmp_path)
    owned: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(certificates, "_service_gid", lambda name: 4321)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        os,
        "chown",
        lambda path, uid, gid: owned.append((Path(path), uid, gid)),
    )
    publication = certificates.publish_certificate(config, cert, key)
    assert publication.cert.read_text(encoding="utf-8") == "certificate"
    assert publication.key.read_text(encoding="utf-8") == "key"
    assert publication.cert.stat().st_mode & 0o777 == 0o644
    assert publication.key.stat().st_mode & 0o777 == 0o640
    assert publication.cert.parent.stat().st_mode & 0o777 == 0o750
    assert config.paths.config_file.parent.stat().st_mode & 0o777 == 0o710
    assert (publication.cert, 0, 4321) in owned
    assert (publication.key, 0, 4321) in owned


def test_publish_warns_when_the_engine_group_does_not_exist(
    config: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert, key = cert_pair(tmp_path)
    monkeypatch.setattr(certificates, "_service_gid", lambda name: None)
    publication = certificates.publish_certificate(config, cert, key)
    assert publication.group is None
    assert any("does not exist" in warning for warning in publication.warnings)
