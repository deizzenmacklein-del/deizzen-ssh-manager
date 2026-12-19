"""The explicit, checksum-verified Xray installer.

The tests use a tiny zip and a simulated host. No binary is downloaded, no
service is started and no real systemd unit is touched.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import urllib.error
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from deizzen import xray_install
from deizzen.config import Config
from deizzen.errors import BackendError, ValidationError
from deizzen.run import Command, CommandResult


class InstallRunner:
    """Answer only the commands the installer is allowed to issue."""

    def __init__(self) -> None:
        self.commands: list[Command] = []
        self.version_ok = True
        self.enable_ok = True
        self.reload_ok = True
        self.validation_ok = True
        self.getent_ok = True

    def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        argv = list(command.argv)
        if argv[0] == "getent":
            return CommandResult(
                command=command,
                returncode=0 if self.getent_ok else 1,
                stdout="deizzen-xray:x:999:\n" if self.getent_ok else "",
            )
        if argv[0] in {"groupadd", "useradd", "chown"}:
            return CommandResult(command=command, returncode=0)
        if argv[0] == "systemctl":
            if "enable" in argv and not self.enable_ok:
                return CommandResult(command=command, returncode=1, stderr="start failed")
            if "daemon-reload" in argv and not self.reload_ok:
                return CommandResult(command=command, returncode=1, stderr="systemd unavailable")
            return CommandResult(command=command, returncode=0)
        if argv[0].endswith("xray"):
            if len(argv) > 1 and argv[1] == "version":
                if not self.version_ok:
                    return CommandResult(command=command, returncode=1, stderr="bad binary")
                return CommandResult(command=command, returncode=0, stdout="Xray 26.11.9 test\n")
            if len(argv) > 1 and argv[1] == "run" and "-test" in argv:
                if self.validation_ok:
                    return CommandResult(command=command, returncode=0, stdout="OK")
                return CommandResult(command=command, returncode=1, stderr="invalid config")
        return CommandResult(command=command, returncode=127, stderr="unexpected command")


def make_config(tmp_path: Path, config: Config) -> Config:
    return replace(
        config,
        xray_binary=tmp_path / "bin" / "xray",
        xray_config=tmp_path / "etc" / "xray" / "config.json",
        xray_unit="deizzen-xray",
    )


def make_archive(tmp_path: Path, names: tuple[str, ...] = ("xray",)) -> tuple[Path, str]:
    path = tmp_path / "xray.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(name, b"#!/bin/sh\nexit 0\n")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_install_writes_the_binary_and_a_valid_api_configuration(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(tmp_path, config)
    runner = InstallRunner()
    archive, digest = make_archive(tmp_path)
    result = xray_install.provision_xray(
        configured,
        runner,
        archive=archive,
        sha256=digest,
        install_unit=False,
    )
    assert result.binary.read_bytes().startswith(b"#!/bin/sh")
    assert os.access(result.binary, os.X_OK)
    assert result.config.is_file()
    document = json.loads(result.config.read_text(encoding="utf-8"))
    assert document["api"]["services"] == ["StatsService", "HandlerService"]
    assert any(item["tag"] == "api" for item in document["inbounds"])
    assert result.version == "Xray 26.11.9 test"
    assert result.unit is None
    assert result.changed


def test_install_writes_a_hardened_managed_unit(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    runner = InstallRunner()
    archive, digest = make_archive(tmp_path)
    result = xray_install.provision_xray(
        configured,
        runner,
        archive=archive,
        sha256=digest,
        install_unit=True,
    )
    assert result.unit == configured.paths.systemd_dir / "deizzen-xray.service"
    text = result.unit.read_text(encoding="utf-8")
    assert xray_install.UNIT_MARKER in text
    assert "User=deizzen-xray" in text
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE" in text
    assert "ProtectHome=yes" in text
    assert str(result.binary) in text
    assert str(result.config) in text
    assert "systemctl enable --now deizzen-xray.service" in " ".join(result.commands)
    assert configured.xray_config.parent.stat().st_mode & 0o777 == 0o750
    assert configured.xray_config.stat().st_mode & 0o777 == 0o640


def test_service_account_command_is_well_formed(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    runner = InstallRunner()
    runner.getent_ok = False
    archive, digest = make_archive(tmp_path)
    xray_install.provision_xray(
        configured,
        runner,
        archive=archive,
        sha256=digest,
        install_unit=True,
    )
    useradd = next(command for command in runner.commands if command.argv[0] == "useradd")
    assert useradd.argv.count("--home-dir") == 1
    assert useradd.argv[useradd.argv.index("--home-dir") + 1] == "/var/lib/deizzen"
    assert useradd.argv[useradd.argv.index("--gid") + 1] == "deizzen-xray"


def test_a_failed_systemd_reload_restores_the_previous_unit(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    unit = configured.paths.systemd_dir / "deizzen-xray.service"
    unit.parent.mkdir(parents=True)
    unit.write_text(f"{xray_install.UNIT_MARKER}\n[Unit]\nDescription=old\n", encoding="utf-8")
    archive, digest = make_archive(tmp_path)
    runner = InstallRunner()
    runner.reload_ok = False
    with pytest.raises(BackendError, match="reload systemd units"):
        xray_install.provision_xray(
            configured,
            runner,
            archive=archive,
            sha256=digest,
            install_unit=True,
        )
    assert "Description=old" in unit.read_text(encoding="utf-8")
    assert not configured.xray_binary.exists()


def test_a_bad_checksum_changes_nothing(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    archive, _digest = make_archive(tmp_path)
    with pytest.raises(ValidationError, match="SHA-256"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256="0" * 64,
            install_unit=False,
        )
    assert not configured.xray_binary.exists()


def test_xui_paths_and_unit_names_are_refused(config: Config, tmp_path: Path) -> None:
    configured = replace(
        make_config(tmp_path, config),
        xray_config=tmp_path / "usr/local/x-ui/bin/config.json",
    )
    archive, digest = make_archive(tmp_path)
    with pytest.raises(ValidationError, match="X-UI"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=False,
        )
    configured = replace(make_config(tmp_path, config), xray_unit="x-ui")
    with pytest.raises(ValidationError, match="deizzen-"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=True,
        )


def test_binary_only_update_preserves_an_existing_config_permissions(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_config.parent.mkdir(parents=True)
    configured.xray_config.write_text('{"inbounds": [], "outbounds": []}\n', encoding="utf-8")
    os.chmod(configured.xray_config, 0o640)
    archive, digest = make_archive(tmp_path)
    xray_install.provision_xray(
        configured,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=False,
    )
    assert configured.xray_config.stat().st_mode & 0o777 == 0o640


def test_a_shared_system_config_directory_is_refused(config: Config, tmp_path: Path) -> None:
    configured = replace(make_config(tmp_path, config), xray_config=Path("/etc/config.json"))
    archive, digest = make_archive(tmp_path)
    with pytest.raises(ValidationError, match="dedicated directory"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=False,
        )


def test_replacing_a_binary_keeps_a_persistent_backup(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_bytes(b"old binary")
    archive, digest = make_archive(tmp_path)
    result = xray_install.provision_xray(
        configured,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=False,
        force=True,
    )
    assert result.backup_binary is not None
    assert result.backup_binary.read_bytes() == b"old binary"
    assert configured.xray_binary.read_bytes() != b"old binary"


@pytest.mark.parametrize("install_unit", [True, False])
def test_binary_replacement_warns_when_the_running_unit_needs_a_restart(
    config: Config, tmp_path: Path, install_unit: bool
) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_bytes(b"old binary")
    unit = configured.paths.systemd_dir / "deizzen-xray.service"
    unit.parent.mkdir(parents=True)
    unit.write_text(f"{xray_install.UNIT_MARKER}\n[Unit]\nDescription=old\n", encoding="utf-8")
    if not install_unit:
        configured.xray_config.parent.mkdir(parents=True)
        configured.xray_config.write_text('{"inbounds": [], "outbounds": []}\n', encoding="utf-8")
    archive, digest = make_archive(tmp_path)
    result = xray_install.provision_xray(
        configured,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=install_unit,
        force=True,
    )
    assert any("restart deizzen-xray.service" in warning for warning in result.warnings)


def test_a_fresh_install_has_no_stale_binary_warning(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    archive, digest = make_archive(tmp_path)
    result = xray_install.provision_xray(
        configured,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=True,
    )
    assert not any("restart" in warning for warning in result.warnings)


def test_a_unit_owned_by_another_application_is_never_overwritten(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(tmp_path, config)
    unit = configured.paths.systemd_dir / "deizzen-xray.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\nDescription=unrelated\n", encoding="utf-8")
    archive, digest = make_archive(tmp_path)
    with pytest.raises(ValidationError, match="not a DEIZZEN-managed unit"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=True,
        )
    assert not configured.xray_binary.exists()
    assert "unrelated" in unit.read_text(encoding="utf-8")


def test_an_existing_different_binary_needs_force(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_bytes(b"old binary")
    archive, digest = make_archive(tmp_path)
    with pytest.raises(ValidationError, match="--force"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=False,
        )
    assert configured.xray_binary.read_bytes() == b"old binary"


def test_ambiguous_archives_are_refused(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    archive, digest = make_archive(tmp_path, names=("one/xray", "two/xray"))
    with pytest.raises(ValidationError, match="exactly one xray"):
        xray_install.provision_xray(
            configured,
            InstallRunner(),
            archive=archive,
            sha256=digest,
            install_unit=False,
        )


def test_a_binary_that_does_not_run_restores_the_previous_file(
    config: Config, tmp_path: Path
) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_bytes(b"old binary")
    archive, digest = make_archive(tmp_path)
    runner = InstallRunner()
    runner.version_ok = False

    # The old file has a different digest, so force is required to test the
    # replacement path; then the failed version check must put it back.
    with pytest.raises(BackendError):
        xray_install.provision_xray(
            configured,
            runner,
            archive=archive,
            sha256=digest,
            install_unit=False,
            force=True,
        )
    assert configured.xray_binary.read_bytes() == b"old binary"


def test_invalid_config_is_not_replaced(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    configured.xray_config.parent.mkdir(parents=True)
    configured.xray_config.write_text('{"inbounds": []}\n', encoding="utf-8")
    archive, digest = make_archive(tmp_path)
    runner = InstallRunner()
    runner.validation_ok = False
    with pytest.raises(BackendError, match="did not validate"):
        xray_install.provision_xray(
            configured,
            runner,
            archive=archive,
            sha256=digest,
            install_unit=False,
        )
    assert configured.xray_config.read_text(encoding="utf-8") == '{"inbounds": []}\n'
    assert not configured.xray_binary.exists()


def test_remove_unit_refuses_an_unmanaged_unit(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    unit = configured.paths.systemd_dir / "deizzen-xray.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\nDescription=unrelated\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="not a DEIZZEN-managed unit"):
        xray_install.remove_unit(configured, InstallRunner())
    assert unit.exists()


class FakeResponse:
    status = 200

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._read = False
        self.headers = {"Content-Length": str(len(payload))}

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        if self._read:
            return b""
        self._read = True
        return self._payload


def test_the_pinned_release_carries_a_reviewed_digest() -> None:
    for machine in ("x86_64", "aarch64"):
        asset = xray_install.release_asset(machine=machine)
        assert asset.version == xray_install.PINNED_RELEASE
        assert asset.sha256 in {
            "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
            "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
        }
        assert asset.url.startswith(xray_install.RELEASE_BASE_URL)


def test_an_unreviewed_release_needs_an_administrator_supplied_digest() -> None:
    with pytest.raises(ValidationError, match="not the pinned release"):
        xray_install.release_asset("v1.2.3", machine="x86_64")
    asset = xray_install.release_asset("v1.2.3", machine="x86_64", sha256="a" * 64)
    assert asset.version == "v1.2.3"
    assert asset.sha256 == "a" * 64


def test_an_unknown_cpu_is_refused() -> None:
    with pytest.raises(ValidationError, match="no pinned Xray archive"):
        xray_install.release_asset(machine="mips")


def test_download_verifies_the_digest_before_keeping_the_archive(tmp_path: Path) -> None:
    payload = b"reviewed release bytes"
    asset = xray_install.ReleaseAsset(
        version="v-test",
        name="xray.zip",
        sha256=hashlib.sha256(payload).hexdigest(),
        url="https://example.invalid/xray.zip",
    )
    path = xray_install.download_release(
        asset, tmp_path, opener=lambda request, timeout: FakeResponse(payload)
    )
    assert path.read_bytes() == payload
    assert path.stat().st_mode & 0o777 == 0o600


def test_download_discards_an_archive_whose_digest_does_not_match(tmp_path: Path) -> None:
    asset = xray_install.ReleaseAsset(
        version="v-test",
        name="xray.zip",
        sha256="b" * 64,
        url="https://example.invalid/xray.zip",
    )
    with pytest.raises(ValidationError, match="SHA-256"):
        xray_install.download_release(
            asset, tmp_path, opener=lambda request, timeout: FakeResponse(b"tampered")
        )
    assert not (tmp_path / "xray.zip").exists()


def test_a_download_without_network_access_reports_the_fallback(tmp_path: Path) -> None:
    asset = xray_install.ReleaseAsset(
        version="v-test",
        name="xray.zip",
        sha256="c" * 64,
        url="https://example.invalid/xray.zip",
    )

    def refuse(request: object, timeout: float) -> object:
        raise urllib.error.URLError("network unreachable")

    with pytest.raises(BackendError, match="cannot download"):
        xray_install.download_release(asset, tmp_path, opener=refuse)


def test_a_malformed_content_length_does_not_break_the_download(tmp_path: Path) -> None:
    payload = b"reviewed release bytes"

    class NoLength(FakeResponse):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.headers = {"Content-Length": "not-a-number"}

    asset = xray_install.ReleaseAsset(
        version="v-test",
        name="xray.zip",
        sha256=hashlib.sha256(payload).hexdigest(),
        url="https://example.invalid/xray.zip",
    )
    path = xray_install.download_release(
        asset, tmp_path, opener=lambda request, timeout: NoLength(payload)
    )
    assert path.read_bytes() == payload


def test_a_connection_dropped_mid_download_is_a_normal_error(tmp_path: Path) -> None:
    class Dropped(FakeResponse):
        def read(self, size: int = -1) -> bytes:
            raise http.client.IncompleteRead(b"partial")

    asset = xray_install.ReleaseAsset(
        version="v-test",
        name="xray.zip",
        sha256="d" * 64,
        url="https://example.invalid/xray.zip",
    )
    with pytest.raises(BackendError, match="cannot download"):
        xray_install.download_release(asset, tmp_path, opener=lambda request, timeout: Dropped(b""))


def test_reinstalling_the_same_binary_is_a_noop(config: Config, tmp_path: Path) -> None:
    configured = make_config(tmp_path, config)
    installed = replace(configured, xray_config=tmp_path / "etc" / "xray" / "config.json")
    archive, digest = make_archive(tmp_path)
    first = xray_install.provision_xray(
        installed,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=False,
    )
    before = installed.xray_binary.read_bytes()
    second = xray_install.provision_xray(
        installed,
        InstallRunner(),
        archive=archive,
        sha256=digest,
        install_unit=False,
    )
    assert installed.xray_binary.read_bytes() == before
    assert second.backup_binary is None
    assert not any("restart" in warning for warning in second.warnings)
    assert first.changed
    assert second.changed == ()


def test_install_repairs_a_stale_geoip_rule_in_an_existing_config(
    config: Config, tmp_path: Path
) -> None:
    """A failed 0.8.0 install left a config Xray 26.x cannot validate."""
    configured = make_config(tmp_path, config)
    configured.xray_config.parent.mkdir(parents=True)
    configured.xray_config.write_text(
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
                            "ip": ["geoip:private"],
                            "outboundTag": "blocked",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    runner = InstallRunner()
    archive, digest = make_archive(tmp_path)
    xray_install.provision_xray(
        configured,
        runner,
        archive=archive,
        sha256=digest,
        install_unit=False,
    )
    document = json.loads(configured.xray_config.read_text(encoding="utf-8"))
    blocked = next(
        rule for rule in document["routing"]["rules"] if rule.get("outboundTag") == "blocked"
    )
    assert "geoip:private" not in blocked["ip"]
    assert "127.0.0.0/8" in blocked["ip"]
    assert "10.0.0.0/8" in blocked["ip"]


def test_dry_run_does_not_repair_the_live_config(config: Config, tmp_path: Path) -> None:
    """A dry run may validate a repaired candidate but must not write it."""
    configured = make_config(tmp_path, config)
    archive, digest = make_archive(tmp_path)
    configured.xray_binary.parent.mkdir(parents=True)
    configured.xray_binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    configured.xray_binary.chmod(0o755)
    configured.xray_config.parent.mkdir(parents=True)
    configured.xray_config.write_text(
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
                            "ip": ["geoip:private"],
                            "outboundTag": "blocked",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    original = configured.xray_config.read_bytes()
    runner = InstallRunner()
    result = xray_install.provision_xray(
        configured,
        runner,
        archive=archive,
        sha256=digest,
        install_unit=False,
        dry_run=True,
    )
    assert result.dry_run
    assert configured.xray_config.read_bytes() == original
    assert not configured.xray_config.with_name(
        configured.xray_config.name + ".deizzen-backup"
    ).exists()
