"""Backup and restore: manifest, checksums, verification and rollback."""

from __future__ import annotations

import json
import sqlite3
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen.accounts import AccountRepository
from deizzen.audit import AuditLog
from deizzen.backup import (
    DATABASE_NAME,
    MANIFEST_NAME,
    BackupError,
    BackupManager,
)
from deizzen.config import Config
from deizzen.database import Database

NOW = datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)


def manager(config: Config, database: Database, **kwargs: object) -> BackupManager:
    return BackupManager(
        config=config,
        database=database,
        clock=lambda: NOW,
        actor="tester",
        **kwargs,  # type: ignore[arg-type]
    )


def seed(database: Database, username: str = "alice") -> None:
    with database.session() as connection:
        AccountRepository(connection).add(username, NOW, quota_bytes=1024)
        AuditLog(connection, "lab").record("tester", "account.create", username, when=NOW)


def _repack(archive: Path, staging: Path, extra: str | None = None) -> None:
    """Rebuild an archive and refresh its sidecar, as an attacker with write access would."""
    import hashlib

    with tarfile.open(archive, "w:gz") as tar:
        for path in staging.rglob("*"):
            if path.is_file():
                tar.add(path, arcname=path.relative_to(staging).as_posix())
        if extra is not None:
            payload = staging / "extra.txt"
            payload.write_text("x", encoding="utf-8")
            info = tarfile.TarInfo(extra)
            info.size = 1
            tar.addfile(info, fileobj=payload.open("rb"))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="utf-8"
    )


def test_create_writes_manifest_checksum_and_private_files(
    config: Config, database: Database, tmp_path: Path
) -> None:
    seed(database)
    config.paths.config_file.write_text("primary_domain: panel.example.com\n", encoding="utf-8")
    config.paths.secrets_dir.mkdir(parents=True)
    (config.paths.secrets_dir / "xray-credentials.json").write_text('{"a": 1}', encoding="utf-8")
    xray = tmp_path / "xray.json"
    xray.write_text('{"inbounds": []}', encoding="utf-8")

    result = manager(config, database, xray_config=xray).create(label="nightly")

    archive = result.entry.path
    assert archive.is_file()
    assert archive.suffix == ".gz"
    sidecar = archive.with_suffix(archive.suffix + ".sha256")
    assert sidecar.is_file()
    assert archive.stat().st_mode & 0o777 == 0o600
    assert sidecar.stat().st_mode & 0o777 == 0o600
    assert archive.parent.stat().st_mode & 0o777 == 0o700
    assert result.entry.includes_secrets is True
    assert result.entry.schema_version > 0
    assert result.entry.notes == "nightly"
    with tarfile.open(archive, "r:gz") as tar:
        manifest = json.loads(tar.extractfile(MANIFEST_NAME).read())  # type: ignore[union-attr]
    names = {item["path"] for item in manifest["files"]}
    assert DATABASE_NAME in names
    assert "config/deizzen.yaml" in names
    assert "secrets/xray-credentials.json" in names
    assert "xray/config.json" in names
    assert all(len(item["sha256"]) == 64 for item in manifest["files"])


def test_backup_includes_audit_row_and_accounts(config: Config, database: Database) -> None:
    seed(database)
    manager(config, database).create()
    created = manager(config, database).create()
    with database.session() as connection:
        rows = connection.execute("SELECT action FROM audit_events").fetchall()
        accounts = connection.execute("SELECT username FROM accounts").fetchall()
    assert "backup.create" in {row[0] for row in rows}
    assert [row[0] for row in accounts] == ["alice"]
    staging = created.entry.path.parent / "audit-check"
    staging.mkdir()
    with tarfile.open(created.entry.path, "r:gz") as tar:
        tar.extract(DATABASE_NAME, staging)  # noqa: S202 - test-controlled archive
    snapshot = sqlite3.connect(str(staging / DATABASE_NAME))
    try:
        actions = {row[0] for row in snapshot.execute("SELECT action FROM audit_events")}
    finally:
        snapshot.close()
    assert "backup.create" in actions


def test_verify_detects_a_tampered_archive(config: Config, database: Database) -> None:
    seed(database)
    created = manager(config, database).create()
    archive = created.entry.path
    data = bytearray(archive.read_bytes())
    data[-40] ^= 0xFF
    archive.write_bytes(bytes(data))
    with pytest.raises(BackupError, match="checksum"):
        manager(config, database).verify()


def test_verify_rejects_an_archive_without_manifest(database: Database, config: Config) -> None:
    created = manager(config, database).create()
    broken = created.entry.path.parent / "broken.tar.gz"
    with tarfile.open(broken, "w:gz") as tar:
        payload = created.entry.path.parent / "payload.txt"
        payload.write_text("hello", encoding="utf-8")
        tar.add(payload, arcname="payload.txt")
    with pytest.raises(BackupError, match="sidecar|manifest"):
        manager(config, database).verify(str(broken))


def test_restore_round_trip_preserves_accounts_and_audit(
    config: Config, database: Database, tmp_path: Path
) -> None:
    seed(database, "before")
    config.paths.config_file.write_text("primary_domain: old.example.com\n", encoding="utf-8")
    config.paths.secrets_dir.mkdir(parents=True)
    (config.paths.secrets_dir / "credential.json").write_text("one", encoding="utf-8")
    created = manager(config, database).create()
    with database.session() as connection:
        connection.execute("DELETE FROM accounts")
        connection.execute("DELETE FROM audit_events")
    config.paths.config_file.write_text("primary_domain: new.example.com\n", encoding="utf-8")
    (config.paths.secrets_dir / "credential.json").write_text("two", encoding="utf-8")

    result = manager(config, database).restore(str(created.entry.path))

    assert result.accounts == 1
    assert result.audit_events >= 1
    with database.session() as connection:
        assert connection.execute("SELECT username FROM accounts").fetchone()[0] == "before"
        actions = {row[0] for row in connection.execute("SELECT action FROM audit_events")}
    assert "backup.restore" in actions
    assert "old.example.com" in config.paths.config_file.read_text(encoding="utf-8")
    assert (config.paths.secrets_dir / "credential.json").read_text(encoding="utf-8") == "one"
    assert result.safety is not None and result.safety.is_file()


def test_restore_database_only_keeps_live_configuration(config: Config, database: Database) -> None:
    seed(database, "kept")
    config.paths.config_file.write_text("primary_domain: old.example.com\n", encoding="utf-8")
    created = manager(config, database).create()
    config.paths.config_file.write_text("primary_domain: current.example.com\n", encoding="utf-8")

    manager(config, database).restore(str(created.entry.path), database_only=True)

    assert "current.example.com" in config.paths.config_file.read_text(encoding="utf-8")
    with database.session() as connection:
        assert connection.execute("SELECT username FROM accounts").fetchone()[0] == "kept"


def test_restore_refuses_a_newer_schema(config: Config, database: Database) -> None:
    seed(database)
    created = manager(config, database).create()
    staging = created.entry.path.parent / "newer"
    staging.mkdir()
    with tarfile.open(created.entry.path, "r:gz") as tar:
        tar.extractall(staging)  # noqa: S202 - test-controlled archive
    manifest_path = staging / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["schema_version"] = 999
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    _repack(created.entry.path, staging)
    with pytest.raises(BackupError, match="newer"):
        manager(config, database).verify(str(created.entry.path))


def test_restore_rejects_a_path_traversal_member(config: Config, database: Database) -> None:
    seed(database)
    created = manager(config, database).create()
    staging = created.entry.path.parent / "unsafe"
    staging.mkdir()
    with tarfile.open(created.entry.path, "r:gz") as tar:
        tar.extractall(staging)  # noqa: S202 - test-controlled archive
    (staging / "escape.txt").write_text("x", encoding="utf-8")
    manifest_path = staging / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"].append(
        {"path": "../escape.txt", "size": 1, "sha256": "0" * 64, "mode": "0600"}
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    _repack(created.entry.path, staging, extra="../escape.txt")
    with pytest.raises(BackupError, match="unsafe"):
        manager(config, database).verify(str(created.entry.path))


def test_a_failed_restore_puts_the_previous_database_back(
    config: Config, database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(database, "original")
    created = manager(config, database).create(label="before")
    with database.session() as connection:
        connection.execute("DELETE FROM accounts")
        AccountRepository(connection).add("current", NOW)

    def fail() -> None:
        raise BackupError("simulated post-restore failure")

    monkeypatch.setattr(BackupManager, "_migrate_restored", lambda self: fail())
    with pytest.raises(BackupError, match="simulated"):
        manager(config, database).restore(str(created.entry.path))

    with database.session() as connection:
        assert connection.execute("SELECT username FROM accounts").fetchone()[0] == "current"
    assert not list(created.entry.path.parent.glob(".rollback-*"))


def test_list_marks_a_missing_sidecar_and_sorts_latest_first(
    config: Config, database: Database
) -> None:
    first = manager(config, database).create()
    first.entry.path.with_suffix(first.entry.path.suffix + ".sha256").unlink()
    entries = manager(config, database).list_entries()
    assert len(entries) == 1
    assert "sidecar" in entries[0].problem


def test_create_without_secrets_records_the_limitation(config: Config, database: Database) -> None:
    config.paths.secrets_dir.mkdir(parents=True)
    (config.paths.secrets_dir / "secret").write_text("x", encoding="utf-8")
    result = manager(config, database).create(include_secrets=False)
    assert result.entry.includes_secrets is False
    assert any("credentials were not included" in note for note in result.notes)


def test_database_snapshot_is_self_contained(config: Config, database: Database) -> None:
    seed(database)
    created = manager(config, database).create()
    staging = created.entry.path.parent / "check"
    staging.mkdir()
    with tarfile.open(created.entry.path, "r:gz") as tar:
        tar.extract(DATABASE_NAME, staging)  # noqa: S202 - test-controlled archive
    connection = sqlite3.connect(str(staging / DATABASE_NAME))
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 1
    finally:
        connection.close()
    assert not (staging / (DATABASE_NAME + "-wal")).exists()


def test_restore_refuses_a_configuration_pointing_at_another_database(
    config: Config, database: Database
) -> None:
    seed(database)
    config.paths.config_file.write_text(
        "database_path: /var/lib/deizzen/other.db\n", encoding="utf-8"
    )
    created = manager(config, database).create()
    with pytest.raises(BackupError, match="database_path"):
        manager(config, database).restore(str(created.entry.path))
    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 1


def test_a_failed_create_records_a_failed_audit_row(
    config: Config, database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(database)

    def fail(*args: object, **kwargs: object) -> None:
        raise BackupError("simulated archive failure")

    monkeypatch.setattr("deizzen.backup._write_archive", fail)
    with pytest.raises(BackupError, match="simulated"):
        manager(config, database).create()
    with database.session() as connection:
        row = connection.execute(
            "SELECT outcome, detail FROM audit_events WHERE action = 'backup.create' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["outcome"] == "failed"
    assert "simulated archive failure" in row["detail"]
