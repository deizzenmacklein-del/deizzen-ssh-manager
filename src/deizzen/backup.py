"""Backup and restore of DEIZZEN's own data.

A backup is a single ``.tar.gz`` archive with a JSON manifest and a SHA-256
sidecar. It contains the SQLite database (taken through SQLite's online backup
API, so the copy is consistent with WAL), the application configuration, the
root-only protocol credential store, the managed Xray configuration, the
Dropbear host key/environment and the DEIZZEN systemd units when they exist.

The archive is sensitive: the credential store authenticates proxy clients. The
backup directory is therefore ``0700`` and every file written into it is
``0600``. Nothing is encrypted by DEIZZEN itself; put the directory on encrypted
storage or encrypt the archive separately if that is part of the host policy.

A restore never trusts an archive: the sidecar and every manifest checksum are
verified, the database is opened in a temporary directory and integrity-checked,
the schema version must be known to this release, a safety backup of the live
state is written first, and the previous files are kept for rollback. If any
step fails the files that were replaced are put back.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath

from . import __version__, migrations
from .audit import AuditLog
from .config import Config
from .database import Database
from .errors import DeizzenError
from .logsetup import get_logger
from .timeutil import format_timestamp, parse_timestamp, utcnow

log = get_logger("backup")

FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
DATABASE_NAME = "database/deizzen.db"
CONFIG_NAME = "config/deizzen.yaml"
XRAY_NAME = "xray/config.json"
DROPBEAR_PREFIX = "dropbear/"
SECRETS_PREFIX = "secrets/"
UNITS_PREFIX = "systemd/"

#: A backup whose schema is newer than this release cannot be restored: the old
#: binary would not understand the tables.
MIN_SCHEMA = 1


class BackupError(DeizzenError):
    """A backup could not be created, verified or restored."""


@dataclass(frozen=True)
class BackupEntry:
    """One archive in the backup directory."""

    path: Path
    backup_id: str
    created_at: datetime | None
    size_bytes: int
    checksum: str
    schema_version: int
    app_version: str
    includes_secrets: bool
    notes: str = ""
    problem: str = ""

    @property
    def usable(self) -> bool:
        return not self.problem

    def label(self) -> str:
        return self.path.name


@dataclass(frozen=True)
class FileEntry:
    """One member of the archive, as recorded in the manifest."""

    path: str
    size: int
    sha256: str
    mode: int


@dataclass(frozen=True)
class Manifest:
    format: int
    backup_id: str
    created_at: datetime
    app_version: str
    schema_version: int
    hostname: str
    domain: str
    includes_secrets: bool
    files: tuple[FileEntry, ...]
    notes: str = ""

    def to_json(self) -> str:
        return json.dumps(
            {
                "format": self.format,
                "backup_id": self.backup_id,
                "created_at": format_timestamp(self.created_at),
                "app_version": self.app_version,
                "schema_version": self.schema_version,
                "hostname": self.hostname,
                "domain": self.domain,
                "includes_secrets": self.includes_secrets,
                "notes": self.notes,
                "files": [
                    {
                        "path": entry.path,
                        "size": entry.size,
                        "sha256": entry.sha256,
                        "mode": f"{entry.mode:04o}",
                    }
                    for entry in self.files
                ],
            },
            indent=2,
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> Manifest:
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BackupError(f"the backup manifest is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise BackupError("the backup manifest must be a JSON object")
        try:
            files = tuple(
                FileEntry(
                    path=str(item["path"]),
                    size=int(item["size"]),
                    sha256=str(item["sha256"]),
                    mode=int(str(item.get("mode", "0600")), 8),
                )
                for item in raw["files"]
            )
            created = parse_timestamp(str(raw["created_at"]))
            if created is None:
                raise ValueError("created_at is not a timestamp")
            return cls(
                format=int(raw["format"]),
                backup_id=str(raw["backup_id"]),
                created_at=created,
                app_version=str(raw["app_version"]),
                schema_version=int(raw["schema_version"]),
                hostname=str(raw.get("hostname", "")),
                domain=str(raw.get("domain", "")),
                includes_secrets=bool(raw.get("includes_secrets", False)),
                files=files,
                notes=str(raw.get("notes", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BackupError(f"the backup manifest is incomplete or malformed: {exc}") from exc


@dataclass(frozen=True)
class BackupResult:
    entry: BackupEntry
    included: tuple[str, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Verification:
    entry: BackupEntry
    manifest: Manifest
    files_checked: int

    def summary(self) -> str:
        entry = self.entry
        return "\n".join(
            [
                f"Backup    : {entry.path}",
                "Created   : "
                + (format_timestamp(entry.created_at) if entry.created_at else "unknown"),
                f"App       : {entry.app_version}",
                f"Schema    : {entry.schema_version}",
                f"Bytes     : {entry.size_bytes}",
                f"Checksum  : {entry.checksum}",
                f"Secrets   : {'included' if entry.includes_secrets else 'not included'}",
                f"Files     : {self.files_checked} verified",
                "Result    : valid",
            ]
        )


@dataclass(frozen=True)
class RestoreResult:
    entry: BackupEntry
    restored: tuple[str, ...]
    safety: Path | None
    schema_version: int
    accounts: int
    audit_events: int
    notes: tuple[str, ...] = ()

    def summary(self) -> str:
        lines = [
            f"Restored  : {self.entry.path}",
            *[f"  {item}" for item in self.restored],
            f"Schema    : {self.schema_version}",
            f"Accounts  : {self.accounts}",
            f"Audit rows: {self.audit_events}",
        ]
        if self.safety is not None:
            lines.append(f"Safety    : {self.safety}")
        lines.extend(f"Note      : {note}" for note in self.notes)
        return "\n".join(lines)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_member(name: str) -> None:
    """Reject a member name that could escape the extraction directory."""
    pure = PurePosixPath(name)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise BackupError(f"the backup contains an unsafe path: {name!r}")


def _files_under(root: Path, prefix: str) -> Iterable[tuple[str, Path]]:
    """Regular files below ``root``, named relative to it, without following links."""
    if not root.is_dir():
        return
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        yield f"{prefix}{relative}", path


class BackupManager:
    """Create, inspect, verify and restore DEIZZEN backups."""

    def __init__(
        self,
        config: Config,
        database: Database,
        clock: Callable[[], datetime] = utcnow,
        *,
        state_dir: Path | None = None,
        secrets_dir: Path | None = None,
        xray_config: Path | None = None,
        dropbear_key_dir: Path | None = None,
        systemd_dir: Path | None = None,
        actor: str | None = None,
    ) -> None:
        self.config = config
        self.database = database
        self.clock = clock
        self.actor = actor or _actor()
        self.state_dir = state_dir or config.paths.state_dir
        self.secrets_dir = secrets_dir or config.paths.secrets_dir
        self.xray_config = xray_config or config.xray_config
        self.dropbear_key_dir = dropbear_key_dir or config.dropbear_key_dir
        self.systemd_dir = systemd_dir or config.paths.systemd_dir

    @property
    def directory(self) -> Path:
        return self.state_dir / "backups"

    # -- listing ----------------------------------------------------------- #

    def archives(self) -> list[Path]:
        if not self.directory.is_dir():
            return []
        return sorted(
            (path for path in self.directory.glob("*.tar.gz") if path.is_file()),
            key=lambda path: path.name,
            reverse=True,
        )

    def entry(self, path: Path) -> BackupEntry:
        """Read the lightweight facts a listing needs, without trusting the archive."""
        sidecar = path.with_suffix(path.suffix + ".sha256")
        checksum = ""
        problem = ""
        if sidecar.is_file():
            parts = sidecar.read_text(encoding="utf-8").strip().split()
            if parts:
                checksum = parts[0]
            else:
                problem = "the checksum sidecar is empty"
        else:
            problem = "checksum sidecar is missing"
        if checksum and not problem:
            actual = _sha256_file(path)
            if actual != checksum:
                problem = "the archive checksum does not match the sidecar"
        manifest: Manifest | None = None
        if not problem:
            try:
                manifest = self._read_manifest(path)
            except BackupError as exc:
                problem = str(exc)
        return BackupEntry(
            path=path,
            backup_id=manifest.backup_id if manifest else path.stem,
            created_at=manifest.created_at if manifest else None,
            size_bytes=path.stat().st_size,
            checksum=checksum,
            schema_version=manifest.schema_version if manifest else 0,
            app_version=manifest.app_version if manifest else "",
            includes_secrets=manifest.includes_secrets if manifest else False,
            notes=manifest.notes if manifest else "",
            problem=problem,
        )

    def list_entries(self) -> list[BackupEntry]:
        return [self.entry(path) for path in self.archives()]

    def resolve(self, selector: str | None) -> Path:
        """Turn ``latest``, an ID or a path into an archive path."""
        archives = self.archives()
        if not selector or selector == "latest":
            if not archives:
                raise BackupError(f"no backups in {self.directory}")
            return archives[0]
        candidate = Path(selector).expanduser()
        if candidate.is_file():
            return candidate
        matches = [path for path in archives if selector in {path.name, path.stem, path.name[:-7]}]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise BackupError(f"no backup matches {selector!r} in {self.directory}")
        raise BackupError(f"{selector!r} matches more than one backup")

    # -- creation ---------------------------------------------------------- #

    def create(
        self,
        *,
        label: str = "",
        include_secrets: bool = True,
        audit: bool = True,
    ) -> BackupResult:
        """Write one archive and return the facts about it."""
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):  # pragma: no cover - exotic filesystem
            os.chmod(self.directory, 0o700)
        now = self.clock().replace(microsecond=0)
        backup_id = _backup_id(now)
        archive = self.directory / f"{backup_id}.tar.gz"
        counter = 1
        while archive.exists():
            counter += 1
            archive = self.directory / f"{backup_id}-{counter}.tar.gz"
        notes: list[str] = []
        if audit:
            # Record before the snapshot so the archive contains the event that
            # created it, as the backup documentation promises.
            self._record_audit(
                "backup.create",
                archive.name,
                f"secrets={include_secrets}",
            )
        try:
            with tempfile.TemporaryDirectory(dir=str(self.directory), prefix=".staging-") as raw:
                staging = Path(raw)
                files = self._stage(staging, include_secrets, notes)
                manifest = Manifest(
                    format=FORMAT_VERSION,
                    backup_id=archive.stem,
                    created_at=now,
                    app_version=__version__,
                    schema_version=_schema_version(self.database),
                    hostname=os.uname().nodename if hasattr(os, "uname") else "",
                    domain=self.config.primary_domain or "",
                    includes_secrets=include_secrets,
                    files=tuple(files),
                    notes=label,
                )
                manifest_path = staging / MANIFEST_NAME
                manifest_path.write_text(manifest.to_json(), encoding="utf-8")
                os.chmod(manifest_path, 0o600)
                _write_archive(archive, staging, manifest)
            checksum = _sha256_file(archive)
            sidecar = archive.with_suffix(archive.suffix + ".sha256")
            try:
                sidecar.write_text(f"{checksum}  {archive.name}\n", encoding="utf-8")
            except OSError as exc:
                raise BackupError(f"cannot write the backup checksum {sidecar}: {exc}") from exc
        except Exception as exc:
            if audit:
                self._record_audit(
                    "backup.create",
                    archive.name,
                    f"failed: {exc}",
                    outcome="failed",
                )
            if isinstance(exc, DeizzenError):
                raise
            raise BackupError(f"cannot write {archive}: {exc}") from exc
        try:
            os.chmod(archive, 0o600)
            os.chmod(archive.with_suffix(archive.suffix + ".sha256"), 0o600)
        except OSError:  # pragma: no cover - exotic filesystem
            pass
        entry = self.entry(archive)
        log.info("backup written", extra={"context": {"path": str(archive)}})
        return BackupResult(
            entry=entry, included=tuple(item.path for item in manifest.files), notes=tuple(notes)
        )

    def _stage(self, staging: Path, include_secrets: bool, notes: list[str]) -> list[FileEntry]:
        """Copy every source into the staging tree and hash it."""
        files: list[FileEntry] = []
        if self.database.path.exists():
            destination = staging / DATABASE_NAME
            destination.parent.mkdir(parents=True, exist_ok=True)
            _copy_database(self.database.path, destination)
            os.chmod(destination, 0o600)
            files.append(
                FileEntry(
                    DATABASE_NAME, destination.stat().st_size, _sha256_file(destination), 0o600
                )
            )
        else:
            notes.append("the database file does not exist yet; no database was archived")

        config_file = self.config.paths.config_file
        if config_file.is_file():
            destination = staging / CONFIG_NAME
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(config_file, destination)
            os.chmod(destination, 0o600)
            files.append(
                FileEntry(CONFIG_NAME, destination.stat().st_size, _sha256_file(destination), 0o600)
            )

        if include_secrets and self.secrets_dir.is_dir():
            for name, source in _files_under(self.secrets_dir, SECRETS_PREFIX):
                destination = staging / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                os.chmod(destination, 0o600)
                files.append(
                    FileEntry(name, destination.stat().st_size, _sha256_file(destination), 0o600)
                )
        elif not include_secrets:
            notes.append("protocol credentials were not included; proxy clients cannot be restored")

        if self.xray_config.is_file():
            destination = staging / XRAY_NAME
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.xray_config, destination)
            os.chmod(destination, 0o600)
            files.append(
                FileEntry(XRAY_NAME, destination.stat().st_size, _sha256_file(destination), 0o600)
            )

        if self.dropbear_key_dir.is_dir():
            for name, source in _files_under(self.dropbear_key_dir, DROPBEAR_PREFIX):
                destination = staging / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                os.chmod(destination, 0o600)
                files.append(
                    FileEntry(name, destination.stat().st_size, _sha256_file(destination), 0o600)
                )

        if self.systemd_dir.is_dir():
            for path in sorted(self.systemd_dir.glob("deizzen-*.service")) + sorted(
                self.systemd_dir.glob("deizzen-*.timer")
            ):
                if not path.is_file() or path.is_symlink():
                    continue
                name = f"{UNITS_PREFIX}{path.name}"
                destination = staging / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)
                os.chmod(destination, 0o600)
                files.append(
                    FileEntry(name, destination.stat().st_size, _sha256_file(destination), 0o600)
                )
        return files

    # -- verification ------------------------------------------------------ #

    def _read_manifest(self, archive: Path) -> Manifest:
        try:
            with tarfile.open(archive, "r:gz") as tar:
                member = tar.getmember(MANIFEST_NAME)
                handle = tar.extractfile(member)
                if handle is None:
                    raise BackupError("the backup manifest cannot be read")
                text = handle.read().decode("utf-8")
        except (OSError, tarfile.TarError, KeyError) as exc:
            raise BackupError(f"cannot read {archive}: {exc}") from exc
        manifest = Manifest.from_json(text)
        if manifest.format > FORMAT_VERSION:
            raise BackupError(
                f"the backup format {manifest.format} is newer than this release "
                f"supports ({FORMAT_VERSION})"
            )
        if manifest.format < 1:
            raise BackupError(f"unknown backup format {manifest.format}")
        return manifest

    def verify(self, selector: str | None = None) -> Verification:
        """Check the sidecar, the manifest and every member's checksum."""
        path = self.resolve(selector)
        entry = self.entry(path)
        if entry.problem:
            raise BackupError(entry.problem)
        manifest = self._read_manifest(path)
        if manifest.schema_version < MIN_SCHEMA:
            raise BackupError(
                f"the backup schema {manifest.schema_version} is not a valid DEIZZEN schema"
            )
        if manifest.schema_version > migrations.latest_version():
            raise BackupError(
                f"the backup schema {manifest.schema_version} is newer than this release "
                f"supports ({migrations.latest_version()}); upgrade DEIZZEN before restoring"
            )
        listed = {item.path: item for item in manifest.files}
        if len(listed) != len(manifest.files):
            raise BackupError("the manifest lists the same file more than once")
        seen: set[str] = set()
        checked = 0
        try:
            with tarfile.open(path, "r:gz") as tar:
                all_members = tar.getmembers()
                members = {member.name: member for member in all_members}
                if len(members) != len(all_members):
                    raise BackupError("the archive contains duplicate member names")
                for name in members:
                    _safe_member(name)
                if members.keys() - set(listed) - {MANIFEST_NAME}:
                    extra = ", ".join(sorted(members.keys() - set(listed) - {MANIFEST_NAME}))
                    raise BackupError(f"the archive contains files not in the manifest: {extra}")
                for name, item in listed.items():
                    member = members.get(name)
                    if member is None or not member.isfile():
                        raise BackupError(f"the archive is missing {name}")
                    handle = tar.extractfile(member)
                    if handle is None:
                        raise BackupError(f"the archive member {name} cannot be read")
                    digest = hashlib.sha256()
                    size = 0
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                        size += len(chunk)
                    if size != item.size or digest.hexdigest() != item.sha256:
                        raise BackupError(f"{name} does not match its manifest checksum")
                    seen.add(name)
                    checked += 1
                database_member = members.get(DATABASE_NAME)
                if database_member is not None:
                    self._verify_database(tar, database_member, manifest)
        except (OSError, tarfile.TarError) as exc:
            raise BackupError(f"cannot verify {path}: {exc}") from exc
        if seen != set(listed):
            raise BackupError("not every manifest file was verified")
        return Verification(entry=entry, manifest=manifest, files_checked=checked)

    def _verify_database(
        self, tar: tarfile.TarFile, member: tarfile.TarInfo, manifest: Manifest
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="deizzen-verify-") as raw:
            target = Path(raw) / "deizzen.db"
            handle = tar.extractfile(member)
            if handle is None:
                raise BackupError("the backed-up database cannot be read")
            with target.open("wb") as destination:
                shutil.copyfileobj(handle, destination)
            try:
                connection = sqlite3.connect(str(target))
                try:
                    check = connection.execute("PRAGMA integrity_check").fetchone()
                    if check is None or str(check[0]) != "ok":
                        raise BackupError(
                            f"the backed-up database failed its integrity check: {check}"
                        )
                    version = _database_schema(connection)
                finally:
                    connection.close()
            except sqlite3.Error as exc:
                raise BackupError(f"the backed-up database cannot be opened: {exc}") from exc
            if version != manifest.schema_version:
                raise BackupError(
                    f"the manifest says schema {manifest.schema_version} but the database "
                    f"reports {version}"
                )

    # -- restore ----------------------------------------------------------- #

    def restore(
        self,
        selector: str | None = None,
        *,
        database_only: bool = False,
        safety: bool = True,
        audit: bool = True,
    ) -> RestoreResult:
        """Replace live files with the verified contents of an archive."""
        verification = self.verify(selector)
        manifest = verification.manifest
        source = verification.entry.path
        included = {item.path for item in manifest.files}
        if DATABASE_NAME not in included:
            raise BackupError("the backup does not contain a database, so it cannot be restored")

        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        before = self.clock().replace(microsecond=0)
        safety_path: Path | None = None
        if safety:
            try:
                safety_path = self.create(
                    label=f"automatic safety copy before restoring {source.name}",
                    include_secrets=True,
                    audit=False,
                ).entry.path
            except DeizzenError as exc:
                raise BackupError(
                    f"cannot take a safety backup, refusing to restore: {exc}"
                ) from exc

        wanted = [DATABASE_NAME]
        if not database_only:
            if CONFIG_NAME in included:
                wanted.append(CONFIG_NAME)
            if SECRETS_PREFIX in {item[: len(SECRETS_PREFIX)] for item in included}:
                wanted.extend(sorted(item for item in included if item.startswith(SECRETS_PREFIX)))
            if XRAY_NAME in included:
                wanted.append(XRAY_NAME)
            if DROPBEAR_PREFIX in {item[: len(DROPBEAR_PREFIX)] for item in included}:
                wanted.extend(sorted(item for item in included if item.startswith(DROPBEAR_PREFIX)))

        rollback_dir = self.directory / f".rollback-{_backup_id(before)}"
        rollback_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        restored: list[str] = []
        replaced: list[tuple[Path, Path | None]] = []
        notes: list[str] = []
        keep_rollback = False
        try:
            with tempfile.TemporaryDirectory(dir=str(self.directory), prefix=".restore-") as raw:
                staging = Path(raw)
                with tarfile.open(source, "r:gz") as tar:
                    for name in wanted:
                        member = tar.getmember(name)
                        handle = tar.extractfile(member)
                        if handle is None:
                            raise BackupError(f"cannot read {name} from the archive")
                        destination = staging / name
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        with destination.open("wb") as output:
                            shutil.copyfileobj(handle, output)
                        os.chmod(destination, 0o600)
                if CONFIG_NAME in wanted:
                    _check_restored_database_path(staging / CONFIG_NAME, self.database.path)
                for name in wanted:
                    target = self._live_path(name)
                    if target is None:
                        notes.append(f"{name} has no live location on this host and was skipped")
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    saved: Path | None = None
                    if target.exists():
                        saved = rollback_dir / name
                        saved.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(target, saved)
                        os.chmod(saved, 0o600)
                    _remove_database_sidecars(target)
                    _replace_file(staging / name, target)
                    if name.startswith(DROPBEAR_PREFIX):
                        # The host key is 0600; keep its directory private too.
                        os.chmod(target.parent, 0o700)
                    replaced.append((target, saved))
                    restored.append(str(target))
                if DATABASE_NAME in wanted:
                    self._migrate_restored()
                if audit:
                    self._record_audit(
                        "backup.restore",
                        source.name,
                        "restored="
                        + ",".join(restored)
                        + (f" safety={safety_path}" if safety_path else ""),
                    )
                accounts, events = self._counts()
        except Exception as exc:
            complete = self._rollback(replaced)
            if not complete:
                keep_rollback = True
                raise BackupError(
                    "restore failed and some previous files could not be put back; "
                    f"the copies are in {rollback_dir}: {exc}"
                ) from exc
            if isinstance(exc, DeizzenError):
                raise
            raise BackupError(
                f"restore failed and the previous files were put back: {exc}"
            ) from exc
        finally:
            if not keep_rollback:
                shutil.rmtree(rollback_dir, ignore_errors=True)
        if database_only:
            notes.append(
                "only the database was restored; configuration, credentials and units were kept"
            )
        elif UNITS_PREFIX in {item[: len(UNITS_PREFIX)] for item in included}:
            notes.append(
                "systemd units were archived but not written; run 'deizzen schedule install'"
            )
        return RestoreResult(
            entry=verification.entry,
            restored=tuple(restored),
            safety=safety_path,
            schema_version=self.database.version(),
            accounts=accounts,
            audit_events=events,
            notes=tuple(notes),
        )

    def _live_path(self, name: str) -> Path | None:
        if name == DATABASE_NAME:
            return self.database.path
        if name == CONFIG_NAME:
            return self.config.paths.config_file
        if name.startswith(SECRETS_PREFIX):
            relative = name[len(SECRETS_PREFIX) :]
            _safe_member(relative)
            return self.secrets_dir / relative
        if name == XRAY_NAME:
            return self.xray_config
        if name.startswith(DROPBEAR_PREFIX):
            relative = name[len(DROPBEAR_PREFIX) :]
            _safe_member(relative)
            return self.dropbear_key_dir / relative
        return None

    def _migrate_restored(self) -> None:
        try:
            self.database.migrate()
        except Exception as exc:  # noqa: BLE001 - converted into a rollback by the caller
            raise BackupError(f"the restored database could not be migrated: {exc}") from exc
        check = self.database.quick_check()
        if check != "ok":
            raise BackupError(f"the restored database failed its integrity check: {check}")

    def _counts(self) -> tuple[int, int]:
        try:
            with self.database.session() as connection:
                accounts = connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
                events = connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        except sqlite3.Error as exc:  # pragma: no cover - the database was just checked
            raise BackupError(f"cannot read the restored database: {exc}") from exc
        return int(accounts), int(events)

    def _rollback(self, replaced: Sequence[tuple[Path, Path | None]]) -> bool:
        complete = True
        for target, saved in reversed(replaced):
            try:
                if saved is not None and saved.exists():
                    _remove_database_sidecars(target)
                    _replace_file(saved, target)
                else:
                    target.unlink(missing_ok=True)
            except OSError as exc:  # pragma: no cover - rollback is best effort
                complete = False
                log.error(
                    "restore rollback failed",
                    extra={"context": {"path": str(target), "error": str(exc)}},
                )
        return complete

    def _record_audit(
        self, action: str, target: str, detail: str, outcome: str = "success"
    ) -> None:
        if not self.database.path.exists():
            return
        try:
            with self.database.session() as connection:
                AuditLog(connection, self.config.environment).record(
                    actor=self.actor,
                    action=action,
                    target=target,
                    outcome=outcome,
                    detail=detail,
                    when=self.clock(),
                )
        except Exception as exc:  # noqa: BLE001 - a backup must not fail on audit I/O
            log.warning(
                "audit record failed",
                extra={"context": {"action": action, "error": str(exc)}},
            )


def _actor() -> str:
    for variable in ("SUDO_USER", "USER", "LOGNAME"):
        value = os.environ.get(variable)
        if value:
            return value
    return "unknown"


def _backup_id(moment: datetime) -> str:
    return f"deizzen-{moment.strftime('%Y%m%dT%H%M%SZ')}"


def _copy_database(source: Path, destination: Path) -> None:
    """SQLite's own backup API, so WAL contents are included consistently."""
    try:
        origin = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
        try:
            target = sqlite3.connect(str(destination))
            try:
                origin.backup(target)
            finally:
                target.close()
        finally:
            origin.close()
    except sqlite3.Error as exc:
        raise BackupError(f"cannot copy the database: {exc}") from exc


def _write_archive(archive: Path, staging: Path, manifest: Manifest) -> None:
    """Write the archive atomically; a half-written backup must never be listed."""
    temporary = archive.with_name(archive.name + ".partial")
    try:
        with tarfile.open(temporary, "w:gz") as tar:
            for name in (DATABASE_NAME, CONFIG_NAME, XRAY_NAME):
                path = staging / name
                if path.is_file():
                    tar.add(path, arcname=name, recursive=False)
            for prefix in (SECRETS_PREFIX, DROPBEAR_PREFIX, UNITS_PREFIX):
                root = staging / prefix.rstrip("/")
                if not root.is_dir():
                    continue
                for path in sorted(root.rglob("*")):
                    if path.is_file():
                        tar.add(path, arcname=path.relative_to(staging).as_posix(), recursive=False)
            tar.add(staging / MANIFEST_NAME, arcname=MANIFEST_NAME, recursive=False)
        os.chmod(temporary, 0o600)
        os.replace(temporary, archive)
    except (OSError, tarfile.TarError) as exc:
        temporary.unlink(missing_ok=True)
        raise BackupError(f"cannot write {archive}: {exc}") from exc


def _check_restored_database_path(config_file: Path, expected: Path) -> None:
    """Refuse a configuration that would silently point at a different database."""
    import yaml

    try:
        raw = yaml.safe_load(config_file.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise BackupError(f"the archived configuration cannot be read: {exc}") from exc
    if not isinstance(raw, dict):
        raise BackupError("the archived configuration is not a mapping")
    configured = raw.get("database_path")
    if configured and Path(str(configured)) != expected:
        raise BackupError(
            f"the archived configuration sets database_path={configured}, but this host "
            f"uses {expected}; restore it manually after deciding which database is correct"
        )


def _replace_file(source: Path, target: Path) -> None:
    """Replace a target atomically even when source and target are on different mounts."""
    temporary = target.with_name(target.name + ".deizzen-restore")
    try:
        with source.open("rb") as reader, temporary.open("wb") as writer:
            shutil.copyfileobj(reader, writer)
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def _remove_database_sidecars(target: Path) -> None:
    if target.suffix != ".db":
        return
    for suffix in ("-wal", "-shm", "-journal"):
        target.with_name(target.name + suffix).unlink(missing_ok=True)


def _schema_version(database: Database) -> int:
    try:
        return database.version()
    except Exception:  # noqa: BLE001 - an unreadable database is reported by the caller
        return 0


def _database_schema(connection: sqlite3.Connection) -> int:
    try:
        row = connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    except sqlite3.Error as exc:
        raise BackupError(f"the backed-up database has no schema history: {exc}") from exc
    return int(row[0] or 0)
