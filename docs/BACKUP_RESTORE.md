# Backup and restore

A DEIZZEN backup is one `.tar.gz` archive plus a `.sha256` sidecar in
`/var/lib/deizzen/backups`. The directory is `0700`, every archive and sidecar is
`0600`. DEIZZEN does not encrypt the archive itself: the credential store inside
is sensitive, so protect the directory (encrypted volume, off-host encrypted
storage) according to host policy.

## Contents

| Member | Source |
| --- | --- |
| `database/deizzen.db` | SQLite online backup (WAL included, self-contained) |
| `config/deizzen.yaml` | application configuration, when present |
| `secrets/...` | root-only Xray credential files, unless `--no-secrets` |
| `xray/config.json` | managed Xray configuration, when present |
| `systemd/deizzen-*` | owned unit files, archived for reference; not restored |
| `manifest.json` | format, app/schema version, host, domain and every file's size, mode and SHA-256 |

The audit row `backup.create` is written before the database snapshot, so the
archive contains the event that created it.

## Verify

```bash
deizzen backup verify            # latest
deizzen backup verify <archive>
```

Verification recomputes the sidecar checksum, rejects unsafe or duplicate member
names, checks every manifest checksum and size, opens the archived database in a
temporary directory for `PRAGMA integrity_check`, and requires its schema to
match the manifest. A backup whose schema is newer than this release is refused
with an instruction to upgrade DEIZZEN first.

## Restore

```bash
deizzen backup restore latest          # asks for confirmation
deizzen backup restore latest --yes
deizzen backup restore latest --database-only --yes
```

Restore:

1. verifies the archive;
2. writes an automatic safety archive of the current state;
3. extracts only the database, configuration, credential files and Xray
   configuration (never systemd units);
4. refuses an archived configuration that would set `database_path` to a
   different database;
5. copies every file it will replace into a rollback directory;
6. replaces the database, removes stale `-wal`/`-shm` sidecars, migrates the
   restored schema and runs `PRAGMA quick_check`;
7. restores the previous files if any step fails;
8. records `backup.restore` with the safety archive name.

**What a restore does not do:** it does not delete or recreate Linux users, PAM
limits, home directories, running Xray clients or proxy credentials already on
the host. It reports active SSH accounts whose Linux user is missing, but it
cannot restore a password because DEIZZEN never stores one. Restoring an older
database can therefore leave host accounts that the database no longer knows
about. Compare `getent passwd`, the account list and `deizzen diagnose` after a
restore, and reconcile deliberately. A restore is a data recovery operation, not
an OS snapshot. A clean-host disaster rehearsal has not been performed.

## Encryption and off-host copy

The Phase 8 investigation considered three options: shelling out to `gpg`, using
`openssl enc`, or adding a Python cryptography dependency. None was adopted in
this change. `gpg` is not guaranteed on a minimal Ubuntu image, `openssl enc` is
easy to misuse as an unauthenticated stream, and a new dependency would need a
packaging and key-management decision. The recommended host policy is to encrypt
the archive with `gpg --symmetric --cipher-algo AES256` (or `age`) before copying
it to another machine, store the passphrase outside the VPS, and keep the
backup directory `0700`. An encrypted archive must be decrypted to a temporary
file before `deizzen backup verify`; DEIZZEN does not read an encrypted archive
directly. No off-host destination is configured, so a backup on the same disk
still does not survive a lost VPS.

## Known limits

* No off-host copy is made automatically. A backup on the same disk does not
  survive a lost VPS.
* No built-in encryption; use the host's encrypted storage or encrypt the archive
  before copying it elsewhere.
* Restoring over a running collector is not locked out. On a production host,
  disable the timers first (`deizzen schedule disable`) or restore during a
  maintenance window.
* The database snapshot is consistent; files outside the archive are not.
* The checksums detect corruption and accidental modification. They are not a
  signature: someone who can write the backup directory can replace both the
  archive and its sidecar. Protect the directory with host permissions and,
  where the threat model requires it, sign or encrypt archives before they leave
  the host.
* Restoring an older database also restores the administrator rows it contained.
  A session file for an administrator that no longer exists is ignored; the
  bootstrap (no administrators) state returns only if the archive had none.
