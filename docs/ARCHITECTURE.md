# DEIZZEN architecture

Phase 1 implements the application foundation and real SSH account management.
Everything in this document describes code that exists in `src/deizzen`.
Features that are planned but not implemented are listed in
[`PHASED_PLAN.md`](PHASED_PLAN.md) and are never presented as working.

## Principles

1. **A database row is not an account.** The Linux account is created first and
   read back from the host user database; the DEIZZEN record is written only
   after that check passes.
2. **No invented values.** A collector that cannot read its source reports
   `unavailable` with the reason. The dashboard never shows a zero, a guess or a
   sample value in place of a measurement.
3. **One privileged path.** Every host command is an argv list executed through
   `deizzen.run`. No module calls `subprocess` directly, nothing runs through a
   shell, and secrets travel on stdin.
4. **Everything is recorded.** Each lifecycle attempt writes an `operations` row
   and an `audit_events` row, and the audit event is also appended to
   `audit.log` as JSON.
5. **Repeatable automation.** The expiry sweep only considers accounts that are
   still active, so running it twice cannot damage an account or duplicate work.

## Layers

```
cli.py / menu.py          front ends - argument parsing, prompts, formatting
      |
commands.py               one function per operation, shared by both front ends
      |
provisioning.py           orchestration: validate -> host change -> verify -> record
      |            \
ssh_manager.py    accounts.py + audit.py + database.py
      |                   |
run.py (argv)       SQLite (WAL, foreign keys, migrations)
      |
Linux host: useradd, usermod, chage, chpasswd, userdel
```

Read-only paths are separate: `system_monitor.py` (CPU, memory, disk, network,
host identity), `services.py` (systemd unit state), `diagnostics.py` (the checks
behind `deizzen diagnose`), and `dashboard.py` (pure rendering).

## Module responsibilities

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument parsing, exit codes, error presentation |
| `menu.py` | Interactive menu; calls the same `commands` functions |
| `commands.py` | Application operations and the shared `AppContext` |
| `config.py`, `config_writer.py`, `paths.py` | Strict configuration and atomic updates |
| `validation.py` | Username, password, domain, expiry and quota rules |
| `models.py` | Account model, status enum, allowed status transitions |
| `database.py`, `migrations.py` | SQLite access and versioned schema |
| `accounts.py` | Repositories for accounts and the SSH account mapping |
| `audit.py` | Operation tracking and the audit trail |
| `run.py` | Command objects, real runner, dry-run and recording runners |
| `ssh_manager.py` | sshd port detection and the Linux account backend |
| `provisioning.py` | Create, renew, suspend, activate, expire, delete |
| `expiry.py` | Timezone-aware expiry sweep |
| `receipt.py` | Account receipts and connection details |
| `system_monitor.py` | Host measurements with explicit "unavailable" results |
| `services.py` | systemd unit inspection |
| `diagnostics.py` | Read-only health checks |
| `dashboard.py` | Pure dashboard rendering |
| `logsetup.py` | JSON application log and audit log |

## Database

SQLite in WAL mode, foreign keys enabled, one file per installation.

| Table | Purpose |
| --- | --- |
| `accounts` | Username, protocol, status, quota, expiry, notes; unique per protocol |
| `ssh_account_map` | Linux uid/gid, home, shell and applied expiry for each SSH account |
| `operations` | One row per lifecycle attempt, with result and failure detail |
| `audit_events` | Administrative actions with actor, target, outcome, environment |
| `schema_migrations` | Applied migration versions |

Migrations are plain SQL with a version number and are applied in a
transaction, so `deizzen db migrate` is idempotent.

## Status transitions

```
pending -> active | deleted
active  -> suspended | expired | deleted
suspended <-> active
suspended -> expired | deleted
expired -> active | deleted
deleted -> (final)
```

`models.ensure_transition` is the single source of truth and is called by every
status change, including from the repository.

## Expiry semantics

An account with `expires_on = 2026-01-31` is valid for the whole of that day in
the configured timezone. Access is revoked at local midnight, which is stored
internally as a UTC instant (`timeutil.expiry_moment`). The sweep compares that
instant with the current UTC time, so a DST change cannot shift the boundary.

## Privileged operations

| Action | Host commands |
| --- | --- |
| Create | `useradd --create-home --shell /bin/bash [--expiredate D] --comment ... NAME`, then `chpasswd` on stdin |
| Change password | `chpasswd` on stdin |
| Suspend / expire | `usermod --lock`, `usermod --shell /usr/sbin/nologin` |
| Activate | `usermod --shell /bin/bash`, `usermod --unlock`, `chage --expiredate D` |
| Renew | `chage --expiredate D`, then `chage --list` to confirm the value |
| Delete | `userdel --remove` (or `userdel` with `--keep-home`) |
| Read expiry | `chage --list` with `LC_ALL=C` |

Reachability is checked after each change: existence through `pwd.getpwnam`,
login state through the account shell. Password hash state is not read back in
this phase, because that requires direct access to `/etc/shadow`.

## Failure handling

* A host command failure aborts the operation, is recorded as `failed`, and
  leaves the database untouched.
* A database write failure after a successful `useradd` removes the Linux
  account again before re-raising, so no untracked account survives.
* A verification failure is reported as an error rather than being hidden; the
  account status stays unchanged.
* The expiry sweep records a failure per account and continues with the rest.

## Installation layout

```
/opt/deizzen/                  application and virtual environment
/etc/deizzen/deizzen.yaml      configuration (0600)
/var/lib/deizzen/database/     SQLite database
/var/log/deizzen/              application.log, audit.log (JSON lines)
/usr/local/bin/deizzen         launcher (scripts/deizzen-launcher.sh)
```

The installer itself is not part of this phase; `scripts/deizzen-launcher.sh` is
the launcher it will install.

## Extending to other protocols

`Protocol` is an enum with one member today. A new family (VLESS, VMess, Trojan)
adds a member, its own mapping table, its own backend module and its own
`commands` entry point. The account table, status machine, audit trail and
receipt structure are shared, while credentials and usage stay separate per
protocol.
