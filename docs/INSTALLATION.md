# Installation and upgrade

DEIZZEN ORBIT installs on **Ubuntu Server 22.04 LTS or 24.04 LTS**, x86_64 or
aarch64. Other releases, including 26.04, are refused by the preflight rather
than half-supported.

```bash
sudo ./scripts/install.sh --domain panel.example.com
```

The shell wrapper only runs the distribution package manager when you explicitly
pass `--install-packages`. Host checks, directories, the virtual environment,
configuration, database and verification run in `python3 -m deizzen.installer`
and are covered by the test suite.

## Preflight

The installer prints one `PASS`/`WARN`/`FAIL` row per check:

| Check | Failure means |
| --- | --- |
| operating system | Not Ubuntu 22.04/24.04 |
| architecture | Not x86_64/aarch64 |
| python | Not 3.10, 3.11 or 3.12 |
| venv module | Install `python3-venv` |
| timezone data | Install `tzdata`; `zoneinfo` cannot resolve `UTC` without it |
| privileges | Re-run with `sudo` |
| host commands | One of `useradd`, `usermod`, `userdel`, `chpasswd`, `chage`, `ss`, `systemctl`, `sshd` is missing |
| disk space | Less than 512 MiB free |
| memory | Less than 256 MiB (warning) |
| application source | The checkout has no `src/deizzen` |
| watched ports | 22, 80 or 443 already listening (warning; nothing is stopped) |

`--install-packages` installs only `python3-venv`, `python3-pip`, `sqlite3`,
`iproute2`, `passwd`, `openssh-server`, `ca-certificates` and `tzdata`. It never
installs Xray, Nginx, a relay or a certificate tool.

## What is written

| Path | Content | Mode |
| --- | --- | --- |
| `/opt/deizzen/venv-<version>` | virtual environment with the package | 0755 |
| `/opt/deizzen/venv` | symlink to the current environment | - |
| `/etc/deizzen/deizzen.yaml` | configuration, once | 0600 |
| `/etc/deizzen/secrets` | root-only engine credentials | 0700 |
| `/var/lib/deizzen/database/deizzen.db` | SQLite database | 0600 |
| `/var/log/deizzen` | application and audit logs | 0750 |
| `/usr/local/bin/deizzen` | generated launcher | 0755 |

An existing configuration is never overwritten. `--force-config` is the only way
to rewrite it, and it is not needed for an upgrade.

## Upgrade

```bash
sudo ./scripts/install.sh --upgrade
```

The installer refuses `--upgrade` when no configuration exists, takes a
consistent SQLite safety copy under `/var/lib/deizzen/backups/` before touching
the database, builds a new versioned virtual environment, swaps the `venv`
symlink atomically, applies pending migrations and verifies the tree. Accounts,
usage history, audit rows and settings are kept. When the source fingerprint has
changed, the new environment gets a suffix and the previous one is not deleted,
so a failed new environment can be inspected without losing the old one. Remove
old `venv-*` directories manually after a successful upgrade if disk space
matters; the database and secrets are not inside them.

A second run without `--upgrade` is refused when a database already exists; this
prevents an accidental reinstall from being mistaken for an upgrade.

## Verification and recovery

```bash
deizzen diagnose
python3 -m deizzen.installer verify
deizzen db status
```

The installer can be re-run; it is idempotent for the same version. If pip fails,
the versioned environment has no `.deizzen-installed` marker, and the next run
installs again instead of mistaking the partial directory for a working install.

Automatic timers are **not** installed by this command. Add them explicitly:

```bash
sudo deizzen schedule install
```

DEIZZEN does not create an Xray unit or obtain a TLS certificate. After the
installer, these are explicit administrator actions:

```bash
sudo deizzen relay install       # optional SSH-WebSocket unit
sudo deizzen nginx apply         # optional Nginx front end, requires nginx
sudo deizzen welcome set --text "..."   # optional SSH login banner
```

`deizzen relay install` writes and starts `deizzen-ssh-ws.service`; it does not
create the dedicated sshd listener, which must be configured separately and
bound to loopback. `deizzen nginx apply` validates the generated site with
`nginx -t` and `nginx -T` before reloading and never edits another site.
`deizzen welcome set` validates the banner with `sshd -t` and `sshd -T`. None of
these commands installs a package or obtains a certificate; use the distribution
package manager and an ACME client for that. The remaining open work is tracked
in [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
