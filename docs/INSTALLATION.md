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

The installer asks for the primary domain when `--domain` is not supplied, and
validates it before writing. The completion report prints the effective domain,
or says `not configured` with the command to set it later. The value is used by
every SSH/proxy receipt and payload. An existing configuration is never
overwritten; an upgrade keeps its domain. `--force-config` is the only way to
rewrite it, and it is not needed for an upgrade.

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

DEIZZEN does not install Nginx or a certificate client. After the installer,
these are explicit administrator actions:

```bash
sudo deizzen provision plan      # read-only components, ports and certificates
sudo deizzen provision xray --download       # pinned, SHA-256 verified
# or: sudo deizzen provision xray --archive Xray.zip --sha256 <digest>
sudo deizzen ssh-port ws-add 10022 --yes   # relay-facing sshd listener
sudo deizzen relay set-port 8080 # optional SSH-WebSocket unit and public port
sudo deizzen nginx apply         # optional Nginx front end, requires nginx
sudo deizzen welcome set --text "..."   # optional SSH login banner
sudo deizzen tls issue --email admin@example.com --webroot /var/www/html  # certbot
sudo deizzen client-config <user> --protocol trojan --output /secure/user.json
sudo deizzen ssh-port status     # inspect the SSH listener
sudo deizzen ssh-port set 2200 --yes    # guarded port change; open 2200 first
```

`deizzen provision xray` installs only a reviewed, checksum-verified release and
creates `deizzen-xray.service`; `deizzen xray setup <protocol>` adds the inbound.
`deizzen ssh-port ws-add` creates the dedicated loopback listener, and
`deizzen relay set-port` writes the first public port and installs the unit; it
refuses to start when that target is not listening.
`deizzen nginx apply` validates the generated site with `nginx -t` and `nginx -T`
before reloading and never edits another site. `deizzen welcome set` validates
the banner with `sshd -t` and `sshd -T`. None of these commands installs Nginx. For a certificate, install the
distribution `certbot` package and use `deizzen tls issue`/`tls renew` with an
existing webroot, or point the configuration at a pair another ACME client
maintains. The coexistence workflow is in
[`PRODUCTION_SETUP.md`](PRODUCTION_SETUP.md).

`deizzen ssh-port set <port> --yes` keeps a timestamped backup of the active
`sshd` file, validates the candidate with `sshd -t`, reloads the running unit
without terminating existing sessions, reads the new SSH banner and refuses to
leave the old port open. A failure restores the previous file and reloads it.
Open the new port in the firewall/NAT **before** running the command and keep a
second administrative session open; DEIZZEN can prove the local listener, not the
provider firewall. Ubuntu 24.04 may enable `ssh.socket` instead of
`ssh.service`; socket activation owns the port independently of `sshd_config`, so
DEIZZEN refuses it with instructions. Disable the socket and enable the service
first if you want the guarded change:

```bash
sudo systemctl disable --now ssh.socket
sudo systemctl enable --now ssh.service
```

The release-gate run installed and exercised relay, Nginx, Xray, the health timer,
the SSH port change and a real reboot on booted Ubuntu 22.04.5 and 24.04.3. A
third-party HTTP Custom client, ACME issuance/renewal, encrypted/off-host backups
and a clean-host disaster restore remain outstanding; see
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
