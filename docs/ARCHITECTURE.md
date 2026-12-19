# DEIZZEN architecture

The current 0.8.0 state implements the application foundation, the ORBIT
console, real SSH account management, the full account receipt, PAM-enforced
simultaneous login limits, measured per-account bandwidth and quota enforcement,
SSH vs SSH-WebSocket transport accounting, genuine Trojan, VLESS and VMess
accounts in a real Xray engine with targeted session termination, and automatic
systemd-timer sampling with a daily expiry sweep.
Everything in this document describes code that exists in
`src/deizzen`. Features that are planned but not implemented are listed in
[`PHASED_PLAN.md`](PHASED_PLAN.md), classified row by row in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md) and tracked by ID in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md); none of them is
presented as working.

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
      |       \
      |     navigation.py  menu definitions (single source of truth)
      |
commands.py               one function per operation, shared by both front ends
      |            \
provisioning.py   proxy_provisioning.py   screens.py + reports.py
      |                 |                        read-only screens/aggregates
ssh_manager.py    xray.py (config, API, credential store)
      |                 |
login_limits.py   relay.py / dropbear.py / nginx.py / welcome.py (managed host units)
      |                 |
integration.py (read-only)  xray_install.py / certificates.py (explicit setup)
      |                 |
accounts.py + audit.py + database.py
      |
run.py (argv)     filesystem (atomic) + SQLite (WAL, foreign keys, migrations)
      |
Linux host: useradd, usermod, chage, chpasswd, userdel
sshd: dedicated listener, banner drop-in
Existing panels: inspected, never modified (OpenLiteSpeed/CyberPanel/X-UI)
Nginx: one managed site, validated before reload
Xray engine: configuration, loopback HandlerService/StatsService
```

Read-only paths are separate and all of them return an explicit "unavailable"
result instead of a guessed value:

| Module | Reads |
| --- | --- |
| `system_monitor.py` | CPU, memory, disk, uptime, load, addresses, interfaces |
| `services.py` | systemd unit state (`ACTIVE`, `INACTIVE`, `UNKNOWN`) |
| `protocols.py` | the six protocol/transport rows (SSH, SSH-WS, Dropbear, Trojan, VLESS, VMess): service state, listener, account count |
| `sessions.py` | authenticated logins from `who` |
| `traffic.py` | interface counters plus the persistent ledger |
| `usage.py` | per-connection counters from `ss`, SSH/SSH-WS/Dropbear/Xray transport classification, attribution through `/proc` |
| `proxy_sessions.py` | Xray online counts/addresses and targeted session termination |
| `quotas.py` | quota states, measured overshoot and the enforcement sweep |
| `diagnostics.py` | the checks behind `deizzen diagnose` |
| `console.py` | nothing - it only renders text |
| `dashboard.py`, `reports.py`, `screens.py` | nothing - they turn collected data into text |

## Module responsibilities

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument parsing, exit codes, error presentation |
| `menu.py` | Interactive menu; calls the same `commands` functions |
| `navigation.py` | Main menu, SSH menu and More Actions definitions |
| `console.py` | Theme, frames, tables, bars, wrapping, colour detection |
| `screens.py` | Read-only screens opened by the menu |
| `reports.py` | Engagement, session, bandwidth and protocol reports |
| `protocols.py` | Protocol registry, ports and status probing |
| `sessions.py` | Authenticated login sessions from the host |
| `commands.py` | Application operations and the shared `AppContext` |
| `config.py`, `config_writer.py`, `paths.py` | Strict configuration and atomic updates |
| `validation.py` | Username, password, domain, expiry and quota rules |
| `models.py` | Account model, status enum, allowed status transitions |
| `database.py`, `migrations.py` | SQLite access and versioned schema |
| `accounts.py` | Repositories for accounts, usage counters and the SSH account mapping |
| `audit.py` | Operation tracking and the audit trail |
| `run.py` | Command objects, real runner, dry-run and recording runners |
| `ssh_manager.py` | sshd port detection/change with backup and rollback, the Linux account backend, session processes |
| `provisioning.py` | Create, renew, suspend, activate, expire, delete, set login limit for SSH |
| `proxy_provisioning.py` | The same lifecycle for Xray clients, with config/engine rollback |
| `xray.py` | Engine discovery, config staging/validation/backup, API users and statistics, credential store |
| `proxy_usage.py` | Xray counter deltas, engine-restart handling and per-protocol ledger |
| `proxy_sessions.py` | Xray online map, session counts/addresses, shared-address guard and `ss -K` termination |
| `login_limits.py` | PAM `maxlogins` detection and the managed limits file block |
| `relay.py` | Restricted SSH-WebSocket/CONNECT listener, framing, unit generation and its install/restart/port lifecycle |
| `dropbear.py` | Managed second SSH daemon: host key, unit/environment rendering, port conflict and rollback, status; never replaces a distribution Dropbear |
| `nginx.py` | One managed Nginx site, `nginx -t`/`-T` validation, TLS inspection and rollback |
| `integration.py` | Read-only host inventory: components, listener owners, port conflicts and certificate discovery |
| `xray_install.py` | Checksum-verified Xray binary install, service account and hardened unit with rollback |
| `certificates.py` | Validate an existing certificate pair, save its paths and update managed Xray inbounds |
| `acme.py` | Drive the host's certbot webroot or standalone HTTP-01 challenge for issuance/renewal, then validate and deploy the pair |
| `welcome.py` | Managed SSH banner file/drop-in, `sshd -t`/`-T` validation and reload |
| `expiry.py` | Timezone-aware expiry sweep |
| `scheduler.py` | Systemd unit generation, timer installation, the sampling `flock` and `maintenance_runs` history |
| `receipt.py` | Account receipts, quick connection field, payloads and embedded client JSON |
| `clientconfig.py` | Importable Xray/v2ray JSON built from the real inbound and credential |
| `system_monitor.py` | Host measurements with explicit "unavailable" results |
| `services.py` | systemd unit inspection |
| `diagnostics.py` | Read-only health checks |
| `traffic.py` | Persistent server-wide traffic ledger |
| `usage.py` | Per-account bandwidth: parse `ss`, classify SSH/SSH-WS/Dropbear, attribute (including the Dropbear handler→shell-child map), record deltas |
| `quotas.py` | Quota thresholds, states, measured overshoot/latency and the sweep that locks exhausted accounts |
| `dashboard.py` | Pure dashboard rendering |
| `logsetup.py` | JSON application log and audit log |

## Database

SQLite in WAL mode, foreign keys enabled, one file per installation.

| Table | Purpose |
| --- | --- |
| `accounts` | Username, protocol, status, quota, connection limit, expiry, notes, quota-period usage counters and suspension reason; unique per protocol |
| `ssh_account_map` | Linux uid/gid, home, shell and applied expiry for each SSH account |
| `operations` | One row per lifecycle attempt, with result and failure detail |
| `audit_events` | Administrative actions with actor, target, outcome, environment |
| `traffic_daily` | Server-wide bytes per local calendar day and interface |
| `traffic_counters` | Last counter reading per interface, used for the next delta |
| `usage_sockets` | Last byte counters per TCP connection, the baseline for the next sample |
| `usage_daily` | Per-account traffic per local day, immutable, independent of the account row |
| `usage_samples` | One row per collection run; the primary key rejects a replayed sample |
| `xray_account_map` | Account id to one Xray `email` identity and inbound tag; no credential |
| `xray_counters` | Last cumulative Xray counters per identity, plus the engine identity |
| `maintenance_runs` | One row per manual or timer sample/expiry run: source, start, finish, outcome and detail |
| `admins` | Local administrator name, role, scrypt hash, state and last login |
| `schema_migrations` | Applied migration versions |

Migrations are plain SQL with a version number and are applied in a
transaction, so `deizzen db migrate` is idempotent.

## Scheduled automation

`scheduler.py` generates six units from the configuration rather than keeping
hand-edited copies:

| Unit | Role |
| --- | --- |
| `deizzen-collector.service` | oneshot: `deizzen usage sample --scheduled` |
| `deizzen-collector.timer` | calendar interval (15s to 1h), `Persistent=true` |
| `deizzen-expiry.service` | oneshot: `deizzen expire --scheduled` |
| `deizzen-expiry.timer` | daily at the host-local `maintenance_time`, `Persistent=true` |
| `deizzen-health.service` | oneshot: `deizzen health --scheduled` |
| `deizzen-health.timer` | daily at `maintenance_time`, `Persistent=true` |

The service environment pins the config, state, log and secrets directories used
at install time. `deizzen schedule install` writes the files atomically, runs
`systemctl daemon-reload`, enables the three timers, and restores the previous
files if any step fails. Removal stops and deletes only these six units.

`SamplingLock` takes a non-blocking `flock` under `<state_dir>/run` around every
SSH+Xray sample, so a dashboard render and the timer cannot both read the same
baseline. The loser records a `skipped` run. `maintenance_runs` is the durable
history: a run is written even when measurement is unavailable, and a row left
`running` for more than 15 minutes is marked failed by the next start.

The daily timer uses the host clock because systemd 249 rejects a named timezone
in `OnCalendar`. The expiry boundary itself still uses `deizzen.yaml`'s
`timezone`; [`AUTOMATION.md`](AUTOMATION.md) states the alignment requirement.
`diagnostics.read_host_timezone` reads the `/etc/localtime` symlink first (the
zone libc actually uses). If localtime is a copied file, `/etc/timezone` names it
only when the two files match; if localtime is missing, the zone is reported as
unknown rather than taken from the name file, because libc then uses UTC. It
prints both zones and warns when they differ; it never silently assumes the
configured zone is the one the host clock uses.

## Administrator authorization

`auth.py` owns identities, roles and sessions. `AdminRepository` stores a salted
scrypt hash, never a plaintext password. `Permission` is a closed set and
`ROLE_PERMISSIONS` maps the four roles to it. Every mutating command calls
`AppContext.require_privileges(permission)`, which checks the OS privilege first
and then the backend role; the menu is not a security boundary. `SessionStore`
writes an eight-hour root-only file keyed by the resolved OS actor; the file
holds a random token and username, never the password. The timer path uses
`--scheduled` as the trusted root-owned service identity. See
[`ADMINISTRATORS.md`](ADMINISTRATORS.md).

## Backup and restore

`backup.py` creates a `0600` archive with a `manifest.json` and a SHA-256
sidecar. The database is copied with SQLite's online backup API, so WAL contents
are included. Verification checks the sidecar, every member checksum and the
archived database's integrity and schema. Restore verifies first, writes a
safety archive and rollback copies, replaces only the database, configuration,
secrets and Xray configuration, migrates and quick-checks the database, and
restores the old files on failure. It deliberately does not recreate Linux users
or Xray clients. See [`BACKUP_RESTORE.md`](BACKUP_RESTORE.md).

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
| Set login limit | Atomic rewrite of the marked block in `/etc/security/limits.d/deizzen.conf` |
| Quota lock | `usermod --lock`, `usermod --shell /usr/sbin/nologin`, then `kill -TERM <session pids>` |
| Read traffic | `ss -H -t -n -p -i` (read-only) plus `/proc/<pid>/status` (read-only) |
| Xray validate | `xray run -test -config <validated temporary copy>` |
| Xray add/remove user | `xray api adu` / `xray api rmu` on the loopback API, then `xray api inbounduser` to verify |
| Xray statistics | `xray api statsquery` and `xray api statssys` on the loopback API |
| Xray setup | Atomic rewrite of the managed JSON configuration after validation; previous file kept as `.deizzen-backup` |

Reachability is checked after each change: existence through `pwd.getpwnam`,
login state through the account shell. Password hash state is not read back in
this phase, because that requires direct access to `/etc/shadow`.

## Failure handling

* A host command failure aborts the operation, is recorded as `failed`, and
  leaves the database untouched.
* A database write failure after a successful `useradd` removes the Linux
  account and any login-limit entry again before re-raising, so no untracked
  account survives.
* A login-limit write failure after `useradd` follows the same rollback path, so
  an account is never left without the limit that was requested.
* A database write failure while changing a limit restores the previous limit on
  the host, so the record and the host cannot disagree.
* A verification failure is reported as an error rather than being hidden; the
  account status stays unchanged.
* The expiry sweep records a failure per account and continues with the rest.
* A proxy credential is saved before the engine change; a failed engine add
  removes the live user, restores the previous Xray configuration and deletes
  the credential.
* A proxy suspension or deletion stages and validates the configuration before
  removing the live user. If the database write then fails, the user is added
  back and the previous file restored, so the record and the engine re-agree.
* "xray api adu" exits 0 even when it adds zero users, so every add is verified
  by reading the inbound user back; a silent zero is a failure.

## Login limits

OpenSSH cannot limit simultaneous logins per user: `MaxSessions` limits channels
inside one TCP connection, and `MaxStartups` is global. Linux PAM can, through
`pam_limits` and its `maxlogins` item, which is evaluated when a session opens.
DEIZZEN therefore owns a small marked block:

```
# BEGIN DEIZZEN MANAGED LOGIN LIMITS
alice hard maxlogins 2
# END DEIZZEN MANAGED LOGIN LIMITS
```

Design decisions:

1. **Enforcement is checked first.** `login_limits.inspect_pam_limits` follows
   the sshd PAM stack and looks for a `session` rule for `pam_limits.so`. Both
   include styles are followed, because the supported distributions differ:
   Ubuntu writes `@include common-session`, the Red Hat family writes
   `session include password-auth`. A non-session include (for example
   `account include password-auth`) is not followed, since it cannot add a
   session rule. The check also requires the session records `pam_limits` counts
   in (`/run/utmp`) to exist. If either is missing, a limit is refused rather
   than stored.
2. **The file is shared, so the block is strict.** Lines outside the block are
   preserved; a malformed or duplicated block is refused; a `maxlogins` rule for
   the same user outside the block is a conflict, not something to override.
3. **Writes are atomic and verified.** A temporary file in the same directory is
   written, fsynced, chmodded to 0644 and renamed; the entry is read back before
   success is reported. A sidecar lock serialises concurrent DEIZZEN writers.
4. **The database stores the requested value, the file stores the effective
   one.** The limits screen compares them and flags `stored, not enforced`,
   `host only` and `mismatch`.
5. **The semantics are stated, not implied.** PAM counts authenticated login
   sessions, not devices, and a changed limit applies to the next login. Existing
   sessions are not disconnected. Measured on a real host: `pam_limits` counts
   `utmp` records, and OpenSSH writes one only for a session that gets a
   terminal, so a command-only login or a `-N` forward is not counted, and a
   host without `/run/utmp` enforces nothing at all.
6. **PAM is a host prerequisite, not something DEIZZEN edits.** Ubuntu's
   `openssh-server` package ships `session required pam_limits.so` in
   `/etc/pam.d/sshd`, so both supported releases enforce limits unchanged. When
   the module is absent from the chain, DEIZZEN refuses the limit and shows the
   exact line to add after a backup. Editing `/etc/pam.d` automatically could
   lock every administrator out.

The PAM path is verified end to end with real SSH logins on Ubuntu 22.04.5,
Ubuntu 24.04.5 and Amazon Linux 2023: `maxlogins 1` refused the second session
(`There were too many logins for '<user>'`, ssh exit status 254), `maxlogins 2`
refused the third, and removing the limit let the next session through. On the
Ubuntu hosts the line came from the distribution's own `openssh-server` package,
so no hand-edited PAM file was involved.

## Installation layout

```
/opt/deizzen/                  application and virtual environment
/etc/deizzen/deizzen.yaml      configuration (0600)
/etc/deizzen/secrets/          root-only proxy credentials (0700; files 0600)
/etc/deizzen/welcome.txt       managed SSH banner (0644, pre-auth text)
/etc/ssh/sshd_config.d/10-deizzen-welcome.conf  marked banner drop-in
/etc/nginx/sites-available/deizzen-orbit.conf  managed site; symlink in sites-enabled
/etc/security/limits.d/deizzen.conf  marked login-limit block (0644)
/var/lib/deizzen/database/     SQLite database
/var/log/deizzen/              application.log, audit.log (JSON lines)
/usr/local/bin/deizzen         launcher (scripts/deizzen-launcher.sh)
```

`scripts/install.sh` and `deizzen.installer` install this layout. The wrapper
then calls `deizzen setup` for the selected optional components: Xray, the
certificate publication, the protocol inbounds, the `deizzen-ssh-ws.service`
relay and the timers. Nginx configuration remains optional and is only written
by `deizzen nginx apply`.

## Dashboard, protocols and measurement

**One collection pass.** `commands.dashboard_data()` gathers one snapshot, one
session reading, one traffic sample, the protocol probe and the database state.
`dashboard.render_dashboard()` is a pure function over that data, which is why
the layout can be tested without a host and why colour can be proven not to
change the layout (`strip_ansi(coloured) == plain`).

**Protocol rows.** `protocols.py` holds six rows: SSH, SSH-WS, Dropbear, Trojan,
VLESS and VMess. Each row names the systemd units that would prove the engine
runs, its default port, whether this release can manage its accounts, and how its
sessions are observed. A row is `ACTIVE` only when a unit really reports running
and its listener is present; `UNKNOWN` when systemd cannot be asked (that is not a
claim that the service is down); otherwise `INACTIVE`. SSH-WS and Dropbear have
no separate account record because they authenticate the same Linux user over a
different transport - the dashboard says so instead of inventing a second
account list. Dropbear also requires a Dropbear banner before it is reported
ACTIVE.

**Server traffic accounting.** `/proc/net/dev` counters are cumulative since
boot, so `traffic.py` keeps a ledger: each sample stores the counters it saw and
adds the increase since the previous sample to the bucket of the local day. The
first sample is only a baseline, and a counter that went backwards (a reboot)
adds nothing. These totals are server-wide and are never divided between
accounts.

**Per-account traffic.** `usage.py` reads the kernel's per-connection TCP
counters (`bytes_acked` for download, `bytes_received` for upload) with a single
read-only `ss` call, and attributes each connection through the uid of the sshd
session process that owns the socket (`/proc/<pid>/status`). The local port
classifies the transport: the SSH port is `ssh`, a configured dedicated
`ssh_ws_listener_port` is `ssh-ws`, and any other port is ignored. The stored
baseline per connection means each sample only adds the increase, so repeated
collection cannot double count; a sample key makes an exact replay a no-op as
well. Quota exhaustion for SSH is enforced by locking the account and ending its
sessions. For a proxy account it removes the Xray client, verifies it is gone,
then closes the identity's established TCP sockets with a targeted `ss -K` when
its source address is exclusive. The design, the included traffic types and the
known blind spots are documented in
[`BANDWIDTH_ACCOUNTING.md`](BANDWIDTH_ACCOUNTING.md).

**Sessions.** SSH sessions come from `who`, because a session only exists after
a user authenticated. Proxy sessions come from the Xray StatsService online map
(`statsonline`, `statsonlineiplist`); the two are shown in separate panels. The
UI calls the result a session count, not a device count. An unreadable source is
reported as unavailable, never as zero.

## Xray integration

Xray is the protocol engine; DEIZZEN is the management layer. The full design is
in [`XRAY_INTEGRATION.md`](XRAY_INTEGRATION.md). The rules that matter here:

1. **Explicit setup.** `deizzen xray setup <protocol>` is the only operation that
   adds an inbound. Account creation refuses when the managed inbound is absent.
   Xray itself is never installed or started by DEIZZEN.
2. **One identity per account.** `xray_account_map.email` is the engine identity
   and the name the statistics API reports. It survives renewal and is never
   reused by a different account.
3. **Credentials are not database columns.** UUIDs and Trojan passwords live in
   a root-only file store (0700 directory, 0600 file). The database stores only
   the mapping.
4. **Validate, back up, replace atomically.** A candidate configuration is
   checked by the engine before the live file is replaced; the previous file is
   kept for rollback.
5. **Verify the engine, not the intent.** Add and remove are followed by an
   `inbounduser` read; a user the engine does not report is not an account.
6. **Proxy traffic is separate.** `proxy_usage.py` reads the StatsService per
   `email`, stores cumulative baselines and an engine identity, and writes the
   same `usage_daily`/quota counters as SSH with the protocol dimension intact.
7. **Disconnect narrowly.** `proxy_sessions.py` reads the online map, refuses a
   source address shared with another identity, and closes only the matching
   established TCP sockets for the inbound port. It never restarts the engine to
   disconnect everyone. A UDP/QUIC session and a hidden engine client remain
   documented gaps.

## Menu structure

`navigation.py` defines the menus; `InteractiveMenu` dispatches on an action
key. The test suite compares the action keys of every menu with the handler
table of the menu, so an option without a handler - a dead menu entry - fails
the build.

## Verification record

| Check | Where |
| --- | --- |
| Real Linux account lifecycle | Amazon Linux 2023 and a real Ubuntu 22.04.5 root filesystem, verified with `getent`, `chage --list`, `getent shadow` and a real SSH login |
| Login-limit file and PAM-chain check | both Ubuntu releases plus the development machine, with real `sshd` logins; see "Login limits" above |
| Ubuntu 22.04 / 24.04 | official Ubuntu base images (22.04.5, 24.04.3): the then-current test suite (797 tests at the time; 864 now on the development host) on their own Python, `deizzen diagnose`, account lifecycle and PAM enforcement. Booted QEMU guests with systemd PID 1 also ran the collector/expiry/health timers, `Persistent` catch-up, a recorded failure and recovery, disable/re-enable/interval/removal, the relay, Nginx, Xray under systemd, a safe SSH port change, and a real reboot that preserved the SSH ledger, quota/expiry state and timers with no double count |
| Per-account bandwidth and quota enforcement | a real Ubuntu 22.04.5 root filesystem with a real `sshd` and client: byte-exact attribution, an idempotent second sample, and a quota lock that removed the shell, locked the password, terminated the open sessions and refused the next login |
| Xray integration | Xray 26.11.9 on the development host and under systemd on booted Ubuntu: validated setup, real clients, distinct StatsService counters, replay, engine restart, quota revocation, targeted session termination and the full lifecycle; see `docs/VERIFICATION.md` |
| Client connection formats | proxy links exercised with an Xray client; the SSH-WebSocket and CONNECT relay transports exercised with a real OpenSSH client; no third-party HTTP Custom app. See `docs/CLIENT_COMPATIBILITY.md` |
| Unit, integration and rendering tests | `pytest` (864 tests), on Python 3.10 and 3.12 |
| Lint, format, strict typing | `ruff check`, `ruff format --check`, `mypy` |

## Adding another protocol

The four account families have a real lifecycle now. A new protocol needs: a
backend module that stages, validates and activates its engine configuration; an
identity/credential mapping with the same rollback rules; a `commands` entry
point and menu actions; and a separate traffic collector. It must not reuse
another family's identity or divide the server-wide counters. Proxy session
monitoring and targeted disconnect exist for the Xray families; a per-account
simultaneous-connection limit is still unsupported (ORB-013) and must not be
claimed by adding a menu entry.

## Production integration follow-up (2026-12-19)

The single-VPS stack now has these additional pieces:

| Module / unit | Responsibility |
| --- | --- |
| `theme.py` | the Cyber-Blue palette, display-width maths, rounded frames and solid bars used by every screen |
| `udpgw.py` / `deizzen-udpgw.service` | loopback UDP gateway on `127.0.0.1:7300`, BadVPN `udpgw` framing, one connection-id space per TCP client |
| `firewall.py` | read-only detection of ufw/firewalld, then opening only the requested public ports; never disables a firewall |
| `tunnel.py` | `deizzen-tunnel` group, a managed no-input shell, and the `zz-deizzen-tunnel.conf` match block: forwarding yes, TTY/agent/X11 no, `ForceCommand` runs the sleeping shell |
| `relay.py` | additionally serves `/.well-known/acme-challenge/<token>` from `acme_webroot`, accepts `CONNECT <host>:GET`, a two-stage CONNECT + GET and a per-IP cap |
| `certificates.py` | self-signed bootstrap pair when ACME is not possible; the public pair still goes through the same validation |
| `nginx.py` | one managed server block on `nginx_port` with the relay path plus `/vless`, `/vmess` and `/trojan` to the loopback inbounds |

Installer order is: config/ports -> Xray engine -> relay listener and unit ->
TLS (public if the name resolves, otherwise self-signed) -> Xray inbounds ->
Nginx -> UDP gateway -> Dropbear -> timers -> fail2ban -> tunnel policy ->
firewall. A narrow `deizzen setup --schedule` run does not install the unrelated
listeners or firewall rules.
