# DEIZZEN ORBIT VPS management system

DEIZZEN ORBIT is a terminal management console for a Linux VPS. It creates and
manages real Linux accounts for SSH access, manages Trojan, VLESS and VMess
clients inside a real Xray engine, enforces account expiry, enforces per-account
simultaneous login limits through PAM, measures each account's bandwidth, and
enforces bandwidth quotas.

The project is built in phases and this document only describes what exists.
**Phase 8 adds the SSH-WebSocket relay, a managed Nginx/TLS front end, the SSH
welcome banner, a relay port change and a guarded SSH port change with rollback.**
Phase 7 had already added the installer, checksummed backups with restore, local
administrator roles with backend authorization, a scheduled health run, DNS and
port checks and `xray verify`. A production-integration follow-up adds a
read-only coexistence plan, a checksum-verified Xray binary/unit installer, a
certificate discovery and hand-off path, and the dedicated loopback sshd
listener the relay needs. The release-gate run exercised the relay, Nginx, Xray,
health timer, SSH port change and a real reboot on booted Ubuntu 22.04 and
24.04. This follow-up adds importable client configuration files, a certbot wrapper
for webroot or standalone ACME issuance/renewal, and an optional second SSH
daemon (Dropbear) with its own listener, host key and usage ledger row. The
one-command installer selects free ports and configures the Xray engine,
certificate, relay, Dropbear and timers through `deizzen setup`. Encrypted or
off-host backups are still not implemented.
[`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) classifies every
requirement of the master specification, and
[`docs/OUTSTANDING_REQUIREMENTS.md`](docs/OUTSTANDING_REQUIREMENTS.md) tracks the
open work by ID so it cannot disappear between phases.

## What works today

**Console**

* `deizzen status` (or `deizzen menu`) draws the DEIZZEN ORBIT dashboard: a
  clocked title bar, server information, CPU/RAM/storage usage tracks, network
  totals, a protocol and service status table (SSH, SSH-WS, UDPGW, Dropbear,
  Trojan, VLESS, VMess), the newest SSH accounts, copy-ready payloads, the
  twelve-function main menu and the footer. It uses the reference console's
  Cyber-Blue rounded frames, emoji section labels, green live values and
  solid-block usage bars; a wide emoji is counted as two terminal columns so
  panels stay aligned. Colour is dropped automatically when the output is not a
  terminal.
* The same twelve numbered functions, `[L] MORE ACTIONS` with the existing
  grouped entries and icons, and `B` to go back. No number is spent on
  navigation; no menu was added, removed, renamed or reordered. `MORE ACTIONS`
  is a full-screen view with a live clock, per-entry subtitles and a Back row.
* Trojan, VLESS and VMess each have their own account menu with the same
  lifecycle operations as SSH.

**SSH accounts**

* `create ssh` creates the Linux user, sets the administrator-chosen password,
  applies the expiry date, writes the optional PAM login limit and stores the
  record only after the host confirms the account exists.
* `list`, `show`, `renew`, `suspend`, `activate`, `passwd`, `delete` and `expire`
  operate on the real account and verify the result before reporting success.
  The expiry sweep is idempotent.
* The creation receipt is a clean emoji receipt with the account and connection
  fields, a copy-ready HTTP Custom field, and both payloads (WebSocket `GET` and
  reverse-proxy `CONNECT …:GET`) printed between `────` rules without side
  walls, so Termux can copy them. Payloads are built from the configured domain
  and the actual ports, falling back to the public IP when the domain does not
  resolve here. There is no compatibility block and no password warning. No
  third-party HTTP Custom app has been driven; the compatibility matrix records
  that honestly.
* Each account carries a traffic quota (unlimited with `0`) and a simultaneous
  login limit enforced by PAM `maxlogins` for OpenSSH. Dropbear has no
  per-account session limit, so that field is not claimed for it.
* New SSH accounts are tunnel-only when `tunnel_only_accounts` is enabled: they
  join the managed `deizzen-tunnel` group, use `/usr/sbin/nologin`, and the
  `zz-deizzen-tunnel.conf` drop-in keeps TCP forwarding while disabling TTY,
  X11 and agent forwarding. OpenSSH's `PermitOpen` has no exclusion syntax, so
  private/loopback forwarding destinations cannot be blocked at the sshd layer;
  Xray inbounds do block private and metadata ranges. This limitation is real
  and is not hidden by a menu status.
* `deizzen dropbear install|status|restart|set-port|remove` manages an optional
  second SSH daemon on port 2222 (configurable). It has its own host key, unit
  and ledger transport, never replaces OpenSSH or a distribution Dropbear, and
  is included by `scripts/install.sh --with-dropbear` / `--with-all`. See
  [`docs/DROPBEAR.md`](docs/DROPBEAR.md).
* `deizzen ssh-port status` shows the configured port, service and live socket;
  `deizzen ssh-port set <port> --yes` backs up the active `sshd` file, validates
  the candidate with `sshd -t`, reloads without terminating the current session,
  reads the new SSH banner, confirms the old port closed and restores everything
  on failure. The same action is under More Actions -> SSH SERVICE & PORT. A
  host using `ssh.socket` refuses a main-port change, because the socket unit
  owns that listener; the relay's separate loopback listener is added through a
  managed `ssh.socket` drop-in instead.

**Xray proxy accounts**

* `deizzen provision plan` is a read-only inventory of SSH, OpenLiteSpeed,
  CyberPanel, X-UI, Nginx, Xray, the relay, every listening port and the
  certificate pairs already on the host. It explains a conflict and offers a
  free port; it never stops or rebinds an existing service.
* `deizzen provision xray --download` downloads the pinned official release,
  verifies its SHA-256, then installs it. `deizzen provision xray --archive
  <release.zip> --sha256 <digest>` remains the offline path for a reviewed
  archive; any release other than the pinned one needs an administrator-supplied
  digest. The installer creates a valid loopback-API configuration, a dedicated
  `deizzen-xray` service account and a hardened `deizzen-xray.service` with only
  `CAP_NET_BIND_SERVICE`. A failed configuration test restores the previous
  binary. Replacing a binary while the unit is already installed prints a
  restart warning instead of silently leaving the old process running. It never
  uses an unpinned URL and never reuses X-UI's binary, configuration or unit.
* `deizzen xray setup trojan|vless|vmess [--port <free-port>]` explicitly
  creates or moves a managed inbound and the loopback API/stats plumbing. It
  validates the candidate with `xray run -test`, keeps the previous file as a
  backup, and refuses a port owned by another service. A new inbound is added to
  the running engine through `adi`, so existing proxy clients are not
  disconnected; a port change restarts the unit. The command verifies that the
  port is really listening and rolls the configuration back on failure. Trojan
  setup requires TLS paths. Without a certificate, new VLESS and VMess inbounds
  use plain WebSocket (`security: none`, `network: ws`) so a client can connect
  before ACME is arranged; adding a certificate later upgrades them to TLS. A
  managed configuration always has a `freedom` outbound with
  `domainStrategy: UseIPv4` by default, so an account that authenticates also has
  a route to the internet; set `xray_domain_strategy` to `UseIPv6`, `UseIP` or
  `AsIs` when the host requires it.
* `create trojan|vless|vmess` creates a genuine Xray client identity and adds it
  to the running engine through the HandlerService. The credential is written to
  a root-only file (`/etc/deizzen/secrets/xray`, mode 0600) and never to the
  database. VLESS and VMess get a generated UUID; Trojan gets a generated
  password, so the creation flow asks only for a username and expiry.
* `list`, `show`, `renew`, `suspend`, `activate` and `delete` change both the
  configuration and the live engine. The API change is verified by reading the
  inbound user back; "Added 0 users" is a failure, not a success.
* A database identifier is not an account: the engine identity is the Xray
  `email`, stored in `xray_account_map` and generated once. Renewal keeps it; a
  new account never reuses it.
* Connection receipts contain the server, port, transport, security, SNI/host
  and path from the actual inbound, a VLESS/Trojan share link or a VMess JSON
  link, and a complete Xray/v2ray client JSON file. The file has a local SOCKS
  inbound and the real outbound settings, so it can be imported or started
  directly. A later `SHOW CLIENT CONFIGURATION` reads the root-only credential
  again instead of pretending it can be guessed. `deizzen client-config alice
  --protocol trojan --output /secure/trojan.json` writes the same document as a
  `0600` file; it refuses to overwrite or follow a symlink.

**Bandwidth**

* SSH per-account traffic is measured from the kernel's per-connection TCP
  counters (`ss` with `tcp_info`), attributed through the uid that owns the sshd
  session process.
* Xray per-account traffic comes from the engine's StatsService through the
  official `xray api statsquery` command on loopback. The counters are
  cumulative; the database stores the last reading per identity and adds only
  the increase. The engine uptime comes from `statssys`, so an engine restart is
  detected even when the new counter has already passed the old baseline; a
  one-second clock-boundary drift is not mistaken for a restart.
* The SSH daily ledger keeps direct SSH and SSH-WebSocket bytes in separate rows
  when the relay forwards to a dedicated local sshd listener
  (`ssh_ws_listener_port`). Both rows belong to the same account and the same
  quota, so the split never double counts. Without that listener the screen
  says the two transports are not separable.
* Upload, download and total are never inferred from the server-wide total, and
  a protocol whose collector has not run stays `not measured` instead of `0`.
* Quotas are `NORMAL`, `WARNING` (80% by default), `EXHAUSTED` or `UNKNOWN`;
  thresholds are configurable. An exhausted SSH account is locked on the host
  and its open sessions are ended. An exhausted proxy account is removed from
  the engine, so its next connection is refused; its established TCP sessions
  are closed when the source address is unique, and a shared address is left
  alone and reported.
* `usage reset` clears the counters that count against the quota; the daily
  history is never deleted. `usage set` changes the quota. Restoring access
  after a quota lock stays an explicit `activate`.
* [`docs/BANDWIDTH_ACCOUNTING.md`](docs/BANDWIDTH_ACCOUNTING.md) documents the
  sources, attribution, restart handling and known limits.

**SSH-WebSocket relay**

* `deizzen ssh-port ws-add <port> --yes` adds a marked, dedicated `sshd`
  listener for the relay, validates it with `sshd -t`, reloads SSH and verifies
  both the direct and relay ports. `ws-remove` removes only that block.
* `deizzen relay set-port <port>` writes the first public port, enables
  `deizzen-ssh-ws.service` and verifies the listener; `relay install` updates an
  already-configured unit. Both refuse to start when the relay target port is
  not listening, so a relay that forwards nowhere is not reported as working.
  The process runs as a dynamic system user with only `CAP_NET_BIND_SERVICE`,
  not root. It accepts the configured WebSocket path and the `CONNECT host:port`
  form; both forward only to the dedicated loopback sshd listener.
* Every other HTTP request is rejected before sshd is contacted. The relay is
  not a general proxy: the CONNECT target is validated but never dialled, and
  the forwarding target always comes from configuration, never from the client.
  There is no DNS lookup or redirect.
* `relay status`, `restart`, `set-port`, `configure` and `remove` are in the CLI
  and the More Actions relay submenu. `set-port` checks the new port, rewrites
  and restarts the unit, verifies the listener, then saves the setting; a
  failure restores the old configuration and unit. `relay configure` sets the
  public port, loopback listener, bind address and WebSocket path together and
  rolls both the configuration and the sshd listener back on failure.
* A request with `Upgrade: websocket` is accepted with or without
  `Sec-WebSocket-Key`. After the `101`, the relay detects a raw `SSH-` banner
  and forwards the unframed stream that HTTP Custom/Injector payloads send;
  RFC 6455 framed clients, including CDN and browser clients, keep using
  masked frames. Both forms still forward only to the configured loopback sshd
  listener.
* A real OpenSSH login through the relay succeeded. SSH and SSH-WS bytes stay in
  separate ledger rows and both count against the same account quota.

**Nginx, TLS and welcome banner**

* `deizzen nginx apply` writes one marked site, validates the whole
  configuration with `nginx -t`, proves the site is included with `nginx -T`
  and only then reloads. Only the configured WebSocket path is proxied; every
  other path returns 404. A failed check restores the previous site and symlink.
* `deizzen tls status` reads certificate dates, subject, issuer, key match and
  chain with `openssl`. `deizzen provision tls` finds the usual Let's Encrypt,
  acme.sh and DEIZZEN locations, or accepts an explicit pair, and refuses an
  expired or mismatched pair. With `--cert/--key` it saves both the Nginx and
  Xray paths and updates existing managed Xray inbounds.
* `deizzen tls issue --email <address> --webroot <dir>` drives the host's
  `certbot` with the HTTP-01 webroot or standalone challenge; `deizzen tls renew` renews one
  named certificate. A successful pair goes through the same key-match, expiry
  and chain checks before deployment. `--staging` uses an isolated
  `/etc/letsencrypt-staging` tree, deliberately issues an untrusted test
  certificate and does not deploy it. DEIZZEN does not bundle an
  ACME client: if `certbot` is absent, the command says so and changes nothing.
  No live CA issuance was performed in this environment.
* `deizzen welcome set/preview/disable/clear` manages a static SSH login banner.
  It writes one marked `sshd_config.d` drop-in, validates with `sshd -t`, proves
  the effective banner with `sshd -T`, reloads SSH when present and rolls back
  on failure. Proxy protocol clients do not display an SSH banner, and the
  screen says so.

**Backups, administrators and installation**

* `deizzen backup create` writes one `0600` archive containing a consistent
  SQLite snapshot, the configuration, the root-only Xray credential store and
  the managed Xray configuration. A JSON manifest records every file's SHA-256,
  schema version and app version. `backup verify` checks the sidecar and every
  member.
* `deizzen backup restore` verifies first, takes an automatic safety archive,
  keeps the replaced files for rollback, restores the database atomically and
  migrates it. It refuses a backup from a newer schema, a path-traversal member
  and a configuration that would point at a different database. It reports
  active SSH accounts whose Linux user is missing, but it does not recreate
  Linux users (their passwords are not stored) or Xray clients automatically.
  The archive is not encrypted by DEIZZEN; encrypt it or put it on protected
  storage before copying it off the host.
* Administrators are local rows with a salted scrypt hash and one of four roles:
  owner, admin, operator or viewer. `deizzen login` writes a short-lived
  root-only session file; every mutating command checks the role in the backend,
  not only in the menu. Failed logins and every privileged action are audited.
  With no administrator configured, the previous sudo-only model still applies
  until `admin add` creates the first owner.
* `scripts/install.sh` supports Ubuntu 22.04 and 24.04. It verifies the OS,
  architecture, Python, venv, timezone data, commands, memory, disk, internet
  access, host firewall and watched ports, then creates the directories, virtual
  environment, launcher, configuration and database and calls `deizzen setup`
  for the selected Xray/relay/timer components. The installer chooses free
  ports from real listeners and never overwrites an existing configuration.
  An upgrade adds missing SSH-WS port settings to an older configuration but
  preserves every existing value. If the preserved domain differs from the one
  supplied, the installer explains both and asks before replacing it; `--yes`
  keeps the existing domain unless `--set-domain` is also passed. Component
  setup runs as the installer's root process and audits every action as `root`;
  ordinary non-installer setup still requires an owner/admin session. A missing
  relay or Xray port key is added to an old configuration instead of failing
  with a manual-edit message. A failed component is reported with its exact
  recovery command. `--upgrade` takes a database safety copy and keeps accounts,
  usage history and settings.

**Scheduled automation**

* `deizzen schedule install` writes six DEIZZEN-owned systemd units: a collector
  service/timer that runs `usage sample --scheduled` on a fixed interval, an
  expiry service/timer that runs `expire --scheduled` daily, and a health
  service/timer that records the read-only diagnostics. All timers use
  `Persistent=true`, so a run missed while the host was off is caught up.
* The units pin the application environment, run as root only because account
  and engine changes require it, and carry `PrivateTmp`, `NoNewPrivileges` and
  kernel/control-group protections.
* Only intervals with an exact systemd calendar expression are accepted: 15s,
  30s, 1m, 2m, 5m, 10m, 15m, 30m and 1h. The default is 1 minute.
* A non-blocking process lock stops a manual run or dashboard render from
  overlapping the timer and counting the same bytes twice. The second process
  records a `skipped` run and leaves the baselines alone.
* Migration 7 records every manual and timer run in `maintenance_runs` with
  `success`, `failed`, `skipped` or `running`. A run interrupted for more than
  15 minutes is marked failed on the next start. `schedule status` shows the
  timers, last success/failure and recent runs.
* `deizzen diagnose` warns when sampling is disabled, the timer is missing or
  stalled, or the last run failed. It also compares the configured `timezone`
  with the host timezone and warns when the daily expiry timer would fire on a
  different clock; both values are printed.
* `deizzen schedule enable|disable|interval|remove` manages the timer without
  deleting the database or account history.

**Reporting**

* Server-wide traffic is measured from interface counters and stored in a
  persistent ledger, so daily, monthly and lifetime totals survive a restart.
* Online SSH accounts are counted from authenticated logins (`who`), never from
  open TCP connections. Proxy session counts and source addresses come from the
  Xray StatsService online map; an unreadable map is shown as unavailable, never
  as zero.
* Protocol status distinguishes `ACTIVE`, `INACTIVE` and `UNKNOWN`, and never
  treats a configuration file as proof that a service runs.
* `deizzen diagnose` runs the read-only health checks with `ok`, `warn`, `fail`
  and `unknown` results, including whether automatic sampling is installed,
  active and recording runs, whether `sshd` allows TCP forwarding (a login
  otherwise works while every tunnel fails), and which TCP ports a detected
  UFW/nftables firewall must allow.
* Every administrative action writes an audit row and a JSON audit log line.

## Requirements

* A Linux server. Ubuntu Server 22.04 LTS and 24.04 LTS are the supported
  targets; see the verification status below for exactly what was run there.
* Python 3.10 or newer, in a virtual environment (Ubuntu 24.04 blocks installing
  into the system interpreter).
* Timezone data (`tzdata`). `zoneinfo` reads it; a minimal image without it
  cannot resolve the `timezone` setting.
* Root privileges for account, login-limit, Xray configuration and timer changes.
* systemd for automatic sampling and expiry timers. The manual commands work
  without it; the timer units are only installed by `deizzen schedule install`.
* For the SSH-WebSocket relay: a dedicated local sshd listener
  (`ssh_ws_listener_port`, bound to loopback) and a free public relay port.
  `deizzen ssh-port ws-add <port> --yes` creates the listener; `relay install`
  refuses to start when that target is not listening.
* For the Nginx front end: Nginx installed and its `sites-enabled` directory
  included by `nginx.conf`; a certificate/key pair for port 443. DEIZZEN does
  not install Nginx or issue certificates.
* For proxy protocols: a reviewed Xray release archive and its SHA-256, or an
  existing managed engine. `deizzen provision xray` installs the binary and
  unit; `deizzen xray setup` adds the loopback API, `StatsService` and
  `HandlerService` explicitly. DEIZZEN never opens a firewall port and never
  installs Xray without that command.
* For ACME issuance/renewal: the distribution `certbot` package (the installer
  adds it when `--acme-email` is used). With `--acme-standalone` Certbot must own
  port 80 during issuance and renewal; ORBIT therefore selects 8080 for SSH-WS.
  With `--acme-webroot` the existing web server keeps port 80. DEIZZEN never
  takes a port that is already listening.

## Verification status

| Check | Result |
| --- | --- |
| Tests, lint, format, strict typing | `pytest`: 1101 passed on Python 3.10.22 and 3.12.16; 8 Nginx tests skipped only because this build host has no `/usr/sbin/nginx` (GitHub Actions installs it). `ruff check`, `ruff format --check` and `mypy --strict` are clean. Dropbear, the relay, the UDP gateway and the real-host install remain partially live-verified; see `docs/VERIFICATION.md` |
| Installer | Ran end to end on official Ubuntu 22.04.5 and 24.04.5 root filesystems in the Phase 7 verification: preflight passed, venv built, the package installed, the launcher and config were written, schema 8 was created, `deizzen diagnose` ran, and a second `--upgrade` kept the configuration and database. The current one-command component setup, upgrade backfill, administrator authorization and domain decision are covered by `tests/test_installer.py`, `tests/test_bootstrap.py` and `tests/test_cli.py`; the latest container had no Ubuntu/systemd host to boot |
| Administrator roles | On those Ubuntu trees: the first owner bootstrapped the model, `login` created a `0600` session, `backup create` was refused without a session, a viewer was refused `backup:create` while account reads still worked, and the audit rows were written |
| Backup and restore | Created, listed, verified and restored on the Ubuntu trees and in the test suite; the restore kept accounts, settings and audit history, wrote a safety archive, migrated schema 8 and reported the files it replaced |
| Health run | `deizzen health` and the generated `deizzen-health.timer` fired automatically on booted Ubuntu 22.04.5/24.04.3, recorded a `health`/`timer`/`success` row, and fired again after reboot (ORB-019) |
| Real Linux account lifecycle | create, renew, suspend, activate, password change, connection limit, expiry revocation (twice, second run a no-op), delete with home directory, verified with `getent`, `chage --list` and `getent shadow` on Amazon Linux 2023, and again inside a real Ubuntu 22.04.5 root filesystem |
| Ubuntu 22.04 LTS | 22.04.5 official base image and a booted QEMU guest: the suite is green on Python 3.10.12, `diagnose` reports OS/Python/database/PAM/commands `ok`, account lifecycle ran, a real SSH login was stopped by a limit, the collector/health timers fired and survived a real reboot. The release gate also ran relay, Nginx, Xray under systemd, a 22 -> 2200 SSH port change and separate 1 MiB/2 MiB VLESS transfers |
| Ubuntu 24.04 LTS | 24.04.3 official base image and a booted QEMU guest: the suite is green on Python 3.12.3, same `diagnose` result, real SSH login stopped by a limit, timers fired and survived a real reboot. The same relay/Nginx/Xray/port/reboot matrix passed |
| Booted-host limits | the guests were disposable QEMU systems with systemd PID 1, not a production VPS. They had real `sshd`, Nginx and Xray, but no NIC, external firewall, public DNS or third-party client |
| PAM `maxlogins` enforcement | proven with real `sshd` logins: limit 1 refused the second session (`There were too many logins for '<user>'`, exit 254), limit 2 refused the third, removal let it through - on Amazon Linux 2023, Ubuntu 22.04.5 and Ubuntu 24.04.5 |
| Real Xray engine | Xray 26.11.9: setup, config validation, backup, add/remove user through the API, inbound-user verification, and a full create/suspend/activate/renew/delete lifecycle for all three protocols on the development host. The release gate repeated systemd startup, 4 MiB VLESS transfers, restart continuity and a quota lock on booted Ubuntu 22.04/24.04 |
| Xray operational check | `deizzen xray verify` against the running engine: binary/version, `xray run -test`, managed inbounds, real listeners and the StatsService all passed; the unit row was `active` on the booted guests |
| Real proxy traffic | Xray clients through VLESS, VMess and Trojan transferred a known HTTPS page; StatsService reported each identity separately (`~5.4 KiB` down and `~0.9 KiB` up per connection) and the ledger stored exactly those deltas; a replay added nothing |
| Xray restart | Restarted Xray 26.11.9 between samples: the first sample stored 6.2 KiB, the second 6.1 KiB, and the account grew from 6.2 to 12.3 KiB with no negative delta or replayed bytes. On booted Ubuntu a 4 MiB transfer then a restart and another 4 MiB stored 8,389,192 bytes with no replay |
| Proxy quota enforcement | Removing the VLESS client made the next VLESS connection fail; a VMess client on the same engine still connected. An established VLESS session is now closed by targeted `ss -K` when its address is unique to that identity; a shared address is skipped and reported |
| Real HTTP Custom client | **not tested**: the relay accepts a WebSocket upgrade and a real OpenSSH client logged in through it, including through Nginx on booted Ubuntu, but no Android HTTP Custom/HTTP Injector app was driven (ORB-007) |
| SSH-WS relay and split accounting | **verified with real software**: a real relay forwarded a real OpenSSH login to a dedicated sshd listener. One account made a 1 MiB direct transfer and a 2 MiB WebSocket transfer; the ledger stored `ssh 3201/1052065` and `ssh-ws 3237/2101793` bytes. A quota lock through the relay ended the session and refused the next login (ORB-002) |
| Dropbear | **implemented, not live-verified**: host-key generation, unit install, port conflict/rollback, handler-to-account attribution, quota handler termination and backup inclusion are covered by `tests/test_dropbear.py`. No real `dropbear-bin` daemon or password login was run (ORB-020) |
| Nginx and TLS | **Nginx and TLS deployment verified; ACME implemented, no live CA run**: real Nginx accepted the site, `nginx -T` showed it included, `/` returned 404, `/orbit` returned 101, and an SSH login passed through Nginx -> relay -> sshd. A self-signed TLS run on 9443 returned 101 and passed SSH through TLS. `openssl` read dates and key match; an expired/mismatched pair is refused. `tls issue/renew` build the certbot webroot command, refuse a missing certbot, never deploy a staging certificate and validate the renewed pair; a public ACME run was not possible here (ORB-014/ORB-015) |
| Welcome banner | **verified on a real sshd**: `welcome set` wrote the marked drop-in, `sshd -t`/`-T` accepted it, the message appeared on a real SSH login, and `welcome disable` returned `banner none` (ORB-008) |
| Automatic sampling and reboot | **verified on booted hosts**: on Ubuntu 22.04.5 (systemd 249.11) and 24.04.3 (255.4), the collector, expiry and health timers activated, the collector and health timer fired, a missed run was caught up, a missing `ss` produced a recorded failure and recovery, disable/re-enable and interval changes worked, removal kept the database, and a real reboot preserved the ledger, quota/expiry state and timers with no double counting (ORB-004, ORB-005, ORB-019) |
| Third-party proxy clients | **not tested**: an Xray client is a real protocol client, but no Android/desktop VPN application was driven |
| Proxy sessions and forced disconnect | **implemented and exercised on a real engine**: session counts and source addresses from the online map, targeted disconnect of one identity; shared addresses are refused. A per-account simultaneous-connection limit remains unsupported (ORB-013) |

DEIZZEN has therefore proven Linux account automation, PAM limits, measured SSH
bandwidth, a real Xray lifecycle with measured proxy bandwidth and targeted
session termination, systemd timers and reboot recovery on booted Ubuntu
22.04.5 and 24.04.3 guests, a real SSH-WebSocket relay with separated accounting,
a real Nginx front end with a live reload, Xray under systemd with restart
continuity and quota suspension, a guarded SSH port change, and a real SSH
welcome banner. It has not proven a third-party HTTP Custom/Android client, live ACME
issuance against a public CA, encrypted/off-host backups, or reconstruction of
Linux users after a disaster.
Test one real client before handing accounts to customers;
`docs/CLIENT_COMPATIBILITY.md` states exactly which format is verified and which
is not, and `docs/VERIFICATION.md` records the commands used and how to repeat
them.

## Install

On Ubuntu 22.04 or 24.04:

```bash
git clone https://github.com/deizzenmacklein-del/deizzen-ssh-manager.git
cd deizzen-ssh-manager
sudo ./scripts/install.sh --domain <your-domain>
```

The installer asks one question — the primary domain — then installs the
distribution packages, the venv, the database, the pinned Xray engine, the
SSH-WebSocket relay, the loopback UDP gateway, Nginx/TLS, Dropbear, fail2ban and
the systemd timers. It chooses free ports from the real listeners, keeps an
existing database/administrator/account set on a re-run, and finishes by printing
the dashboard. Non-interactive examples and port fallbacks are in
[`docs/INSTALLATION.md`](docs/INSTALLATION.md). The existing-control-panel
workflow (OpenLiteSpeed/CyberPanel/X-UI, reverse proxy and SNI decisions) is in
[`docs/PRODUCTION_SETUP.md`](docs/PRODUCTION_SETUP.md).

The installer prints a FAIL/WARN preflight. `--install-packages` is the default;
`--no-install-packages` fails instead of changing the package set. It never
stops or rebinds another service and never changes the provider firewall. The
layout is described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). For
development:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m deizzen --help
```

## Configure

Copy `deizzen.example.yaml` to `/etc/deizzen/deizzen.yaml` (mode 0600) and set at
least the primary domain, once:

```bash
sudo deizzen domain set <your-domain>
```

The domain is then reused automatically on every receipt, payload and Nginx
server block. When it does not resolve to this host yet, receipts fall back to
the detected public address and say so. The SSH port is read from `sshd_config`
or `sshd -T` rather than assumed to be 22. A fresh install also writes the host
timezone into `deizzen.yaml`, never a hard-coded `UTC`.

For the SSH-WebSocket relay, configure a dedicated local sshd listener and the
public relay port:

```yaml
ssh_ws_port: 80              # public relay port shown on receipts
ssh_ws_listener_port: 10022  # dedicated local sshd listener (bind loopback)
ssh_ws_bind: 0.0.0.0         # relay listens here; Nginx proxies to 127.0.0.1
ssh_ws_path: /               # path used by HTTP Custom
nginx_port: 443              # Nginx TLS entry point (separate listener)
udpgw_port: 7300             # loopback UDP gateway for SSH clients
tunnel_only_accounts: true   # new accounts cannot open an interactive shell
```

`deizzen ssh-port ws-add 10022 --yes` creates the dedicated listener and keeps
the direct SSH port unchanged. `deizzen relay install` then writes and starts
`deizzen-ssh-ws.service`; it refuses to start if `127.0.0.1:10022` is not
listening. When the listener is set, DEIZZEN separates SSH-WebSocket bytes from
direct SSH bytes in the daily ledger. Bind the sshd listener to loopback only,
otherwise it is a second public SSH entrance that bypasses the relay's controls.

The managed Nginx TLS front end uses `nginx_port` for its public listener and
proxies the relay plus `/vless`, `/vmess` and `/trojan` to the loopback Xray
inbounds. `deizzen setup` enables it after a certificate exists.

```yaml
nginx_enabled: true
nginx_port: 443
primary_domain: <your-domain>
nginx_tls_cert: /etc/deizzen/tls/fullchain.pem
nginx_tls_key: /etc/deizzen/tls/privkey.pem
```

`deizzen nginx apply` validates and includes the site before reloading;
`deizzen tls status` reports the certificate state. For a public certificate,
run `deizzen tls issue --email <address> --webroot <dir>` (the relay serves the
HTTP-01 challenge on port 80) or `deizzen tls renew`; DEIZZEN wraps certbot
rather than bundling an ACME client. If the name does not resolve here yet,
setup creates a self-signed bootstrap pair so TLS and the protocols still work.

Xray settings are optional until you manage a proxy protocol:

```yaml
xray_binary: /usr/local/bin/xray
xray_config: /usr/local/etc/xray/config.json
xray_unit: deizzen-xray
xray_api: 127.0.0.1:10085       # must be loopback
xray_trojan_port: 8443        # each managed inbound needs its own free port
xray_vless_port: 8444
xray_vmess_port: 8445
xray_tls_cert: /etc/deizzen/tls/fullchain.pem
xray_tls_key: /etc/deizzen/tls/privkey.pem
```

`deizzen xray setup` adds a `deizzen-trojan`, `deizzen-vless` or `deizzen-vmess`
inbound, plus the API/statistics plumbing, after asking the engine to validate
the result. The defaults are 8443, 8444 and 8445: one TCP listener cannot serve
three inbounds, so they must differ. If a preferred public port such as 443 is
free and you want to use it, pass it once with `--port 443`; the value is saved
to `deizzen.yaml`. The integration plan warns when configured proxy ports
collide. An inbound that DEIZZEN does not own is left untouched.

The quota settings are optional:

```yaml
quota_warn_percent: 80     # where an account is flagged
quota_alert_percent: 90    # the second threshold shown in the console
quota_enforcement: true    # false = measure, never lock
```

## Use

```bash
sudo deizzen status                              # dashboard
sudo deizzen menu                                # interactive console
sudo deizzen create ssh -u alice -e 30d -q 100G --max-connections 2
sudo deizzen create vless -u alice -e 30d -q 100G
sudo deizzen create trojan -u alice -e 30d              # password is generated
sudo deizzen create vmess -u alice -e 30d
sudo deizzen list vless
sudo deizzen show alice --protocol vless
sudo deizzen renew alice -e 90d --protocol vless
sudo deizzen suspend alice --protocol vless
sudo deizzen activate alice --protocol vless
sudo deizzen delete alice --protocol vless --yes
sudo deizzen xray status
sudo deizzen xray verify
sudo deizzen xray setup vless             # add and activate without disconnecting clients
sudo deizzen xray setup trojan --port 8443
sudo deizzen usage                               # server traffic and every account
sudo deizzen client-config alice --protocol trojan --output /secure/alice.json
sudo deizzen tls issue --email admin@example.com --webroot /var/www/html
sudo deizzen tls renew
sudo deizzen usage sample                        # measure now, lock over-quota accounts
sudo deizzen schedule status                    # timers, last runs and next run
sudo deizzen schedule install                   # install DEIZZEN's systemd units
sudo deizzen schedule interval 5m               # change the sampling period
sudo deizzen schedule disable --yes             # stop automatic sampling
sudo deizzen schedule enable                    # start it again
sudo deizzen schedule remove --yes              # stop and remove only DEIZZEN's units
sudo deizzen usage set alice 50G --protocol vless
sudo deizzen usage reset alice --yes --protocol vless
sudo deizzen health                            # diagnostics + a recorded health run
sudo deizzen backup create --label nightly
sudo deizzen backup list
sudo deizzen backup verify
sudo deizzen backup restore latest --yes
sudo deizzen admin add owner --role owner      # bootstrap; no session needed yet
sudo deizzen login
sudo deizzen whoami
sudo deizzen admin list
sudo deizzen domain check
sudo deizzen ports check
sudo deizzen provision plan                     # components, ports and certificates
sudo deizzen provision xray --download    # pinned release, SHA-256 verified
sudo deizzen provision xray --archive Xray.zip --sha256 <digest>
sudo deizzen provision tls                      # find existing certificate pairs
sudo deizzen ssh-port ws-add 10022 --yes
sudo deizzen relay set-port 8080
sudo deizzen relay status
sudo deizzen relay restart
sudo deizzen relay remove --yes
sudo deizzen dropbear status                     # second SSH daemon, port, limits
sudo deizzen dropbear install                    # host key, unit, listener
sudo deizzen dropbear set-port 2223
sudo deizzen dropbear restart
sudo deizzen dropbear remove --yes
sudo deizzen nginx status
sudo deizzen nginx apply
sudo deizzen nginx remove
sudo deizzen tls status
sudo deizzen ssh-port ws-status
sudo deizzen ssh-port ws-remove --yes
sudo deizzen welcome status
sudo deizzen welcome set --text "DEIZZEN ORBIT\nServer: {server}\nDomain: {domain}"
sudo deizzen welcome preview
sudo deizzen welcome disable
sudo deizzen welcome clear --yes
sudo deizzen diagnose
sudo deizzen db migrate
```

Add `--dry-run` to any command to see what it would do without touching the
host. Passwords are never accepted as a command-line argument; use the prompt or
`--password-stdin` (Trojan/SSH).

## Account creation and connection formats

The SSH form asks for the username, the password once (visible in the interactive
menu, hidden on the CLI), expiry, maximum simultaneous connections and bandwidth
quota, in that order; there is no note prompt. Trojan/VLESS/VMess ask only for
the username and expiry: the Trojan password and the UUIDs are generated. Expiry
is calculated from the chosen number of days. Usernames are
case-sensitive: `Home`, `HomeUser` and `homeuser` are three different candidates
and DEIZZEN stores exactly what was entered. The account password is shown once
while it is typed and is not asked for twice; it is still written only to
`chpasswd` on stdin and never to a log or the database.

SSH receipts contain the account details, the detected public address, the
configured domain (or the public address when the name does not resolve here
yet), actual SSH/SSH-WS/TLS/UDPGW ports, the `host:port@user:password` field and
both copy-ready payloads. The payload blocks have no side border characters, so
they can be tapped and copied in a phone terminal.
`docs/CLIENT_COMPATIBILITY.md` records what was verified.

Proxy receipts contain the account label, protocol, UUID or generated Trojan
password, expiry, quota, engine identity, inbound tag/port/transport/security, a
share link, the individual client fields and an importable Xray JSON file. The share link is generated from the configured
inbound, not from a template with guessed values. It was exercised with an Xray
client; no third-party application was driven.

## Bandwidth and quotas

* SSH: per-connection `tcp_info` counters, attributed through the sshd session
  uid. A session's traffic is counted while the connection lives; the part
  between the last sample and its close is not seen.
* Proxy: Xray StatsService per-user uplink/downlink counters, matched through
  the stable engine email. The last cumulative reading is stored; a replay adds
  nothing, a counter reset is counted from zero, and an Xray restart is detected
  through its uptime.
* SSH-WebSocket logins are separated from direct SSH only when the relay
  forwards to the dedicated `ssh_ws_listener_port`; the daily ledger then stores
  a `transport` per row. Both rows count against the same account and quota, so
  nothing is double counted. Without that listener the bytes stay in the SSH
  row and the screen says the split is unavailable.
* Trojan, VLESS and VMess usage is never mixed; each `usage_daily` row carries
  the protocol, transport and account id.
* An exhausted SSH quota locks the host account and ends its sessions. An
  exhausted proxy quota removes the Xray client and closes that identity's
  established TCP sockets when its source address is unique; a shared address is
  skipped and reported rather than disconnected. This is sample-time
  enforcement, not a byte-exact cutoff. `quota_enforcement: false` measures
  without locking.

## The dashboard

| Panel | Content |
| --- | --- |
| Server information | OS, kernel, CPU model and cores, domain, IPv4 and IPv6 address, uptime, load, virtualisation |
| System performance | CPU, RAM and storage bars with used/total and percentage, plus authenticated SSH sessions |
| Network performance | Daily download/upload/total, monthly and lifetime totals, interface names, then account figures: accounts measured, near quota, over quota |
| Protocol & service status | SSH, SSH-WS, Dropbear, Trojan, VLESS, VMess: ACTIVE/INACTIVE/UNKNOWN, account count, actual port from the managed listener/inbound, online SSH, Dropbear or Xray sessions where measured |
| Main menu | Twelve numbered functions and `[L] MORE ACTIONS` |

All panels use the shared Cyber-Blue palette and rounded frames from
`src/deizzen/theme.py`: cyan headers, cyan-blue borders, mint ACTIVE values,
coral failures, solid block bars and a 256-colour fallback for terminals without
truecolor.

All panels use the shared Cyber-Blue palette and rounded frames from
`src/deizzen/theme.py`: cyan headers, cyan-blue borders, mint ACTIVE values,
coral failures, solid block bars and a 256-colour fallback for terminals without
truecolor.

Anything that cannot be measured is printed as `unavailable` with the reason,
and a `COLLECTION PROBLEMS` panel lists whatever that run could not read.

## Safety rules the code enforces

* The Linux account is created before the database record, and removed again if
  the record cannot be written; a limit written in between is removed too.
* A proxy credential is saved before the engine change; a failed engine add
  restores the previous Xray configuration, removes the live user and deletes
  the credential.
* A proxy deletion removes the engine client before the database tombstone; a
  database failure re-adds the engine user and restores the configuration.
* Everything runs through argv lists, never a shell; passwords travel on stdin
  or in a root-only file, never in argv, logs or SQLite.
* Xray configuration is validated with the engine's own test mode and the
  previous file is kept as a backup. The API must be loopback.
* Status changes follow an explicit transition table.
* Dry-run mode cannot reach the host, even if a privileged runner is supplied.
* A failed change is recorded as failed; nothing is reported as done that the
  host or engine does not confirm.
* The login-limit file is replaced atomically, preserves every line outside the
  DEIZZEN block, refuses a malformed block, and refuses to duplicate a
  `maxlogins` rule the administrator wrote elsewhere.
* A quota sweep locks only the account whose measured usage reached its quota.
* Xray session termination targets an exact source address and inbound port,
  refuses a shared address, and verifies the engine no longer reports the
  identity; it never restarts the engine to disconnect everyone.
* Deleting a Linux account stops any remaining processes of that uid before
  `userdel`, so a suspended session's child process cannot block the delete.
* `usage reset` clears the counters that count against the quota, never the daily
  usage history.
* Timer installs are idempotent and roll back the previous unit files if systemd
  rejects a step. Removal stops and deletes only DEIZZEN's six units; account
  records, usage history and secrets stay.
* The relay validates the WebSocket handshake before opening sshd, accepts only
  the configured path, has no client-supplied target and runs as a dynamic user
  with only `CAP_NET_BIND_SERVICE`.
* Nginx changes are validated by `nginx -t`, proven included by `nginx -T` and
  rolled back if either check or the reload fails. Only the configured path is
  proxied; every other path is a 404.
* Welcome-banner changes are validated by `sshd -t`, proven effective by
  `sshd -T`, and restored if validation fails. Proxy clients are not claimed to
  display the banner.
* A backup is verified before a restore, the live files are copied to a rollback
  directory first, a safety archive is written, and a failed restore puts the
  previous files back.
* Every mutating operation checks the administrator role in the backend. A
  viewer can read dashboards but cannot create, back up or restore. Sessions are
  root-only files with an eight-hour expiry; passwords are scrypt hashes and are
  never written to a session, log, audit detail or command line.
* The sampling lock is a non-blocking `flock`; a second sampler records
  `skipped` and never touches the byte baselines.

## Development

```bash
ruff check .
ruff format --check .
mypy
pytest
```

The suite runs without root and without touching the host: privileged commands
go to a simulated machine (`tests/conftest.py`) and Xray tests use a simulated
engine. CI runs the same checks on Python 3.10 and 3.12.

Documentation:

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - layers, database, privileged
  operations, failure handling, login limits, Xray integration, bandwidth.
* [`docs/BANDWIDTH_ACCOUNTING.md`](docs/BANDWIDTH_ACCOUNTING.md) - how traffic is
  measured and attributed, how quotas are enforced, and the known limits.
* [`docs/AUTOMATION.md`](docs/AUTOMATION.md) - systemd units, intervals, run
  records, missed-run recovery and reboot behaviour.
* [`docs/INSTALLATION.md`](docs/INSTALLATION.md) - supported hosts, preflight,
  install/upgrade and recovery.
* [`docs/BACKUP_RESTORE.md`](docs/BACKUP_RESTORE.md) - archive contents,
  verification, restore and rollback.
* [`docs/ADMINISTRATORS.md`](docs/ADMINISTRATORS.md) - roles, login, sessions and
  bootstrap.
* [`docs/XRAY_INTEGRATION.md`](docs/XRAY_INTEGRATION.md) - engine setup, API,
  identity mapping, config staging and rollback.
* [`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) - every requirement of
  the master specification with its real status.
* [`docs/OUTSTANDING_REQUIREMENTS.md`](docs/OUTSTANDING_REQUIREMENTS.md) - the
  open-work register with IDs, phase, verification method and blockers.
* [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) - phases and exit criteria.
* [`docs/CLIENT_COMPATIBILITY.md`](docs/CLIENT_COMPATIBILITY.md) - what was and
  was not verified about client connection formats.
* [`SECURITY.md`](SECURITY.md) - credential handling, containment and known
  gaps.

DEIZZEN is a separate project from DEIZZEN HOSTINTEL and does not manage or
modify that host.
