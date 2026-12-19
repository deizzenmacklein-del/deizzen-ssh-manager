# Security policy

DEIZZEN creates and removes Linux accounts, so a mistake here is a privilege
mistake. This document states what the code enforces today, what it does not yet
enforce, and how to report a problem.

## Reporting a vulnerability

Report privately to the repository owner before opening a public issue. Include
the command you ran, the output, and the DEIZZEN version (`deizzen --version`).
Do not include passwords, keys or host details in a public report.

## Credential handling

* Passwords are read from an interactive prompt or from standard input. There is
  no `--password` option, so a password cannot leak through the process table.
* Passwords travel to `chpasswd` on standard input, never in argv.
* Passwords are never written to the database, the application log, the audit
  log or a dry-run transcript. The command redaction in `run.py` marks the
  payload as sensitive, and `logsetup.redact` scrubs `password=...` patterns from
  every log record as a second line of defence.
* A password is shown once, in the creation receipt, with a warning that DEIZZEN
  cannot show it again.
* The administrator chooses the password. DEIZZEN rejects only values that
  cannot be represented safely in the `user:password` record (`:`, CR, LF, NUL)
  and values over 128 characters. A short or repetitive password is accepted and
  reported as a warning on the receipt; it is never silently changed.
* Proxy credentials (VLESS/VMess UUIDs, Trojan passwords) are written to a
  root-only store under `/etc/deizzen/secrets/xray` (directory 0700, file 0600),
  not to SQLite. They are passed to the engine through a temporary JSON file, not
  through argv. The `XrayCredential` representation hides both fields.
* A manual `provision tls` records the supplied paths and leaves the original
  key where the administrator put it. `deizzen setup` additionally publishes a
  validated copy under `/etc/deizzen/tls` (certificate 0644, private key 0640,
  owner root, group `deizzen-xray`), because the unprivileged engine cannot read
  the root-only Certbot tree. The original files are never modified.
* Administrator passwords are stored only as a salted scrypt hash
  (`scrypt$N$r$p$salt$hash`). `deizzen admin add`/`admin passwd` read the value
  from a prompt or standard input, never from argv. A login session file contains
  a random token, the administrator name and an expiry, never the password.
* A generated client configuration contains the proxy secret. The viewer role is
  denied `secret:read`; only owner, admin and operator can display, export or
  reconfigure a credential. `deizzen client-config --output` creates the file
  with mode 0600, refuses to follow a symlink, refuses to overwrite without
  `--force`, and writes an audit row containing the path but not the secret.

## Command execution

* Every host command is an argv list executed without a shell (`shell=False`).
  There is no string interpolation of operator input into a command.
* Usernames are validated against a strict case-preserving pattern, a reserved
  list and the 32 character `useradd` limit before any command runs. Linux names
  are case-sensitive, so `Home` and `homeuser` are different accounts and
  neither is silently rewritten. OS account names (`root`, `admin`, ...) are
  matched case-insensitively; DEIZZEN's own lower-case `deizzen`/`orbit` names
  stay reserved while `Deizzen` and `DEIZZEN` are ordinary valid names.
* Only a fixed set of commands is used: `useradd`, `usermod`, `userdel`,
  `chage`, `chpasswd`, `kill -TERM` for a quota lock, `kill -KILL` for the
  account's remaining processes immediately before deletion, `ss -K` for a
  targeted Xray session close, plus read-only `ip`, `systemctl`, `who`, `ss`
  and `xray version|api|run -test`.
* Xray user changes are argv calls to the official CLI on the loopback API; the
  engine credential travels in a mode-0600 temporary file, never in the command
  line. `systemctl restart` is only issued by an explicit
  `deizzen xray setup --restart`.
* `deizzen provision xray` accepts only a local archive and a matching SHA-256.
  It reads exactly one `xray` member, writes it atomically, verifies it with
  `xray version`, and restores the previous binary if the configuration test or
  unit start fails. The previous binary is kept as `<xray>.deizzen-backup`.
  There is no unpinned download and no `curl | bash`.
* `deizzen.run.SubprocessRunner` is the only place that starts a process.
* Login limits are written to one marked block in
  `/etc/security/limits.d/deizzen.conf`. The file is replaced atomically with
  mode 0644, every line outside the DEIZZEN block is preserved, a malformed
  block is refused instead of overwritten, and a `maxlogins` rule for the same
  user written elsewhere is treated as a conflict rather than duplicated.
* `deizzen ssh-port set` changes one active `Port` directive only. It writes a
  timestamped backup under the state directory, validates the candidate with
  `sshd -t`, reloads the running SSH unit, reads the new banner, confirms the old
  port closed and restores the previous file and reload if any step fails. It
  refuses a port owned by another listener or one assigned to the relay/Xray
  configuration. A reload does not terminate existing SSH sessions; the
  operator is still told to open the new port in the firewall first.
* `deizzen ssh-port ws-add` adds only a marked `ListenAddress 127.0.0.1:<port>`
  block for the relay. If the existing config has no `ListenAddress`, it first
  writes the addresses sshd is observed to use for the direct port, so adding
  the loopback listener cannot remove the main public listener. It validates
  with `sshd -t`, reloads, verifies that both listeners answer, and restores the
  previous file on failure. `ws-remove` removes only that block.
* `deizzen dropbear install` manages one DEIZZEN-owned second SSH daemon. It
  creates an Ed25519 host key in a 0700 directory (key and environment file
  0600), refuses an existing distribution `dropbear.service` or
  `/etc/default/dropbear`, refuses a busy port or an invalid existing key, and
  restores the previous unit/environment after a failed start. The unit runs as
  root because Dropbear must read `/etc/shadow`, allocate a pty and setuid; it is
  confined with `ProtectSystem=full`, protected kernel interfaces and a private
  runtime directory. It starts with `-w -j -k`: root logins are refused and
  local/remote forwarding is disabled, so the root-owned Dropbear forwarding path
  is not exposed. It never uses `NoNewPrivileges`, which would stop `sudo` from
  working in an account shell. The managed unit is the only Dropbear process
  DEIZZEN starts; a distribution daemon is never adopted or stopped.

## Privileges

* Changing accounts requires root. Without it, the operation is refused with a
  clear message, and `--dry-run` shows what would have run.
* A dry run cannot execute anything even if a privileged runner is supplied:
  `SshAccountBackend` is always wired to a recording-only runner in that mode,
  and `LoginLimitStore` records its file change instead of writing it.
* Before a limit is stored, DEIZZEN checks that `pam_limits.so` is part of the
  sshd PAM session stack and that the session records it counts in
  (`/run/utmp`) exist. If either is missing, the operation fails instead of
  writing a limit no service will read.
* DEIZZEN can restart Xray after a validated setup, enable, disable, restart or
  remove only its own collector/expiry timers, and install/restart/remove only
  its own `deizzen-ssh-ws` relay unit. Nginx is reloaded only after the managed
  site has passed `nginx -t` and `nginx -T`; no unrelated site is rewritten. It
  does not start, stop or restart unrelated units.
* The six scheduled units are generated from validated settings and written to
  fixed names under `/etc/systemd/system` (override: `DEIZZEN_SYSTEMD_DIR`) with
  mode 0644. Their service environment pins the config, state, log and secrets
  directories, so a timer cannot be pointed at another database by a stray
  environment variable. They run as root only because socket attribution,
  account locking and Xray changes require it, and carry `PrivateTmp`,
  `NoNewPrivileges`, `ProtectKernelTunables`, `ProtectKernelModules`,
  `ProtectControlGroups`, `RestrictRealtime` and `LockPersonality`.
* `deizzen schedule remove` stops and deletes only those six units. It never
  deletes the database, usage ledger, accounts or secrets.
* Xray configuration changes require root, are validated by the engine before
  replacement, are written atomically with mode 0600 and keep the previous file
  as a `.deizzen-backup`.
* The installer checks the OS, architecture, Python, venv, timezone data,
  commands, disk, memory, internet access, firewall and watched ports before
  writing. It preserves an existing configuration, adding only missing SSH-WS
  port keys from real listeners; it takes a database safety copy on upgrade and
  refuses a second non-upgrade install when a database exists. A differing
  domain is kept unless the operator confirms the replacement. `--install-packages` is the default and installs only the
  named distribution tools (plus `certbot` when ACME was requested);
  `--no-install-packages` refuses instead. Optional Xray/relay/timer components
  are installed only after an interactive choice or explicit `--with-*` flags.
* `deizzen provision plan` is read-only. It inspects existing listeners and
  files but does not stop, start, rebind or edit them. `deizzen provision xray`
  creates a dedicated `deizzen-xray` account; its unit runs with
  `CAP_NET_BIND_SERVICE` only, not root. The Xray configuration is group-readable
  by that service and only root can change it. `deizzen setup` publishes the TLS
  pair to a root-owned directory with group read for `deizzen-xray`; the source
  certificate and key are copied, never chmodded or chowned in place.
* The relay is installed as `deizzen-ssh-ws.service` with `DynamicUser=yes`,
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes` and
  `ProtectSystem=strict`, so it has no root filesystem or credential access. It
  accepts one configured path and forwards only to the configured loopback sshd
  port; it never accepts a client-supplied destination, a CONNECT method or a
  DNS name.
* The Nginx site is one marked file plus one symlink. `nginx -t` validates the
  whole configuration, `nginx -T` proves the file is included, and only the
  configured WebSocket path is proxied. Every other path returns 404. A failed
  test or reload restores the previous site and symlink.
* Welcome-banner changes are confined to one marked `sshd_config.d` drop-in and
  one banner file. `sshd -t` accepts the configuration before a reload, `sshd -T`
  proves the effective banner, and a failed check restores the previous files.
  The message is public text; no credential is written into it.

## Administrator authorization

* Roles are `owner`, `admin`, `operator` and `viewer`. The mapping is a closed
  `Permission` set checked in the backend by every mutating command, not in the
  menu.
* The first administrator is a deliberate bootstrap; until one exists, the
  existing host sudo gate is the only control. Afterwards an unauthenticated
  mutation is refused even when run as root. The one-command installer follows
  the same rule: on an upgrade with an administrator it asks for `deizzen login`
  before component setup and never treats root alone as an administrator
  session. `deizzen whoami --check` exposes that decision to the shell with exit
  codes, and setup checks it once before touching a component.
* Session files live under `/var/lib/deizzen/sessions` (0700/0600) and expire
  after eight hours. They are keyed by the resolved OS actor, so they identify
  the sudo account rather than a physical person. A root compromise can replace
  them; this model protects against role mistakes and shared sudo use, not a
  compromised root account.
* Failed and successful logins, role changes, password changes, disabling and
  removal are audited. The attempted name is recorded on failure; the password
  never is.
* The last enabled owner cannot be demoted, disabled or removed.
* Timer units run as root with `--scheduled` and `DEIZZEN_SERVICE=1` (set in the
  unit file) and are treated as the trusted service identity. A manual
  `--scheduled` run without the marker is not trusted.

## What the console reads

The dashboard and the report screens are read-only, and every source is named:

* `/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`,
  `/proc/net/dev`, `/proc/cpuinfo`, `/etc/os-release` for host measurements;
* `ip` for the host's own addresses - no external service is contacted, so no
  address, hostname or identifier ever leaves the machine;
* `systemctl is-active` / `is-failed` / `list-unit-files` for service state;
* `who` for authenticated logins;
* `ss -H -t -n -p -i` for per-connection byte counters, and
  `/proc/<pid>/status` for the owning process's name and uid;
* `xray api statsquery` and `xray api statssys` on loopback for proxy counters
  and the engine identity.

The writes a dashboard render performs are traffic samples: interface counters
go to `traffic_counters` and the increase to `traffic_daily`, while the
per-connection counters go to `usage_sockets` and the increase to `usage_daily`.
Both contain byte counts per interface or account and day, never traffic content,
addresses or protocol payloads. Reading the sockets of *other* users requires
root; without it DEIZZEN reports the measurement as unavailable rather than
guessing.

## Data protection

* The database lives in a directory created with mode 0750; the configuration
  file can be written with mode 0600. Installing with the documented permissions
  keeps both out of reach of ordinary accounts.
* No secrets are stored in the database. It holds usernames, statuses, quotas,
  login limits, expiry dates, server traffic totals, the Xray identity mapping
  (`xray_account_map.email`, which is not a credential) and audit history.
* The database does not hold proxy UUIDs or Trojan passwords. Deleting an
  account removes its credential file; a failed deletion reports the cleanup
  problem rather than pretending the secret is gone.
* Audit events record the actor, action, target, outcome and environment, but
  never credentials.
* Backups contain the database, configuration, managed Xray configuration and,
  by default, the root-only proxy credential store. The backup directory is
  0700 and each archive/sidecar is 0600. DEIZZEN does not encrypt the archive,
  so the directory must be protected or the archive encrypted before it leaves
  the host; `docs/BACKUP_RESTORE.md` gives a `gpg` recipe and says the archive
  must be decrypted to a temporary file before verification. A restore verifies
  every checksum, keeps a safety archive and a rollback copy, and refuses a newer
  schema or a configuration that points at a different database. It cannot
  recreate a Linux password; it reports active accounts whose user is missing
  instead of fabricating one. Restart the Xray unit after a restore that replaced
  its configuration.

## Login limits

A simultaneous-login limit is enforced by Linux PAM's `pam_limits` module
(`maxlogins`) when a session starts. DEIZZEN does not invent a second accounting
layer. The consequences are part of the policy, not a bug:

* the limit counts authenticated login **sessions**, not physical devices, so
  two logins from one phone use two slots;
* lowering or adding a limit affects the next login; sessions already open are
  not disconnected;
* an account that is suspended or expired is still blocked by the account check,
  independently of the limit;
* `pam_limits` documents a race for simultaneous logins, so the limit is a
  strong session cap rather than a guarantee at the exact millisecond;
* the check proves that `pam_limits.so` appears in the sshd PAM session chain;
  live blocked logins were verified on Ubuntu 22.04.5, Ubuntu 24.04.5 and Amazon
  Linux 2023 (limit, boundary and removal), but not in the booted timer guests;
* PAM configuration is a host prerequisite. DEIZZEN does not edit
  `/etc/pam.d`, because a mistake there can lock every administrator out. If the
  chain is missing the module, the operation is refused and the console shows
  the exact line to add after a backup.

## Bandwidth measurement and quota enforcement

* Measurement is read-only: one `ss` invocation, reads of `/proc`, and the Xray
  StatsService query on loopback. Nothing is captured, no packet contents are
  inspected, and no firewall rule is added.
* Attribution uses kernel facts (the uid that owns the sshd session process), not
  a username parsed from a log line, so a crafted log entry cannot move traffic
  from one account to another.
* Only connections on the SSH service port, the configured dedicated
  `ssh_ws_listener_port` or `dropbear_port`, owned by an SSH session process, are
  counted. The account's other processes are not. The transport is stored per
  ledger row; all SSH transports count against the same account and quota.
* Dropbear keeps the socket in a root-owned handler, so the handler is mapped
  through its managed shell child before a uid is trusted. A handler with no
  managed child is left unattributed and reported; root-owned traffic is never
  charged to an account by guesswork.
* A quota lock needs root. For SSH it runs the same revocation as a manual
  suspension (locked password, non-login shell) and signals only processes whose
  real uid is that account's and whose name is an SSH session process. For
  Dropbear it also signals the mapped connection handler, which ends the live
  socket; a forwarding-only handler with no shell child is not guessed. For a
  proxy account it removes the Xray client from the running engine and from the
  configuration, verifies the user is gone, then closes that identity's
  established TCP sockets with `ss -K` filtered by its exact source address and
  the inbound port. Before killing, every other online Xray identity is checked:
  a shared address is skipped and reported, never disconnected. The actions are
  audited as `ssh.quota_suspend` and `<protocol>.quota_suspend`, and are
  idempotent.
* The targeted close has limits and reports them: a UDP/QUIC session has no TCP
  socket to destroy, a shared address is refused, and an engine client absent
  from the StatsService online map cannot be ruled out as a sharer. The engine is
  never restarted to disconnect everyone. `statsUserOnline` must be enabled;
  without it the session source is reported unavailable, not zero.
* An account whose usage cannot be measured (`UNKNOWN`) is never locked, and an
  unlimited account is never restricted.
* `usage reset` clears only the counters that count against the quota; the daily
  usage history is not deleted, so a reset cannot hide consumption.
* The quota is enforced at sampling time. This is a sampling mechanism, not a
  per-packet shaper: an SSH session can overshoot by the traffic of one sampling
  interval, and `docs/BANDWIDTH_ACCOUNTING.md` states that instead of promising a
  byte-exact ceiling.

## Audit trail

Every administrative action writes a row to `audit_events` and a JSON line to
`audit.log`. The log file is the secondary copy, so deleting a database row does
not erase the record of what happened.

## Known gaps

These are real and must be closed or accepted before the affected feature is
advertised as fully verified:

1. **Xray systemd startup and recovery are verified.** Xray 26.11.9 ran under
   systemd on booted Ubuntu 22.04.5/24.04.3: `xray verify` passed, a real VLESS
   client transferred 4 MiB, a restart then another 4 MiB was counted without
   replay, and a 100 B quota suspended the client. The remaining proxy gap is
   the third-party client in item 2.
2. **No third-party client is tested.** Proxy share links and the SSH quick field
   are documented in `docs/CLIENT_COMPATIBILITY.md`; an Xray client verified the
   protocol and counters, and an OpenSSH client verified the SSH-WebSocket relay,
   but no Android/desktop HTTP Custom/HTTP Injector application was driven.
3. **Password state is not re-read.** Lock and unlock are commanded and the
   account shell is verified, but `/etc/shadow` is not inspected, so a hash that
   failed to change would not be detected by DEIZZEN.
4. **No rate limiting or lockout protection** for repeated failed administrator
   logins across processes. The interactive menu allows three attempts in one
   process; a new process starts a new count.
5. **Quotas are sampled, not shaped.** Per-account usage is measured from the
   kernel's connection counters at sampling time, so enforcement stops an account
   only when the sweep sees the overshoot. There is no per-packet rate limiter and
   no byte-exact ceiling; `docs/BANDWIDTH_ACCOUNTING.md` states the accuracy.
   A proxy identity's established TCP sessions are closed when its address is
   unique; a shared address, a UDP/QUIC session or a hidden engine client remains
   a documented gap.
6. **Live PAM enforcement was proven in Ubuntu userspaces and on Amazon Linux
   2023, not in the booted timer guests.** The booted Ubuntu 22.04.5/24.04.5
   guests accepted real SSH logins, but no stored `maxlogins` limit was exercised
   there. Re-check with `deizzen limits` after installation.
7. **External firewall/NAT and public DNS are not verified.** The relay, Nginx
   and Xray units were started by systemd on booted Ubuntu and survived reboot;
   an SSH login through Nginx -> relay -> sshd worked. The guests had no network
   card, so provider firewall rules, NAT and a public DNS change were not tested.
8. **ACME is a certbot wrapper, and no live CA run was performed.** `deizzen tls
   issue` supports certbot's HTTP-01 webroot challenge or the standalone
   challenge (which refuses when port 80 is already listening); `deizzen tls
   renew` renews one named certificate and republishes a store-backed pair.
   Both validate before deployment. A staging certificate is never deployed. The
   installer adds `certbot` when `--acme-email` is used, but DEIZZEN does not
   implement ACME itself or change firewall/DNS records; a missing client or an
   unreachable challenge fails without touching the current configuration.
9. **Backups are not encrypted or copied off-host by DEIZZEN.** The archive and
   sidecar are 0600 in a 0700 directory, but they are plain `tar.gz`. Encrypt the
   archive or place the directory on protected storage before copying it. A
   restore does not recreate Linux users (their passwords are not stored) or Xray
   clients automatically; it reports missing Linux users and leaves the operator
   to recreate them deliberately.
10. **The SSH port change is locally verified, not externally.** `ssh-port set`
    backs up, validates with `sshd -t`, reloads, reads the new banner, confirms
    the old port closed and rolls back on failure; it was run on booted Ubuntu
    and an existing session survived a real reload. DEIZZEN cannot open a
    provider firewall or prove that the new port is reachable from the internet.
11. **Administrator MFA is not implemented.** The role model, scrypt password
    hashes, eight-hour root-only sessions and backend authorization are in place;
    a second factor would be a new feature, not a completed one.
12. **The audit log is not tamper-evident.** It is append-only by convention, not
    cryptographically chained.

## Production integration follow-up (2026-12-19)

* Xray routes loopback, link-local/metadata, RFC1918, carrier-grade NAT and
  IPv6 unique-local/link-local ranges to a blackhole outbound. The list uses
  explicit CIDRs rather than `geoip:private`, because current Xray releases no
  longer bundle `geoip.dat` and a geodata rule makes the whole configuration
  invalid on a fresh install. The only loopback exception is the local UDP
  gateway port `7300`.
* New accounts can join the tunnel-only group: `DisableForwarding no`,
  `AllowTcpForwarding yes`, `PermitTTY no`, `AllowAgentForwarding no`,
  `X11Forwarding no` and a `ForceCommand` that runs
  `/usr/local/sbin/deizzen-tunnel-shell`. That managed shell ignores stdin and
  sleeps, so a client that opens a session channel does not tear down its
  forwarded channels, while no interactive prompt is ever exposed. The account
  shell is the same no-input shell; `/usr/sbin/nologin` is still used when an
  account is suspended. `ssh -N` continues to use its forwarded channels
  directly.
* The relay never dials a client-supplied destination. `CONNECT host:GET` is
  accepted for client compatibility but the target is ignored in favour of the
  configured loopback listener. A per-source-address cap and the existing
  handshake deadline limit slowloris and slot exhaustion.
* The UDP gateway binds loopback only and has no public listener. Its systemd
  unit uses `DynamicUser`, `NoNewPrivileges` and `ProtectSystem=strict`.
* `deizzen login` now locks an operating-system actor out after five failures in
  fifteen minutes, using the persistent audit trail (no new database table).
* The welcome banner drop-in is `10-deizzen-welcome.conf`, so it sorts before
  `zz-deizzen-tunnel.conf` and the `Match Group` block does not swallow the
  global `Banner` directive.
* fail2ban's SSH jail is installed when the package is present. DEIZZEN only
  opens the public ports it owns in an already-active ufw/firewalld; it never
  disables a firewall or changes the provider firewall.
* The bootstrap self-signed key is stored with the same owner/group and 0640
  permissions as a published ACME key; an existing published pair is never
  overwritten.

### SSH forwarding destinations

The tunnel-only policy removes the interactive shell but does not filter the
destination of an SSH forward. A customer can still ask sshd to forward a TCP
port to an address reachable from the VPS, including a private address, because
OpenSSH has no "allow public, deny private" `PermitOpen` form. The Xray proxy
does block those ranges; SSH does not. If private-network isolation is required,
add an egress firewall rule for the `deizzen-tunnel` accounts' uid range (or run
them in a network namespace) before selling access. This is recorded as a
limitation, not claimed as protection.
