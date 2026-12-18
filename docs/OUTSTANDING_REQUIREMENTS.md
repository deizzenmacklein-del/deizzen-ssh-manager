# DEIZZEN ORBIT outstanding requirements register

This register is the authoritative list of work that is **not finished**. It
exists so that an open requirement cannot disappear when development moves to the
next phase. It complements [`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md), which
holds the row-by-row status of the master specification, and
[`VERIFICATION.md`](VERIFICATION.md), which records how each claim is checked.

## How to use this register

* Every item has a stable ID (`ORB-nnn`). Use it in commits, tests and reports.
* Status uses the vocabulary defined by the specification: `IMPLEMENTED AND
  VERIFIED`, `IMPLEMENTED BUT NOT FULLY VERIFIED`, `PARTIALLY IMPLEMENTED`,
  `NOT IMPLEMENTED`, `BLOCKED`.
* An item is only closed when the code exists **and** the named verification ran.
  Closing it means updating this register, the matching row in
  `REQUIREMENTS_MAP.md`, and the evidence in `VERIFICATION.md` in the same
  change.
* A phase number below follows the order the owner is using for development.
  Phase 3 is the measured-bandwidth phase that is complete for SSH; Phase 4 adds
  the Xray proxy lifecycle and accounting. The original plan put domain and
  welcome messages in Phase 3 and measurement in Phase 5; because Phase 3 was
  used for bandwidth, that deferred work is tracked here as ORB-008 and ORB-009
  rather than being lost.
* Nothing in this register authorises installing Xray, changing a production
  VPS, or merging the pull request.

## Summary

| ID | Requirement | Status today | Planned phase | Verification | Dependency / blocker |
| --- | --- | --- | --- | --- | --- |
| ORB-001 | Trojan, VLESS and VMess per-account bandwidth accounting | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray: three clients, distinct counters, replay, restart, quota revocation, targeted session termination; still needs a booted Ubuntu host with Xray and third-party clients | A source address shared with another identity is not disconnected; UDP/QUIC cannot be closed this way |
| ORB-002 | SSH-WS accounting separated from direct SSH | `IMPLEMENTED AND VERIFIED` | 5, relay in 8 | Real relay -> real sshd: direct 1 MiB and WebSocket 2 MiB produced separate `ssh` and `ssh-ws` rows with no duplicate bytes | Public WebSocket framing is not counted; only the sshd-side byte source is authoritative |
| ORB-003 | Exact quota cutoff instead of sample-time enforcement | `PARTIALLY IMPLEMENTED` | 5, overshoot recheck in 7 | Controlled saturation measured ~1.008 MiB overshoot at 1 s and ~1 MiB/s; the collector timer now provides a fixed interval, but the default-interval overshoot is not measured and enforcement is still not byte-exact | Shaping/accounting mechanism not selected; requires a booted host at the documented interval |
| ORB-004 | Automatic bandwidth sampling | `IMPLEMENTED AND VERIFIED` | 6 | Booted Ubuntu 22.04.5 (systemd 249.11) and 24.04.5 (255.4): install, timer firing, `Persistent` catch-up, recorded failure and recovery, disable/re-enable, interval change and removal all observed; removal kept the ledger and accounts | None for the timer; Xray-specific sampling on a booted host remains ORB-001 |
| ORB-005 | Reboot recovery of accounting, quotas and timers | `IMPLEMENTED AND VERIFIED` | 6 | Real reboots on booted Ubuntu 22.04.5 and 24.04.5: schema, SSH usage, ledger, account/quota/expiry state and enabled timers survived; sampling resumed, old baselines were not reused, no bytes were double counted and a stale `running` row was recovered | Xray counter recovery on a booted host is still part of ORB-001 |
| ORB-006 | Trojan, VLESS and VMess account lifecycle | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray engine: create, suspend, activate, renew, delete, API verification and config rollback | Booted Ubuntu unit and a third-party client connection are still to be checked |
| ORB-007 | SSH-WS relay and real client connection formats | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, relay in 8 | Relay accepts a restricted WebSocket path and forwards to a dedicated sshd listener; a real OpenSSH client logged in through it | A third-party HTTP Custom/HTTP Injector client was not driven |
| ORB-008 | Welcome message management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 5, implemented in 8 | A managed `sshd_config.d` banner was applied, validated with `sshd -t/-T`, displayed on a real SSH login and removed again | Proxy clients do not display an SSH banner; no third-party SSH app was driven |
| ORB-009 | DNS verification after a domain change | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | `domain set` and `domain check` resolve the name and distinguish match, mismatch and unresolved | A real public DNS change/propagation was not performed |
| ORB-010 | Installer, OS preflight, dependency checks and the domain prompt | `IMPLEMENTED AND VERIFIED` | 7 | End-to-end on Ubuntu 22.04.5 and 24.04.5 filesystems; preflight, install, schema, launcher and upgrade verified | None for filesystem install; booted systemd timers remain ORB-004 |
| ORB-011 | Backup and restore with integrity checks | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Create/list/verify/restore on Ubuntu 22.04.5/24.04.5 and in tests; manifest, checksums, safety copy, rollback and migration | No built-in encryption or off-host copy; a clean-host disaster restore was not performed |
| ORB-012 | Administrator authentication, roles and permissions | `IMPLEMENTED AND VERIFIED` | 7 | Backend role checks, scrypt hashes, eight-hour root-only sessions, audited login; viewer refusal and bootstrap exercised on Ubuntu 22.04.5/24.04.5 trees | Sessions identify the OS actor; no MFA or sudoers split |
| ORB-013 | Proxy session monitoring, forced disconnect and proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real proxy sessions observed and one identity disconnected with unrelated clients untouched (done); per-account connection limit still unsupported | Xray exposes online counts/IPs but no per-account simultaneous-connection limit; a shared source address cannot be disconnected safely |
| ORB-014 | Nginx integration: managed sites, reverse proxy and safe reload | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, implemented in 8 | Real Nginx accepted the generated site, `nginx -T` confirmed inclusion, `/` returned 404, `/orbit` upgraded to WebSocket and an SSH login passed through Nginx -> relay -> sshd | Nginx `systemctl reload` ran through a simulated service; a booted Nginx unit remains unverified |
| ORB-015 | TLS certificate lifecycle: issue, renew, validate, deploy, verify, roll back | `PARTIALLY IMPLEMENTED` | 4, implemented in 8 | Certificate dates, key match and chain are read with `openssl`; the managed Nginx site deploys a supplied certificate and refuses an expired or mismatched one | No ACME issuance/renewal is performed; the operator supplies and renews the certificate |
| ORB-016 | Port conflict detection and safe port changes | `PARTIALLY IMPLEMENTED` | 7, relay change in 8 | `ports check` and `xray setup` already refuse a conflict; `relay set-port` now checks the new port, rewrites/restarts the unit, verifies the listener and restores the old config/unit on failure | A safe SSH port change with an administrative recovery session is still absent |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Definition agreed before any code; then a real protocol test | Scope and protocol definitions are unconfirmed |
| ORB-018 | Update management | `PARTIALLY IMPLEMENTED` | 6 | The versioned-venv upgrade and database safety copy exist; a real version-to-version update, health gate and rollback are still missing | No staged update/rollback workflow exists |
| ORB-019 | Scheduled expiry and health runs | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Expiry timer is installed, survived reboot and recorded a `source=timer` sweep on booted Ubuntu 24.04.5; `deizzen health` records pass/warn/fail runs and the health timer is generated | The health timer has not fired on a booted host in this phase |

The detailed sections below cover the five items that were explicitly carried
into this register. The remaining rows are the other unfinished requirements from
the master specification; their row-level status stays in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md).

## Phase 7 update (2026-12-17)

Phase 7 implemented the installer, backup/restore, local administrators, a
scheduled health command, DNS and port checks, and `deizzen xray verify`. It did
**not** implement the SSH-WebSocket relay, Nginx management, TLS/ACME or welcome
messages; those IDs keep their previous status.

| ID | What changed | Evidence |
| --- | --- | --- |
| ORB-009 | `domain set` resolves the name and reports match/mismatch/unresolved; `domain check` repeats it | Unit tests with a resolver seam; Ubuntu tree run (the example domain was unresolved, as expected) |
| ORB-010 | Installer and preflight added; `--upgrade` keeps data | `scripts/install.sh` installed on Ubuntu 22.04.5 and 24.04.5 base filesystems; `tests/test_installer.py` |
| ORB-011 | Checksummed archive, verify, safety copy and rollback restore | `tests/test_backup.py`; create/list/verify/restore on both Ubuntu trees |
| ORB-012 | Migration 8 admins, scrypt, four roles, backend permission checks, sessions and audit | `tests/test_auth.py`; CLI owner bootstrap, login, viewer-refused backup on both Ubuntu trees |
| ORB-016 | Passive port report and conflict refusal in `xray setup` | `tests/test_netcheck.py`; real listener checks against Xray 26.11.9 |
| ORB-018 | Versioned venv upgrade path with safety copy | Ubuntu upgrade run preserved configuration and schema |
| ORB-019 | `health` job, run record and `deizzen-health` service/timer | `tests/test_commands.py`, `tests/test_scheduler.py`; timer not yet fired on a booted host |

The Xray operational check was repeated on 2026-12-17 with Xray 26.11.9: a real
engine restart between samples stored 6.2 KiB then 6.1 KiB and the account grew
from 6.2 KiB to 12.3 KiB with no negative or replayed bytes; a tiny quota
removed the live client from the engine and configuration. This strengthens
ORB-001 but does not close its booted-Ubuntu and third-party-client gaps.

## Phase 8 update (2026-12-18)

Phase 8 implemented the SSH-WebSocket relay, the managed Nginx reverse proxy,
TLS certificate inspection/deployment and the SSH welcome banner. It also added
a relay port change with rollback and the corresponding menu and CLI paths. It
did not implement ACME issuance/renewal, encrypted or off-host backups, safe SSH
port changes, or reconstruction of Linux users after a disaster; those remain
under their existing IDs.

| ID | What changed | Evidence |
| --- | --- | --- |
| ORB-002 | The relay now provides the WebSocket side of the transport split | Real sshd on 2222 (direct) and 10022 (relay target); one 1 MiB direct session and one 2 MiB WebSocket session stored `ssh 3201/1052065` and `ssh-ws 3237/2101793` bytes for one account |
| ORB-007 | A restricted relay exists (`deizzen-ssh-ws.service`) | Real OpenSSH client through a WebSocket bridge and a real sshd: `RELAY_SSH_OK` / `orbitwstest`; non-WebSocket GET refused with 400 and never reached sshd |
| ORB-008 | Managed banner apply, preview, disable and clear | `sshd -t`/`-T` accepted the drop-in, `banner /tmp/.../welcome.txt` was effective, the message appeared on a real SSH login, and disable returned `banner none` |
| ORB-014 | One managed site, include check, path-only proxy and rollback | Real Nginx 1.30.7: `/` -> 404, `/orbit` -> 101, SSH login through Nginx -> relay -> sshd; unit tests assert rollback when the site is not included |
| ORB-015 | Certificate/key/expiry inspection and deployment | `openssl` read dates, issuer and public keys; a mismatched key and an expired certificate are refused before writing a site |
| ORB-016 | Relay public port change with a unit/config rollback | `relay set-port` checks the target port, rewrites the unit, restarts it, verifies the listener, persists the setting only after that, and rebuilds the old unit if the configuration write or restart fails |
| ORB-019 | Health timer generation remains as before | The health command and unit are tested; the timer did not fire on a booted guest in this phase |

The Phase 8 relay and Nginx runs used the development host (Amazon Linux 2023)
with real `sshd`, real Nginx and real OpenSSH clients. No booted Ubuntu guest,
third-party HTTP Custom/Android client or production VPS was used. The Ubuntu
22.04/24.04 claims are therefore from earlier phases and the filesystem test
suite, not from a Phase 8 booted guest.

## ORB-001 - Trojan, VLESS and VMess bandwidth accounting

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`.

**What exists today.** Every proxy account has one stable engine identity
(`xray_account_map.email`). `proxy_usage.record_xray_sample` reads the Xray
StatsService through the official `xray api statsquery` command on loopback,
matches each `user>>><email>>>traffic>>>uplink/downlink` counter to exactly one
ORBIT account, and stores the cumulative baseline in `xray_counters`. A repeated
sample adds zero; a counter that goes backwards is counted from zero; a changed
engine identity from `statssys` uptime makes the next counter count in full even
after an Xray restart. The result is written to `usage_daily` and the account
quota counters with the protocol dimension intact. Quotas use the same
NORMAL/WARNING/EXHAUSTED/UNKNOWN code; an exhausted proxy account is removed from
the running engine and the configuration, and the next connection is refused.

**Verified.** A real Xray 26.11.9 engine with three TLS inbounds and three real
Xray clients: the three identities were reported and stored separately
(`5398/871`, `5399/871`, `5375/871` bytes down/up), a replay added zero, an
engine restart produced a full `32256/5226` count instead of a negative delta,
removing the VLESS client made the next VLESS connection fail while VMess still
returned HTTP 200, and the full create/suspend/activate/renew/delete lifecycle
passed. Phase 5 added two clients in separate namespaces: `disconnect` closed the
VLESS socket while VMess stayed established; a quota-suspended VMess lost its
socket and its next connection; two VLESS clients behind one address were both
left online and the shared address was reported. Commands are in
[`VERIFICATION.md`](VERIFICATION.md).

**Remaining.**

1. Repeat the lifecycle and accounting on booted Ubuntu 22.04 and 24.04 hosts
   with a real systemd Xray unit (no booted host was available).
2. Test with at least one third-party VLESS/VMess/Trojan client; an Xray client
   proves the protocol and the counters, not another vendor's app.
3. An established proxy connection is closed with a targeted `ss -K` when its
   source address belongs to that identity alone. A shared address is left alone
   and reported, a UDP/QUIC session has no TCP socket to close, and a hidden
   engine client not in the online map cannot be ruled out as a sharer. The
   cutoff is still at sample time, not byte-exact.

**Phase and dependencies.** The implementation is Phase 4; the Ubuntu/client
recheck is Phase 7. The remaining work depends on disposable booted Ubuntu hosts
and a third-party client.

**What closes it.** Both remaining checks have observed results on both Ubuntu
targets and with a real third-party client, and the established-session
limitation is either solved without collateral impact or accepted explicitly.

## ORB-002 - SSH-WS accounting separated from direct SSH

**Status:** `IMPLEMENTED AND VERIFIED`.

**What exists today.** `ssh_ws_listener_port` names a dedicated local sshd port
for relay-forwarded logins. `usage.attribute` classifies the local port sshd
accepted the login on: the normal SSH port is transport `ssh`, the dedicated port
is `ssh-ws`, and any other port is ignored. Migration 6 rebuilds `usage_daily`
with a `transport` column in the primary key, preserving every old row and
labelling old proxy rows `xray`. Both transports add to the same account and
quota, so the split cannot double count. The dashboard/account screens show the
split when the listener is configured and state that the transports are
inseparable otherwise.

**Phase 8 end-to-end result.** The relay (`deizzen-ssh-ws.service`) forwarded a
real WebSocket connection to a dedicated sshd listener. With sshd on 2222 and
10022, one account made a 1 MiB direct transfer and a 2 MiB transfer through the
relay. The ledger stored:

```
ssh     3201 down / 1052065 up
ssh-ws  3237 down / 2101793 up
```

The WebSocket framing on the public socket is not a separate byte source: the
sshd-side session counters are authoritative, so the relay cannot double count.
The earlier run with 1,421,349/3,045 (direct) and 2,835,321/3,981 (WebSocket)
bytes produced the same separation, and a replay sample added zero.

**Remaining evidence.** The relay and the split are proven; the one open item is
a real HTTP Custom/HTTP Injector client rather than the OpenSSH-over-WebSocket
bridge used in the Phase 8 run. A relay that reuses the direct SSH listener
cannot be separated by local port; in that state DEIZZEN keeps counting the login
as SSH and says so. The public WebSocket socket carries relay framing and is not
an sshd session, so it is never counted; the SSH-side figure excludes WebSocket
framing and is slightly smaller than the bytes on the public socket.

**Phase and dependencies.** The accounting work is Phase 5 and the end-to-end
relay path is Phase 8. A third-party client test is still ORB-007.

**What closed it.** A relay forwarded to the dedicated listener, one direct and
one WebSocket login transferred known volumes, the rows stayed separate, a replay
added zero, and the public relay socket was not double counted.

## ORB-003 - Exact quota cutoff

**Status:** `PARTIALLY IMPLEMENTED`. Enforcement happens when a sample runs, so
traffic can overshoot between samples. A controlled run measured that overshoot
(about 1.008 MiB at 1 s and ~1 MiB/s); the guarantee is still sample-time, not
byte-exact.

**What exists today.** `deizzen usage sample` reads the kernel counters, stores
the delta, and then `quotas.enforce` locks an account whose measured usage has
reached its quota. Open sessions of that account are terminated. The audit detail
now records the measured overshoot and the time since the previous sample. A
controlled 1-second, ~1 MiB/s run against a 2 MiB quota stored 3,154,230 to
3,154,266 bytes at lock time, i.e. 1,057,078 to 1,057,114 bytes (about 1.008 MiB)
over quota, three times. This is real enforcement, but it is **not** a byte-exact
cutoff:

* an open session can transfer more after the sample that saw it below the
  quota and before the sample that locks it;
* a session that closes between two samples loses its final interval;
* when the timer is disabled, `T` is whatever the operator chooses, so no
  maximum overshoot in bytes can be claimed at all.

**Required investigation and implementation.**

1. Establish a measurable guarantee for the supported sampling interval. For a
   connection running at `R` bytes per second and an interval of `T` seconds,
   the overshoot of an open session is at most `R x T`; a session closing
   between samples can also lose up to `R x T` after its last sample. The
   collector timer gives a fixed `T` (60 seconds by default), but the overshoot
   at that interval has not been measured on a booted host; the current
   guarantee is still "at sample time", not a byte limit.
2. Evaluate mechanisms that could enforce closer to the byte limit on Linux:
   per-session cgroup accounting with an eBPF drop/count hook, `nftables` quota
   objects, and traffic-control policing by uid or connection. None of these is
   implemented or tested, and each has limitations (per-uid rules affect traffic
   outside the hosted account; SSH is one multiplexed connection per login;
   kernel and cgroup support differ between Ubuntu 22.04 and 24.04).
3. Choose a mechanism only if it can target one account, preserve the audit
   trail, avoid unrelated users, and be recovered after a restart. Otherwise keep
   sampling enforcement and state the best achievable guarantee.
4. Measure the real overshoot on a disposable host at a documented interval and
   link rate; report the maximum and median observed overshoot, not a
   theoretical promise.

**Phase and dependencies.** Phase 5, rechecked in Phase 7. The proxy design in
Phase 4 uses the same conclusion: removing the engine client is a credential
revocation, not a byte cutoff. The collector timer (ORB-004) now gives a stable
interval, but the default-interval overshoot still has to be measured on a
booted host before a bound can be stated.

**Verification.** Saturate a test account past a small quota at a known rate,
sample at the documented interval, and compare the bytes stored at lock time with
the quota. Repeat several times and record the spread. Confirm that only the
target account is locked and that its open sessions end. If exact enforcement is
not achievable, the verification closes the investigation with a documented
limitation, not with a claim of exactness.

## ORB-004 - Automatic bandwidth sampling

**Status:** `IMPLEMENTED AND VERIFIED`.

**What exists today.** `scheduler.py` generates
`deizzen-collector.service/.timer` and `deizzen-expiry.service/.timer` from the
configuration. `deizzen schedule install` writes them atomically, reloads
systemd and enables both timers; `enable`, `disable`, `interval` and `remove`
are separate, audited operations. The collector timer uses an exact calendar
expression for 15s to 1h (default 60s), `Persistent=true`, and a oneshot service
with a 300-second timeout. The expiry timer runs daily at the configured
host-local time. The service environment pins the config, state, log and secrets
directories, so the timer cannot silently open another database.

A non-blocking `flock` serialises every SSH+Xray sample, including dashboard
renders. A second process records a `skipped` run instead of reading the same
baseline. Migration 7 adds `maintenance_runs`; every manual and timer run stores
its source, start, finish, outcome and detail. A run left `running` for more than
15 minutes is marked failed by the next start, so an interrupted run cannot hide
forever. A run that finds the previous sample older than two intervals plus one
minute records the gap in its detail, because closed sessions in that period
cannot be reconstructed. `deizzen schedule status` shows the timers, next/last
trigger and run history; `diagnose` warns when sampling is disabled, the timer is
absent or stalled, or the last run failed.

**Verified on booted Ubuntu.** Two disposable QEMU guests were booted with
systemd as PID 1: Ubuntu 22.04.5 (systemd 249.11, Python 3.10.12) and Ubuntu
24.04.5 (systemd 255.4, Python 3.12.3). On both, `deizzen schedule install`
enabled the collector and expiry timers, `systemctl list-timers` showed the next
run, and the collector fired without manual help (`source=timer` rows in
`maintenance_runs`). The following were observed on both hosts:

* stopping the timer across a scheduled time and starting it again ran the
  missed sample once; the ledger did not gain the same bytes twice;
* renaming `/usr/bin/ss` made the next run fail with
  `Usage sampling unavailable: 'ss' is not installed on this host`; restoring it
  made the next run succeed;
* `schedule disable` left the timer inactive, `schedule enable` made it active
  again, and `schedule interval 30s` rewrote `OnCalendar=*-*-* *:*:0/30` and
  restarted the timer;
* `schedule remove` deleted only the four units installed at that time; the
  database, the account and its usage rows were still present.

**Re-run, 2026-12-17.** The same checks were repeated on freshly built guests so
that the observations are recorded rather than only the conclusion. On 22.04.5
the first four timer runs were 22:49:17 to 22:50:03 UTC (`source=timer`); a timer
stopped for 45 seconds produced exactly one catch-up run (id 9, 22:51:39); a
renamed `ss` produced runs 11 and 12 as `failed` with `diagnose` reporting the
same reason, and restoring it gave run 13 `success`; `interval 30s` rewrote
`OnCalendar=*-*-* *:*:0/30`; removal left 26 run rows and every account intact.
On 24.04.5 the equivalent sequence was runs 1-3 at 23:07:33 to 23:08:03, a
single catch-up run (id 11, 23:10:39), run 13 `failed` then run 15 `success`,
and the same interval and removal results. The readings are listed in
[`VERIFICATION.md`](VERIFICATION.md#phase-6-re-run-timer-and-reboot-evidence-2026-12-17).

**Remaining.** Xray-specific sampling has not been exercised on a booted Ubuntu
host because no Xray engine was installed in the test guests; that is part of
ORB-001, not a gap in the timer itself.

**Phase and dependencies.** Phase 6. No blocker remains for the timer. The unit
installer does not replace the app installer (ORB-010); it only writes DEIZZEN's
own units.

## ORB-005 - Reboot recovery

**Status:** `IMPLEMENTED AND VERIFIED`.

**What exists today.** Usage is stored in SQLite (`usage_daily`,
`usage_samples`, `usage_sockets`, `maintenance_runs`), the baseline key includes
the kernel boot id, and separate processes were proven to read the same ledger.
The units are enabled with `Persistent=true`, so systemd starts them after boot
and catches up a missed calendar run. The run-recovery code marks a crashed run
failed on the next start.

**Reboot result.** Both booted Ubuntu guests were rebooted and reconnected:

* Ubuntu 22.04.5 booted again at 21:21:52 UTC. The schema stayed at version 7,
  the SSH usage row (4,209,156 down / 5,754 up bytes), the quota-suspended
  account, the audit events and all earlier run rows were still present. The
  collector timer was active and recorded new `source=timer` runs after boot.
  A later login from a new boot produced a second `usage_sockets` boot id and
  added only the new traffic (the day total rose to 5,613,218 down / 8,431 up),
  so the pre-reboot baseline was not reused.
* Ubuntu 24.04.5 booted again at 21:39:01 UTC. The suspended quota account
  (1,406,960 used against a 1,048,576-byte quota), its usage row, all run rows
  and the enabled timers survived; the timer resumed and recorded new runs.
  After a quota increase and `activate`, a real login succeeded.
* A third 24.04.5 boot kept an `expired` account expired (`/usr/sbin/nologin`)
  and an active account active; running the expiry unit manually recorded a
  successful `source=timer` sweep, and the collector timer kept firing.
* A synthetic `running` run row older than the 15-minute threshold was inserted
  on the booted 24.04.5 host before a sample; the next sample marked it
  `failed ... interrupted before it reported a result`, then recorded its own
  success. This exercises the recovery path; no sample process was actually
  killed.

**Re-run, 2026-12-17.** Both guests were rebuilt and rebooted again. On 22.04.5
the boot id changed from `5b95e279...` to `5acba427...` (boot at 22:55:47 UTC);
the schema, the active, expired and quota-suspended accounts, both `usage_daily`
rows and all 23 earlier run rows were unchanged, and the timer recorded the
`Persistent` catch-up at 22:56:04 followed by 22:56:32 without adding a byte. On
24.04.5 the boot id changed from `6fb6366b...` to `32caed5b...` (23:12:26); the
ledger and the expired/suspended states were unchanged and `journalctl -b`
showed the first post-boot run at 23:12:34. A stale `running` row was recovered
as `failed ... interrupted before it reported a result` by the next run at
23:14:03. Full readings are in
[`VERIFICATION.md`](VERIFICATION.md#phase-6-re-run-timer-and-reboot-evidence-2026-12-17).

**Remaining.** The reboot matrix covered SSH accounting. Xray counter recovery
after an engine restart on a booted Ubuntu host is still part of ORB-001, which
needs an installed engine and a third-party client.

**Phase and dependencies.** Phase 6. No blocker remains for the SSH ledger,
quota/expiry state or the timer. The reboot evidence comes from disposable QEMU
guests, not a production VPS.

**What closes it.** The reboot matrix has been run on both Ubuntu targets and
every check above has an observed result. A process restart is still reported
separately and is not used as reboot evidence.

## Carried open work

The following rows are also unfinished. They stay in this register so the five
items above do not become the only visible backlog.

| ID | Requirement | Status | Phase | Required next step |
| --- | --- | --- | --- | --- |
| ORB-006 | Trojan, VLESS and VMess account lifecycle (create, renew, suspend, activate, delete, client configuration) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray engine lifecycle passed, including config validation, rollback and API verification; booted Ubuntu and a third-party client remain |
| ORB-007 | SSH-WebSocket relay and the Nginx/HTTP Custom payload verification | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, implemented in 8 | Relay and real SSH login through it are proven; a real HTTP Custom client remains, and both payloads stay reference-only until that test passes |
| ORB-008 | Welcome message management with preview, apply and per-client support notes | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 5, implemented in 8 | Managed banner applied and displayed on a real SSH login; proxy clients cannot show it, and no third-party SSH app was driven |
| ORB-009 | DNS check after a domain change (does the domain resolve to this host?) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Resolving, matching and mismatch reporting are implemented; a real public DNS change is still the verification step |
| ORB-010 | Installer with OS preflight, dependency checks and the domain prompt | `IMPLEMENTED AND VERIFIED` | 7 | Installed end to end on Ubuntu 22.04.5 and 24.04.5 filesystems; no remaining filesystem step |
| ORB-011 | Backup and restore with manifest, checksum, safe restore and rollback | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Archive, verify, safety copy and rollback restore are done; add archive encryption/off-host copy and a clean-host disaster rehearsal |
| ORB-012 | Administrator authentication, roles and backend permissions | `IMPLEMENTED AND VERIFIED` | 7 | Backend roles, sessions and audit are proven; optional MFA or a sudoers split would be a new requirement, not a gap in this one |
| ORB-013 | Proxy session monitoring, forced disconnect and per-account proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real sessions are read and a unique-address identity is disconnected; a shared address is refused. A per-account connection limit is still unsupported by the selected Xray API |
| ORB-014 | Nginx integration and safe reload | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, implemented in 8 | Real Nginx accepted and included the site; `/` was 404, `/orbit` upgraded, and SSH passed through; a live `systemctl reload nginx` remains |
| ORB-015 | TLS certificate lifecycle | `PARTIALLY IMPLEMENTED` | 4, implemented in 8 | Dates, key match, chain and deployment are implemented; ACME issuance/renewal is still external |
| ORB-016 | Port conflict detection and safe port changes | `PARTIALLY IMPLEMENTED` | 7, relay in 8 | Relay port change with rollback is implemented; a safe SSH port change with a recovery session is still missing |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Agree the protocol, authentication and scope first; do not add a menu entry without a real service behind it |
| ORB-018 | Update management | `PARTIALLY IMPLEMENTED` | 7 | The versioned-venv upgrade and database safety copy exist; a real version-to-version update, health gate and rollback are still missing |
| ORB-019 | Scheduled expiry and health runs | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | The health command and timer are implemented; the timer has not fired on a booted host |

## What this register does not do

It does not install a protocol engine, create a systemd unit, or mark a phase
complete. It records the work and the evidence that will be required. The current
implementation is the Phase 8 state described in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md). ORB-002, ORB-004, ORB-005, ORB-010
and ORB-012 are closed on the evidence named above. ORB-001 and ORB-006 remain
open until the Xray engine is run on a booted Ubuntu host and a third-party client
is tested. ORB-007 is implemented and exercised with a real SSH client but still
needs a real HTTP Custom/HTTP Injector run. ORB-014 is implemented and exercised
with real Nginx; ORB-015 still lacks ACME issuance/renewal.
