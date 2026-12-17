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
| ORB-001 | Trojan, VLESS and VMess per-account bandwidth accounting | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray: three clients, distinct counters, replay, restart, quota revocation, targeted session termination; still needs a booted Ubuntu host and third-party clients | A source address shared with another identity is not disconnected; UDP/QUIC cannot be closed this way |
| ORB-002 | SSH-WS accounting separated from direct SSH | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 5 | Dedicated local sshd listener with direct and WebSocket logins of known size; separate rows and no double count (done on a real host). End-to-end relay test still needed | SSH-WS relay (ORB-007); without a dedicated listener the bytes stay SSH |
| ORB-003 | Exact quota cutoff instead of sample-time enforcement | `PARTIALLY IMPLEMENTED` | 5, overshoot recheck in 7 | Controlled saturation measured ~1.008 MiB overshoot at 1 s and ~1 MiB/s; the collector timer now provides a fixed interval, but the default-interval overshoot is not measured and enforcement is still not byte-exact | Shaping/accounting mechanism not selected; requires a booted host at the documented interval |
| ORB-004 | Automatic bandwidth sampling | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 6 | Units and installer implemented; `systemd-analyze verify`/`calendar` pass on systemd 249 and 255; a booted host must still observe a timer firing, a missed run catching up and a failure being recorded | Booted Ubuntu 22.04/24.04 host |
| ORB-005 | Reboot recovery of accounting, quotas and timers | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 6, rechecked in 7 | Real reboot on Ubuntu 22.04 and 24.04; ledger, baselines, timer and account states checked. Recovery code and persistent units exist; a real reboot is not observed | Booted disposable Ubuntu hosts |
| ORB-006 | Trojan, VLESS and VMess account lifecycle | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray engine: create, suspend, activate, renew, delete, API verification and config rollback | Booted Ubuntu unit and a third-party client connection are still to be checked |
| ORB-007 | SSH-WS relay and real client connection formats | `NOT IMPLEMENTED` | 4 | Real HTTP Custom client through the relay; payloads marked tested or not | Relay, relay host, Android client |
| ORB-008 | Welcome message management | `NOT IMPLEMENTED` | 5 | Applied message visible on a real SSH login; client support documented | None beyond the SSH host |
| ORB-009 | DNS verification after a domain change | `PARTIALLY IMPLEMENTED` | 6 | Change a domain, resolve it independently, confirm a mismatch is reported | Resolver diagnostics; no production DNS change |
| ORB-010 | Installer, OS preflight, dependency checks and the domain prompt | `NOT IMPLEMENTED` | 6 | Install on clean Ubuntu 22.04 and 24.04; preflight reports the OS, dependencies and domain | Disposable Ubuntu hosts |
| ORB-011 | Backup and restore with integrity checks | `NOT IMPLEMENTED` | 6 | Restore a backup on a clean host and verify accounts and settings | Installer and service definitions |
| ORB-012 | Administrator authentication, roles and permissions | `NOT IMPLEMENTED` | 6 | Backend authorization tests plus a real login journey | A decision on the admin identity source |
| ORB-013 | Proxy session monitoring, forced disconnect and proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real proxy sessions observed and one identity disconnected with unrelated clients untouched (done); per-account connection limit still unsupported | Xray exposes online counts/IPs but no per-account simultaneous-connection limit; a shared source address cannot be disconnected safely |
| ORB-014 | Nginx integration: managed sites, reverse proxy and safe reload | `NOT IMPLEMENTED` | 4 | A managed route is validated and reloaded; unrelated sites untouched | No Nginx management exists yet |
| ORB-015 | TLS certificate lifecycle: issue, renew, validate, deploy, verify, roll back | `NOT IMPLEMENTED` | 4 | Public endpoint validates with a real certificate; failed deployment rolls back | No ACME or versioned certificate store exists |
| ORB-016 | Port conflict detection and safe port changes | `NOT IMPLEMENTED` | 6 | Change a port on a disposable host, keep a recovery session, verify the new listener | The current SSH port is read, but there is no conflict check or safe change workflow |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Definition agreed before any code; then a real protocol test | Scope and protocol definitions are unconfirmed |
| ORB-018 | Update management | `NOT IMPLEMENTED` | 6 | Stage, apply and roll back an update on a disposable host | No update workflow exists |
| ORB-019 | Scheduled expiry and health runs | `PARTIALLY IMPLEMENTED` | 6, rechecked in 7 | Timer fires after reboot; expiry and health results are logged | Expiry timer and run records exist; health run is still manual and timer firing after boot is unverified |

The detailed sections below cover the five items that were explicitly carried
into this register. The remaining rows are the other unfinished requirements from
the master specification; their row-level status stays in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md).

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

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`. The accounting split exists and
was exercised with a real second sshd listener; the relay that would create the
WebSocket side does not exist, so the end-to-end relay path is unverified.

**What exists today.** `ssh_ws_listener_port` names a dedicated local sshd port
for relay-forwarded logins. `usage.attribute` classifies the local port sshd
accepted the login on: the normal SSH port is transport `ssh`, the dedicated port
is `ssh-ws`, and any other port is ignored. Migration 6 rebuilds `usage_daily`
with a `transport` column in the primary key, preserving every old row and
labelling old proxy rows `xray`. Both transports add to the same account and
quota, so the split cannot double count. The dashboard/account screens show the
split when the listener is configured and state that the transports are
inseparable otherwise. A real host run with sshd on 2222 and 10022 produced
`ssh` 1,421,349/3,045 B and `ssh-ws` 2,835,321/3,981 B for one account; a second
sample added zero.

**Required next steps.**

1. The relay (ORB-007) must forward to the dedicated `ssh_ws_listener_port`. A
   relay that reuses the direct SSH listener cannot be separated by local port;
   in that state DEIZZEN keeps counting the login as SSH and says so.
2. Use the sshd-side counter as the single authoritative byte source. The public
   WebSocket socket carries relay framing and is not an sshd session, so it is
   never counted; that avoids double counting. The SSH-side figure excludes
   WebSocket framing and is therefore slightly smaller than the bytes on the
   public socket.
3. Verify one real HTTP Custom login through the relay with a known transfer,
   and repeat after a relay restart.

**Phase and dependencies.** The accounting work is Phase 5 and is proven with a
real second sshd listener. The end-to-end relay test is ORB-007.

**What closes it.** A relay forwards to the dedicated listener, one direct and
one WebSocket login transfer known volumes, the rows stay separate, a replay
adds zero, and the public relay socket is not double counted.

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

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`. The units, installer, run
records and diagnostics exist and validate on both target systemd versions; no
booted host has observed the timer fire.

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

**Verified.** `systemd-analyze verify` accepted all four units and
`systemd-analyze calendar` accepted every interval on real Ubuntu 22.04.5
(systemd 249.11) and Ubuntu 24.04.5 (systemd 255.4) root filesystems. Unit tests
cover install, rollback, disable/enable, interval change, removal without data
loss, the sampling lock, successful/failed/skipped runs and interrupted-run
recovery.

**Remaining.**

1. On booted Ubuntu 22.04 and 24.04, install the timer and observe it fire.
2. Stop the timer across a scheduled time and confirm `Persistent=true` runs the
   missed sample once.
3. Force a failure and confirm it appears as a failed run in status and
   diagnostics.
4. Restart the application and confirm the timer and ledger survive.
5. Re-measure the ORB-003 overshoot at the documented interval now that the
   period is fixed.

**Phase and dependencies.** Phase 6; the booted-host checks are ORB-004/ORB-005
and need disposable Ubuntu hosts. The unit installer does not replace the app
installer (ORB-010); it only writes DEIZZEN's four units.

## ORB-005 - Reboot recovery

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`. Persistence across an
application restart is proven; recovery after a real reboot is not.

**What exists today.** Usage is stored in SQLite (`usage_daily`,
`usage_samples`, `usage_sockets`, `maintenance_runs`), the baseline key includes
the kernel boot id, and separate processes were proven to read the same ledger.
The units are enabled with `Persistent=true`, so systemd starts them after boot
and catches up a missed calendar run. The run-recovery code marks a crashed run
failed on the next start. The Ubuntu runs were userspace chroots without systemd,
so no booted host, service start, timer resume or real reboot was observed.

**Required implementation and verification.**

1. On disposable, booted Ubuntu 22.04 LTS and 24.04 LTS hosts, record the ledger
   and account state, reboot, and verify that the database opens, the schema
   version is unchanged, and every usage row, quota counter and audit event is
   still present.
2. Confirm that baselines from the previous boot are not matched to new
   connections. The boot id is already part of the key; verify it in practice and
   confirm a reused 4-tuple is counted from zero rather than from the old total.
3. Confirm the installed timer starts after reboot, a missed run is caught up,
   and the next sample does not duplicate the last pre-reboot sample.
4. Confirm quota and expiry state after reboot: an account locked before the
   reboot stays locked, an exhausted quota is still enforced, and an expired
   account is not reactivated by a restart.
5. Confirm the managed services and timers start, and that a session open before
   the reboot is gone without inventing its tail traffic.
6. Record the real reboot evidence in `VERIFICATION.md`; keep "process restart"
   and "machine reboot" as separate claims.

**Phase and dependencies.** Phase 6 for the timer and service work, rechecked in
Phase 7. It requires booted disposable Ubuntu 22.04/24.04 hosts; it must not be
run on the production VPS.

**What closes it.** The reboot matrix has been run on both Ubuntu targets and
every check above has an observed result. A userspace chroot run or a process
restart does not close it.

## Carried open work

The following rows are also unfinished. They stay in this register so the five
items above do not become the only visible backlog.

| ID | Requirement | Status | Phase | Required next step |
| --- | --- | --- | --- | --- |
| ORB-006 | Trojan, VLESS and VMess account lifecycle (create, renew, suspend, activate, delete, client configuration) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 | Real Xray engine lifecycle passed, including config validation, rollback and API verification; booted Ubuntu and a third-party client remain |
| ORB-007 | SSH-WebSocket relay and the Nginx/HTTP Custom payload verification | `NOT IMPLEMENTED` | 4 | Build the restricted relay; test a real HTTP Custom client; keep both payloads reference-only until that test passes |
| ORB-008 | Welcome message management with preview, apply and per-client support notes | `NOT IMPLEMENTED` | 5 | Store the message, preview and apply it, verify it on a real login, and document which clients cannot show it |
| ORB-009 | DNS check after a domain change (does the domain resolve to this host?) | `PARTIALLY IMPLEMENTED` | 6 | Resolve the name after a change, compare it with the host address, and report a mismatch without changing DNS |
| ORB-010 | Installer with OS preflight, dependency checks and the domain prompt | `NOT IMPLEMENTED` | 6 | Write the installer: OS/dependency/storage checks, directory creation, migration, domain prompt, no destructive overwrite |
| ORB-011 | Backup and restore with manifest, checksum, safe restore and rollback | `NOT IMPLEMENTED` | 6 | Add a manifest, checksum, protected sensitive content, a restore rehearsal and a rollback copy |
| ORB-012 | Administrator authentication, roles and backend permissions | `NOT IMPLEMENTED` | 6 | Add an admin identity, roles, backend authorization checks and an audit row for every privileged action |
| ORB-013 | Proxy session monitoring, forced disconnect and per-account proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real sessions are read and a unique-address identity is disconnected; a shared address is refused. A per-account connection limit is still unsupported by the selected Xray API |
| ORB-014 | Nginx integration and safe reload | `NOT IMPLEMENTED` | 4 | Manage a site, validate it before reload, reload only on success, and leave unrelated sites untouched |
| ORB-015 | TLS certificate lifecycle | `NOT IMPLEMENTED` | 4 | Issue and renew through ACME, version the certificate, verify chain/key, deploy, verify the endpoint and roll back on failure |
| ORB-016 | Port conflict detection and safe port changes | `NOT IMPLEMENTED` | 6 | Detect the occupied listener, refuse an unsafe change, keep a recovery session, and verify the new listener |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Agree the protocol, authentication and scope first; do not add a menu entry without a real service behind it |
| ORB-018 | Update management | `NOT IMPLEMENTED` | 6 | Stage, apply and roll back an update with version and health checks |
| ORB-019 | Scheduled expiry and health runs | `PARTIALLY IMPLEMENTED` | 6, rechecked in 7 | The expiry timer and its run records exist and are installed with `deizzen schedule install`; the health run is still manual and timer firing after boot is unverified |

## What this register does not do

It does not install a protocol engine, create a systemd unit, or mark a phase
complete. It records the work and the evidence that will be required. The current
implementation is the Phase 5 state described in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md). ORB-001 and ORB-006 are implemented
and exercised on a real engine, but remain open until the booted Ubuntu and
third-party client checks run.
