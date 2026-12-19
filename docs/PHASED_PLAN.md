# DEIZZEN ORBIT phased plan

The specification asks for the project to be built in controlled phases and for
every feature to be classified before implementation. This document holds the
phase plan and the exit criteria; the requirement-by-requirement status is in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md).

Status legend: **implemented and verified** (code exists and the named check was
run) · **partial** (part of the requirement works) · **not implemented**.

## Feature classification

### Foundation (Phase 1, done)

| Feature | Status |
| --- | --- |
| Python package, launcher script, `venv` installation | implemented and verified |
| Strict YAML configuration with domain, ports, timezone, environment | implemented and verified |
| Structured application log and audit log (JSON lines) | implemented and verified |
| SQLite schema with migrations and foreign keys | implemented and verified |
| Account model with status machine and audit trail | implemented and verified |
| Real SSH account create / renew / suspend / activate / delete | implemented and verified (real host) |
| Password change with secrets on stdin only | implemented and verified (real host) |
| Account expiry detection and verified revocation | implemented and verified (real host, twice) |
| Idempotent expiry sweep (`deizzen expire`) | implemented and verified |
| Read-only host monitoring (CPU, memory, disk, addresses, uptime, load) | implemented and verified |
| systemd service inspection with an explicit "unknown" state | implemented and verified |
| Protocol status probe for SSH, SSH-WS, Trojan, VLESS, VMess | implemented and verified |
| Authenticated session reporting (`who`) | implemented and verified |
| Persistent server-wide traffic ledger (daily / monthly / lifetime) | implemented and verified |
| ORBIT dashboard: five panels, rounded Unicode frames, Cyber-Blue palette with a 256-colour fallback, wrapping | implemented and verified |
| Main menu with twelve functions, `[L] MORE ACTIONS`, `B` to go back | implemented and verified |
| No menu option without a handler (enforced by a test) | implemented and verified |
| Account engagement summary from stored records | implemented and verified |
| `deizzen diagnose` health checks | implemented and verified |
| Primary domain stored once and reused on receipts | implemented and verified |
| HTTP Custom payload generation | implemented; values verified against a real login, and the relay path works with a real SSH client, but no HTTP Custom app was driven (ORB-007) |
| Tests, lint, type check, CI on Python 3.10 and 3.12 | implemented and verified |
| Ubuntu 22.04 / 24.04 compatibility | verified in official 22.04.5 and 24.04.5 base images and in booted QEMU guests with systemd PID 1: services, timers and real reboots (ORB-004/ORB-005) |

### SSH account experience (Phase 2, implemented; client verification open)

| Feature | Status |
| --- | --- |
| Administrator-chosen username and password, no complexity policy | implemented and verified (warnings on weak choices) |
| Automatic expiry calculation from a chosen number of days | implemented and verified |
| Full creation receipt: account, expiry, quota, limit, ports | implemented and verified |
| Paginated account list with limit and online columns | implemented and verified |
| PAM `maxlogins` connection limits, stored and enforced at login | implemented and verified, including real blocked logins on Ubuntu 22.04.5, Ubuntu 24.04.5 and Amazon Linux 2023 (limit, boundary and removal) |
| Limit change action with host/record comparison | implemented and verified |
| Quick connection field (`host:port@user:password`) | implemented; format documented, **no real client test** (ORB-007) |
| Nginx `CONNECT` payload | implemented; the WebSocket GET path is relay-verified, but the CONNECT form itself is not tested (ORB-007) |
| HTTP Custom WebSocket payload | implemented; relay path verified with OpenSSH, app not tested (ORB-007) |
| Client compatibility matrix | implemented as `docs/CLIENT_COMPATIBILITY.md`; it states what is unverified |
| Ubuntu 22.04 / 24.04 for the above | verified in the official 22.04.5 and 24.04.5 base images and in booted QEMU guests with systemd; the HTTP Custom client path remains ORB-007 |

### Measured bandwidth and quotas (Phase 3, delivered for SSH)

| Feature | Status |
| --- | --- |
| Per-account download, upload and total for SSH | implemented and verified on a real host, byte-exact against the kernel counters |
| Daily, monthly and lifetime per-account totals | implemented and verified, bucketed in the configured timezone |
| Persistent usage across restarts and upgrades | implemented and verified across separate processes |
| Duplicate and replayed measurements | impossible by construction (baseline per connection, sample key per run), tested |
| Quota states with configurable 80% / 90% thresholds | implemented and verified |
| Quota enforcement that stops traffic (lock + session termination) | implemented and verified on a real host: open sessions ended, next login refused |
| Unlimited accounts never restricted | implemented and verified |
| Unmeasured protocols never locked | implemented and verified (`UNKNOWN`, never `EXHAUSTED`) |
| Change quota / reset usage, both audited | implemented and verified |
| Usage history kept across a reset and an account deletion | implemented and verified |
| Dashboard figures for measured / near-quota / over-quota accounts | implemented and verified |
| Trojan, VLESS, VMess per-account usage | implemented and exercised on a real Xray engine (ORB-001): per-identity StatsService counters, replay and restart handling, quota revocation. Booted Ubuntu and third-party clients remain |
| SSH-WS counted separately from SSH | implemented and verified with a real relay: 1 MiB direct and 2 MiB WebSocket produced separate `ssh` and `ssh-ws` rows - ORB-002 |
| Exact quota cutoff | not implemented - ORB-003: enforcement is at sample time; a controlled 1-second run measured about 1.008 MiB overshoot at ~1 MiB/s |
| Proxy session counts and forced disconnect | implemented and exercised on a real Xray engine; a unique source address is targeted, a shared address is refused - ORB-013 (per-account limits still unsupported) |
| Automatic sampling | implemented and verified on booted Ubuntu 22.04.5/24.04.5 - ORB-004 |
| Reboot recovery | implemented and verified with real reboots on both booted Ubuntu releases - ORB-005 |

### Outstanding work tracked by ID

The authoritative detail, verification method and blockers are in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md). This is the roadmap
view by phase.

| ID | Feature | Phase |
| --- | --- | --- |
| ORB-006 | Xray managed configuration, staged activation and Trojan/VLESS/VMess accounts | 4 (implemented, Ubuntu/client recheck in 7) |
| ORB-001 | Proxy per-account bandwidth accounting and quota enforcement | 4 (implemented, Ubuntu/client recheck in 7) |
| ORB-007 | SSH-over-WebSocket relay and real-client payload verification | 4, implemented in 8; third-party client open |
| ORB-014 | Nginx integration and safe reload | 4, implemented and verified on booted Ubuntu 22.04/24.04, including a real reload and reboot |
| ORB-015 | TLS certificate lifecycle | 4, inspection/deployment implemented; ACME open |
| ORB-002 | SSH-WS separate accounting | 5, implemented and verified through the Phase 8 relay |
| ORB-003 | Exact quota cutoff investigation and measurement | 5, measured; still partial |
| ORB-008 | Welcome message management | 5, implemented and displayed on a real SSH login |
| ORB-013 | Proxy session monitoring, forced disconnect and connection limits | 5, partial: monitoring/disconnect done, limits unsupported |
| ORB-004 | Automatic sampling timer | 6, implemented and verified on booted Ubuntu 22.04.5/24.04.5 |
| ORB-005 | Reboot recovery verification | 6, implemented and verified with real reboots on both targets |
| ORB-009 | DNS check after a domain change | 6 |
| ORB-010 | Installer, OS preflight, dependency checks and the domain prompt | 6 |
| ORB-011 | Backup and restore | 6 |
| ORB-012 | Administrator authentication and permissions | 6 |
| ORB-016 | Port conflict detection and safe port changes | 6, relay and SSH port changes implemented and verified on booted Ubuntu |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | 6, blocked on definition |
| ORB-018 | Update management | 6 |
| ORB-019 | Scheduled expiry and health runs | 6, health timer fired on booted Ubuntu and recovered after reboot |

The duplicate relay row and stale phase numbers from the previous version are
gone; every open row above has an ID.

### Needs a decision before implementation

| Topic | Why it blocks design |
| --- | --- |
| Traffic accounting source for the proxy protocols | Decided and implemented: the Xray StatsService, one stable engine `email` per account, cumulative counters with a persisted baseline and an engine-uptime identity (ORB-001) |
| Quota enforcement | SSH: lock the account and end its sessions. Proxy: remove the engine client, then close the identity's established TCP sockets when its source address is unique; a shared address is refused and reported. Sampling means neither is a byte-exact cutoff (ORB-003) |
| Xray version and StatsService surface | Exercised with Xray 26.11.9: `statsquery`, `statssys`, `adu`, `rmu`, `inbounduser`, `run -test`. The managed configuration remains version-pinned by the installed binary; older VMess options are not assumed |
| SSH-WebSocket relay | Decided and implemented: one configured path, no client-supplied target, dynamic user with only `CAP_NET_BIND_SERVICE`, dedicated sshd listener for attribution (ORB-002/ORB-007) |
| "DNS plugin" and "UMS" | Both are names without a defined protocol, authentication method or server component |
| Shadowsocks and multi-server profiles | Not in the primary specification; scope and credential storage need confirmation |
| Client connection formats | The format is documented, not guessed, but a real HTTP Custom test is still required before claiming compatibility (ORB-007); see `docs/CLIENT_COMPATIBILITY.md` |
| Licence | Not yet chosen; the repository carries no licence file |

## Phases

Each phase is frozen once its exit criteria are met: no rewrite of working code,
no removal of working features, regression tests before every change.

**Numbering note.** Development follows the owner's running order. Phase 3 is
the measured-bandwidth and quota phase; the original specification called that
work Phase 5. The original Phase 3 (domain and welcome messages) was not
delivered under that number: the domain change is implemented, while DNS
verification (ORB-009) and welcome messages (ORB-008) stay in the register. The
list below is the single sequence from now on; phase numbers in earlier reports
refer to this table.

### Phase 1 - Foundation, console and SSH accounts (complete)

Scope: the implemented rows above.

Exit criteria, all met in userspaces and booted QEMU guests:

* `create ssh`, `list`, `show`, `renew`, `suspend`, `activate`, `passwd`,
  `delete` and `expire` work against the Linux user database, verified with
  `getent`, `chage --list` and `getent shadow`.
* Every mutation is recorded in `operations` and `audit_events`.
* Dry-run mode makes no host change and still records the plan.
* Repeating the expiry sweep changes nothing.
* The dashboard shows measured values only, and marks anything it cannot read.
* Every menu option opens a real screen; a test fails if one does not.
* Tests, lint and type checks pass on Python 3.10 and 3.12.

Verified on the development machine (Amazon Linux 2023), in real Ubuntu 22.04.5
and 24.04.5 userspaces, and in booted QEMU guests of both releases. The guests
ran systemd as PID 1, fired the timers and survived real reboots; see
[`VERIFICATION.md`](VERIFICATION.md).

### Phase 2 - SSH account experience (implemented, client verification open)

Scope: the creation form, connection output for real clients, connection limits,
account list paging.

Delivered: administrator-chosen credentials with warnings instead of a hidden
policy, expiry computed from days, a full receipt with the quick connection field
and both payloads, paginated lists, and PAM `maxlogins` limits that are refused
when the host cannot enforce them.

Exit criteria: a real HTTP Custom client connects with a generated quick-connect
string and payload; a documented compatibility matrix states which formats were
tested and which were not; connection limits are enforced by the mechanism the
protocol actually supports, or are not offered; `deizzen diagnose` and one full
lifecycle run on disposable Ubuntu 22.04 and 24.04 machines.

State: the code and the compatibility matrix are in place, the limits file, PAM
chain and live blocked logins are verified on Ubuntu 22.04.5, Ubuntu 24.04.5 and
Amazon Linux 2023, and `deizzen diagnose` plus one account lifecycle were run in
both Ubuntu userspaces and booted guests. What remains is a real HTTP Custom
connection (needs the relay and the app). Phase 2 therefore stays open on that
client verification, not on implementation.

### Phase 3 - Measured bandwidth and quotas (complete for SSH)

Scope: per-account measurement, persistent ledger, quota states, enforcement,
dashboard and account-list integration, and the account-level usage actions.

Delivered: kernel per-connection counters attributed through the sshd session
uid, the `usage_daily` / `usage_sockets` / `usage_samples` ledger (migration 4),
80%/90% thresholds, lock plus session termination on exhaustion, explicit
`usage set` / `usage reset`, dashboard counts, and real-host evidence. See
[`BANDWIDTH_ACCOUNTING.md`](BANDWIDTH_ACCOUNTING.md).

Exit criteria met for SSH: byte-exact attribution on a real host, a replay adds
zero, two accounts never mix, an exhausted quota really stops the account and
refuses the next login, and usage survives a process restart.

Open and explicitly carried: proxy accounting (ORB-001), SSH-WS separation
(ORB-002) and exact cutoff (ORB-003). Automatic sampling (ORB-004) and reboot
recovery (ORB-005) were completed and verified in Phase 6. **Phase 3 is complete
for SSH only, not for the proxy protocols.**

### Phase 4 - Protocol integrations and proxy accounting (delivered for proxy accounts)

Scope delivered: Xray managed configuration with validation and rollback;
Trojan, VLESS and VMess account families with client configuration; per-user
StatsService accounting, restart handling and quota enforcement. The Nginx
route, TLS lifecycle and SSH-WebSocket relay were not part of this delivery and
remain ORB-007, ORB-014 and ORB-015.

Evidence: setup for all three protocols, a real Xray 26.11.9 engine, three real
Xray clients with distinct counters, replay adding zero, an engine restart
counted from zero, quota revocation refusing the next connection while another
protocol stayed up, and the full lifecycle with configuration rollback tests.

Still open: booted Ubuntu with a systemd unit, a third-party client, termination
of an established proxy connection, per-account proxy sessions and connection
limits (ORB-013). The relay, Nginx and TLS items were delivered later in Phase 8;
this phase is therefore delivered for proxy accounts, not fully closed.

### Phase 5 - Connection experience and monitoring remainder (delivered in part)

Scope: SSH-WS separation, exact quota cutoff investigation and measurement,
welcome-message management, and proxy session monitoring with forced disconnect
and per-account limits.

Delivered: migration 6 adds the `transport` dimension; SSH-WS is separated when
the relay forwards to a dedicated `ssh_ws_listener_port` and a real two-listener
run produced distinct rows without double counting. Quota breaches record the
measured overshoot and the time since the previous sample; a controlled run
measured about 1.008 MiB at 1 s and ~1 MiB/s. Xray session counts and source
addresses are read from the StatsService, and suspension/deletion/quota close a
unique identity's established TCP sockets without restarting the engine. A
shared source address is refused and reported.

Exit criteria: ORB-002 now has a reliable separated figure and a documented
inability when no dedicated listener exists, but the relay itself is still
ORB-007. ORB-003 reports a measured overshoot and does not call sampling exact.
ORB-013 observes and disconnects real proxy sessions without touching unrelated
accounts; its per-account connection limit remains unsupported. ORB-008
(welcome-message management) was not part of this delivery and stays open.

### Phase 6 - Automation and administration (delivered in part)

Scope: the automatic sampler and scheduled expiry/health runs, reboot recovery,
the installer with OS preflight and domain prompt, the DNS check after a domain
change, backup and restore, administrator authentication and permissions, safe
port changes, update management, and the optional integrations.

Delivered: the generated collector and expiry units, the safe installer, the
sampling lock, `maintenance_runs`, schedule status, timezone consistency checks
and the daily expiry timer. `systemd-analyze verify`/`calendar` pass on the
target systemd 249 and 255, and the 734-test suite passes on Python 3.10 and
3.12, including real Ubuntu 22.04.5 and 24.04.5 userspaces and booted guests.
On the booted guests the timers fired, caught up a missed run, recorded a failure
and recovery, obeyed disable/re-enable and interval changes, removed cleanly, and
survived real reboots with the ledger, quota/expiry state and timer state intact
(ORB-004, ORB-005).

Still open after Phase 6: the installer (ORB-010), backup/restore (ORB-011),
administrator authentication (ORB-012), DNS verification (ORB-009), a scheduled
health run (ORB-019), safe port changes (ORB-016), updates (ORB-018) and the
optional integrations (ORB-017). Phase 7 implemented most of these; the
release-gate run closed ORB-014, ORB-016 and ORB-019, and the register
holds the current status.

Exit criteria: automatic sampling runs on a timer and catches up a missed run
(ORB-004); the timer fires after reboot and the reboot matrix passes on Ubuntu
22.04 and 24.04 (ORB-005); install, upgrade and restore are rehearsed on
disposable Ubuntu machines (ORB-010, ORB-011, ORB-018); permission checks are
enforced in the backend, not only in the menu (ORB-012); the domain change
reports whether the name actually resolves (ORB-009).

### Phase 7 - Installer, backup, administrators and operational verification (delivered in part)

Scope delivered: `scripts/install.sh` + `deizzen.installer` for Ubuntu
22.04/24.04 (preflight, directories, versioned venv, config, launcher, migration,
verify, `--upgrade` with a database safety copy); checksummed backup/restore with
manifest, safety copy, rollback and migration; migration 8 administrators with
scrypt hashes, four roles, backend permission checks, eight-hour root-only
sessions and audited login/logout; `deizzen health` and the `deizzen-health`
service/timer pair; `domain check`, `ports check` and refusal of a listening
inbound port; `deizzen xray verify` plus a real Xray restart/counter-continuity
check.

Evidence: install, login/role enforcement and backup restore ran on disposable
Ubuntu 22.04.5 and 24.04.5 filesystems. Xray 26.11.9 was restarted between
samples (6.2 KiB then 6.1 KiB, total 12.3 KiB, no negative/replayed bytes); a
1 KiB quota removed the live client from the engine and configuration. The
797-test suite, `ruff`, `mypy --strict` pass on Python 3.10 and 3.12.

Still open at the end of Phase 7: the health timer had not fired on a booted
host (ORB-019); Xray under a booted systemd unit and a third-party client
remained ORB-001/ORB-006; backup encryption/off-host copy and a clean-host
disaster restore limited ORB-011; safe port changes (ORB-016), a real
version-to-version update/rollback (ORB-018), welcome messages (ORB-008), the
SSH-WebSocket relay (ORB-007), Nginx (ORB-014) and TLS (ORB-015) were not yet
implemented. Phase 8 and the release gate later closed ORB-014/016/019.

Exit criteria: every row of `REQUIREMENTS_MAP.md` and
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md) is either verified or
explicitly out of scope, with the evidence recorded. No open row may be silently
removed to make the phase look complete.

## Phase 8 delivery

| Feature | Status |
| --- | --- |
| Restricted SSH-WebSocket relay and systemd unit | implemented and verified on booted Ubuntu, including after reboot |
| Relay status/install/restart/set-port/remove and menu | implemented; port rollback covered by code/tests |
| Managed Nginx site with `nginx -t`/`-T`, path-only proxy and rollback | implemented and verified on booted Ubuntu, including a real `systemctl reload nginx` and reboot |
| TLS certificate dates, key match, chain and deployment checks | implemented; ACME issuance/renewal is external |
| SSH welcome banner with preview/apply/disable/clear | implemented; real sshd login displayed it and disable restored `banner none` |
| Safe SSH port change with backup, validation and rollback | implemented; 22 -> 2200 and an existing-session check verified |
| Third-party HTTP Custom/Android client | not tested (ORB-007) |
| Booted Ubuntu systemd run of the relay/Nginx/health timer | verified on 22.04.5 and 24.04.3 (ORB-014/ORB-019) |

## Post-Phase 8 Dropbear follow-up

| Feature | Status |
| --- | --- |
| Managed second SSH daemon on port 2222 (configurable) | implemented; unit/key/port/rollback/attribution tests pass (ORB-020) |
| Separate `dropbear` ledger transport | implemented in migration 9 without touching existing rows |
| Per-account Dropbear connection limit | not available in Dropbear; reported as unsupported |
| Real Dropbear daemon/password login on booted Ubuntu | not verified (ORB-020) |

## Release-readiness assessment (Phase 8)

**Verdict: CONDITIONALLY READY — specific limitations remain.**

The release is coherent and internally consistent: 864 tests pass on Python
3.10.22 and 3.12.16, lint/format/strict typing are clean, and the release-gate
run exercised the real relay, Nginx, Xray under systemd, health timer, SSH port
change and reboot matrix on booted Ubuntu 22.04.5 and 24.04.3. The Phase 7
installer/backup/administrator evidence is unchanged.

Conditions before a production release review:

1. Drive one real HTTP Custom/HTTP Injector client through the relay and mark
   the client matrix rows from evidence, not documentation.
2. Decide the certificate lifecycle: keep ACME external, or implement and test
   issuance/renewal.
3. Decide backup confidentiality: encrypt with `gpg`/`age` outside DEIZZEN, or
   add an in-product encryption format and key-management design; rehearse a
   clean-host disaster restore.
4. For any host where byte-exact quotas are a contractual promise, replace
   sample-time enforcement with a tested shaping mechanism; otherwise state the
   sample-time guarantee in the customer terms.
