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
| ORBIT dashboard: five panels, ASCII frames, opt-in colour, wrapping | implemented and verified |
| Main menu with twelve functions, `[L] MORE ACTIONS`, `B` to go back | implemented and verified |
| No menu option without a handler (enforced by a test) | implemented and verified |
| Account engagement summary from stored records | implemented and verified |
| `deizzen diagnose` health checks | implemented and verified |
| Primary domain stored once and reused on receipts | implemented and verified |
| HTTP Custom payload generation | implemented and verified |
| Tests, lint, type check, CI on Python 3.10 and 3.12 | implemented and verified |
| Ubuntu 22.04 / 24.04 compatibility | userspace verified on the official 22.04.5 and 24.04.5 base images; a booted host is still unverified |

### SSH account experience (Phase 2, implemented)

| Feature | Status |
| --- | --- |
| Administrator-chosen username and password, no complexity policy | implemented and verified (warnings on weak choices) |
| Automatic expiry calculation from a chosen number of days | implemented and verified |
| Full creation receipt: account, expiry, quota, limit, ports | implemented and verified |
| Paginated account list with limit and online columns | implemented and verified |
| PAM `maxlogins` connection limits, stored and enforced at login | implemented and verified, including real blocked logins on Ubuntu 22.04.5, Ubuntu 24.04.5 and Amazon Linux 2023 (limit, boundary and removal) |
| Limit change action with host/record comparison | implemented and verified |
| Quick connection field (`host:port@user:password`) | implemented; format documented, **no real client test** |
| Nginx `CONNECT` payload | implemented; **relay absent, not tested** |
| HTTP Custom WebSocket payload | implemented; **relay absent, not tested** |
| Client compatibility matrix | implemented as `docs/CLIENT_COMPATIBILITY.md`; it states what is unverified |
| Ubuntu 22.04 / 24.04 for the above | userspace verified on the official 22.04.5 and 24.04.5 base images; booted-host behaviour (systemd services, timers, reboot) still unverified |

### Measured bandwidth and quotas (delivered in this phase)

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
| Trojan, VLESS, VMess per-account usage | not implemented - needs the Xray statistics API (Phase 4) |
| SSH-WS counted separately from SSH | not possible: it is the same sshd connection; documented |

### Not implemented

| Feature | Phase |
| --- | --- |
| SSH-over-HTTP relay and SSH-WebSocket endpoint (needed by both payloads) | 3 |
| Busybox-free installer: OS detection, pre-install report, dependency install | 2 |
| systemd units and timers, scheduled expiry and health runs | 6 |
| Welcome message management (SSH banner and per-protocol message) | 3 |
| SSH-over-HTTP relay and SSH-WebSocket endpoint | 3 |
| Nginx integration, virtual hosts, reverse proxy | 3 |
| TLS certificate lifecycle (issue, renew, verify, roll back) | 3 |
| Port conflict detection and safe port changes | 3 |
| Xray installation, managed configuration, staged activation | 4 |
| VLESS, VMess, Trojan account families and client configuration | 4 |
| Proxy protocol session monitoring and forced disconnect | 5 |
| Administrator accounts, roles, permissions | 6 |
| Backup, restore, integrity checks, rollback | 6 |
| DNS resolution check after a domain change, resolver diagnostics | 6 |
| DNS plugin, UMS, Shadowsocks, multi-server profiles | 6 |

### Needs a decision before implementation

| Topic | Why it blocks design |
| --- | --- |
| Traffic accounting source for the proxy protocols | Decided for SSH: the kernel's per-connection counters (`tcp_info` via `ss`), attributed through the sshd session uid. Trojan, VLESS and VMess still need the Xray Statistics API (per-user counters over the loopback API) before they can have quotas |
| Quota enforcement | Decided: lock the account and end its sessions when a sample sees the quota exhausted, with the sampling accuracy documented in [`BANDWIDTH_ACCOUNTING.md`](BANDWIDTH_ACCOUNTING.md) |
| "DNS plugin" and "UMS" | Both are names without a defined protocol, authentication method or server component |
| Shadowsocks and multi-server profiles | Not in the primary specification; scope and credential storage need confirmation |
| Client connection formats | The format is now documented, not guessed, but a real HTTP Custom test is still required before claiming compatibility; see `docs/CLIENT_COMPATIBILITY.md` |
| Licence | Not yet chosen; the repository carries no licence file |

## Phases

Each phase is frozen once its exit criteria are met: no rewrite of working code,
no removal of working features, regression tests before every change.

**Numbering note.** The owner's latest instruction calls the bandwidth work
"Phase 3". The ordered plan below was written earlier and puts bandwidth in
Phase 5, so the two numbers refer to the same work; the phase list keeps its own
order and the feature tables above say what is actually delivered.

### Phase 1 - Foundation, console and SSH accounts (complete)

Scope: the implemented rows above.

Exit criteria, all met except the Ubuntu item:

* `create ssh`, `list`, `show`, `renew`, `suspend`, `activate`, `passwd`,
  `delete` and `expire` work against the Linux user database, verified with
  `getent`, `chage --list` and `getent shadow`.
* Every mutation is recorded in `operations` and `audit_events`.
* Dry-run mode makes no host change and still records the plan.
* Repeating the expiry sweep changes nothing.
* The dashboard shows measured values only, and marks anything it cannot read.
* Every menu option opens a real screen; a test fails if one does not.
* Tests, lint and type checks pass on Python 3.10 and 3.12.

Verified on the development machine (Amazon Linux 2023) and in real
Ubuntu 22.04.5 and 24.04.5 userspaces. **A booted Ubuntu server with systemd
remains unverified**, so service management, timers and reboot recovery are
still the first open item on a disposable VPS.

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
both Ubuntu userspaces. What remains is a real HTTP Custom connection (needs the
relay and the app) and a booted Ubuntu host. Phase 2 therefore stays open on that
client verification, not on implementation.

### Phase 3 - Domain and welcome messages

Scope: welcome-message management with preview and apply, per-protocol delivery
research, DNS resolution check after a domain change.

Exit criteria: the applied message is verifiable on a real SSH login; the
documentation lists which clients cannot display a server message; a domain
change reports whether the domain actually resolves to this server.

### Phase 4 - Protocol integrations

Scope: Xray service management, staged configuration with validation and
rollback, VLESS, VMess and Trojan account families, client configuration output.

Exit criteria: a real client authenticates and transfers traffic for each
protocol; a bad configuration never reaches the running engine; each account has
its own records, expiry and audit trail.

### Phase 5 - Measurement

Done: SSH per-account collection and aggregation, quota reporting and
enforcement, server-wide accounting, session reporting. See
[`BANDWIDTH_ACCOUNTING.md`](BANDWIDTH_ACCOUNTING.md).

Remaining: proxy-protocol accounting (needs the Xray statistics API from Phase
4) and proxy session monitoring with forced disconnect.

Exit criteria for the remainder: counters survive collector downtime without
double counting; reported numbers match an independent measurement; the accuracy
of every enforcement mechanism is documented.

### Phase 6 - Automation and administration

Scope: installer, systemd timers, administrator authentication and permissions,
backups with restore rehearsal, DNS diagnostics, the remaining integrations.

Exit criteria: install, upgrade and restore rehearsed on disposable Ubuntu
machines; the timer fires after a reboot; permission checks are enforced in the
backend, not only in the menu.

### Phase 7 - Final verification

Scope: full regression, Ubuntu compatibility on both targets, security review,
documentation review.

Exit criteria: every row of `REQUIREMENTS_MAP.md` is either verified or
explicitly out of scope, with the evidence recorded.
