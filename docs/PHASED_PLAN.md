# DEIZZEN phased plan

The specification asks for the project to be built in controlled phases, with
each feature classified before implementation. This document is that
classification and the roadmap that follows from it.

Status legend: **implemented** (in `src/deizzen`, covered by tests) ·
**not implemented** (no code exists).

## Feature classification

### Foundation requirements (implemented in phase 1)

| Feature | Status |
| --- | --- |
| Python package, launcher script, `venv` installation | implemented |
| Strict YAML configuration with domain, ports, timezone, environment | implemented |
| Structured application log and audit log (JSON lines) | implemented |
| SQLite schema with migrations and foreign keys | implemented |
| Account model with status machine and audit trail | implemented |
| Real SSH account create / renew / suspend / activate / delete | implemented |
| Password change with secrets on stdin only | implemented |
| Account expiry detection and verified revocation | implemented |
| Idempotent expiry sweep (`deizzen expire`) | implemented |
| Read-only host monitoring (CPU, memory, disk, network identity, uptime, load) | implemented |
| systemd service inspection with an explicit "unknown" state | implemented |
| `deizzen diagnose` health checks | implemented |
| Terminal dashboard built from measured values | implemented |
| Interactive menu calling the same operations as the CLI | implemented |
| Primary domain stored once and reused on receipts | implemented |
| HTTP Custom payload generation | implemented |
| Unit tests, lint, type check, CI on Python 3.10 and 3.12 | implemented |

### Not implemented (planned)

| Feature | Phase |
| --- | --- |
| Installer: OS detection, pre-install report, dependency installation | 2 |
| systemd units and timers, scheduled expiry and health runs | 2 |
| Backup, restore, integrity checks and rollback | 2 |
| SSH-over-HTTP relay and SSH-WebSocket endpoint | 3 |
| Nginx integration, virtual hosts and reverse proxy | 3 |
| TLS certificate lifecycle (issue, renew, verify, roll back) | 3 |
| Xray installation, managed configuration, staged activation | 4 |
| VLESS, VMess, Trojan account families and client configuration | 4 |
| Per-account traffic collection, aggregation and quota reporting | 5 |
| Online session monitoring and forced disconnect | 5 |
| DNS diagnostics and resolver management | 5 |
| Primary-domain DNS check (resolve the domain, compare with the server address) | 5 |
| DNS plugin and UMS account families | 6 |
| Administrator accounts, roles and permissions | 6 |
| Multi-server profiles | 6 |
| Shadowsocks | 6 |

### Needs clarification before implementation

| Topic | Why it blocks design |
| --- | --- |
| Traffic accounting source for SSH | A plain login provides no per-account byte counters; the mechanism (`iptables`/`nftables` accounting, `pam_exec`, relay logging) and its accuracy must be chosen before quotas are advertised |
| Quota enforcement | Sampling can never give a hard byte limit; the enforcement mechanism and its documented accuracy must be decided |
| "DNS plugin" and "UMS" | Both are names without a defined protocol, authentication method or server component |
| Shadowsocks | Not named in the primary specification; scope needs confirmation |
| Multi-server management | Requires authentication between servers and a credential store; a design decision |
| Firewall management | Needs a decision on `ufw` versus `nftables`, and a lockout-prevention policy |
| Licence | Not yet chosen; the repository currently carries no licence file |

## Phases

Each phase is frozen once its exit criteria are met: no rewrite of working code,
no removal of working features, regression tests run before every change.

### Phase 1 — Foundation and SSH accounts (complete)

Scope: everything listed as implemented above.

Exit criteria:

* `deizzen create ssh`, `list`, `show`, `renew`, `suspend`, `activate`,
  `passwd`, `delete` and `expire` work against the Linux user database.
* Every mutation is verified on the host and recorded in `operations` and
  `audit_events`.
* Dry-run mode makes no host change and still records the plan.
* Repeating the expiry sweep changes nothing.
* Tests, lint and type checks pass on Python 3.10 and 3.12.

Verified in this phase: unit and integration tests against a simulated host, and
a manual end-to-end run of the CLI. **Not verified yet:** execution on a real
Ubuntu 22.04 or 24.04 machine, because no VPS was touched.

### Phase 2 — Installer and scheduling

Scope: installer with OS detection and a pre-installation report, systemd units
and timers for the expiry sweep, backups with checksum verification and restore
rehearsal.

Exit criteria: install, upgrade and restore rehearsed on disposable Ubuntu 22.04
and 24.04 machines; timer fires after a reboot; restore proven.

### Phase 3 — Transport

Scope: SSH-over-HTTP relay, SSH-WebSocket endpoint, Nginx site management, TLS
certificate lifecycle with versioned deployment and rollback.

Exit criteria: a real HTTP Custom client connects through the relay; the public
certificate validates; reload happens only after `nginx -t`.

### Phase 4 — Protocol engine

Scope: Xray service, staged configuration with validation and rollback, VLESS,
VMess and Trojan account families, client configuration output.

Exit criteria: a real client authenticates and transfers traffic for each
protocol; a bad configuration never reaches the running engine.

### Phase 5 — Measurement

Scope: per-account traffic collection for each protocol, aggregation, online
sessions, quota reporting and the documented limits of both.

Exit criteria: counters survive collector downtime without double counting;
reported numbers match an independent measurement.

### Phase 6 — Administration

Scope: administrator accounts and permissions, DNS diagnostics, DNS plugin and
UMS integrations once defined, multi-server profiles, Shadowsocks if confirmed.

Exit criteria: permission checks enforced in the backend, not only in the menu.
