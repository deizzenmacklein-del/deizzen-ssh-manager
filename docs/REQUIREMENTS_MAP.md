# DEIZZEN ORBIT requirement map

This document answers one question for every requirement in the master
specification: **what is actually true today?**

Status vocabulary (defined by the specification):

| Status | Meaning |
| --- | --- |
| `IMPLEMENTED AND VERIFIED` | Code exists and was exercised, with the evidence named |
| `IMPLEMENTED BUT NOT FULLY VERIFIED` | Code exists, but at least one promised verification was not performed |
| `PARTIALLY IMPLEMENTED` | Part of the requirement works, the rest is missing |
| `NOT IMPLEMENTED` | No code exists; the interface says so instead of pretending |
| `BLOCKED` | Cannot be built until a decision or dependency exists |

A feature is never marked verified because the code compiles: each "verified"
row names the check that was run.

## Verification record (resolves the discrepancy in the previous report)

| Item | Fact |
| --- | --- |
| Machine used for real-host testing | The development sandbox: **Amazon Linux 2023** (kernel 6.18), not Ubuntu |
| Interpreter | Python 3.10.22 and 3.12.16 (the releases Ubuntu 22.04 and 24.04 ship) |
| Real host, exercised with root | `useradd`, `chpasswd`, `chage`, `usermod`, `userdel` through DEIZZEN: create, renew, suspend, activate, password change, expiry revocation, delete |
| Real host, verified independently | `getent passwd`, `getent shadow`, `chage --list` after every step; `/home/<user>` gone after delete |
| Simulated | systemd unit states, a real `sshd_config`, and Ubuntu-only file layouts (the sandbox has no systemd) |
| Ubuntu 24.04 LTS | **Not tested.** No such machine was available |
| Ubuntu 22.04 LTS | **Not tested** |
| Browser QA | Not applicable: the interface is a terminal application |

The previous report claimed a real Linux lifecycle test *and* said Ubuntu was
unavailable. Both statements were true but were not explained: the lifecycle ran
on the sandbox above, not on Ubuntu. DEIZZEN therefore has proven Linux account
automation and **unproven Ubuntu compatibility**. `deizzen diagnose` reports any
non-Ubuntu host as `WARN` for exactly this reason.

## §2 Supported protocols and default ports

| Requirement | Status | Evidence / next step |
| --- | --- | --- |
| SSH management | `IMPLEMENTED AND VERIFIED` | Real Linux lifecycle on the sandbox host (table above) |
| SSH-WS management | `NOT IMPLEMENTED` | No relay exists. The dashboard shows the row, the relay unit state and the configured port, and the screen states that lifecycle management is unavailable |
| Trojan / VLESS / VMess management | `NOT IMPLEMENTED` | No Xray integration. The rows are probed for a real service and reported `INACTIVE`/`UNKNOWN`, never faked |
| Independent records per protocol | `PARTIALLY IMPLEMENTED` | `Protocol` has the four account families and rows are unique per family; only SSH can be written today |
| Preferred default ports (22/80/443) | `IMPLEMENTED AND VERIFIED` | `protocols.port_for` + unit tests; SSH port is read from `sshd_config`, never assumed |
| Detect listeners and avoid conflicts | `NOT IMPLEMENTED` | No port-conflict check exists; it belongs with the installer |
| Show a protocol as INACTIVE when not installed | `IMPLEMENTED AND VERIFIED` | `ProtocolStatus.state_label` distinguishes ACTIVE / INACTIVE / UNKNOWN; `tests/test_protocols.py` |
| No automatic protocol installation | `IMPLEMENTED AND VERIFIED` | DEIZZEN runs no package manager at all |

## §3 Dashboard

| Requirement | Status | Evidence |
| --- | --- | --- |
| Dark navy / cyan / green console identity | `IMPLEMENTED AND VERIFIED` | `console.py` theme; colour is opt-in and never changes the layout (`tests/test_console.py`, `tests/test_dashboard.py::test_colour_does_not_change_the_layout`) |
| Rectangular panels, monospace, aligned, ASCII frames | `IMPLEMENTED AND VERIFIED` | `console.panel/table/boxed`, width-clamped to the terminal |
| Mobile-friendly width handling | `IMPLEMENTED AND VERIFIED` | Content width follows `COLUMNS`, clamped to 40-100; long values wrap instead of being cut |
| Panel 1 — Server information | `IMPLEMENTED AND VERIFIED` | OS, kernel, CPU model, cores, domain, IPv4, IPv6, uptime, plus load and virtualisation |
| Panel 1 — "public" address | `PARTIALLY IMPLEMENTED` | The address is read from the host's own routing table, not from an external service, so a NATed host shows its private address. The label says "IPv4 Address" for that reason |
| Panel 2 — CPU / RAM / STORAGE bars | `IMPLEMENTED AND VERIFIED` | `/proc/stat` sampling, `/proc/meminfo`, `shutil.disk_usage`; bars turn yellow at 75% and red at 90% |
| Panel 2 — Active devices | `PARTIALLY IMPLEMENTED` | Real authenticated logins from `who`. This is a **session** count, not a physical device count, and is labelled as such. SSH-WS sessions cannot be separated from direct SSH ones; proxy sessions have no source yet and are shown as `-` |
| Panel 3 — Daily / monthly / lifetime traffic | `IMPLEMENTED AND VERIFIED` | Persistent ledger (`traffic.py`, migration 2) fed by interface counter samples; first sample is a baseline and counter resets contribute nothing (`tests/test_traffic.py`) |
| Panel 3 — Per-account bandwidth | `NOT IMPLEMENTED` | No per-protocol accounting source; the dashboard and the bandwidth screen print `not measured`, never an estimate |
| Panel 4 — Protocol & service status | `IMPLEMENTED AND VERIFIED` | systemd probe per protocol row; ACTIVE only when the unit runs, UNKNOWN when systemd cannot be asked |
| Never mark ACTIVE from a config file | `IMPLEMENTED AND VERIFIED` | `protocols.probe_protocols` only reads service state |

## §4 Main menu

| Requirement | Status | Evidence |
| --- | --- | --- |
| Twelve numbered primary options | `IMPLEMENTED AND VERIFIED` | `navigation.MAIN_MENU`, pinned by `tests/test_navigation.py` |
| `[L] MORE ACTIONS` below the menu | `IMPLEMENTED AND VERIFIED` | `navigation.MORE_ACTIONS`, rendered under the two-column menu |
| Numbers select functions, `B` goes back | `IMPLEMENTED AND VERIFIED` | `navigation.find`, `tests/test_menu.py` journeys |
| No numbered "back" option | `IMPLEMENTED AND VERIFIED` | `tests/test_navigation.py::test_no_menu_spends_a_number_on_navigation` |
| Account engagement summary | `IMPLEMENTED AND VERIFIED` | `reports.engagement_summary` from stored records; `tests/test_reports.py` |
| Engagement: "online accounts" | `PARTIALLY IMPLEMENTED` | Counts sessions that belong to a managed account; it is explicitly not a device count |

## §5 SSH account management

| Requirement | Status | Evidence |
| --- | --- | --- |
| Create / renew / suspend / activate / delete | `IMPLEMENTED AND VERIFIED` | Real host lifecycle, verified with `getent`/`chage` |
| Account list with creation, expiry, status, quota, used, limit, online | `PARTIALLY IMPLEMENTED` | `screens.account_list_screen` shows all columns; `Used` is `not measured` and the connection limit is not stored yet |
| Online accounts / devices | `IMPLEMENTED AND VERIFIED` | `reports.render_sessions` from `who` |
| Expired accounts | `IMPLEMENTED AND VERIFIED` | Filter over the account records |
| Bandwidth usage | `PARTIALLY IMPLEMENTED` | Server-wide measured; per-account `not measured` |
| Connection limits | `NOT IMPLEMENTED` | The screen states it plainly; no limit is stored, so none is implied |
| Account history | `IMPLEMENTED AND VERIFIED` | `operations` and `audit_events` rendered by the log screen |
| Pagination for large lists | `NOT IMPLEMENTED` | Full list is printed; needed once estates grow |
| `B` returns to the main menu | `IMPLEMENTED AND VERIFIED` | `InteractiveMenu._submenu` |

## §6 Account creation experience

| Requirement | Status | Evidence |
| --- | --- | --- |
| Administrator chooses username and password | `IMPLEMENTED AND VERIFIED` | Prompt or `--password-stdin`; no generated password |
| No application-specific password complexity rules | `PARTIALLY IMPLEMENTED` | Only safety rules remain (minimum length, no `:`/newline because of `chpasswd`, not equal to the username, not repetitive). The 12 character minimum is an application rule and is documented |
| Expiry in days, date calculated | `IMPLEMENTED AND VERIFIED` | `30` or `30d` accepted from the menu; ISO dates too |
| Unlimited quota when 0 | `IMPLEMENTED AND VERIFIED` | `_quota_input` maps `0` to unlimited; `parse_quota` keeps "unlimited" explicit |
| Maximum simultaneous connections | `NOT IMPLEMENTED` | Not stored, not enforced, and the menu says so |
| Never pass credentials through a shell | `IMPLEMENTED AND VERIFIED` | argv lists only; password on stdin |
| Passwords protected from disclosure | `IMPLEMENTED AND VERIFIED` | Not in argv, logs, database or dry-run transcript; verified with `grep` over both log files |

## §7 Creation confirmation and connection formats

| Requirement | Status | Evidence |
| --- | --- | --- |
| Organised confirmation with account and connection blocks | `IMPLEMENTED AND VERIFIED` | `receipt.build_ssh_receipt` |
| Quick connection string (`host:port@user:password`) | `NOT IMPLEMENTED` | Phase 2. The format must be verified against the real client first |
| Nginx `CONNECT` payload | `NOT IMPLEMENTED` | Phase 3, with the relay |
| HTTP Custom payload with the configured domain | `IMPLEMENTED AND VERIFIED` | `build_http_custom_payload`, rendered only when a payload host and relay port are configured |
| Separate SSH and SSH-WS ports | `IMPLEMENTED AND VERIFIED` | SSH port from `sshd_config`/config, relay port from `ssh_ws_port` |
| Compatibility matrix | `NOT IMPLEMENTED` | No client has been tested; no claim is made |

## §8 Welcome message

| Requirement | Status | Evidence |
| --- | --- | --- |
| Create / edit / enable / preview / apply | `NOT IMPLEMENTED` | Phase 3. The screen reports the real facts it can read (`/etc/motd`, `/etc/issue`, `/etc/issue.net`) and states that DEIZZEN has not modified them |
| Document clients that cannot show a banner | `NOT IMPLEMENTED` | Part of Phase 3 |

## §9 Trojan, VLESS, VMess accounts

| Requirement | Status | Evidence |
| --- | --- | --- |
| Lifecycle management | `NOT IMPLEMENTED` | No Xray integration. Each protocol screen prints service state, port, account count and an explicit "NOT implemented in this release" |
| Administrator-chosen identifiers, UUIDs generated where required | `NOT IMPLEMENTED` | Phase 4 |
| Configuration validation and safe reload | `NOT IMPLEMENTED` | Phase 4 |

## §10 Bandwidth management

| Requirement | Status | Evidence |
| --- | --- | --- |
| Server-wide daily / monthly / lifetime, download and upload | `IMPLEMENTED AND VERIFIED` | `traffic.py` + `tests/test_traffic.py` (day and month boundaries, counter reset, persistence) |
| Per-account quota stored and shown | `IMPLEMENTED AND VERIFIED` | `accounts.quota_bytes`, bandwidth screen |
| Per-account usage attribution | `NOT IMPLEMENTED` | No source per protocol |
| Quota enforcement | `NOT IMPLEMENTED` | Refused by design until a real accounting source exists; nothing is advertised as a hard limit |

## §11 More Actions

| Requirement | Status | Evidence |
| --- | --- | --- |
| Grouped submenu instead of a long list | `IMPLEMENTED AND VERIFIED` | `navigation.MORE_ACTIONS_MENU`, `InteractiveMenu.show_more_actions` |
| Change Server Domain (validate, confirm, apply, audit) | `IMPLEMENTED AND VERIFIED` | `commands.domain_set` + audit event; the confirmation step is in the menu |
| DNS checked after a domain change | `PARTIALLY IMPLEMENTED` | DEIZZEN reports the local address and asks the operator to confirm the A record; it does **not** resolve the domain (that needs a resolver check in a later phase) |
| Welcome message, server/protocol/port configuration | `PARTIALLY IMPLEMENTED` | Status screens with real data; editing is Phase 3 |
| Scheduled maintenance and expiry scheduler | `PARTIALLY IMPLEMENTED` | The sweep runs manually and is idempotent; no systemd timer is installed |
| System / audit logs | `IMPLEMENTED AND VERIFIED` | Recent audit events and operations, plus the log file paths |
| Database management | `IMPLEMENTED AND VERIFIED` | Path, size, schema version, integrity, migration state |
| Backup and restore | `NOT IMPLEMENTED` | Phase 6; the screen gives the documented `sqlite3 .backup` procedure instead of a fake button |
| Application diagnostics | `IMPLEMENTED AND VERIFIED` | `deizzen diagnose` checks |
| Version information / update management | `PARTIALLY IMPLEMENTED` | Version and runtime shown; updates are a documented manual procedure |

## §12 Installation and initial configuration

| Requirement | Status | Evidence |
| --- | --- | --- |
| Installer for Ubuntu 22.04 / 24.04 | `NOT IMPLEMENTED` | Phase 2. `scripts/deizzen-launcher.sh` is a template, not an installer |
| Domain prompt during installation | `NOT IMPLEMENTED` | The domain is set with `deizzen domain set` after installation |
| Protocol installation, port-conflict checks | `NOT IMPLEMENTED` | Phase 3/4 |

## §13 Automated daily management

| Requirement | Status | Evidence |
| --- | --- | --- |
| Expiry enforcement, idempotent, verified per account | `IMPLEMENTED AND VERIFIED` | Real revocation on the sandbox; a second run reported `0 suspended` |
| Reliable scheduler (systemd timer) | `NOT IMPLEMENTED` | Phase 6. `deizzen expire` is safe for cron/timer use today |
| Bandwidth quota checks in the daily run | `NOT IMPLEMENTED` | Needs per-account accounting first |
| Health monitoring and maintenance logs | `PARTIALLY IMPLEMENTED` | Every attempt is recorded; no scheduled health run exists |

## §14 Administrative security

| Requirement | Status | Evidence |
| --- | --- | --- |
| Authorization model | `NOT IMPLEMENTED` | `sudo deizzen` is the access control. Documented as a gap in `SECURITY.md` |
| Least privilege for host operations | `PARTIALLY IMPLEMENTED` | Only five account commands plus read-only probes; no `sudoers` rule is installed yet |
| argv-only execution, no shell | `IMPLEMENTED AND VERIFIED` | `run.py` is the only process launcher |
| Password handling | `IMPLEMENTED AND VERIFIED` | Never in argv, logs, database or dry-run output |
| Audit logging | `IMPLEMENTED AND VERIFIED` | Database row + JSON line for every action |
| Database transaction safety | `IMPLEMENTED AND VERIFIED` | One transaction per change; failure paths tested |

## §15 Database and data integrity

| Requirement | Status | Evidence |
| --- | --- | --- |
| Migrations without destroying records | `IMPLEMENTED AND VERIFIED` | Migration 2 added the traffic tables; migration is idempotent (`tests/test_migrations.py`) |
| Account, protocol, expiry, quota, audit, maintenance records | `IMPLEMENTED AND VERIFIED` | `accounts`, `ssh_account_map`, `operations`, `audit_events` |
| Domain, welcome-message and service settings stored | `PARTIALLY IMPLEMENTED` | Domain and ports live in `deizzen.yaml`, not the database; a welcome message is not stored at all |
| Bandwidth records | `IMPLEMENTED AND VERIFIED` | `traffic_daily`, `traffic_counters` |
| Rollback of partially completed operations | `IMPLEMENTED AND VERIFIED` | A failed database write deletes the fresh Linux account |

## §16 Backup and restore

`NOT IMPLEMENTED` — Phase 6. No backup is created, verified or restored by
DEIZZEN, and the screen says exactly that.

## §17 Compatibility and testing

| Requirement | Status | Evidence |
| --- | --- | --- |
| Existing tests preserved and extended | `IMPLEMENTED AND VERIFIED` | 263 → 368 tests; every previous assertion kept except the dashboard layout ones, which changed with the redesign |
| Python 3.10 and 3.12 | `IMPLEMENTED AND VERIFIED` | Full suite run on 3.10.22 and 3.12.16 |
| Lint, format, strict typing | `IMPLEMENTED AND VERIFIED` | `ruff check`, `ruff format --check`, `mypy --strict` |
| SSH lifecycle on a real host | `IMPLEMENTED AND VERIFIED` | See the verification record |
| Ubuntu 22.04 / 24.04 | `BLOCKED` | No machine available; must be run before any production use |
| Dashboard rendering tests | `IMPLEMENTED AND VERIFIED` | `tests/test_dashboard.py`, `tests/test_console.py` |
| Traffic accounting tests | `IMPLEMENTED AND VERIFIED` | `tests/test_traffic.py` |
| Session tests | `IMPLEMENTED AND VERIFIED` | `tests/test_sessions.py` |
| Protocol status tests | `IMPLEMENTED AND VERIFIED` | `tests/test_protocols.py` |
| Menu navigation tests | `IMPLEMENTED AND VERIFIED` | `tests/test_navigation.py`, `tests/test_menu.py` |
| Protocol account lifecycle tests | `BLOCKED` | Nothing to test until Phase 4 |
| Domain-change tests | `PARTIALLY IMPLEMENTED` | The audit and file write are tested; the DNS check is not implemented |
| Installation tests | `BLOCKED` | No installer |
| Bandwidth quota / connection-limit enforcement tests | `NOT IMPLEMENTED` | No enforcement exists |
| Backup and restore tests | `BLOCKED` | No backup implementation |
| Failure and rollback tests | `IMPLEMENTED AND VERIFIED` | `tests/test_provisioning.py` (database failure after `useradd`, command failures, dry run) |

## §18 Documentation

| Requirement | Status |
| --- | --- |
| README describing implemented functionality only | `IMPLEMENTED AND VERIFIED` |
| SECURITY, ARCHITECTURE, PHASED_PLAN updated | `IMPLEMENTED AND VERIFIED` |
| Ubuntu claims matching verified results | `IMPLEMENTED AND VERIFIED` — the documents now say Ubuntu is unverified |
| This requirement map | `IMPLEMENTED AND VERIFIED` |

## §19 Phases

| Phase | Status |
| --- | --- |
| 1 — Foundation and corrections | `IMPLEMENTED AND VERIFIED` for everything that does not need Ubuntu |
| 2 — SSH account experience | `PARTIALLY IMPLEMENTED` — creation and lists improved; quick-connect strings, payload variants and connection limits are open |
| 3 — Domain and welcome messages | `PARTIALLY IMPLEMENTED` — domain change works; welcome message open |
| 4 — Protocol integrations | `NOT IMPLEMENTED` (blocked on Xray) |
| 5 — Bandwidth and connection monitoring | `PARTIALLY IMPLEMENTED` — server-wide accounting and sessions done; per-account accounting open |
| 6 — Automation and administration | `NOT IMPLEMENTED` |
| 7 — Final verification | `BLOCKED` on Ubuntu access |

## What Phase 1 delivered in this change

1. New console renderer (`console.py`) with the DEIZZEN ORBIT theme, ASCII
   frames, wrapping and opt-in colour.
2. Dashboard rebuilt into the five required panels, plus collection problems and
   the main menu, with a documented, honest gap list.
3. Protocol registry and status probe (`protocols.py`): ACTIVE / INACTIVE /
   UNKNOWN from real service state, with ports resolved from real configuration.
4. Session collector (`sessions.py`) reading authenticated logins, and the
   account mapping that turns them into "online accounts".
5. Persistent server-wide traffic ledger (`traffic.py`, migration 2).
6. Menu rebuild: twelve numbered functions, `[L] MORE ACTIONS`, grouped
   submenus, `B` for back, and a test that refuses an option without a handler.
7. Account engagement summary from stored records.
8. Read-only screens (`screens.py`) and reports (`reports.py`) that never claim
   an unimplemented capability.
9. Documentation corrected, including the Ubuntu verification status.
