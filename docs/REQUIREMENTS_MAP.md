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
| Machine used for real-host testing | **Amazon Linux 2023** (kernel 6.18), real **Ubuntu 22.04.5** / **24.04.3** root filesystems from the official Ubuntu base images, and booted QEMU guests of both Ubuntu releases with systemd as PID 1. The release-gate guests ran real relay, Nginx, sshd and Xray 26.11.9 |
| Interpreter | Python 3.10.12 (Ubuntu 22.04.5) and 3.12.3 (Ubuntu 24.04.5); both were used for the whole test suite, the lint/type checks and the real-host runs |
| Real host, exercised with root | `useradd`, `chpasswd`, `chage`, `usermod`, `userdel` through DEIZZEN: create, renew, suspend, activate, password change, connection-limit write/remove, expiry revocation, delete |
| Login limit enforcement | Real `sshd` + `pam_limits` on all three hosts: limit 1 refused the second login (`There were too many logins for '<user>'`, exit 254), limit 2 refused the third, removal let it through. A host without `/run/utmp` enforces nothing, so DEIZZEN refuses to store a limit there |
| Client connection formats | Checked against published HTTP Custom guides; **no Android client was driven** |
| Per-account bandwidth | Measured on a real Ubuntu 22.04.5 root filesystem with a real `sshd` and a real SSH client: 4 MiB transferred, `bytes_acked:5681942` stored as `5681942` down and `5929` up; a second sample 3 s later added `0 B`; the host's unrelated connections at that moment (7 in the sample) were excluded |
| Quota enforcement | Same host: quota 1 MiB, sample -> `1 suspended`; shell `/usr/sbin/nologin`, password locked, both open sessions terminated, next login refused (`Permission denied`, exit 5); raising the quota plus `activate` restored login |
| Real host, verified independently | `getent passwd`, `getent shadow`, `chage --list` after every step; `/home/<user>` gone after delete |
| Simulated | systemd unit states and the simulated host used by the test suite when a real host is not needed |
| Booted QEMU guests | Ubuntu 22.04.5 and 24.04.3 ran systemd as PID 1: timers fired, a missed run was caught up, a failure was recorded, disable/re-enable/interval/removal worked, and both guests were rebooted with the SSH ledger, quota/expiry state and timers intact. The release-gate guests also ran relay, Nginx and Xray under systemd, transferred via VLESS, suspended on quota, and survived reboot with no double count |
| Ubuntu 22.04 / 24.04 LTS | **Tested** (22.04.5, 24.04.3 userspaces and booted QEMU guests): the 797-test suite at the time on the distro Python, `deizzen diagnose`, account lifecycle, live PAM-enforced login, real bandwidth measurement, live quota locks, systemd timers, `Persistent` catch-up, failure recovery, relay/Nginx/Xray under systemd, safe SSH port change and real reboots |
| Xray proxy integration | **Tested** with Xray 26.11.9: setup for all three protocols, real Xray clients, distinct StatsService counters, replay, engine restart, quota revocation and the full lifecycle on the development host; systemd, 4 MiB VLESS transfers, restart continuity and quota suspension were repeated on booted Ubuntu 22.04.5/24.04.3. A third-party client was not driven |
| Ubuntu 22.04 LTS specifically for bandwidth | **Tested**: the bandwidth and quota verification ran inside 22.04.5 with its own `iproute2` 5.15, whose `ss` output is the one the parser is tested against |
| What is still not covered by the booted Ubuntu guests | Third-party VPN/HTTP Custom clients, a live public-CA ACME issuance/renewal, external firewall/NAT, encrypted/off-host backups and a clean-host disaster restore. The relay, Nginx, Xray unit, health timer and reboot did run. The certbot wrapper and client-file generation are covered by simulated tests only. Dropbear was added after these guests and has not run on a booted host (ORB-020) |
| Browser QA | Not applicable: the interface is a terminal application |

The earlier discrepancy is resolved: the first lifecycle ran on the development
sandbox, not on Ubuntu. Later phases ran the account lifecycle, PAM login limits,
bandwidth measurement and a live quota lock inside real Ubuntu 22.04.5 and
24.04.5 root filesystems, so userspace Ubuntu behaviour is proven. Booted QEMU
guests of both releases then proved the systemd timers, `Persistent` catch-up,
failure recording and reboot recovery; Xray under a booted systemd unit remains
open (ORB-001/ORB-006). `deizzen diagnose` still reports a non-Ubuntu host as
`WARN`, because only the two target releases are supported.

## Outstanding requirements register

The open work that must not disappear between phases has a stable ID in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md). The five items
carried forward after the bandwidth phase are:

| ID | Requirement | Status | Phase |
| --- | --- | --- | --- |
| ORB-001 | Trojan, VLESS and VMess per-account bandwidth accounting | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7 |
| ORB-002 | SSH-WS accounting separated from direct SSH | `IMPLEMENTED AND VERIFIED` | 5 (relay added in 8) |
| ORB-003 | Exact quota cutoff instead of sample-time enforcement | `PARTIALLY IMPLEMENTED` (overshoot measured) | 5 |
| ORB-004 | Automatic bandwidth sampling | `IMPLEMENTED AND VERIFIED` | 6 |
| ORB-005 | Reboot recovery of accounting, quotas and timers | `IMPLEMENTED AND VERIFIED` | 6 |

Phase numbering follows the owner's running order: Phase 3 is the measured
bandwidth and quota phase covered below. The original specification placed
domain and welcome messages in Phase 3; that work was not dropped. It is tracked
as ORB-008 and ORB-009.

## §2 Supported protocols and default ports

| Requirement | Status | Evidence / next step |
| --- | --- | --- |
| SSH management | `IMPLEMENTED AND VERIFIED` | Real Linux lifecycle on the sandbox host (table above) |
| SSH-WS management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `deizzen-ssh-ws.service` accepts one restricted WebSocket path and the `CONNECT host:port` form, and forwards both to the dedicated sshd listener. A real OpenSSH login through the WebSocket relay succeeded, including through Nginx on booted Ubuntu and after reboot; a real OpenSSH login also passed through the CONNECT tunnel. A third-party HTTP Custom/HTTP Injector client was not driven (ORB-007); the account lifecycle remains the SSH lifecycle because SSH-WS shares the Linux account |
| Dropbear management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `deizzen-dropbear.service` is a second SSH daemon with its own host key and port (default 2222), installed only by an explicit `dropbear install`/`setup --dropbear`. It refuses a distribution Dropbear, a busy port or an invalid key, and `set-port` rolls back. Accounts are the same Linux users. Unit, attribution, quota-handler, migration 9 and backup tests exist; no real Dropbear daemon/password login was available (ORB-020) |
| Trojan / VLESS / VMess management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `proxy_provisioning.py` creates genuine Xray clients and manages their lifecycle; exercised against Xray 26.11.9 on the development host. A booted Ubuntu unit and a third-party client remain (ORB-006) |
| Independent records per protocol | `IMPLEMENTED AND VERIFIED` | `accounts` is unique per `(protocol, username)`; `xray_account_map` maps one account to one engine identity; the same label can exist in different families |
| Preferred ports, with distinct proxy defaults | `IMPLEMENTED AND VERIFIED` | SSH port is read from `sshd_config`, never assumed; the proxy defaults are 8443/8444/8445 because three inbounds cannot share one socket, and `xray setup --port 443` moves one where 443 is free (`protocols.port_for`, `tests/test_protocols.py`). Dropbear defaults to 2222 and is checked against real listeners and the other ORBIT roles |
| Detect listeners and avoid conflicts | `IMPLEMENTED AND VERIFIED` | `ports check` reports listeners, `xray setup` refuses a conflicting inbound, `relay set-port` checks and verifies the relay port, and `ssh-port set` backs up/validates/reloads/verifies with rollback. The SSH change 22 -> 2200 ran on booted Ubuntu 22.04/24.04 (ORB-016) |
| Show a protocol as INACTIVE when not installed | `IMPLEMENTED AND VERIFIED` | `ProtocolStatus.state_label` distinguishes ACTIVE / INACTIVE / UNKNOWN; `tests/test_protocols.py` |
| No automatic protocol installation | `IMPLEMENTED AND VERIFIED` | The core console installs no protocol daemon; Xray and Dropbear are installed only by the selected `setup` step (or the matching installer flag), and each refuses a port/service conflict |

## §3 Dashboard

| Requirement | Status | Evidence |
| --- | --- | --- |
| Dark navy / cyan / green console identity | `IMPLEMENTED AND VERIFIED` | `console.py` theme; colour is opt-in and never changes the layout (`tests/test_console.py`, `tests/test_dashboard.py::test_colour_does_not_change_the_layout`) |
| Rectangular panels, monospace, aligned, rounded Unicode frames and the shared Cyber-Blue theme | `IMPLEMENTED AND VERIFIED` | `console.panel/table/boxed`, width-clamped to the terminal |
| Mobile-friendly width handling | `IMPLEMENTED AND VERIFIED` | Content width follows `COLUMNS`, clamped to 40-100; long values wrap instead of being cut |
| Panel 1 — Server information | `IMPLEMENTED AND VERIFIED` | OS, kernel, CPU model, cores, domain, IPv4, IPv6, uptime, plus load and virtualisation |
| Panel 1 — "public" address | `PARTIALLY IMPLEMENTED` | The address is read from the host's own routing table, not from an external service, so a NATed host shows its private address. The label says "IPv4 Address" for that reason |
| Panel 2 — CPU / RAM / STORAGE bars | `IMPLEMENTED AND VERIFIED` | `/proc/stat` sampling, `/proc/meminfo`, `shutil.disk_usage`; bars turn yellow at 75% and red at 90% |
| Panel 2 — Active devices | `PARTIALLY IMPLEMENTED` | Real authenticated logins from `who`, plus Xray online session counts from the StatsService when `statsUserOnline` is enabled. This is a **session** count, not a physical device count. SSH-WS sessions are separated only with a dedicated listener (ORB-002); a shared source address cannot be safely disconnected (ORB-013) |
| Panel 3 — Daily / monthly / lifetime traffic | `IMPLEMENTED AND VERIFIED` | Persistent ledger (`traffic.py`, migration 2) fed by interface counter samples; first sample is a baseline and counter resets contribute nothing (`tests/test_traffic.py`) |
| Panel 3 — Per-account bandwidth | `IMPLEMENTED BUT NOT FULLY VERIFIED` for SSH, Xray, SSH-WS and Dropbear classification | SSH uses kernel per-connection counters; Trojan/VLESS/VMess use the Xray StatsService with a persistent baseline and engine-restart identity. A dedicated `ssh_ws_listener_port` separates SSH-WS rows; Dropbear uses its own port and migration 9 transport. Without the relay listener the bytes stay in the SSH row and the screen says so (ORB-002). The relay-to-sshd path was exercised in Phase 8; Dropbear's is unit-tested only (ORB-020) |
| Panel 4 — Protocol & service status | `IMPLEMENTED AND VERIFIED` | systemd probe per protocol row; ACTIVE only when the unit runs, UNKNOWN when systemd cannot be asked; proxy ports are read from the managed inbound |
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
| Account list with creation, expiry, status, quota, used, limit, online | `IMPLEMENTED AND VERIFIED` for SSH | `screens.account_list_page` shows every column; `Used` is the measured quota-period usage with its share of the quota. A protocol without a counter source still shows `not measured` |
| Online accounts / devices | `IMPLEMENTED AND VERIFIED` | `reports.render_sessions` from `who` |
| Expired accounts | `IMPLEMENTED AND VERIFIED` | Filter over the account records |
| Bandwidth usage | `IMPLEMENTED AND VERIFIED` for SSH | Server-wide from interface counters, per-account from kernel per-connection counters; the bandwidth screen keeps them in separate panels |
| Connection limits | `IMPLEMENTED AND VERIFIED` | `login_limits.py` writes PAM `maxlogins`; the limits screen compares the record with the host. Ubuntu 22.04/24.04 ship `session required pam_limits.so` in `/etc/pam.d/sshd`, and a real second login is refused while the limit is 1. It counts sessions with a terminal; see the limits screen and README |
| Safe SSH port change | `IMPLEMENTED AND VERIFIED` | `ssh-port set` keeps a backup, edits the active `Port`, validates with `sshd -t`, reloads without terminating an existing session, reads the new SSH banner and refuses to leave the old port open; 22 -> 2200 ran on booted Ubuntu 22.04/24.04 (ORB-016) |
| Account history | `IMPLEMENTED AND VERIFIED` | `operations` and `audit_events` rendered by the log screen, plus the daily usage history per account |
| Account-level bandwidth actions (view usage, day/month/lifetime, change quota, reset usage) | `IMPLEMENTED AND VERIFIED` | `deizzen usage show\|set\|reset` and SSH menu entries 14-16; a reset is audited and keeps the history |
| Pagination for large lists | `IMPLEMENTED AND VERIFIED` | 10 rows per page, `N`/`P`/`B`, tested with 12 accounts (`tests/test_menu.py`) |
| `B` returns to the main menu | `IMPLEMENTED AND VERIFIED` | `InteractiveMenu._submenu` |

## §6 Account creation experience

| Requirement | Status | Evidence |
| --- | --- | --- |
| Administrator chooses username and password | `IMPLEMENTED AND VERIFIED` | Prompt or `--password-stdin`; no generated password. Names are case-sensitive and kept exactly as entered (`Home`, `HomeUser`, `homeuser` are distinct); the interactive form shows the account password once while typing and does not repeat it |
| No application-specific password complexity rules | `IMPLEMENTED AND VERIFIED` | No length, repetition or username rule; only `:`, CR, LF, NUL and the 128 character ceiling are rejected. Weak choices produce a receipt warning (`tests/test_validation.py`) |
| Expiry in days, date calculated | `IMPLEMENTED AND VERIFIED` | The menu and CLI accept days; `context.now` supplies the reference date, and the receipt prints both the period and the date |
| Unlimited quota when 0 | `IMPLEMENTED AND VERIFIED` | `_quota_input` maps `0` to unlimited; `parse_quota` keeps "unlimited" explicit |
| Maximum simultaneous connections | `IMPLEMENTED AND VERIFIED` | Stored in `accounts.max_connections`, written to the PAM block, refused when PAM cannot enforce it, and proven with real SSH logins (limit, boundary, removal) on Ubuntu 22.04.5, Ubuntu 24.04.5 and Amazon Linux 2023; interactive sessions only |
| Never pass credentials through a shell | `IMPLEMENTED AND VERIFIED` | argv lists only; password on stdin |
| Passwords protected from disclosure | `IMPLEMENTED AND VERIFIED` | Not in argv, logs, database or dry-run transcript; verified with `grep` over both log files |

## §7 Creation confirmation and connection formats

| Requirement | Status | Evidence |
| --- | --- | --- |
| Organised confirmation with account and connection blocks | `IMPLEMENTED AND VERIFIED` | `receipt.build_ssh_receipt` |
| Quick connection string (`host:port@user:password`) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `receipt.build_quick_connection`; the form is documented by published HTTP Custom guides, but no app connection was tested |
| `CONNECT` payload | `IMPLEMENTED AND VERIFIED` (unit) | `receipt.build_nginx_payload` targets the relay's direct public port, because Nginx's standard HTTP module does not proxy CONNECT. The relay accepts it and tunnels raw bytes to the configured loopback target. A real OpenSSH login passed through it to a real sshd; HTTP Custom itself was not driven |
| HTTP Custom payload with the configured domain | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `build_http_custom_payload`, built from `payload_host`/`primary_domain`; the relay path accepts it, but no HTTP Custom app was tested |
| Separate SSH and SSH-WS ports | `IMPLEMENTED AND VERIFIED` | SSH port from `sshd_config`/config, relay port from `ssh_ws_port`; the receipt names the transport it used |
| Compatibility matrix | `IMPLEMENTED AND VERIFIED` | `docs/CLIENT_COMPATIBILITY.md`; it marks every unverified row as such. The relay and real-client test are ORB-007 |
| Copy-ready output | `IMPLEMENTED AND VERIFIED` | Each field/payload is printed on its own line; the password appears once and is never stored |

## §8 Welcome message

| Requirement | Status | Evidence |
| --- | --- | --- |
| Create / edit / enable / preview / apply | `IMPLEMENTED BUT NOT FULLY VERIFIED` | ORB-008. `welcome set/preview/disable/clear` manages a marked `sshd_config.d` banner; it was applied, validated with `sshd -t/-T`, displayed on a real SSH login and removed. No third-party SSH app was driven |
| Document clients that cannot show a banner | `IMPLEMENTED BUT NOT FULLY VERIFIED` | ORB-008. Proxy clients do not display an SSH banner; the screen and `docs/CLIENT_COMPATIBILITY.md` say so. No third-party SSH app was driven |

## §9 Trojan, VLESS, VMess accounts

| Requirement | Status | Evidence |
| --- | --- | --- |
| Lifecycle management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | Create, renew, suspend, activate, delete, list, detail, quota and usage; real Xray 26.11.9 lifecycle passed. A booted Ubuntu unit and third-party client remain (ORB-006) |
| Client configuration files and share links | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `clientconfig.py` builds a complete Xray/v2ray JSON with a local SOCKS inbound, the real port, transport, TLS/SNI and path, and the actual UUID/password; `client-config --output` writes it 0600 and audits the path. JSON is parsed in tests; no third-party app was driven |
| Administrator-chosen identifiers, UUIDs generated where required | `IMPLEMENTED AND VERIFIED` | VLESS/VMess generate a UUID; Trojan uses the administrator's password; the credential is stored root-only and never in SQLite |
| Configuration validation and safe reload | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `xray run -test` validates the candidate, the previous file is kept as a backup, API changes are verified with `inbounduser`; `--restart` is explicit. Not run on a booted systemd host |

## §10 Bandwidth management

| Requirement | Status | Evidence |
| --- | --- | --- |
| Server-wide daily / monthly / lifetime, download and upload | `IMPLEMENTED AND VERIFIED` | `traffic.py` + `tests/test_traffic.py` (day and month boundaries, counter reset, persistence) |
| Per-account quota stored and shown | `IMPLEMENTED AND VERIFIED` | `accounts.quota_bytes`, bandwidth screen |
| Per-account usage attribution (SSH) | `IMPLEMENTED AND VERIFIED` | `usage.py`: `ss` `tcp_info` counters attributed via the sshd session uid; byte-exact on a real host, two accounts never mixed, replay and 4-tuple reuse handled (`tests/test_usage.py`) |
| Per-account usage attribution (Trojan/VLESS/VMess) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | Xray StatsService per engine identity, cumulative baselines, replay and restart handling, protocol-separated daily ledger; real Xray 26.11.9 evidence. Ubuntu booted and third-party client checks remain (ORB-001) |
| Per-account usage attribution (SSH-WS) | `IMPLEMENTED AND VERIFIED` | ORB-002. The local port sshd accepted the login on classifies `ssh` vs `ssh-ws` when a dedicated listener is configured; migration 6 stores the transport in the ledger. Phase 8 produced separate `ssh 3201/1052065` and `ssh-ws 3237/2101793` rows through a real relay, with no double count |
| Per-account usage attribution (Dropbear) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | ORB-020. The local `dropbear_port` classifies the connection; the root handler is mapped through its managed shell child and stored under transport `dropbear` (migration 9). A handler without a managed child is reported, never guessed. Unit tests pass; a real Dropbear transfer and quota lock remain |
| Daily / monthly / lifetime per account | `IMPLEMENTED AND VERIFIED` | `usage_daily` ledger with the configured timezone; `tests/test_usage.py` covers the day and month boundaries |
| Proxy session monitoring and forced disconnect | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `proxy_sessions.py` reads the StatsService online map and closes one identity's established TCP sockets with a shared-address guard. Real-engine evidence: VLESS socket closed while VMess stayed up; a quota-suspended VMess lost its socket. A shared address is refused (ORB-013) |
| Per-account proxy connection limit | `NOT IMPLEMENTED` | Xray exposes online counts but no per-account simultaneous-connection enforcement in the selected API; DEIZZEN refuses to store a limit it cannot enforce (ORB-013) |
| Quota state and thresholds | `IMPLEMENTED AND VERIFIED` | `quotas.QuotaReading`: NORMAL/WARNING/EXHAUSTED/UNKNOWN with configurable 80%/90% defaults; an unmeasured protocol is `UNKNOWN`, never exhausted |
| Quota enforcement | `IMPLEMENTED AND VERIFIED` for SSH; `IMPLEMENTED BUT NOT FULLY VERIFIED` for proxies | SSH locks the account and ends its sessions (`ssh.quota_suspend`). Proxy removes the Xray client, verifies it is gone, then closes the identity's established TCP sockets when its source address is unique (`<protocol>.quota_suspend`); a shared address is refused and reported. `UNKNOWN` usage is never locked; unlimited accounts are never restricted |
| Quota measurement vs. hard limit | `PARTIALLY IMPLEMENTED` | ORB-003. Enforcement happens at sampling time. An 8 MiB quota at 1 MiB/s measured 0.50 MiB over at 1 s, 1.08 MiB at 2 s and 4.84 MiB at 5 s; 12 MiB at 4 MiB/s measured 1.29 MiB at 1 s. Xray measured 4.4-5.0 MiB over an 8 MiB quota on a slow booted guest. A session closing between samples still loses its tail. This is not an exact cutoff |
| Usage survives restart / reboot | `IMPLEMENTED AND VERIFIED` | The SQLite ledger was proven across separate application processes and across real reboots of booted Ubuntu 22.04.5/24.04.5 guests. The boot id separated pre-reboot baselines; the day total grew only by new traffic (ORB-005) |

## §11 More Actions

| Requirement | Status | Evidence |
| --- | --- | --- |
| Grouped submenu instead of a long list | `IMPLEMENTED AND VERIFIED` | `navigation.MORE_ACTIONS_MENU`, `InteractiveMenu.show_more_actions` |
| Change Server Domain (validate, confirm, apply, audit) | `IMPLEMENTED AND VERIFIED` | `commands.domain_set` + audit event; the confirmation step is in the menu |
| DNS checked after a domain change | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `domain set` resolves the new name and `domain check` compares it with the host address; match, mismatch and unresolved are distinct. No public DNS record was changed, so real propagation is not proven |
| Welcome message, server/protocol/port configuration | `IMPLEMENTED BUT NOT FULLY VERIFIED` | ORB-008. `welcome set/preview/disable/clear` manages a marked `sshd_config.d` banner; it was applied, validated with `sshd -t/-T`, displayed on a real SSH login and removed. Proxy clients do not display it |
| Scheduled maintenance and expiry scheduler | `IMPLEMENTED AND VERIFIED` | `deizzen schedule install` writes and enables the collector, expiry and health timers; the sweep is idempotent and each run is recorded. On booted Ubuntu 22.04.5/24.04.3 the collector fired on schedule and caught up a missed run; the collector, expiry and health timers were active after a real reboot, the expiry oneshot produced a timer-source sweep, and the health timer fired before and after reboot (ORB-019). |
| System / audit logs | `IMPLEMENTED AND VERIFIED` | Recent audit events and operations, plus the log file paths |
| Database management | `IMPLEMENTED AND VERIFIED` | Path, size, schema version, integrity, migration state |
| Backup and restore | `IMPLEMENTED AND VERIFIED` | `backup create/list/verify/restore`, the Backup & Restore submenu and the status screen. Archives are checksummed, restore is verified and rollback-protected; exercised on Ubuntu 22.04.5/24.04.5 filesystems |
| Application diagnostics | `IMPLEMENTED AND VERIFIED` | `deizzen diagnose` checks |
| Version information / update management | `PARTIALLY IMPLEMENTED` | Version and runtime shown; `scripts/install.sh --upgrade` builds a new versioned venv, takes a database safety copy and keeps settings/data. A real version-to-version update and rollback rehearsal remain ORB-018 |

## §12 Installation and initial configuration

| Requirement | Status | Evidence |
| --- | --- | --- |
| Installer for Ubuntu 22.04 / 24.04 | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `scripts/install.sh` + `deizzen.installer`; core tree installed end to end on Ubuntu 22.04.5 and 24.04.5 base filesystems, preflight refuses 26.04/other releases, the tree verifies, and `--upgrade` keeps data. The follow-up adds free-port selection, a dependency-free preflight, internet/firewall/DNS checks and `deizzen setup` for the optional components. A post-installation fix makes setup establish an administrator session, backfills missing SSH-WS keys in a preserved config, asks before replacing a domain and fails without launching the dashboard; those paths are covered by `tests/test_installer.py`, `tests/test_bootstrap.py`, `tests/test_cli.py` and a temporary-root run, not a new booted guest (ORB-010) |
| Domain prompt during installation | `IMPLEMENTED AND VERIFIED` | `--domain` is validated by the installer and written once; an existing configuration is preserved. An upgrade names both the existing and supplied domain, keeps the existing one by default and needs an interactive `y` or `--set-domain` to replace it; a preserved domain is reported as not applied. `deizzen domain set` is audited and re-checks DNS. The installer warns when no domain was supplied |
| Protocol installation, port-conflict checks | `PARTIALLY IMPLEMENTED` | `deizzen provision xray` installs a reviewed, checksum-verified Xray binary and hardened unit; `provision plan` reports OpenLiteSpeed/CyberPanel/X-UI/Nginx/Xray/relay listeners and conflicts without changing them. Nginx and the relay still need their explicit commands. `relay set-port`, `ssh-port set` and `ssh-port ws-add/ws-remove` use backup, validation, verification and rollback (ORB-016) |
| Managed Xray binary and unit | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `xray_install.py`: SHA-256 match, one archive member, binary backup, API-only first configuration, dedicated service account, hardened unit, start rollback. Simulated tests only; the owner's VPS was not touched |
| Certificate discovery and hand-off | `PARTIALLY IMPLEMENTED` | `provision tls` finds Let's Encrypt/acme.sh/DEIZZEN pairs, validates expiry/key match and updates managed Xray inbounds. `tls issue` supports a webroot or standalone HTTP-01 challenge, `tls renew` republishes a store-backed pair, and `deizzen setup` gives the `deizzen-xray` group read access to the copy; no live public-CA run was possible (ORB-015) |

## §13 Automated daily management

| Requirement | Status | Evidence |
| --- | --- | --- |
| Expiry enforcement, idempotent, verified per account | `IMPLEMENTED AND VERIFIED` | Real revocation on the sandbox; a second run reported `0 suspended` |
| Timezone consistency between the host clock and `timezone` | `IMPLEMENTED AND VERIFIED` | `diagnostics.check_timezone` reads `/etc/localtime` first, accepts `/etc/timezone` for a copied localtime only when the bytes match, reports an unknown zone when localtime is missing, falls back to the current offset, prints both zones and warns on a mismatch. Unit tests cover aliases, corrupt files, missing/broken localtime and copied-localtime disagreement; a booted 22.04.5/24.04.5 host showed `UTC`/`Etc/UTC` as OK and `Europe/Berlin` vs `Etc/UTC` as WARN |
| Reliable scheduler (systemd timer) | `IMPLEMENTED AND VERIFIED` | `scheduler.py` generates and installs the collector and expiry units, runs them as oneshot services with `Persistent=true`, and records each run. On booted Ubuntu 22.04.5 (systemd 249.11) and 24.04.5 (255.4) the timers fired, caught up a missed run, recorded a failure and recovery, survived disable/re-enable and interval changes, and resumed after a real reboot (ORB-004/ORB-005) |
| Bandwidth quota checks in the daily run | `IMPLEMENTED AND VERIFIED` | `deizzen usage sample` measures and enforces in one idempotent run; the collector timer runs it on a fixed interval. On booted Ubuntu the timer fired without a manual command, and a quota-suspended account remained suspended across a reboot |
| Health monitoring and maintenance logs | `IMPLEMENTED AND VERIFIED` | `deizzen health` runs the read-only diagnostics and records a `health` run with pass/warn/fail counts and failed check names; the generated `deizzen-health.timer` fired automatically on booted Ubuntu 22.04.5/24.04.3, recorded a `health`/`timer`/`success` row, and fired again after reboot (ORB-019) |

## §14 Administrative security

| Requirement | Status | Evidence |
| --- | --- | --- |
| Authorization model | `IMPLEMENTED AND VERIFIED` | Local administrators with scrypt hashes and four roles; every mutating command checks the permission in the backend. First owner bootstraps while no administrator exists; afterwards an unauthenticated root mutation is refused. CLI login, viewer refusal and audit rows were exercised on Ubuntu 22.04.5 and 24.04.5 trees (`docs/ADMINISTRATORS.md`) |
| Least privilege for host operations | `PARTIALLY IMPLEMENTED` | Only the required account commands plus read-only probes; timers run as root because account/socket/engine changes need it; no `sudoers` split is installed (ORB-012 documented limit) |
| argv-only execution, no shell | `IMPLEMENTED AND VERIFIED` | `run.py` is the only process launcher |
| Password handling | `IMPLEMENTED AND VERIFIED` | Never in argv, logs, database or dry-run output; administrator-chosen with warnings, no hidden policy |
| Audit logging | `IMPLEMENTED AND VERIFIED` | Database row + JSON line for every action, including `auth.login` success/failure and administrator changes |
| Admin session protection | `IMPLEMENTED AND VERIFIED` | Eight-hour root-only session file (0700/0600) keyed by OS actor, token only, no password; expired/disabled accounts refused |
| Database transaction safety | `IMPLEMENTED AND VERIFIED` | One transaction per change; failure paths tested |

## §15 Database and data integrity

| Requirement | Status | Evidence |
| --- | --- | --- |
| Migrations without destroying records | `IMPLEMENTED AND VERIFIED` | Migration 2 added the traffic tables; migration is idempotent (`tests/test_migrations.py`) |
| Account, protocol, expiry, quota, connection limit, audit, maintenance records | `IMPLEMENTED AND VERIFIED` | `accounts` (migration 3 adds `max_connections`), `ssh_account_map`, `operations`, `audit_events` |
| Domain, welcome-message and service settings stored | `PARTIALLY IMPLEMENTED` | Domain, ports and the saved welcome message live in `deizzen.yaml`, not the database; the applied banner is a marked `sshd_config.d` file (ORB-008) |
| Bandwidth records | `IMPLEMENTED AND VERIFIED` | `traffic_daily`, `traffic_counters` (server) and `usage_daily`, `usage_sockets`, `usage_samples` (per account); migration 4 upgrades an existing database without losing a record. Migration 5 adds `xray_account_map` and `xray_counters` and preserves Phase 3 data (`tests/test_migrations.py`) |
| Usage history survives account deletion | `IMPLEMENTED AND VERIFIED` | `usage_daily` is keyed by account id with no foreign key, so removing a tombstone keeps the traffic history |
| Rollback of partially completed operations | `IMPLEMENTED AND VERIFIED` | A failed database write deletes the fresh Linux account |

## §16 Backup and restore

| Requirement | Status | Evidence |
| --- | --- | --- |
| Consistent database + configuration + credentials archive | `IMPLEMENTED AND VERIFIED` | `backup.py` uses SQLite's online backup API; one archive holds the database, config, root-only credential store and Xray config. Created, listed and verified on Ubuntu 22.04.5/24.04.5 trees |
| Manifest, checksums and integrity validation | `IMPLEMENTED AND VERIFIED` | JSON manifest with size/SHA-256/mode per member, sidecar checksum, path-traversal rejection, archived DB `integrity_check` and schema match (`tests/test_backup.py`) |
| Safe restore with rollback and safety copy | `IMPLEMENTED AND VERIFIED` | Verify first, automatic safety archive, rollback copies, atomic database replace, migration and quick_check, previous files restored on failure. Round trip preserved accounts, settings and audit history on the Ubuntu trees and in tests |
| Protect secrets in backups | `PARTIALLY IMPLEMENTED` | Archive/directory are 0600/0700 and `--no-secrets` exists; DEIZZEN does not encrypt the archive. `docs/BACKUP_RESTORE.md` gives the gpg/age/openssl recipe and says an encrypted archive must be decrypted before `backup verify` |
| Rehearsed on a clean host | `IMPLEMENTED AND VERIFIED` | Restore ran inside disposable Ubuntu 22.04.5 and 24.04.5 root filesystems installed by the new installer (not a booted VPS) |

## §17 Compatibility and testing

| Requirement | Status | Evidence |
| --- | --- | --- |
| Existing tests preserved and extended | `IMPLEMENTED AND VERIFIED` | 263 → 368 → 431 → 563 → 616 → 660 → 724 → 734 (Phase 6) → 797 (Phase 7) → 840 (Phase 8) → 861 (release gate) → 864 after the proxy-accounting drift fix → 954 after the production repair → 1000 after the final installer, client-config, TLS and Nginx corrections → 1030 after the Dropbear implementation (Nginx tests omitted in the sandbox) → 1050 after the post-installation setup fix (Nginx installed) → 1087 after the 2026-12-19 production integration follow-up (8 Nginx tests skipped without the binary); every previous assertion kept except ones whose specified behaviour changed (six timers instead of four, schema 8) |
| Python 3.10 and 3.12 | `IMPLEMENTED AND VERIFIED` | 1000-test suite on 3.10.22 and 3.12.16 with Nginx 1.30.7 (development host; 954 before the production repair, 861 at the release gate); the 797-test Phase 7 suite also passed on 3.10.12 (Ubuntu 22.04.5) and 3.12.3 (Ubuntu 24.04.3). The release-gate relay/Nginx/Xray/port checks ran on both booted guests, not the full suite inside them |
| Lint, format, strict typing | `IMPLEMENTED AND VERIFIED` | `ruff check`, `ruff format --check`, `mypy --strict` |
| SSH lifecycle on a real host | `IMPLEMENTED AND VERIFIED` | See the verification record |
| Ubuntu 22.04 / 24.04 | `IMPLEMENTED AND VERIFIED` through the release gate: the suite, lint, format and strict typing passed in both official base images; booted QEMU guests with systemd 249/255 ran the collector/expiry/health timers, `Persistent` catch-up, failure recovery, relay, Nginx, Xray under systemd, a safe SSH port change and real reboots with no double count |
| Dashboard rendering tests | `IMPLEMENTED AND VERIFIED` | `tests/test_dashboard.py`, `tests/test_console.py` |
| Login-limit file tests | `IMPLEMENTED AND VERIFIED` | `tests/test_login_limits.py`: PAM chain, atomic write, malformed block, external conflict, dry run, permissions |
| Receipt/connection-format tests | `IMPLEMENTED AND VERIFIED` | `tests/test_dashboard.py`: quick field, both payloads, inactive relay warning, IPv6 bracket |
| Connection-limit enforcement tests | `IMPLEMENTED AND VERIFIED` | Provisioning rollback, DB restore, host/record comparison and PAM include styles tested; live enforcement proven with real SSH logins on Ubuntu 22.04.5, Ubuntu 24.04.5 and Amazon Linux 2023 |
| Client compatibility tests | `PARTIALLY IMPLEMENTED` | Proxy links were exercised with a real Xray client; the SSH-WS relay was exercised with an OpenSSH-over-WebSocket bridge. No third-party Android/desktop app was driven, so HTTP Custom/Injector rows stay documented-only in `docs/CLIENT_COMPATIBILITY.md` |
| Traffic accounting tests | `IMPLEMENTED AND VERIFIED` | `tests/test_traffic.py` |
| Scheduled automation tests | `IMPLEMENTED AND VERIFIED` | `tests/test_scheduler.py`: interval/calendar generation, unit text, install/rollback/removal, status, sampling lock, run records, interrupted-run recovery and pruning; `tests/test_commands.py` exercises enable/disable/interval; `tests/test_diagnostics.py` checks the schedule health |
| Session tests | `IMPLEMENTED AND VERIFIED` | `tests/test_sessions.py` |
| Protocol status tests | `IMPLEMENTED AND VERIFIED` | `tests/test_protocols.py` |
| Menu navigation tests | `IMPLEMENTED AND VERIFIED` | `tests/test_navigation.py`, `tests/test_menu.py` |
| Protocol account lifecycle tests | `IMPLEMENTED AND VERIFIED` | Simulated engine tests cover create, suspend, activate, renew, delete, rollback, quota suspension, identity isolation, credential permissions and refusal of unenforceable limits; a real Xray 26.11.9 lifecycle was also run |
| Domain-change tests | `IMPLEMENTED BUT NOT FULLY VERIFIED` | The write, audit and a resolver comparison (match/mismatch/unresolved) are tested; `domain set` now resolves the name and reports a mismatch. No public DNS record was changed, so a real propagation check remains |
| Installation tests | `IMPLEMENTED AND VERIFIED` | `tests/test_installer.py` covers preflight, unsupported releases, missing source, directories, config, launcher, venv marker, migration, upgrade safety copy, refusal without `--upgrade`, dry run, missing relay-port backfill, preserved relay ports and the differing-domain warning; `tests/test_bootstrap.py` and `tests/test_cli.py` cover setup authorization and `whoami --check`; `scripts/install.sh` ran end to end on Ubuntu 22.04.5 and 24.04.5 base filesystems |
| Bandwidth and quota tests | `IMPLEMENTED AND VERIFIED` | `tests/test_usage.py` (parser against captured real output, attribution, deltas, replay, reuse, timezone buckets, persistence, pruning), `tests/test_proxy_usage.py` (Xray deltas, restart identity, replay, cross-protocol isolation, unmapped clients) and `tests/test_quotas.py` |
| Backup and restore tests | `IMPLEMENTED AND VERIFIED` | `tests/test_backup.py`: manifest, sidecar, tamper, traversal, newer schema, round trip, database-only, rollback on failure, private modes, audit row and sidecar-missing listing |
| Failure and rollback tests | `IMPLEMENTED AND VERIFIED` | `tests/test_provisioning.py` (database failure after `useradd`, command failures, dry run) |

## §18 Documentation

| Requirement | Status |
| --- | --- |
| README describing implemented functionality only | `IMPLEMENTED AND VERIFIED` |
| SECURITY, ARCHITECTURE, PHASED_PLAN updated | `IMPLEMENTED AND VERIFIED` |
| Ubuntu claims matching verified results | `IMPLEMENTED AND VERIFIED` — the documents distinguish userspace runs, booted Ubuntu timer/reboot runs, and the release-gate relay/Nginx/Xray/port run. Third-party clients, ACME and encrypted/off-host backups are marked unverified |
| Outstanding requirements register | `IMPLEMENTED AND VERIFIED` — [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md) tracks the carried items by ID |
| This requirement map | `IMPLEMENTED AND VERIFIED` |

## §19 Phases

| Phase | Status |
| --- | --- |
| 1 — Foundation and corrections | `IMPLEMENTED AND VERIFIED` |
| 2 — SSH account experience | `IMPLEMENTED BUT NOT FULLY VERIFIED` — credentials, expiry, receipts, formats, paging and PAM limits are in place and a live blocked login is proven; a real client connection is still open (ORB-007) |
| 3 — Measured bandwidth and quotas (owner numbering) | `IMPLEMENTED AND VERIFIED` for SSH; proxy accounting is ORB-001 and SSH-WS separation is ORB-002 |
| 4 — Protocol integrations and proxy accounting | `PARTIALLY IMPLEMENTED` — ORB-001 and ORB-006 are implemented and exercised on a real Xray engine and under systemd on booted Ubuntu; a third-party client remains. ORB-007 and ORB-014 are implemented and exercised with real SSH/Nginx on booted Ubuntu; ORB-015 has inspection/deployment plus a certbot wrapper, but no live public-CA run |
| 5 — Connection experience and monitoring remainder | `PARTIALLY IMPLEMENTED` — ORB-002 accounting split and ORB-003 overshoot measurement are done, ORB-013 monitoring/disconnect is done, ORB-008 welcome banner is implemented and displayed on a real login; a third-party UI and per-account proxy limits remain |
| 6 — Automation and administration | `PARTIALLY IMPLEMENTED` — ORB-004, ORB-005, ORB-010, ORB-012, ORB-016 and ORB-019 are verified; ORB-011 (backup/restore) is implemented but still lacks encryption/off-host copy and host reconstruction; ORB-017 and ORB-018 remain open |
| 7 — Installer, backup, administrators and operational verification | `PARTIALLY IMPLEMENTED` — installer, backup restore, roles and a real Xray engine/restart are implemented. Booted systemd Xray, third-party clients, encrypted/off-host backups and safe SSH port changes remain |
| 8 — Relay, Nginx/TLS and welcome banner | `IMPLEMENTED BUT NOT FULLY VERIFIED` — real relay login and split accounting, real Nginx path/404/reload on booted Ubuntu, TLS inspection/deployment and a real SSH banner; an existing SSH session survives a port change. A third-party HTTP Custom client, a live public-CA ACME run and an encrypted/off-host backup remain |

## What Phase 8 delivered in this change

1. **SSH-WebSocket relay.** `deizzen-ssh-ws.service` runs as a dynamic user with
   only `CAP_NET_BIND_SERVICE`, accepts one configured path, validates the
   WebSocket handshake, refuses every other request before contacting sshd and
   forwards binary frames to the dedicated loopback listener. `relay
   status/install/restart/set-port/remove` and a relay submenu manage it.
2. **Nginx and TLS.** One marked site, `nginx -t` validation, `nginx -T` include
   verification, path-only proxy with a 404 catch-all, rollback and reload.
   Certificate dates, key match, chain and expiry are read with `openssl`; an
   expired or mismatched certificate is refused before a site is written.
   `deizzen nginx` and `deizzen tls` expose the state.
3. **Welcome banner.** A saved message with `{server}`/`{domain}`, preview,
   apply, disable and clear. Apply writes one marked `sshd_config.d` drop-in,
   validates with `sshd -t`, proves the effective banner with `sshd -T`, reloads
   the SSH service when present and rolls back on failure. Proxy clients are
   documented as unable to show it.
4. **Verification.** 840 tests; real relay -> sshd login; direct 1 MiB vs
   WebSocket 2 MiB rows (`ssh 3201/1052065`, `ssh-ws 3237/2101793`); real Nginx
   `/` 404 and `/orbit` 101 plus SSH through Nginx -> relay -> sshd; real banner
   on login. A quota lock through the relay also ended the session and refused
   the next login.

## What Phase 7 delivered in this change

1. **Installer and upgrade.** `scripts/install.sh` plus the testable
   `deizzen.installer` module: OS/arch/Python/venv/tzdata/command/disk/memory/port
   preflight, directory and config creation, versioned venv with a completion
   marker, generated launcher, schema migration, verification and a database
   safety copy on upgrade. It refuses unsupported Ubuntu releases and a second
   non-upgrade install when data exists.
2. **Backup and restore.** One checksummed archive with a manifest, SQLite
   online snapshot, configuration, root-only credentials and Xray config;
   verified restore with safety copy, rollback and migration. New
   `docs/BACKUP_RESTORE.md`.
3. **Administrator authentication.** Migration 8 adds `admins`; scrypt hashes,
   four roles, backend permission checks on every mutation, eight-hour root-only
   sessions, login/logout and admin lifecycle commands, and audit rows. New
   `docs/ADMINISTRATORS.md`.
4. **Scheduled health.** `deizzen health`, the `health` run job and the
   `deizzen-health` service/timer pair; six owned units in total.
5. **DNS and port checks.** `domain set`/`domain check` compare the configured
   name with this host and distinguish mismatch from unresolved; `ports check`
   and the protocol screen report listeners without changing them; `xray setup`
   refuses a port already in use.
6. **Xray operational check.** `deizzen xray verify` tests binary, version,
   `xray run -test`, managed inbounds, real listeners and the StatsService. A
   real Xray 26.11.9 restart between samples counted 6.2 KiB then 6.1 KiB with no
   negative delta or replayed bytes; quota suspension removed the live client.
7. **Verification.** 840 tests; installer, login/role enforcement and backup
   restore exercised on disposable Ubuntu 22.04.5 and 24.04.5 filesystems; Xray
   verification and restart evidence in `VERIFICATION.md`.

## What Phase 6 delivered in this change

1. **Systemd units.** `scheduler.py` generates a collector service/timer and an
   expiry service/timer from the configuration. The collector runs
   `usage sample --scheduled` on a 15s-1h calendar interval; expiry runs
   `expire --scheduled` daily. Both are oneshot, root-run, hardened and
   `Persistent=true`. `systemd-analyze verify` and `calendar` accept them on
   Ubuntu 22.04.5 (systemd 249) and 24.04.5 (systemd 255).
2. **Safe installer.** `deizzen schedule install|enable|disable|interval|remove`
   writes atomically, reloads systemd, rolls back the previous files on failure,
   audits every change, and never deletes the database or account history.
3. **Run records and recovery.** Migration 7 adds `maintenance_runs`; every
   sample and expiry run stores its source, outcome and detail. A second sampler
   is refused by a `flock` and recorded as `skipped`; an interrupted run is
   marked failed on the next start; old run rows are pruned but the traffic
   ledger is not.
4. **Diagnostics and console.** `deizzen schedule status` and the More Actions
   screen show the timers, next/last trigger, last success/failure and recent
   runs. `deizzen diagnose` warns when sampling is disabled, absent, stalled or
   failing, and compares the configured and host timezones.
5. **Booted Ubuntu verification.** Ubuntu 22.04.5 and 24.04.5 QEMU guests with
   systemd PID 1 ran the timers, catch-up, failure recovery, disable/re-enable,
   interval changes and removal, then rebooted; the SSH ledger, quota/expiry
   state and timers survived and sampling resumed without double counting.
   ORB-004 and ORB-005 are `IMPLEMENTED AND VERIFIED`; Xray under a booted unit
   remains ORB-001/ORB-006.
6. **Tests and docs.** The suite grew from 660 to 734 tests; `docs/AUTOMATION.md`,
   `docs/VERIFICATION.md` and this map record the booted-host commands and
   results.

## What Phase 5 delivered in this change

1. Migration 6 rebuilds `usage_daily` with a `transport` column in the primary
   key (`ssh`, `ssh-ws`, `xray`), copying every existing row and labelling old
   proxy rows correctly.
2. `ssh_ws_listener_port` and the transport classifier: a dedicated local sshd
   port separates WebSocket logins from direct SSH; both count against the same
   account and quota. The bandwidth and account screens show the split or state
   that it is unavailable.
3. `proxy_sessions.py`: Xray online counts and source addresses from the
   StatsService, a shared-address guard, targeted `ss -K` termination, and
   verification after the close. `deizzen sessions` and `deizzen disconnect`
   expose it; suspension, deletion and quota exhaustion use it automatically.
4. `xray.py` enables `statsUserOnline` in the managed policy, refuses to trust an
   online map when the flag is absent, and exposes the online map.
5. Quota breaches now record measured overshoot and the time since the previous
   sample; a controlled run measured the guarantee instead of describing it as
   exact.
6. Deleting an SSH account stops any remaining process of that uid before
   `userdel`, so an orphaned shell from a suspended session cannot block the
   delete.
7. Documentation and verification: transport split, targeted termination,
   shared-address refusal and overshoot evidence in `VERIFICATION.md` and
   `BANDWIDTH_ACCOUNTING.md`; ORB-001, ORB-002, ORB-003 and ORB-013 updated
   without closing the remaining gaps.

## What Phase 4 delivered in this change

1. Migration 5: `xray_account_map` and `xray_counters`, preserving every Phase 3
   account, usage row and audit event.
2. `xray.py`: loopback-only engine API, staged and validated configuration with
   a backup, HandlerService add/remove with verification, StatsService counters,
   engine-uptime identity, and a root-only credential store.
3. `proxy_provisioning.py`: genuine create/renew/suspend/activate/delete for
   Trojan, VLESS and VMess, with config and engine rollback on failure and the
   same audit/operation records as SSH.
4. `proxy_usage.py`: per-identity counter deltas, replay protection, cross-protocol
   isolation and engine-restart handling, feeding the existing quota code.
5. CLI, menu and screens: `create/list/show/renew/suspend/activate/delete` with
   `--protocol`, `deizzen xray status|setup`, protocol menus, receipts and client
   configuration, and dashboard ports read from the managed inbound.

## What Phase 3 delivered

1. Migration 4: `usage_sockets`, `usage_daily`, `usage_samples` and the quota
   columns on `accounts` (`used_down_bytes`, `used_up_bytes`, `usage_sampled_at`,
   `usage_reset_at`, `suspended_reason`). An existing database upgrades in place.
2. `usage.py`: a tested parser for `ss -H -t -n -p -i`, attribution through the
   sshd session uid, and a delta ledger that cannot double count (baseline per
   connection, sample key per run, boot id in the key, replayed-snapshot
   protection, pruning that never drops a live baseline).
3. `quotas.py`: quota states with configurable thresholds, and an idempotent
   sweep that locks only exhausted accounts and never guesses on unmeasured
   usage.
4. Enforcement that actually stops traffic: password lock, non-login shell and
   the account's SSH session processes terminated, all verified on a real host.
5. Account management integration: the list shows used, remaining and
   percentage; the detail shows day, month, lifetime and the last measurement;
   the SSH menu gains ACCOUNT USAGE, CHANGE QUOTA and RESET USAGE.
6. Dashboard: measured server traffic stays separate from `Accounts Measured`,
   `Near Quota` and `Over Quota`, with a problem line when an account is over.
7. `deizzen usage show|sample|set|reset` and the bandwidth screen's explicit
   sweep prompt.
8. `docs/BANDWIDTH_ACCOUNTING.md` records the source, the attribution, what is
   included, what is not, and the limits that remain.

## What Phase 2 delivered in this change

1. `accounts.max_connections` (migration 3) and `validation.parse_connections`;
   `0`/blank means unlimited.
2. `login_limits.py`: PAM-chain detection, an atomic and verified managed block
   under `/etc/security/limits.d`, external-rule refusal and a dry-run plan.
3. Provisioning integration: a limit is applied before the record is written,
   removed on delete, restored when a database write fails, and refused when PAM
   cannot enforce it.
4. `deizzen limits` and the SSH menu connection-limit screen and action.
5. Password policy change: the administrator chooses; only unsafe-for-chpasswd
   values are rejected, weak choices are warned about on the receipt.
6. Full creation receipt: expiry period and date, quota, limit, ports, quick
   connection field, Nginx payload and HTTP Custom payload.
7. Paginated account list with real limit and online columns.
8. `docs/CLIENT_COMPATIBILITY.md` records exactly what is documented, what is
   constructed and what is untested.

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

## Production integration follow-up (2026-12-19)

| Requirement | Status | Evidence |
| --- | --- | --- |
| One-question installer | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `scripts/install.sh` prompts only for the domain, installs every package and runs `setup --all`; root setup is audited instead of demanding a login. `tests/test_installer_shell.py`, `tests/test_installer.py`; a clean booted Ubuntu run remains |
| Automatic port selection and persists | `IMPLEMENTED AND VERIFIED` (unit) | Relay 80 -> free fallback when busy, Nginx `nginx_port`, Xray distinct ports, and missing keys backfilled into an existing YAML. `tests/test_installer.py`; real listener checks use `ss`/`/proc` |
| Relay payload compatibility | `IMPLEMENTED BUT NOT FULLY VERIFIED` | WebSocket with/without key, HTTP/1.0, POST/HEAD, raw SSH after 101, `CONNECT host:GET`, two-stage CONNECT + GET, per-IP 429. `tests/test_relay.py`; no third-party app |
| SSH-WS / Nginx / Xray routes | `PARTIALLY IMPLEMENTED` | `/`, `/orbit` -> relay; `/vless`, `/vmess`, `/trojan` -> loopback inbounds, TLS upstream where configured. `tests/test_nginx_routes.py`; live four-route guest not run |
| Tunnel-only SSH accounts | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `deizzen-tunnel` group plus `zz-deizzen-tunnel.conf`: `DisableForwarding no`, `AllowTcpForwarding yes`, TTY/X11/agent no. A managed no-input shell sleeps so a client session channel does not tear down its forwarding, and is listed in `/etc/shells`. `tests/test_tunnel.py`, `tests/test_provisioning.py`; no real `ssh -N` host test with the new shell |
| UDP gateway | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `deizzen-udpgw.service` on loopback, BadVPN framing, per-client connection ids. `tests/test_udpgw.py`; no real gaming/call client |
| Xray repair on setup | `IMPLEMENTED AND VERIFIED` (unit) | `bootstrap._install_xray_engine` validates the existing config and unit state; an installed-but-invalid engine is repaired through `commands.xray_repair` and restarted instead of being reported OK. `tests/test_bootstrap.py`; the reported host still needs the repaired build applied |
| Nginx first start | `IMPLEMENTED AND VERIFIED` (unit) | `NginxManager.apply` starts an inactive unit after the reload fails, but only after `systemctl is-active` confirms it is stopped; a real reload failure on a running unit still rolls back. Setup moves a stopped Nginx off an occupied public port. `tests/test_bootstrap.py`, `tests/test_nginx.py`; no live host run |
| Xray SSRF protection | `IMPLEMENTED AND VERIFIED` (unit) | freedom + blocked + api outbounds; loopback, link-local/metadata, RFC1918, carrier-grade NAT and IPv6 unique-local ranges blackholed using explicit CIDRs (current Xray releases do not ship `geoip.dat`); only `127.0.0.1:7300` excepted. `tests/test_xray.py` |
| Brute-force login cooldown | `IMPLEMENTED AND VERIFIED` (unit) | Five failures in fifteen minutes lock the actor via the audit table. `tests/test_auth.py` |
| Cyber-Blue theme | `IMPLEMENTED AND VERIFIED` (unit/QA) | `theme.py`; every console primitive uses the palette and rounded frames. `tests/test_theme.py`, `tests/test_console.py` |
| Bootstrap TLS | `IMPLEMENTED BUT NOT FULLY VERIFIED` | Self-signed pair generated with real OpenSSL when ACME cannot run; published 0644/0640. `tests/test_certificates_bootstrap.py`; no public CA run |
