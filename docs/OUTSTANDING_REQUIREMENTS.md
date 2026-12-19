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
| ORB-001 | Trojan, VLESS and VMess per-account bandwidth accounting | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7/8 | Real Xray: three clients, distinct counters, replay, restart, quota revocation, targeted session termination; a booted Ubuntu 22.04/24.04 run now has Xray under systemd, 4 MiB transfers, restart continuity and quota suspension. A third-party client remains untested | A source address shared with another identity is not disconnected; UDP/QUIC cannot be closed this way |
| ORB-002 | SSH-WS accounting separated from direct SSH | `IMPLEMENTED AND VERIFIED` | 5, relay in 8 | Real relay -> real sshd: direct 1 MiB and WebSocket 2 MiB produced separate `ssh` and `ssh-ws` rows with no duplicate bytes | Public WebSocket framing is not counted; only the sshd-side byte source is authoritative |
| ORB-003 | Exact quota cutoff instead of sample-time enforcement | `PARTIALLY IMPLEMENTED` | 5, rechecked in 8 | 8 MiB quota at 1 MiB/s: 0.50 MiB over at 1 s, 1.08 MiB at 2 s, 4.84 MiB at 5 s; 12 MiB at 4 MiB/s: 1.29 MiB at 1 s. Xray measured 4.4-5.0 MiB over 8 MiB on a slow booted guest. Enforcement is still at sample time, not byte-exact | No shaping mechanism selected; the 60 s default interval was not saturated |
| ORB-004 | Automatic bandwidth sampling | `IMPLEMENTED AND VERIFIED` | 6/8 | Booted Ubuntu 22.04.5 (systemd 249.11) and 24.04.3 (255.4): install, timer firing, `Persistent` catch-up, recorded failure and recovery, disable/re-enable, interval change and removal all observed; removal kept the ledger and accounts. The release gate also ran the collector with a real Xray unit and VLESS traffic | None for the timer |
| ORB-005 | Reboot recovery of accounting, quotas and timers | `IMPLEMENTED AND VERIFIED` | 6/8 | Real reboots on booted Ubuntu 22.04.5 and 24.04.3: schema, SSH/Xray usage, ledger, account/quota/expiry state and enabled timers survived; sampling resumed, old baselines were not reused, no bytes were double counted and a stale `running` row was recovered. The Xray account and counters also survived the release-gate reboot with a post-boot sample of 0 | None for the ledger/timer; third-party clients remain ORB-007 |
| ORB-006 | Trojan, VLESS and VMess account lifecycle | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7/8 | Real Xray engine: create, suspend, activate, renew, delete, API verification and config rollback; create, quota suspension and restart were repeated on booted Ubuntu with the Xray unit | A third-party client connection is still to be checked |
| ORB-007 | SSH-WS relay and real client connection formats | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, relay in 8, compatibility in the production follow-up | Relay accepts a restricted WebSocket path and forwards to a dedicated sshd listener; a real OpenSSH client logged in through it, including through Nginx on booted Ubuntu and after reboot. The follow-up adds HTTP/1.0, no-key upgrades, duplicate-header tolerance, raw `SSH-` after 101, `CONNECT host:GET`, a two-stage CONNECT + GET and a per-IP cap, all covered by `tests/test_relay.py` | A third-party HTTP Custom/HTTP Injector client was not driven |
| ORB-008 | Welcome message management | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 5, implemented in 8 | A managed `sshd_config.d` banner was applied, validated with `sshd -t/-T`, displayed on a real SSH login and removed again | Proxy clients do not display an SSH banner; no third-party SSH app was driven |
| ORB-009 | DNS verification after a domain change | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | `domain set` and `domain check` resolve the name and distinguish match, mismatch and unresolved | A real public DNS change/propagation was not performed |
| ORB-010 | Installer, OS preflight, dependency checks and the domain prompt | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7, extended in 8 and the 2026-12-19 production follow-up | The core tree was installed end to end on Ubuntu 22.04.5 and 24.04.5 filesystems; preflight, install, schema, launcher and upgrade verified. The follow-up makes `install.sh` one question (domain), installs every runtime package and `setup --all`, detects the host timezone, auto-upgrades, backfills all missing component keys, writes an explicitly supplied upgrade domain and refuses without a root/administrator session. The 2026-12-19 repair checks and installs missing packages on every normal run, so a host that passes the base preflight but lacks `nginx`, `fail2ban`, `certbot` or `dropbear-bin` is no longer skipped. Tests cover each path; a clean booted Ubuntu run of the complete one-command install is still missing | A clean booted Ubuntu run of the full installer (Xray + relay + UDPGW + Nginx + timers) remains; booted timers are ORB-004/ORB-005 |
| ORB-011 | Backup and restore with integrity checks | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Create/list/verify/restore on Ubuntu 22.04.5/24.04.5 and in tests; manifest, checksums, safety copy, rollback and migration | No built-in encryption or off-host copy; a clean-host disaster restore was not performed |
| ORB-012 | Administrator authentication, roles and permissions | `IMPLEMENTED AND VERIFIED` | 7 | Backend role checks, scrypt hashes, eight-hour root-only sessions, audited login; viewer refusal and bootstrap exercised on Ubuntu 22.04.5/24.04.5 trees | Sessions identify the OS actor; no MFA or sudoers split |
| ORB-013 | Proxy session monitoring, forced disconnect and proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real proxy sessions observed and one identity disconnected with unrelated clients untouched (done); per-account connection limit still unsupported | Xray exposes online counts/IPs but no per-account simultaneous-connection limit; a shared source address cannot be disconnected safely |
| ORB-014 | Nginx integration: managed sites, reverse proxy and safe reload | `IMPLEMENTED AND VERIFIED` | 4, implemented in 8, extended in the production follow-up | Real Nginx on booted Ubuntu 22.04.5/24.04.3: `nginx -t`/`-T`, `systemctl reload nginx`, `/` 404, `/orbit` 400 without Upgrade, a real SSH login through Nginx -> relay -> sshd, and the same after reboot. The follow-up adds a separate `nginx_port` and `/vless`, `/vmess` and `/trojan` routes to the loopback inbounds; only the route renderer is unit-tested, not a live four-route guest | None for the managed-site scope; ACME is ORB-015 |
| ORB-015 | TLS certificate lifecycle: issue, renew, validate, deploy, verify, roll back | `PARTIALLY IMPLEMENTED` | 4, implemented in 8 and the production follow-up | Certificate dates, key match and chain are read with `openssl`; the managed Nginx site deploys a supplied certificate and refuses an expired or mismatched one. `tls issue`/`tls renew` drive certbot, with either a webroot or the standalone HTTP-01 challenge, and validate before deployment. The relay can serve the HTTP-01 token while it owns port 80, and setup generates a self-signed bootstrap pair when ACME is impossible so TLS/Nginx/Xray can still start | No live public-CA issuance/renewal run; renewal is not yet driven by a DEIZZEN timer |
| ORB-016 | Port conflict detection and safe port changes | `IMPLEMENTED AND VERIFIED` | 7, relay/SSH in 8 | `relay set-port` checks/rewrites/verifies with rollback; `ssh-port set` backs up, validates with `sshd -t`, reloads, verifies the new banner and old-port closure, and restores on failure. Changed 22 -> 2200 on booted Ubuntu 22.04/24.04; an existing SSH session survived a 2222 -> 2223 change on a real sshd. A main-port change on a host using `ssh.socket` is refused with instructions because the socket unit owns it; the relay's separate loopback listener is added through a managed `ssh.socket` drop-in (simulated tests only, no booted socket host yet) | External firewall/NAT is not verifiable by DEIZZEN |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Define the protocol, authentication, client and accounting first; then a real protocol test | Scope and protocol definitions are unconfirmed; do not add menu-only code |
| ORB-018 | Update management | `PARTIALLY IMPLEMENTED` | 6 | The versioned-venv upgrade and database safety copy exist; a real version-to-version update, health gate and rollback are still missing | No staged update/rollback workflow exists |
| ORB-019 | Scheduled expiry and health runs | `IMPLEMENTED AND VERIFIED` | 7/8 | Expiry timer installed, survived reboot and recorded a `source=timer` sweep; the health timer fired automatically on booted Ubuntu 22.04.5/24.04.3, recorded a `health`/`timer`/`success` row, and fired again after reboot (1 -> 2) | None for the timer; the health checks are read-only diagnostics |
| ORB-020 | Dropbear as an independently managed second SSH transport | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 8 follow-up | Unit/key/port/rollback, handler attribution, quota termination, migration 9 and backup inclusion are tested (`tests/test_dropbear.py`). No booted Ubuntu guest with `dropbear-bin`, real password login or live Dropbear quota disconnect was available | A disposable Ubuntu 22.04/24.04 host with Dropbear installed; there is no per-account Dropbear connection limit |
| ORB-021 | Tunnel-only SSH policy and the loopback UDP gateway | `IMPLEMENTED BUT NOT FULLY VERIFIED` | Production integration follow-up | Unit tests cover the `Match Group` drop-in, validate-and-restore behaviour, `udpgw` IPv4/IPv6 framing and an end-to-end UDP echo through the gateway; a self-signed bootstrap certificate is generated with the real OpenSSL. No booted Ubuntu host was available for a real `ssh -N` tunnel or a gaming/call client | Needs a disposable Ubuntu 22.04/24.04 host for a real tunnel-only login and a UDP client test |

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

Those Phase 8 initial checks used the development host (Amazon Linux 2023) with
real `sshd`, real Nginx and real OpenSSH clients. The booted Ubuntu rerun is the
release-gate section below; it was run after this table was written.

## Phase 8 release-gate update (2026-12-18)

The release-gate run used disposable booted Ubuntu 22.04.5 and 24.04.3 QEMU
guests with real `sshd`, Nginx, the relay unit and Xray 26.11.9 under systemd.
Both guests were rebooted. The first relay run exposed a real defect: the unit
used `/usr/bin/python3.12` instead of the venv interpreter because
`relay_python()` followed the venv symlink. The function now keeps
`sys.executable`; a regression test pins it, and the full matrix was re-run and
passed after the fix.

| ID | What changed | Evidence |
| --- | --- | --- |
| ORB-001 | Xray ran under systemd on a booted Ubuntu host; a real VLESS client transferred 4 MiB, the engine was restarted, another 4 MiB was counted (8,389,192 B total), and a 100 B quota suspended the client | Booted Ubuntu 22.04.5 and 24.04.3; `deizzen xray verify` passed; the account and usage were unchanged after reboot and the next sample added 0 |
| ORB-006 | The proxy account create/quota/restart path was repeated on the booted unit | Same guests; a third-party client remains |
| ORB-007 | A real OpenSSH login through Nginx -> relay -> sshd worked before and after reboot; `/orbit` without Upgrade returned 400 and `/` returned 404 | Booted Ubuntu 22.04.5 and 24.04.3 |
| ORB-014 | Nginx started and reloaded through real systemd on both guests; the managed site was included and served the path, and the login path survived reboot | `nginx -t`, `nginx -T`, `systemctl reload nginx`, `/` 404, `/orbit` 400/101, relay login |
| ORB-016 | Added `deizzen ssh-port set` with a backup, `sshd -t`, reload, new-banner and old-port checks and rollback; changed 22 -> 2200 on both booted Ubuntu guests, then added the dedicated 10022 listener. An existing SSH session survived a 2222 -> 2223 change on a real sshd | Booted Ubuntu 22.04.5/24.04.3; existing-session check on Amazon Linux 2023; `tests/test_ssh_port.py` |
| ORB-019 | The health timer fired without a manual command on both booted guests and fired again after reboot (1 -> 2 successful `health`/`timer` rows) | Booted Ubuntu 22.04.5 and 24.04.3 |

The release-gate run did **not** test a third-party HTTP Custom/Android client, an
ACME issuance/renewal, an encrypted or off-host backup, a clean-host disaster
recovery that recreates Linux users/Xray clients, or an external firewall/NAT.
Those gaps are recorded below and in [`VERIFICATION.md`](VERIFICATION.md).

## Production integration update (2026-12-18)

This follow-up did not create a new phase or change the status vocabulary. It
added an explicit setup path for a host that already runs OpenLiteSpeed,
CyberPanel and X-UI:

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-001 | `deizzen provision xray` installs a checksum-verified binary and hardened unit; `xray setup` can then create the managed inbounds | Unit tests for digest mismatch, ambiguous archive, failed binary, unit conflict, restore and API-only configuration. A third-party client and the owner's VPS remain untested |
| ORB-006 | The same installer removes the "binary/config/unit missing" blocker before the lifecycle starts | Lifecycle code is unchanged; a real provisioned engine has not been driven by a third-party client |
| ORB-007 | `deizzen ssh-port ws-add/ws-remove` creates only the dedicated loopback listener; `relay install` now refuses a target that is not listening | Simulated sshd validation/rollback; real relay still needs the owner's host and an HTTP Custom client |
| ORB-010 | At that point the installer did not install Xray/Nginx; the separate `provision` workflow was the explicit setup path and showed conflicts before changes (superseded by the one-command setup follow-up below) | `provision plan` tests; build/install on Ubuntu is unchanged |
| ORB-015 | `deizzen provision tls` discovers Let's Encrypt/acme.sh/DEIZZEN pairs, validates them and updates managed Xray inbounds; ACME issuance/renewal was still absent in this phase (a certbot wrapper was added in the later follow-up) | Certificate tests with a supplied reading; no ACME run |
| ORB-016 | The dedicated SSH-WS listener is added with `sshd -t`, reload, both-listener verification and rollback, without changing the direct SSH port | New simulated tests; a live second-listener change remains to be repeated on the owner's host |
| ORB-014 / ORB-003 | No change to the managed Nginx site or sample-time quota enforcement | Existing limitations remain |

The production setup guide is [`PRODUCTION_SETUP.md`](PRODUCTION_SETUP.md). It
does not claim that the owner's Contabo VPS, DNS, firewall or CyberPanel reverse
proxy was modified.

## Production repair update (2026-12-18)

This update added a one-command pinned Xray download, live inbound activation
through `adi`, per-protocol `--port`, distinct proxy defaults, and listener
evidence in the dashboard and `xray status`. It also fixed case-preserving
usernames and the single visible password prompt in account creation. It does
**not** close ORB-001, ORB-006 or ORB-016: the owner's VPS, the systemd unit and a
third-party client were not available. The new evidence is in
[`VERIFICATION.md`](VERIFICATION.md#production-repair-update-2026-12-18).

| ID | What changed | Evidence | Status unchanged because |
| --- | --- | --- | --- |
| ORB-001 | Pinned download and live inbound activation; default proxy ports no longer collide | Real Xray 26.11.9 `adi`/`lsi`/stats check on high ports; `tests/test_xray_install.py`, `tests/test_xray_setup.py` | Third-party client, shared-address disconnect and booted systemd engine remain |
| ORB-006 | `xray setup` now activates the live engine and rolls back a failed listener | Real adi check; command-level rollback tests | No third-party client connection was made |
| ORB-007 | The relay now accepts the `CONNECT host:port` payload as well as the WebSocket path; the CONNECT target is validated but never dialled | Real OpenSSH login through the CONNECT tunnel to a real sshd | A third-party HTTP Custom/Injector app was still not driven |
| ORB-016 | `xray setup --port` moves one inbound and refuses a used port; `relay set-port` can establish the first public port instead of requiring an existing one | Unit tests plus real listener check | CyberPanel/OpenLiteSpeed/NAT routing was not touched |

## Client configuration and ACME follow-up (2026-12-18)

This follow-up added two production-facing pieces without changing the Phase 1-8
account, Xray, relay or timer behaviour.

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-006 | A proxy receipt now embeds a complete Xray/v2ray client JSON, and `deizzen client-config <user> --protocol <p> --output <path>` writes the same document as a 0600 file. Trojan uses the protocol's `servers` block (password, port, SNI, transport, path); VLESS/VMess use `vnext` with the UUID. The viewer role is denied `secret:read`. | Unit tests parse the JSON for all three protocols, check the WS/TLS fields, the Trojan password, mode 0600, symlink/overwrite refusal and the audit row. No third-party client imported it |
| ORB-015 | `deizzen tls issue --email ... --webroot ...` and `deizzen tls renew` drive the host's certbot webroot challenge, then validate and deploy the pair. `--staging` never deploys an untrusted certificate; a missing certbot or invalid email/services fail before any host change. (The standalone challenge was added in the later follow-up.) | Simulated command tests only; no public CA, DNS-01 or live HTTP-01 challenge was run. ORB-015 stays partial |
| ORB-010 | The installer completion report now prints the effective primary domain, including the preserved domain on an upgrade, instead of only the config path. | `tests/test_installer.py` asserts both a fresh install and an upgrade; the domain prompt itself was already present |

## ORB-020 - Dropbear second SSH daemon

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`.

**What exists today.** `deizzen dropbear install` installs a DEIZZEN-owned
`deizzen-dropbear.service` on its own port (default 2222), creates one Ed25519
host key in `/etc/deizzen/dropbear` with mode 0600, writes an environment file and
verifies the listener's Dropbear banner. `status`, `restart`, `set-port` and
`remove` are available, and `deizzen setup --dropbear` / `scripts/install.sh
--with-dropbear` install it from the normal setup path. It refuses a distribution
Dropbear service, a busy port or an invalid existing host key. The same Linux
account, password, expiry and suspension apply, and the receipt/status state that
Dropbear has no per-account simultaneous-session limit.

Bandwidth uses the existing kernel `ss`/`tcp_info` source. The root-owned
Dropbear handler is mapped through its managed shell child, stored as transport
`dropbear` in migration 9, and charged to the same account and quota as SSH.
Quota suspension signals the handler, ending its established connection.
Forwarding-only handlers without a managed child are reported as unattributed,
not guessed. Backup/restore includes the host key and environment file.

**Verified here.** Unit tests for host-key creation/validation, unit and
environment rendering, fixed/relative port selection, distribution-service
refusal, busy-port refusal, restart rollback, status honesty, handler mapping,
quota termination, migration 9 row preservation, backup inclusion and the
missing per-account limit. These are simulated; no real Dropbear binary was
installed in this environment.

**Remaining verification.** A real `dropbear-bin` daemon on booted Ubuntu
22.04.5 and 24.04.3 with a real password login, a real Dropbear transfer and a
live quota disconnect; a reboot with the unit enabled; and a distribution-host
coexistence check (OpenSSH, relay, Xray, CyberPanel/X-UI). Until then the row is
not closed. There is no per-account Dropbear connection limit; that limitation
is intentional and reported, not a missing code path.

## ORB-001 - Trojan, VLESS and VMess bandwidth accounting

**Status:** `IMPLEMENTED BUT NOT FULLY VERIFIED`.

**What exists today.** Every proxy account has one stable engine identity
(`xray_account_map.email`). `proxy_usage.record_xray_sample` reads the Xray
StatsService through the official `xray api statsquery` command on loopback,
matches each `user>>><email>>>traffic>>>uplink/downlink` counter to exactly one
ORBIT account, and stores the cumulative baseline in `xray_counters`. A repeated
sample adds zero; a counter that goes backwards is counted from zero; a changed
engine identity from `statssys` uptime makes the next counter count in full even
after an Xray restart. A start-epoch drift of up to two seconds is treated as
the same engine, because `Uptime` has whole-second resolution; recounting the
whole counter on a clock tick would inflate usage without traffic. The result
is written to `usage_daily` and the account quota counters with the protocol
dimension intact. Quotas use the same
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

**Release-gate recheck (2026-12-18).** Xray 26.11.9 ran under systemd on booted
Ubuntu 22.04.5 and 24.04.3. `deizzen xray verify` passed; a real VLESS client
transferred 4 MiB (4,194,596 bytes stored), `systemctl restart deizzen-xray`
then a second 4 MiB took the account to 8,389,192 bytes with no replay, and a
100 B quota suspended the live client. The account and usage were unchanged
after reboot and the first post-boot sample added 0.

**Remaining.**

1. Test with at least one third-party VLESS/VMess/Trojan client; an Xray client
   proves the protocol and the counters, not another vendor's app.
2. An established proxy connection is closed with a targeted `ss -K` when its
   source address belongs to that identity alone. A shared address is left alone
   and reported, a UDP/QUIC session has no TCP socket to close, and a hidden
   engine client not in the online map cannot be ruled out as a sharer. The
   cutoff is still at sample time, not byte-exact.

**Phase and dependencies.** The implementation is Phase 4; the booted Ubuntu
recheck was Phase 8. The remaining work depends on a third-party client and an
explicit decision on the established-session limitation.

**What closes it.** A real third-party client has an observed result on both
Ubuntu targets, and the established-session limitation is either solved without
collateral impact or accepted explicitly.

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
traffic can overshoot between samples. The release gate measured 0.50 MiB at
1 s, 1.08 MiB at 2 s and 4.84 MiB at 5 s for a 1 MiB/s SSH transfer; the
guarantee is still sample-time, not byte-exact.

**What exists today.** `deizzen usage sample` reads the kernel counters, stores
the delta, and then `quotas.enforce` locks an account whose measured usage has
reached its quota. Open sessions of that account are terminated. The audit detail
now records the measured overshoot and the time since the previous sample. A
release-gate run used an 8 MiB quota at 1 MiB/s: 0.50 MiB over at 1 s,
1.08 MiB at 2 s and 4.84 MiB at 5 s; 12 MiB at 4 MiB/s measured 1.29 MiB over
at 1 s. The SSH-WS listener measured the same 0.50 MiB at 1 MiB/s/1 s. The
earlier 2 MiB/1 s run stored 3,154,230 to 3,154,266 bytes (about 1.008 MiB over)
three times. A booted Xray run with a server-side 1 MiB/s source measured
4.4-5.0 MiB over an 8 MiB quota; the guest's slow sampler makes that a
sample-time illustration, not a rate guarantee. This is real enforcement, but it
is **not** a byte-exact cutoff:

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
   at that interval was not saturated; the measured points stop at 5 s and the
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
   link rate; report the observed points (done for SSH at 1/2/5 s and 1/4 MiB/s,
   and for Xray at a slow booted guest), not a theoretical promise. The 60 s
   default remains unmeasured.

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

**Release-gate recheck.** The 2026-12-18 guests had a real Xray 26.11.9 unit and
a VLESS client. The collector sampled the Xray counters, the account grew to
8,389,192 bytes, and a post-reboot sample added 0. The timer itself is complete;
the remaining Xray/client gap is ORB-001/ORB-006, not this timer.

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

**Remaining.** The Phase 6 reboot matrix covered SSH accounting. The release
gate repeated it with a real Xray unit: the account and usage row were
byte-identical after reboot, Xray restarted under systemd, and the first
post-boot sample added 0. Only third-party clients remain (ORB-007).

**Phase and dependencies.** Phase 6. No blocker remains for the SSH ledger,
quota/expiry state or the timer. The reboot evidence comes from disposable QEMU
guests, not a production VPS.

**What closes it.** The reboot matrix has been run on both Ubuntu targets and
every check above has an observed result. A process restart is still reported
separately and is not used as reboot evidence.

## ORB-017 - DNS plugin, UMS, Shadowsocks and multi-server profiles

**Status:** `BLOCKED`. This is a scope/definition blocker, not a code defect.

**Why it is blocked.**

* "DNS plugin" and "UMS" are names without a defined protocol, authentication
  method, server component, client application, identity or usage source. The
  master specification explicitly says not to invent them. A menu entry without
  a real service behind it would be the fake functionality the project forbids.
* Shadowsocks is named in the reference document but not in the final supported
  set (SSH, SSH-WS, Trojan, VLESS and VMess). Whether it belongs in ORBIT, which
  engine would own it, and how its traffic would be attributed are undecided.
* Multi-server profiles conflict with the current single-VPS, local-root
  architecture. They would need remote transport and authentication, per-server
  identity and conflict handling, a separate database scope, and a disposable
  second host. None of that is authorised or specified.

**What resolves it.** A written protocol definition for each family (server,
authentication, client, identity, accounting source and quota/connection-limit
behaviour), an explicit owner decision on Shadowsocks and multi-server, and a
disposable test environment with the real services. Until then it stays blocked
and no menu entry is added.

**Release impact.** None for the single-VPS SSH/Xray scope delivered by v0.8.0.
It becomes a release blocker only if the owner requires these integrations in
the same release.

## Carried open work

The following rows are also unfinished. They stay in this register so the five
items above do not become the only visible backlog.

| ID | Requirement | Status | Phase | Required next step |
| --- | --- | --- | --- | --- |
| ORB-006 | Trojan, VLESS and VMess account lifecycle (create, renew, suspend, activate, delete, client configuration) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, rechecked in 7/8 | Real Xray engine lifecycle passed, including config validation, rollback and API verification; the Xray unit, create and quota suspension were repeated on booted Ubuntu. A third-party client remains |
| ORB-007 | SSH-WebSocket relay and the Nginx/HTTP Custom payload verification | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 4, implemented in 8 | Relay and real SSH login through it are proven on booted Ubuntu, including after reboot; a real HTTP Custom client remains, and both payloads stay reference-only until that test passes |
| ORB-008 | Welcome message management with preview, apply and per-client support notes | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 5, implemented in 8 | Managed banner applied and displayed on a real SSH login; proxy clients cannot show it, and no third-party SSH app was driven |
| ORB-009 | DNS check after a domain change (does the domain resolve to this host?) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Resolving, matching and mismatch reporting are implemented; a real public DNS change is still the verification step |
| ORB-010 | Installer with OS preflight, dependency checks, free-port selection and the domain prompt | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7, extended in 8 | Core tree installed end to end on Ubuntu 22.04.5 and 24.04.5 filesystems. The full one-command path (packages + Xray + relay + timers) is covered by tests and a temporary-root install; run it on a clean booted Ubuntu before closing |
| ORB-011 | Backup and restore with manifest, checksum, safe restore and rollback | `IMPLEMENTED BUT NOT FULLY VERIFIED` | 7 | Archive, verify, safety copy and rollback restore are done; add archive encryption/off-host copy and a clean-host disaster rehearsal |
| ORB-012 | Administrator authentication, roles and backend permissions | `IMPLEMENTED AND VERIFIED` | 7 | Backend roles, sessions and audit are proven; optional MFA or a sudoers split would be a new requirement, not a gap in this one |
| ORB-013 | Proxy session monitoring, forced disconnect and per-account proxy connection limits | `PARTIALLY IMPLEMENTED` | 5 | Real sessions are read and a unique-address identity is disconnected; a shared address is refused. A per-account connection limit is still unsupported by the selected Xray API |
| ORB-014 | Nginx integration and safe reload | `IMPLEMENTED AND VERIFIED` | 4, implemented in 8 | Real Nginx accepted and included the site, `/` was 404, `/orbit` refused a plain GET, a real SSH login passed through, `systemctl reload nginx` ran on booted Ubuntu, and the service survived reboot |
| ORB-015 | TLS certificate lifecycle | `PARTIALLY IMPLEMENTED` | 4, implemented in 8 | Dates, key match, chain and deployment are implemented; `tls issue`/`tls renew` wrap certbot's webroot or standalone challenge and `setup` publishes the engine-readable copy. No live public-CA run or DEIZZEN renewal timer yet |
| ORB-016 | Port conflict detection and safe port changes | `IMPLEMENTED AND VERIFIED` | 7, relay/SSH in 8 | Relay and SSH port changes both check the target, back up, validate, reload, verify the listener/banner and roll back; 22 -> 2200 was run on booted Ubuntu, and an existing SSH session survived a real reload. Socket-activated hosts are refused with clear instructions |
| ORB-017 | DNS plugin, UMS, Shadowsocks and multi-server profiles | `BLOCKED` | 6 | Agree the protocol, authentication and scope first; do not add a menu entry without a real service behind it |
| ORB-018 | Update management | `PARTIALLY IMPLEMENTED` | 7 | The versioned-venv upgrade and database safety copy exist; a real version-to-version update, health gate and rollback are still missing |
| ORB-019 | Scheduled expiry and health runs | `IMPLEMENTED AND VERIFIED` | 7/8 | The health timer fired automatically on booted Ubuntu 22.04.5/24.04.3, recorded a `health`/`timer`/`success` row, and fired again after reboot; the expiry sweep stayed idempotent |

## What this register does not do

It does not install a protocol engine, create a systemd unit, or mark a phase
complete. It records the work and the evidence that will be required. The current
implementation is the Phase 8 state described in
[`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md). ORB-002, ORB-004, ORB-005,
ORB-012, ORB-014, ORB-016 and ORB-019 are closed on the evidence named above.
ORB-010's core installer is proven, but the new full component path still needs a
clean booted Ubuntu run.
ORB-001 and ORB-006 now have booted Ubuntu Xray evidence but stay open until a
third-party client is tested. ORB-007 is implemented and exercised with a real
SSH client through Nginx and the relay but still needs a real HTTP Custom/HTTP
Injector run. ORB-011 still lacks encryption/off-host copy and host
reconstruction; ORB-015 has a certbot wrapper but no live CA run; ORB-017 remains
blocked on scope definitions.

## One-command setup follow-up (2026-12-18)

This follow-up made `scripts/install.sh` a complete first-run path: it installs
the distribution packages by default, chooses free ports from real listeners,
asks for the domain, and calls `deizzen setup --xray --relay --schedule`.
`deizzen setup` installs the pinned Xray engine, publishes the certificate pair
for the unprivileged engine, creates the inbounds, adds the relay listener and
installs the timers, in dependency order. A failed component is reported and
does not hide the others.

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-010 | Installer is now the one-command path for the optional components as well as the core tree; it no longer needs PyYAML before the venv exists; it selects free ports and reports DNS, internet and firewall state | `tests/test_installer.py`, `tests/test_bootstrap.py`; a real temporary-root install built the venv, config, database and launcher and rendered the dashboard. A fresh booted Ubuntu run of the new full path was not available in this container, so the previous Ubuntu tree evidence remains the core OS proof; the status is therefore `IMPLEMENTED BUT NOT FULLY VERIFIED` for the full path |
| ORB-015 | `--acme-standalone` was added to `tls issue`; `deizzen setup --acme-email` uses it (or a supplied webroot), then publishes the key into `/etc/deizzen/tls` with group read for `deizzen-xray`; `tls renew` republishes when the configured paths are in that store | `tests/test_acme.py` and `tests/test_certificates.py` cover the standalone argv, busy-port refusal, publication modes and the engine group. No public CA was contacted |
| ORB-001 / ORB-006 / ORB-007 | The setup path uses the existing Xray, relay and lifecycle commands; it does not change their accounting or termination rules | The real Xray 26.11.9 download/configuration run is recorded in `VERIFICATION.md`; a third-party client and the booted systemd unit remain outstanding |
| ORB-003 | Unchanged: enforcement is still at sample time | No new overshoot claim |

## Final Nginx and CI correction (2026-12-18)

This pass corrected the three CI test failures without changing any requirement
status.

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-010 | This CI correction did not change installer behaviour. The CI workflow now installs Nginx before pytest, and the current-tree temporary-root install was repeated with a real venv and pip | 1011 tests pass on Python 3.10.22/3.12.16 with Nginx 1.30.7; temporary-root install reached schema 8, saved the domain and selected ports, and `installer verify` returned 4/4 PASS. The status stays `IMPLEMENTED BUT NOT FULLY VERIFIED` because the full package + Xray + relay + timer path was not run on a booted Ubuntu 22.04/24.04 host |
| ORB-014 | `deizzen nginx status` now reports a missing Nginx binary as an unavailable configuration instead of exiting with only the backend error; `apply` still refuses to claim success | All eight tests in `tests/test_nginx.py` pass: three exercise real Nginx (site acceptance, include check, rollback), one simulates the missing binary, and four cover rendering/TLS without Nginx. ORB-014 remains `IMPLEMENTED AND VERIFIED` for the managed-site scope |
| Others | No status change | ORB-001/003/006/007/008/009/011/013/015/018 keep their recorded gaps; ORB-002/004/005/012/016/019 remain verified; ORB-017 remains blocked |

GitHub Actions was not observable from the sandbox, so this section does not
claim that CI is green. It records that the workflow now supplies the binary the
tests require and that the suite passes locally on both supported Pythons.

## Installation repair (2026-12-18)

The preceding follow-up reported four fixes found by a booted Ubuntu install,
but that working tree was never committed: the repository at `320b661` still had
all four defects. They were re-implemented with regression tests; no requirement
status was changed.

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-010 | The venv and pip steps now carry a 900-second command deadline instead of the 60-second default; `deizzen setup --relay` installs the relay unit instead of calling `set-port` with the port it already has; a receipt with no active `Port` line asks `sshd -T` for the effective port | `tests/test_run.py`, `tests/test_installer.py`, `tests/test_bootstrap.py`, `tests/test_commands.py`; a real `sshd -T` on a comment-only config reported `port 22`. The full one-command install on a booted Ubuntu host is still unverified, so ORB-010 stays `IMPLEMENTED BUT NOT FULLY VERIFIED` |
| ORB-016 | On a socket-activated host the relay's loopback listener is written to a managed `ssh.socket.d/99-deizzen-ssh-ws.conf` drop-in and verified after the restart; the main SSH port still refuses socket activation. A failed restart restores the previous drop-in | `tests/test_ssh_port.py` covers add/remove, an unmanaged file, a busy port and rollback; `systemd-analyze verify` accepted the drop-in shape on systemd 252. No booted `ssh.socket` guest was available, so the socket path remains simulated |


## Post-installation setup fix (2026-12-18)

A real Ubuntu 22.04 install completed the core tree but failed the requested
Xray, relay and timer components. The fixes and their evidence are in
[`VERIFICATION.md`](VERIFICATION.md#post-installation-component-setup-fix-2026-12-18).

| ID | What changed | Evidence / remaining gap |
| --- | --- | --- |
| ORB-010 | `scripts/install.sh` now establishes an administrator session before component setup (`whoami --check`, interactive `login`), adds missing `ssh_ws_port`/`ssh_ws_listener_port` to a preserved old configuration without rewriting it, asks before replacing a differing domain, and skips the dashboard with a recovery command on failure | New tests in `tests/test_installer.py`, `tests/test_bootstrap.py` and `tests/test_cli.py`; `bash -n scripts/install.sh`. No booted Ubuntu run in this environment |
| ORB-012 | Setup authorization is checked once before any component is touched; an owner/admin session is required when an administrator exists, and operators/viewers are refused with the missing permission | `tests/test_bootstrap.py` administrator, owner and operator cases; the backend `auth.require` path is unchanged |
| ORB-016 | Missing relay ports are chosen from real listeners or explicit `--ssh-ws-port` values and a busy explicit port is refused; existing values are never overwritten | `tests/test_installer.py` backfill, dry-run, preservation and occupied-port tests |

This fix does **not** close ORB-010: the full one-command install still needs a
booted Ubuntu 22.04/24.04 run with the three components actually started.

## Installer and relay compatibility update (2026-12-18)

This follow-up kept every ID and status. It fixed the installer/setup deadlock
and the relay's handling of HTTP Custom-style payloads; those changes strengthen
ORB-007 and ORB-010 but do not close their third-party-client or booted-Ubuntu
gaps.

| ID | What changed | Evidence | Why the status is unchanged |
| --- | --- | --- | --- |
| ORB-007 | The relay accepts a WebSocket upgrade with or without `Sec-WebSocket-Key`, and after `101` forwards raw `SSH-` bytes as well as RFC 6455 masked frames. `relay configure` sets the public port, loopback listener, bind and path with rollback | Real relay listener plus a loopback SSH target: unframed payload with and without a key, masked frames, ping and refusal tests in `tests/test_relay.py` | No HTTP Custom/HTTP Injector/Android client was driven |
| ORB-010 | Installer mode lets the root installer provision components and change the domain without an impossible login; setup backfills missing SSH-WS and Xray port keys; a disabled TCP forwarding policy is reported | `tests/test_bootstrap.py` (installer authorization, backfill), `tests/test_commands.py` (relay configure), `bash -n scripts/install.sh` | No clean booted Ubuntu one-command component install |
| ORB-001 | Xray setup now adds a `freedom` outbound with `UseIPv4` by default, and uncertificated VLESS/VMess inbounds use plain WebSocket so a client can be tested before TLS | `tests/test_xray.py` outbound and plain-WebSocket tests; `xray run -test` was not re-run against a live engine in this pass | A third-party client and live engine remain unverified for this path |
| ORB-016 | The forwarding policy and firewall port list are now visible in `deizzen diagnose`; a login that cannot tunnel is a failure, not a green status | `tests/test_diagnostics.py` | External firewall/NAT remains outside DEIZZEN |


## Production integration follow-up (2026-12-19)

This pass closed the one-command installation and real-client gaps without
touching a production VPS.

| Area | What changed | Evidence |
| --- | --- | --- |
| Installer | `scripts/install.sh` now asks only for the primary domain, installs the full package set, detects the host timezone, auto-upgrades an existing tree, removes only a stock sole Nginx default site, and runs `deizzen setup --all`. Root `deizzen setup` is audited as `root` instead of deadlocking on a missing session | `tests/test_installer_shell.py`, `tests/test_installer.py`, `tests/test_cli.py`; the shell was syntax-checked with `bash -n` |
| Ports and configuration | Relay/nginx/Xray ports are chosen from real listeners; missing keys are backfilled into a preserved `deizzen.yaml`; an explicitly supplied domain is written on upgrade; Nginx has its own `nginx_port` and no longer forces the relay to loopback | `tests/test_installer.py`, `tests/test_config.py` |
| Relay | Accepts WebSocket upgrades with or without a key, HTTP/1.0, duplicate headers and non-numeric `CONNECT host:GET` targets; answers a two-stage CONNECT + GET instead of leaking headers to sshd; per-address cap; ACME challenge files can be served while the relay owns port 80 | `tests/test_relay.py` (34 tests including raw, two-stage and per-IP) |
| Security | Xray routing blocks private/metadata addresses and protects the loopback API; `deizzen-xray` is reserved; customer accounts can join a tunnel-only group; fail2ban jail is installed; login brute force is rate-limited from the persistent audit trail; welcome banner drop-in sorts before the tunnel match block | `tests/test_xray.py`, `tests/test_validation.py`, `tests/test_auth.py`, `tests/test_tunnel.py` |
| UI | Added `theme.py` with the documented Cyber-Blue palette, rounded frames, width maths, solid bars and a 256-colour fallback; every screen renders through it | `tests/test_theme.py`, `tests/test_console.py` |
| TLS | No public certificate is required to finish: a self-signed pair is generated when ACME is not possible, and a webroot challenge can pass through the relay. Public CA issuance is still unverified | `tests/test_certificates_bootstrap.py` |
| UDP gateway | `deizzen-udpgw.service` provides a loopback UDP gateway using the BadVPN framing; setup installs it with the rest of the stack | `tests/test_udpgw.py` |

The full suite on this change: 1087 passed and 8 skipped on Python 3.10.17 and
3.12.16. The skips are the real-Nginx tests, which need `/usr/sbin/nginx`;
GitHub Actions installs Nginx and runs them. No booted Ubuntu host, public ACME
issuer, third-party Android client or production VPS was available.
