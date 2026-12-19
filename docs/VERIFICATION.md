# Verification record and how to repeat it

This page records what was actually executed, on which machine, and how to run
the same checks again. The rule from `AGENTS.md` applies throughout: a feature is
only "verified" when the check ran and its result was seen.

## What is proven

| Claim | Proof | Where it ran |
| --- | --- | --- |
| DEIZZEN creates, renews, suspends, activates, re-passwords, expires and deletes real Linux accounts | `getent passwd`, `chage --list`, `getent shadow` before and after each step; home directory and limits entry gone after delete | Amazon Linux 2023, and a real Ubuntu 22.04.5 root filesystem |
| A stored limit is enforced by PAM at login | second `ssh` session refused with `There were too many logins for '<user>'` (exit status 254); limit 2 refused the third session; removing the limit let the next session through | Amazon Linux 2023, Ubuntu 22.04.5, Ubuntu 24.04.5 |
| The password on the receipt is the real one | the printed password authenticated a real `ssh` login | all three hosts |
| Detection follows the distribution's PAM chain | Ubuntu ships `session required pam_limits.so` in `/etc/pam.d/sshd`; the Red Hat family reaches it through `session include password-auth`; both are detected, a non-session include is not | unit tests plus the three hosts |
| Ubuntu 22.04 and 24.04 compatibility | 1011-test suite on Python 3.10.22/3.12.16 with Nginx 1.30.7 (996 passed with 3 Nginx-test failures before the correction); the 797-test Phase 7 suite also passed on the distro Pythons. `deizzen diagnose`, account lifecycle, PAM enforcement, systemd 249/255 validation, and booted systemd runs with relay, Nginx, Xray, timers, port change and reboots | Ubuntu base images and booted QEMU guests, 22.04.5/24.04.3; the booted guests ran scripted operational checks, not the full suite |
| No password reaches a log, the database or a command line | `grep` over `application.log` and `audit.log` after a full lifecycle | development host |
| Per-account bandwidth is measured, not estimated | a real 4 MiB transfer attributed to the right account to the byte (`bytes_acked:5681942` stored as `5681942`), a second sample adding `0 B`, unrelated connections excluded | Ubuntu 22.04.5 with a real `sshd` and client |
| An exhausted SSH quota really stops the account | quota 1 MiB -> `1 suspended`; `/usr/sbin/nologin`, locked password, both open sessions terminated, next login `Permission denied` (exit 5); raise quota + `activate` restored login | Ubuntu 22.04.5 |
| Xray proxy accounts are real engine clients | setup, config validation, add/remove via the HandlerService, `inbounduser` verification, and create/suspend/activate/renew/delete for Trojan, VLESS and VMess | Xray 26.11.9 on the development host |
| Proxy traffic is measured per identity | three real Xray clients fetched a known HTTPS page; StatsService reported each identity separately and the ledger stored the exact deltas; a replay added zero | Xray 26.11.9 on the development host |
| An Xray restart does not corrupt accounting | after restart the counter was `32256` down / `5226` up; the sample stored that full amount because the `statssys` uptime identity changed, instead of subtracting the old baseline | Xray 26.11.9 on the development host |
| Revoking a proxy client works | after removing the VLESS user the next VLESS connection failed while a VMess client still returned HTTP 200 | Xray 26.11.9 on the development host |
| A proxy identity's established sessions can be closed | `deizzen disconnect alice --protocol vless` closed the VLESS socket (`1 established socket(s) closed`, engine count 0) while the VMess socket from another address stayed established; a fresh VLESS request returned 200 | Xray 26.11.9, two clients in separate network namespaces |
| A quota suspension closes the exhausted proxy socket | `usage set bob 1M` + `usage sample` suspended bob (`16.1 MiB over quota`), closed one socket and refused the next VMess request (`000`); a fresh VLESS request still returned `200` | Xray 26.11.9 |
| A shared source address is refused | alice and carol both online from `10.200.0.2`; `disconnect alice` reported `1 shared address(es) left alone`, closed no socket and both stayed online | Xray 26.11.9 |
| SSH-WS and direct SSH are separate ledger rows | a real sshd on ports 2222 and 10022, one session each: rows `ssh 1,421,349 down / 3,045 up` and `ssh-ws 2,835,321 down / 3,981 up` for one account; a second sample added `0 B`; both count against one quota | Development host, real sshd and SSH clients |
| Quota overshoot is measured, not assumed | 8 MiB quota at 1 MiB/s: 0.50 MiB over at 1 s, 1.08 MiB at 2 s, 4.84 MiB at 5 s; 12 MiB at 4 MiB/s: 1.29 MiB over at 1 s and 0.49 MiB at 2 s; the SSH-WS listener at 1 MiB/s/1 s measured the same 0.50 MiB. The earlier 2 MiB/1 s run measured about 1.008 MiB on three attempts. Enforcement is at sample time. | Development host, real sshd and SSH clients; SSH-WS on a separate sshd listener |
| The safe SSH port change is validated and reversible | `ssh-port set` on booted Ubuntu changed 22 -> 2200, `sshd -t` accepted the file, the service reloaded, the new SSH banner was read on 2200, the old port closed and a backup was written; an existing SSH session answered a command across the change | Booted Ubuntu 22.04.5 and 24.04.3; existing-session check on Amazon Linux 2023 with a real sshd |
| Relay, Nginx, Xray, health timer and timers survive a real reboot | booted guests: relay unit, Nginx, Xray unit, collector, expiry and health timers active after reboot; a real SSH login through Nginx -> relay -> sshd still worked; VLESS account state and 8,389,192 bytes of usage were byte-identical; a post-boot sample added 0; health timer recorded a second run | Booted Ubuntu 22.04.5 (systemd 249.11) and 24.04.3 (255.4) QEMU guests, real reboot |
| Xray runs under systemd on a booted Ubuntu host | `deizzen xray verify` passed; a real VLESS client transferred 4 MiB (4,194,596 bytes); after `systemctl restart deizzen-xray` a second 4 MiB transfer took the account to 8,389,192 bytes with no replay; a 100 B quota suspended the live client | Booted Ubuntu 22.04.5 and 24.04.3 guests with Xray 26.11.9 under systemd |
| The relay unit starts with the venv interpreter | the first booted run found the unit had `/usr/bin/python3.12` and failed with `ModuleNotFoundError: deizzen`; `relay_python()` now keeps `sys.executable` instead of following the venv symlink, and the regression test passes | Found on booted Ubuntu; fixed and re-run on both guests |
| Generated systemd units are valid | `systemd-analyze verify` exited 0 for all six generated units: collector, expiry and health service/timer pairs | Ubuntu 22.04.5 (systemd 249.11) and Ubuntu 24.04.5 (systemd 255.4) root filesystems |
| The sampler timer actually fires | `deizzen schedule install` made both timers active; `systemctl list-timers` showed the next collector run, and `maintenance_runs` gained `source=timer` rows without a manual command | Booted Ubuntu 22.04.5 and 24.04.5 guests with systemd PID 1 |
| A missed run is caught up | stopping the collector timer for 20-25 seconds left the run count unchanged; starting it again produced the missed run once (`Persistent=true`) | Booted Ubuntu 22.04.5 and 24.04.5 guests |
| A failed run is recorded and recovery works | renaming `/usr/bin/ss` produced a `failed` run with `Usage sampling unavailable: 'ss' is not installed on this host`; restoring it produced the next successful run | Booted Ubuntu 22.04.5 and 24.04.5 guests |
| Disable, re-enable, interval change and removal | disabled timer was inactive; enable made it active; `interval 30s` rewrote `OnCalendar=*-*-* *:*:0/30`; remove deleted only the four units (the Phase 6 set) and left the database and account rows intact | Booted Ubuntu 22.04.5 and 24.04.5 guests |
| A real reboot preserves the ledger and timers | after reboot on 22.04.5 the schema, SSH usage row, quota-suspended account, run history and timers were intact; new timer runs resumed and the day total grew only by new traffic (5,613,218 / 8,431 bytes). On 24.04.5 a suspended account and its usage row survived, and the timer resumed; an expired account stayed expired after a third boot | Booted Ubuntu 22.04.5 and 24.04.5 guests, real reboot of each machine |
| The host timezone is checked, not assumed | diagnostics reported `configured UTC; host Etc/UTC (/etc/localtime symlink)` as OK; temporarily setting `timezone: Europe/Berlin` produced a WARN naming both zones and the automation screen showed the same mismatch; restoring UTC returned OK | Booted Ubuntu 22.04.5 and 24.04.5 guests (`deizzen diagnose`) |
| Timezone detection degrades safely | unit tests cover UTC aliases, a non-UTF-8 `/etc/timezone`, missing and dangling `/etc/localtime`, a copied localtime that matches `/etc/timezone`, and one that does not (reported as unknown, never a false match) | `tests/test_diagnostics.py` |
| Every sampling interval is a valid calendar | `systemd-analyze calendar` accepted 15s, 30s, 1m, 2m, 5m, 10m, 15m, 30m, 1h and the daily 00:15 expression | Ubuntu 22.04.5 (systemd 249.11) and Ubuntu 24.04.5 (systemd 255.4) |
| Run records and sampling lock | Unit tests run the installer against a simulated systemd, verify install/rollback/removal, assert a second flock holder is refused, and check success/failure/skipped/interrupted run rows | `tests/test_scheduler.py`, `tests/test_commands.py` |
| The installer really installs | `scripts/install.sh` passed preflight, built a venv, installed the package, wrote the launcher/config, migrated schema 8, verified the tree and ran `deizzen diagnose`; a second run with `--upgrade` kept configuration and data | Ubuntu 22.04.5 (Python 3.10.12) and 24.04.5 (3.12.3) base filesystems with systemd binaries but no PID 1 |
| Administrator roles are enforced in the backend | owner bootstrap, `login` created a 0600 session, `backup create` was refused without a session (`no authenticated administrator`), a viewer was refused `backup:create` while `list ssh` still worked, logout removed access | the same two Ubuntu filesystems |
| Backup and restore are real | `backup create` produced a 0600 archive, `list` showed schema/app/secrets, `verify` rechecked every member, `restore latest --yes` kept a safety archive, migrated schema 8 and reported the replaced files | the same two Ubuntu filesystems and `tests/test_backup.py` |
| Xray operational state is checked, not assumed | `deizzen xray verify` reported OK for binary/version, `xray run -test`, managed inbounds, real listener and StatsService; the unit row was `unknown` because the host has no systemd | Xray 26.11.9 on the development host |
| Xray restart continuity (Phase 7 re-run) | sample 1 stored 6.2 KiB, the engine was restarted, sample 2 stored 6.1 KiB; the account total became 12.3 KiB with no negative or replayed bytes. A 1 KiB quota then removed the live VLESS client from the engine and configuration | Xray 26.11.9 on the development host |
| DNS and port checks are passive | `domain check`/`domain set` distinguish match, mismatch and unresolved; `ports check` lists listeners; `xray setup` refuses a port already listening | `tests/test_netcheck.py`, and a real listener check against the running engine |

## Phase 8 release-gate evidence (2026-12-18)

### Environments

| Guest | OS | Kernel | systemd | Python | Role |
| --- | --- | --- | --- | --- | --- |
| 24.04 | Ubuntu 24.04.3 LTS | 6.8.0-155-generic | 255.4-1ubuntu8.19 | 3.12.3 | relay, Nginx, Xray, health timer, port change, reboot |
| 22.04 | Ubuntu 22.04.5 LTS | 5.15.0-208-generic | 249.11-0ubuntu3.23 | 3.10.12 | same matrix |

Both were disposable QEMU 11.0.0 guests (TCG, no KVM) with 2 vCPU, 2 GiB RAM
and no network card. The project was installed from the current tree; real
`sshd`, real Nginx, the generated relay unit and Xray 26.11.9 ran under systemd
as PID 1. The guests were rebooted, checked, and discarded. The development
host used for the SSH overshoot and existing-session checks is Amazon Linux
2023; it is not an Ubuntu compatibility result.

### What the booted guests actually showed

* **Relay.** `deizzen relay install` wrote and started
  `deizzen-ssh-ws.service`; the unit ran with the venv interpreter. A real
  OpenSSH login through Nginx -> relay -> the dedicated sshd listener on 10022
  succeeded before and after reboot. A plain GET to `/orbit` was refused, and
  `/` returned 404.
* **Nginx.** The managed site was accepted by `nginx -t`/`-T`, Nginx reloaded
  through the real `systemctl reload nginx`, and port 443 served the managed
  site. The self-signed certificate was accepted for the test; no ACME
  issuance was involved.
* **SSH port change.** With one active `Port 22`, `deizzen ssh-port set 2200
  --yes` backed up the file, replaced the directive, passed `sshd -t`, reloaded
  `ssh.service`, read the SSH banner on 2200 and observed that 22 had closed.
  A second `Port 10022` was then added for the relay. On 22.04 both listeners
  were present after the reboot. On Amazon Linux, an already open SSH session
  answered a command written to it after the 2222 -> 2223 change, so the reload
  did not terminate the administrator's existing session.
* **Xray.** `deizzen xray setup vless` and a real Xray 26.11.9 unit started;
  `deizzen xray verify` passed. A real VLESS client transferred a 4 MiB file
  (4,194,596 bytes stored). `systemctl restart deizzen-xray` then a second
  4 MiB transfer took the account to 8,389,192 bytes with no replay. A 100 B
  quota suspended the live client and the next request failed. The account,
  usage row and quota state were byte-identical after reboot, and the first
  post-boot sample added 0.
* **Health timer.** The `deizzen-health.timer` was moved to a one-minute test
  schedule; it fired without a manual command (one `health` / `timer` /
  `success` row) and fired again after reboot (1 -> 2).
* **Reboot.** Both guests were rebooted. Relay, Nginx, Xray, collector, expiry
  and health units were active; an SSH login through the relay still worked;
  schema 8, accounts and `usage_daily` were unchanged; the post-boot sample did
  not double count; `deizzen expire` reported `0 suspended`.

The run timestamps in the guest logs are 2026-12-18 03:23:49 UTC (24.04 phase
1), 03:26:33 UTC (24.04 phase 2), 03:27:41 UTC (22.04 phase 1) and 03:30:25 UTC
(22.04 phase 2). Every assertion printed `PASS`, and both guests ended with
`QA_RESULT=PASS`.

### Quota overshoot measured

The sampler is not a byte-exact cutoff. A real SSH client transferred at a
controlled rate while `deizzen usage sample` ran on the stated interval; the
figure is the account's stored bytes at lock time minus the quota.

| Transport | Rate | Interval | Quota | Overshoot |
| --- | --- | --- | --- | --- |
| SSH | 1 MiB/s | 1 s | 8 MiB | 508,606 B |
| SSH | 1 MiB/s | 2 s | 8 MiB | 1,136,590 B |
| SSH | 1 MiB/s | 5 s | 8 MiB | 5,076,850 B |
| SSH | 4 MiB/s | 1 s | 12 MiB | 1,357,610 B |
| SSH | 4 MiB/s | 2 s | 12 MiB | 515,950 B |
| SSH-WS listener | 1 MiB/s | 1 s | 8 MiB | 508,606 B |

The 4 MiB/s / 2 s result is smaller than the 1 s result because the first
sample happened later in that run; the overshoot depends on where the session
is relative to the sample, not only on `rate x interval`. The safe statement is
that a session can send up to the bytes that arrive in one sampling interval
(plus the sample's own duration), and the observed maximum at 5 s was 4.84 MiB.
At the 60-second default this is not a tight bound.

A booted 24.04 Xray run with a server-side 1 MiB/s source measured 4,456,750 B
(1 s) and 5,046,423 B (5 s) over an 8 MiB quota. The guest's sampler process is
slow under TCG, so that run is evidence of the sample-time limitation, not a
rate guarantee. No byte-exact claim is made for any protocol.

### Defects found and fixed

The first booted relay run failed with `ModuleNotFoundError: No module named
'deizzen'`. The generated unit had `/usr/bin/python3.12`, not the venv path:
`relay_python()` called `Path(sys.executable).resolve()`, and a venv `bin/python`
is normally a symlink to the distribution interpreter. The function now keeps
`sys.executable`; `tests/test_relay.py` pins the behaviour. The full relay,
Nginx, Xray, timer and reboot matrix was re-run after the fix and passed.

The SSH port path was then tightened: `ssh-port status` now reports the
socket-activation explanation together with the sshd-config detail instead of
discarding it; a file with no active `Port` but a trailing `Match` block gets the
managed block inserted before `Match` (a `Port` after `Match` would never take
effect); and an unreadable sshd file (including one with non-UTF-8 bytes) or an
unwritable backup directory is reported as a normal command error instead of a
traceback. `tests/test_ssh_port.py` covers these paths.

A release-gate follow-up found a proxy-accounting hazard: `xray api statssys`
reports `Uptime` in whole seconds, and deriving the engine start epoch from
`time.time() - Uptime` flipped the value by one second between polls of a real
Xray 26.11.9 process (`1797574431` / `1797574432`) even though the engine had not
restarted. The collector treated each flip as a new engine and would count the
whole cumulative counter again, inflating usage without traffic. It now treats
up to two seconds of start-epoch drift as the same engine; a restart that moves
the epoch further, or whose counters go backwards, still counts from zero.
`tests/test_proxy_usage.py` covers the drift, the real restart and an empty
identity that appears on a later sample.

### Still not verified

* A third-party HTTP Custom/HTTP Injector/Android client. OpenSSH-over-WebSocket
  is real, but no app was driven (ORB-007).
* ACME issuance/renewal. Only certificate inspection, expiry refusal and
  deployment of an operator-supplied certificate are tested (ORB-015).
* An encrypted or off-host backup and a clean-host disaster restore that
  recreates Linux users or Xray clients (ORB-011).
* A production-like network, external firewall/NAT behaviour and a public DNS
  change (ORB-009/ORB-016).
* A booted socket-activated guest for the relay drop-in. `ssh-port set` refuses
  a main-port change because the socket unit owns that listener. The relay's
  separate loopback listener is now written to a managed `ssh.socket` drop-in
  and covered by simulated tests, but no socket-activated Ubuntu guest was
  booted in this pass.

## Phase 7 evidence (2026-12-17)

### Environments

* **Ubuntu 24.04.5** official base root filesystem, Python 3.12.3, `systemd`
  installed for its binaries but the image was not booted; apt installed
  `python3-venv`, `iproute2`, `openssh-server`, `ca-certificates`, `tzdata` and
  `systemd` for the run.
* **Ubuntu 22.04.5** official base root filesystem, Python 3.10.12, same package
  set and the same non-booted limitation.
* **Amazon Linux 2023 development host**, Xray 26.11.9, for the real engine
  restart and quota test. It has no `ss`, so the SSH sampler correctly reported
  `SSH usage unavailable` during the Xray run; that does not affect the proxy
  counter evidence.

The Ubuntu trees were entered with `chroot`; they share the build host's kernel
and are **not** booted systems. The installer does not need PID 1, but its
`deizzen schedule install` step was not run there. The booted timer evidence is
the Phase 6 QEMU run above.

### Installer

```bash
# inside each Ubuntu base filesystem
cd /opt/src
bash scripts/install.sh --domain panel.example.com --yes
python3 -m deizzen.installer verify
```

Observed: 11 PASS rows (OS, arch, Python, venv, timezone data, privileges,
commands, disk, memory, source, ports), schema 8 created,
`/etc/deizzen/deizzen.yaml` 0600,
`/opt/deizzen/venv` symlink, `/usr/local/bin/deizzen`, and `verify` 4/4 PASS.
The first 22.04 attempt found that the minimal image had no `tzdata`; the
installer now checks it and the package list includes it. A second run with
`--upgrade` kept the configuration and database.

### Administrator roles

```bash
printf 'ownerpw123
' | deizzen admin add owner --role owner --password-stdin
printf 'ownerpw123
' | deizzen login --username owner
deizzen whoami
deizzen logout
deizzen backup create --label denied        # refused without a session
printf 'ownerpw123
' | deizzen login --username owner
printf 'viewerpw
' | deizzen admin add viewer1 --role viewer --password-stdin
printf 'viewerpw
' | deizzen login --username viewer1
deizzen backup create --label viewer        # refused: viewer may not backup:create
deizzen list ssh                            # allowed
```

The session file was `0600`; neither audit rows nor the session contained the
password. A failed login was recorded as `auth.login failed`. The last-owner
protection and the no-administrator bootstrap are covered by
`tests/test_auth.py`.

### Backup and restore

```bash
deizzen backup create --label first
deizzen backup list
deizzen backup verify
deizzen backup restore latest --yes
```

`create` reported the archive path, checksum, schema 8 and `secrets: included`;
`verify` checked 2 files and reported `valid`; `restore` wrote a safety archive,
replaced the database and configuration, migrated and reported 0 accounts (the
test database was empty) and the audit rows. The archive and sidecar were 0600.
The round-trip with accounts, settings and audit history is covered by
`tests/test_backup.py`.

### Xray

```bash
deizzen xray setup vless
deizzen xray verify
deizzen create vless -u testvless -e 30d -q 1G
curl -x socks5h://127.0.0.1:10808 https://example.com -o /dev/null
deizzen usage sample
kill <xray-server-pid>; xray run -config /tmp/xraytest/config.json &
deizzen usage sample
deizzen usage set testvless 1K --protocol vless
deizzen usage sample
```

`xray verify` reported 7 OK (binary, version, config, `xray run -test`, managed
inbounds, listener, StatsService) and 1 UNKNOWN (service unit: no systemd). The
two samples stored 6.2 KiB and 6.1 KiB; the account grew to 12.3 KiB with no
negative delta. The 1 KiB quota suspended the account, removed the client from
the engine and configuration, and recorded `11.3 KiB` over quota. The live
engine was stopped after the test. No booted Ubuntu Xray unit and no third-party
client were involved, so ORB-001/ORB-006 stay open.

### Full suite

```bash
pytest                 # 797 passed
ruff check .           # All checks passed
ruff format --check .  # formatted
mypy                   # Success: no issues found
```

The suite runs without root. The installer tests use a fake venv runner; the
Ubuntu runs above are the real filesystem evidence.

## Phase 6 re-run: timer and reboot evidence (2026-12-17)

The booted-guest checks were run again from scratch so that the observations, not
only the conclusion, are recorded. Each guest was a disposable QEMU machine built
from the Ubuntu base 22.04.5 and 24.04.5 root filesystems plus `systemd`,
`linux-image-virtual`, `openssh-server`, `python3-venv`, `iproute2` and `procps`,
then booted with systemd as PID 1. QEMU 11.0.0 ran in TCG mode (the development
host has no `/dev/kvm`) with 2 vCPU and 1.5 GiB RAM, on an Amazon Linux 2023
development host. Neither guest had a network card or an Xray engine, so the SSH
sessions below are real logins to the guest's own `sshd` over loopback; proxy
sampling is out of scope for this run and stays ORB-001. The guests are
disposable and were discarded after the run, so the readings below were taken
from `maintenance_runs`, `usage_daily`, `accounts`, `systemctl` and `journalctl`
on the running machines.

### ORB-004: what the timer actually did

| Observation | Ubuntu 22.04.5 (systemd 249.11, Python 3.10.12) | Ubuntu 24.04.5 (systemd 255.4, Python 3.12.3) |
| --- | --- | --- |
| Install | `schedule install` at 22:49 UTC; both timers `enabled` + `active`; `list-timers` showed NEXT 22:49:17 with LAST `n/a` | install at 23:07 UTC; both timers `enabled` + `active`; NEXT 23:07:30 with LAST `n/a` |
| Fires without help | runs 1-4 at 22:49:17, 22:49:33, 22:49:47, 22:50:03, all `source=timer, outcome=success` | runs 1-3 at 23:07:33, 23:07:48, 23:08:03, all `source=timer, outcome=success` |
| Missed run caught up | timer stopped 22:50:50, still 8 runs at 22:51:36; started 22:51:36, exactly one run (id 9) at 22:51:39 | timer stopped 23:09:44, still 10 runs at 23:10:36; started 23:10:36, exactly one run (id 11) at 23:10:39 |
| Failure recorded | `/usr/bin/ss` renamed at 22:51:53: runs 11 (22:52:03) and 12 (22:52:18) `failed` with `Usage sampling unavailable: 'ss' is not installed on this host`; `diagnose` showed `Automatic sampling WARN the last run failed at 2026-12-17 22:52 UTC` | same rename: run 13 `failed` with the same detail |
| Recovery | `/usr/bin/ss` restored: run 13 `success` at 22:52:33; `diagnose` returned `OK ... last success 2026-12-17 22:52 UTC` | restored: run 15 `success` |
| Disable / enable | `schedule disable --yes` left the timer `inactive`; `schedule enable` made it `active` | same result on both operations |
| Interval change | `schedule interval 30s` rewrote `OnCalendar=*-*-* *:*:0/30`, restarted the timer (LAST 22:53:01, NEXT 22:53:30) | same rewrite; timer `active` afterwards |
| Removal | the four Phase 6 units deleted, `list-timers --all` empty, 26 run rows plus every account and usage row still in the database, schema 7/7 | units deleted, run rows, accounts and usage rows retained |

### ORB-005: what a real reboot changed

**Ubuntu 22.04.5.** Before reboot (22:55:32 UTC): boot id
`5b95e279-0412-44ad-866b-7446efd11268`, schema 7/7, `qa-bw` active with
5,611,280 bytes used against a 1 GiB quota, `qa-exp` `expired` with a `nologin`
shell, `qa-quota` `suspended` at 2,808,464 bytes against a 1,048,576-byte quota,
usage rows `qa-bw 5,607,314/3,966` and `qa-quota 2,805,398/3,066`, 23 run rows.
`systemctl reboot` was issued; `journalctl --list-boots` then showed the previous
boot ending at 22:55:38 and a new boot id `5acba427-782e-4d9c-8c68-59d279f75fd0`
at 22:55:47. After boot both timers were `enabled` and `active`; run 24 was
recorded at 22:56:04 (`source=timer`, the `Persistent` catch-up) and run 25 at
22:56:32. Schema, all three account states, the quota figures and both usage
rows were byte-for-byte unchanged: no pre-reboot bytes were counted again. The
post-boot collector logged `qa-quota was already suspended`, and `deizzen expire`
reported `2 account(s) checked, 0 suspended`, so nothing was reactivated.

**Ubuntu 24.04.5.** Before reboot (23:11:56 UTC): boot id
`6fb6366b-c264-447b-885a-f0aee4c84b42`, schema 7/7, `qa24` active with 2,810,626
bytes used, `qa24e` `expired`, `qa24q` `suspended` at 2,810,490 bytes against a
1,048,576-byte quota, usage rows `2,806,303/4,323` and `2,806,303/4,187`, 16 run
rows. After the reboot the boot id was `32caed5b-965e-4d41-b5fa-aab91599ca85`
(23:12:26), both timers were `enabled` and `active`, and `journalctl -b -u
deizzen-collector` showed the first post-boot run at 23:12:34 (id 18) followed by
id 19 at 23:13:03. Ledger, account states and schema were unchanged. To exercise
the interrupted-run path a `running` row was inserted with a start time an hour
old; the next run marked it `failed ... interrupted before it reported a result`
and recorded its own success as run 23 at 23:14:03.

What this run does **not** show: Xray sampling under a booted unit (no engine in
the guests), a reboot while Xray holds counter baselines, or behaviour under
real load. Those remain with ORB-001.

## What is not proven

The full open-work list is [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
In verification terms:

* **A third-party client.** Real Xray clients connected through all three proxy
  protocols; a real OpenSSH client connected through the relay and Nginx. No
  Android/desktop HTTP Custom, HTTP Injector or VPN app was driven, so the
  app-specific formats remain documented-only (ORB-007).
* **ACME issuance and renewal.** Certificate inspection, key/chain checks,
  expiry refusal and deployment of an operator-supplied certificate are tested;
  DEIZZEN does not run an ACME client, and no public certificate was issued or
  renewed (ORB-015).
* **Encrypted/off-host backups and a clean-host disaster restore.** Archives are
  checksummed, `0600`, safely restored and rollback-protected, but they are not
  encrypted by DEIZZEN and no off-host copy is made. A restore does not
  recreate missing Linux users (their passwords are not stored) or Xray clients
  automatically (ORB-011).
* **An exact quota cutoff.** Enforcement happens when a sample runs, not when a
  byte limit is crossed. The measured overshoot is 0.50-4.84 MiB on SSH at
  1-5 s intervals and 1-4 MiB/s, and the default 60 s interval was not
  saturated; Xray uses the same sample-time rule. No byte-exact claim is made
  (ORB-003).
* **Production-like networking.** No external firewall/NAT was tested, no
  public DNS record was changed, and the booted guests had no network card.
  The port change is verified locally, not through a provider firewall (ORB-009,
  ORB-016).
* **A real production VPS.** Every booted test was a disposable QEMU guest on
  the development host.

## Open verification gaps

| ID | Claim that must be proven | Planned check | Host needed | State |
| --- | --- | --- | --- | --- |
| ORB-001 | Proxy traffic is attributed to the right account | Two clients on two protocols, known transfers, per-user StatsService counters compared with an independent measurement; restart, replay and cross-account checks | Booted Ubuntu with Xray | Implemented and exercised on booted Ubuntu 22.04.5/24.04.3 with Xray under systemd; third-party client pending |
| ORB-002 | SSH-WS traffic is separate or provably inseparable | Direct and WebSocket logins with known transfers; compare listener, relay map and sshd counters; record the result either way | Booted Ubuntu with the relay | Verified through the real relay on booted Ubuntu, and with a dedicated listener for the 1 MiB/2 MiB split |
| ORB-003 | The quota overshoot bound is measured | Saturate at a known rate, sample at a fixed interval, measure bytes over quota over several runs; confirm no collateral lock | Booted Ubuntu with the sampler | 1/2/5 s at 1 MiB/s and 1/2 s at 4 MiB/s measured; the default 60 s interval and a byte-exact cutoff are not achieved |
| ORB-004 | The sampler runs automatically and recovers | Timer fires, missed run catches up, duplicate run adds nothing, failure is logged, restart preserves the schedule | Booted Ubuntu 22.04 and 24.04 | Verified on booted 22.04.5 and 24.04.5: firing, catch-up, failure/recovery, disable/re-enable, interval, removal |
| ORB-005 | A reboot loses no accounting and restores state | Snapshot, reboot, verify ledger/baselines/timer/quota/expiry, sample again, confirm no duplicate and no lost history | Booted Ubuntu 22.04 and 24.04 | Verified on both: real reboot, ledger/account/quota/expiry persisted, timer resumed, no duplicate, stale run recovered |

## Recipes for the open items

These recipes are for the remaining evidence. ORB-001/002/004/005/016 have now
been exercised with real software on booted Ubuntu guests; the still-open items
need a third-party client, an ACME account, or an off-host backup target. Run
all of them on disposable hosts only.

### ORB-001: proxy accounting and enforcement (implemented, Ubuntu pending)

1. Create two proxy accounts on different protocols (for example VLESS and
   Trojan) with known quotas, and connect two real clients.
2. Transfer a known file through each client; record the independent byte count.
3. Query the engine's per-user counters through the version-matched StatsService
   API over loopback, then run `deizzen usage sample`.
4. Compare each account's stored delta with its own transfer. Neither account may
   receive the other's bytes.
5. Run the same sample again: it must add zero. Restart the engine, transfer a
   little more, and confirm the collector treats the reset counters as a new
   baseline rather than a negative delta.
6. Set a small quota, transfer past it, sample, and confirm the real engine
   credential is revoked or disabled and the next connection fails. Confirm a
   second account is untouched.

### ORB-002: SSH-WS separation

The accounting layer can be proven without the relay by using a second sshd
listener:

1. Configure `ssh_ws_listener_port` to a second `Port` in `sshd_config` (for
   example 10022) and keep the direct SSH port (for example 2222).
2. Create one SSH account and hold one login on each port at the same time.
3. Transfer a known volume on each session, then run `deizzen usage sample`
   while both are open.
4. `usage_daily` must hold one `ssh` row and one `ssh-ws` row for the account;
   the account total must be their sum, not double, and a second sample must add
   zero.
5. The relay path was repeated with a real OpenSSH client through Nginx on
   booted Ubuntu and after reboot. A real HTTP Custom app was not driven, so the
   app row remains ORB-007.

### ORB-003: overshoot measurement

1. Set a small quota on a test account and start a transfer at a known rate
   (for example 1 MiB/s).
2. Sample on a fixed interval (for example once per second). The account must
   be locked on the first sample at or above the quota.
3. Read `accounts.used_bytes` at lock time and subtract the quota. Repeat several
   times on an idle host.
4. Report the observed overshoot and the interval. The release gate measured
   0.50 MiB at 1 s, 1.08 MiB at 2 s and 4.84 MiB at 5 s for 8 MiB at 1 MiB/s;
   12 MiB at 4 MiB/s measured 1.29 MiB at 1 s. The SSH-WS listener measured the
   same 0.50 MiB at 1 s. Confirm only the target account was locked. Do not call
   this exact.

### ORB-013: proxy sessions and targeted disconnect

1. Put two clients in different network namespaces or on different public
   addresses, and connect one VLESS and one VMess client. Confirm
   `xray api statsonlineiplist --server 127.0.0.1:10085 -all` reports both.
2. `sudo deizzen disconnect <vless-account> --protocol vless --yes`. The VLESS
   server socket must disappear, the engine count must become 0, and the VMess
   socket must stay established. A fresh VLESS connection must still work unless
   the account was suspended.
3. Set a tiny quota on the VMess account and run `deizzen usage sample`. It must
   be suspended, its socket must close, its next connection must fail, and a
   fresh VLESS request must still return 200.
4. Connect a second VLESS account from the same source address as the first.
   `disconnect` must report `shared address(es) left alone` and close nothing.
5. Still open: a per-account simultaneous-connection limit. The selected Xray
   API has no enforcement for it, so DEIZZEN refuses to store one.

### ORB-016: safe SSH port change

1. Open the intended new port in the firewall/NAT and keep a second root
   session open. Run `deizzen ssh-port status` to record the old port, unit and
   live socket.
2. Run `sudo deizzen ssh-port set <new-port> --yes`. It must write a timestamped
   backup, pass `sshd -t`, reload the unit, read an SSH banner on the new port
   and show the old port closed.
3. From the still-open second session, write a command and confirm it answers;
   a reload must not terminate the existing session.
4. Force a failure (for example a candidate that `sshd -t` rejects) and confirm
   the previous file is restored and the old port still works.
5. Repeat on both Ubuntu targets and record the listeners before and after a
   reboot. A second `Port` directive for the relay listener is a separate,
   deliberate step; `ssh-port set` refuses more than one active `Port` so it
   cannot silently remove the dedicated SSH-WS listener. On `ssh.socket` the
   main port is refused because the socket unit, not `sshd_config`, owns that
   listener; the relay's loopback listener is added to a managed
   `ssh.socket.d/99-deizzen-ssh-ws.conf` drop-in instead, so this recipe works
   on both service and socket-activated hosts.

### ORB-004: automatic sampler (run on booted Ubuntu; result recorded above)

Already checked on the target systemd versions: `systemd-analyze verify` accepts
all six generated units, and `systemd-analyze calendar` accepts every supported
interval and the daily expression (Ubuntu 22.04.5 systemd 249.11 and 24.04.3
systemd 255.4). The following steps were then run on both booted guests.

1. Install the sampler unit and timer on a booted Ubuntu host:
   `sudo deizzen schedule install`, then `deizzen schedule status`.
2. `systemctl list-timers deizzen-collector.timer` must show the next run; let it
   fire and check `maintenance_runs` and the application/journal log for one
   completed run with `source=timer`.
3. Stop the timer, wait past a scheduled run, start it again, and confirm
   `Persistent=true` runs the missed sample once. A duplicate run must add `0 B`.
4. Force a failure (for example make the ledger read-only for one run) and
   confirm it is recorded as `failed` and reported by `deizzen diagnose`, not
   silently swallowed.
5. Restart the application and confirm the timer and ledger are unaffected.
6. Run a manual `deizzen usage sample` while the timer's service is active and
   confirm one run is `skipped` by the lock and the ledger does not gain the
   same bytes twice.

### ORB-005: reboot recovery (run on booted Ubuntu; result recorded above)

1. On a booted Ubuntu 22.04 or 24.04 host with `deizzen schedule install`
   completed, record `usage_daily` totals, the schema version, open baselines,
   quota states, account states and the enabled timers. Keep one account locked
   for quota and one expired account.
2. Reboot the host, wait for the timers, and confirm they start.
3. Re-read the same rows: every total, run record and audit event must be
   present, the schema version unchanged, the locked account still locked, the
   expired account still expired, and no account reactivated.
4. Run a sample and confirm it does not count the pre-reboot connections again.
   The boot id in the baseline key must separate the boots.
5. Confirm `Persistent=true` caught up a run missed during the reboot and that
   the timer's next run is shown by `deizzen schedule status`.
6. Repeat on the other Ubuntu LTS release and record both results here. Both
   were run: 22.04.5 rebooted at 21:21:52 UTC and 24.04.5 at 21:39:01 UTC; the
   observed rows are listed in "What is proven".

## Recipe: prove Xray proxy accounting and revocation

Run as root on a disposable host where Xray is already installed. The example
uses a temporary configuration and TLS certificate; do not point it at a
production server.

```bash
# 1. Tell DEIZZEN where the engine is, then add managed inbounds explicitly
sudo deizzen xray setup vless --restart
sudo deizzen xray setup vmess --restart
sudo deizzen xray setup trojan --restart      # xray_tls_cert/key must be set

sudo deizzen xray status
#   Binary: /usr/local/bin/xray (present)
#   Version: Xray ...
#   API: 127.0.0.1:10085 (reachable)
#   Managed inbounds: VLESS tag=deizzen-vless port=... clients=0 ...

# 2. Create one account per protocol, then connect a real Xray client to each
sudo deizzen create vless -u qa-vless -e 2d
sudo deizzen create vmess -u qa-vmess -e 2d
sudo deizzen create trojan -u qa-trojan -e 2d   # password prompt

# 3. After each client fetches a known page, read the engine's own counters
xray api statsquery --server 127.0.0.1:10085 -pattern 'user>>>'

# 4. Record and compare. The first run counts the cumulative counter; a second
#    run with no traffic must add zero.
sudo deizzen usage sample
sudo deizzen usage sample

# 5. Restart Xray, send a little traffic, sample again. The new counter must be
#    counted in full, not subtracted from the old baseline.
sudo systemctl restart deizzen-xray
sudo deizzen usage sample

# 6. Quota revocation: set a tiny quota, sample, then try the client again.
sudo deizzen usage set qa-vless 1M --protocol vless
sudo deizzen usage sample
xray api inbounduser --server 127.0.0.1:10085 -tag deizzen-vless
#    the qa-vless email is absent; a new VLESS connection is refused
#    the VMess client still connects

# 7. Explicit restoration, then clean up
sudo deizzen usage set qa-vless 1G --protocol vless
sudo deizzen activate qa-vless --protocol vless
sudo deizzen delete qa-vless --protocol vless --yes
```

Recorded on the development host with Xray 26.11.9: the three clients produced
`5398/871`, `5399/871` and `5375/871` bytes (down/up); the ledger stored those
deltas exactly. A restart produced a VLESS counter of `32256/5226`, which was
stored in full. Removing the VLESS client made the next VLESS connection fail
while VMess still returned `200`. An already established VLESS download kept
growing after the removal, which is the documented limitation.

What this recipe does **not** prove: a booted Ubuntu unit, a phone client, or
termination of an established proxy connection. Those remain open.

## Recipe: prove PAM `maxlogins` on any host

Run as root on a disposable machine; it creates a real account and needs a
running `sshd`.

```bash
# 1. Create an account with a limit through DEIZZEN
printf 'QaPassword!2026\n' | sudo deizzen create ssh -u qa-limit -e 1d -c 1 --password-stdin

# 2. Confirm the host is ready to enforce it
sudo deizzen limits            # "PAM enforcement : confirmed"
grep -n pam_limits /etc/pam.d/sshd || true

# 3. Hold one interactive session open, then try a second one
ssh -tt -p <port> qa-limit@<host> 'sleep 30' &
sleep 3
ssh -tt -p <port> qa-limit@<host> 'echo second session'
# expected: "There were too many logins for 'qa-limit'." and a non-zero exit

# 4. Boundary: with -c 2, two sessions held at once work and a third is refused
sudo deizzen limits qa-limit --max 2

# 5. Removal: with the limit gone, a third concurrent session connects
sudo deizzen limits qa-limit --unlimited

# 6. Clean up
sudo deizzen delete qa-limit --yes
```

Two behaviours to watch for, both measured:

* **`-tt` matters.** `pam_limits` counts `utmp` records and OpenSSH writes one
  only for a session that gets a terminal. `ssh host command` and `ssh -N` (a
  forward without a shell) are therefore **not** counted. The limits screen says
  so, and so does `README.md`.
* **No `/run/utmp`, no enforcement.** With that file missing, `pam_limits` has
  nothing to count and a limit of 1 lets any number of sessions in. DEIZZEN
  treats a missing file as "cannot enforce" and refuses to store a limit.

If a host has no `pam_limits.so` in the sshd PAM stack, DEIZZEN refuses the limit
and prints the line to add. Do not remove or comment that line on a host that has
stored limits: they would silently stop being applied.

## Recipe: check Ubuntu 22.04 and 24.04 without a VPS

The official base images are a few tens of megabytes and run in a chroot on any
x86-64 Linux host with root, which is enough for userspace checks (the toolchain,
the PAM stack, `useradd`/`chage`, and `sshd` with real logins).

```bash
mkdir -p /tmp/ubuntu && cd /tmp/ubuntu
curl -sSLO https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-amd64.tar.gz
curl -sSLO https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz
mkdir -p r22 r24 && sudo tar -xzf ubuntu-base-22.04.5-base-amd64.tar.gz -C r22
sudo tar -xzf ubuntu-base-24.04.5-base-amd64.tar.gz -C r24

# chroot needs network, /proc, /dev and a resolver
for r in r22 r24; do
  sudo cp /etc/resolv.conf $r/etc/resolv.conf
  sudo mount --bind /proc $r/proc && sudo mount --bind /dev $r/dev
done

# dependencies the project needs on a minimal image
sudo chroot r22 /bin/bash -c 'export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq --no-install-recommends \
  python3 python3-venv ca-certificates tzdata openssh-server passwd'

# the project, its tests and the dashboard's checks
# (run from the checkout; drop .git and caches from the copy)
sudo mkdir -p r22/opt/deizzen-src
sudo tar -c --exclude=.git --exclude=__pycache__ . | sudo tar -x -C r22/opt/deizzen-src
sudo chroot r22 /bin/bash -c 'python3 -m venv /opt/venv &&
  /opt/venv/bin/pip install -q -e "/opt/deizzen-src[dev]" &&
  cd /opt/deizzen-src && /opt/venv/bin/pytest && /opt/venv/bin/deizzen diagnose'
```

Notes from the runs:

* `tzdata` is required: without it `zoneinfo` cannot resolve the configured
  timezone and the application fails at startup.
* `pam_loginuid` in Ubuntu's stack worked inside the chroot, so real logins could
  be attempted there. `/run/utmp` had to be created by hand because no systemd
  runs in a chroot to do it; on a booted host the `F! /run/utmp` tmpfs rule does.
* `systemctl` is absent in the base image, which is why `deizzen diagnose` reports
  the SSH service as `UNKNOWN` there instead of guessing.

## Recipe: prove per-account bandwidth and quota enforcement

Run as root on a disposable machine with a running `sshd`. `iproute2` and
`procps` are the only extras and both ship with Ubuntu.

```bash
# 1. An account with a quota, created through DEIZZEN
printf 'QaPassword!2026\n' | sudo deizzen create ssh -u qa-bw -e 2d -q 1G --password-stdin

# 2. Log in and push a known amount of traffic (base64 keeps the terminal safe)
sshpass -p 'QaPassword!2026' ssh -tt -o StrictHostKeyChecking=no \
  qa-bw@<host> 'dd if=/dev/zero bs=1M count=4 2>/dev/null | base64 -w 1000; sleep 60' > /tmp/out.bin &

# 3. Measure while the session is open
sleep 8
sudo deizzen usage sample
#   Usage sample at ...: 1 account connection(s) measured, 5.4 MiB attributed
#     qa-bw: down 5.4 MiB, up 5.8 KiB
sudo deizzen usage show qa-bw        # quota, day, month, lifetime, history

# 4. A second sample must add nothing while the session is idle
sudo deizzen usage sample            # "0 B attributed"

# 5. Enforcement: a 1 MiB quota on an account that already used 5.4 MiB
sudo deizzen usage set qa-bw 1M
sudo deizzen usage sample            # "1 suspended", "locked qa-bw: quota exhausted"

# 6. Check the host, not the report
getent passwd qa-bw                  # shell is /usr/sbin/nologin
getent shadow qa-bw | cut -d: -f1,2  # password starts with '!'
ps -p <client pids>                  # the open sessions are gone
ssh -p <port> qa-bw@<host> true      # "Permission denied", exit 5

# 7. Restore
sudo deizzen usage set qa-bw 5G
sudo deizzen activate qa-bw
ssh -p <port> qa-bw@<host> 'echo works'

# 8. Clean up
sudo deizzen delete qa-bw --yes
```

What to look for:

* the measured download is *slightly* larger than the bytes the client received
  (`wc -c /tmp/out.bin`), because the counters include SSH framing;
* the sample report lists how many connections were ignored as "outside managed
  accounts" - on a busy host that number is large and correct;
* a `UNKNOWN` quota state means the protocol has no counter source; it must never
  become `EXHAUSTED` on its own.

On a host without root, `ss` cannot show other users' processes, so attribution
is impossible: DEIZZEN then reports `usage unavailable ... requires root` instead
of showing zero.

## Phase 8 evidence (2026-12-18)

### Environment

* **Development host:** Amazon Linux 2023, kernel 6.18, Python 3.12.16 and
  Python 3.10.22 (uv-managed).
* **Real software used:** OpenSSH 9.9p1 (`sshd` and client), Nginx 1.30.7,
  OpenSSL 3.5.8, `ss` from iproute2 6.10. Xray was **not** installed for this
  run.
* **Not available in this run:** a booted Ubuntu 22.04/24.04 guest, a
  third-party HTTP Custom/Android client, and a production VPS. Phase 6's
  booted-guest timer and reboot evidence remains the Ubuntu systemd evidence.

### Relay, real SSH login and split accounting

A real sshd listened on 2222 (direct) and 10022 (the relay target, loopback).
The relay listened on 8080 with path `/`; a small loopback WebSocket-to-TCP
bridge was used as the SSH `ProxyCommand`. No third-party application was
involved.

```bash
deizzen relay status                 # configured, unit/socket state
deizzen relay install                # writes deizzen-ssh-ws.service and starts it
ssh -o ProxyCommand='<websocket bridge>' orbitwstest@127.0.0.1 'echo RELAY_SSH_OK'
```

Observed: `RELAY_SSH_OK` and `orbitwstest`; a normal `GET /` without the
WebSocket upgrade was rejected with HTTP 400 and sshd was never contacted.
The relay unit text uses `DynamicUser=yes`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
and `ProtectSystem=strict`; `User=root` is absent. `systemd-analyze verify`
accepted the generated unit. It allows `AF_UNIX` as well as `AF_INET`/`AF_INET6`
because Python's asyncio event loop creates an `AF_UNIX` self-pipe at startup.

An account made a 1 MiB direct transfer and a 2 MiB transfer through the relay.
A sample taken while both sessions were open stored:

```
ssh     3201 down / 1052065 up
ssh-ws  3237 down / 2101793 up
```

A second sample added no duplicate bytes. This is the end-to-end proof for
ORB-002; the remaining ORB-007 gap is the third-party client.

A second run set the account quota to 1 MiB, transferred 3 MiB through the
relay, and sampled. The account was locked, the relay session ended, the shell
became `/usr/sbin/nologin`, and the next SSH-through-relay attempt was refused.
The audit recorded the measured overshoot; enforcement was still at sample time,
not byte-exact (ORB-003).

### Nginx and TLS

A real Nginx 1.30.7 was started with a temporary configuration that included
the managed site. `deizzen nginx apply` wrote the site and a symlink; `nginx -t`
accepted it and `nginx -T` showed the site was included.

```
GET /       -> HTTP/1.1 404 Not Found
GET /orbit  -> HTTP/1.1 101 Switching Protocols
```

An SSH login through Nginx -> relay -> sshd returned
`NGINX_RELAY_SSH_OK` and `orbitrelay`. A second run used a self-signed
certificate on 9443: the managed site rendered `listen 9443 ssl`, `nginx -t` and
`nginx -T` accepted and included it, a TLS client received `HTTP/1.1 101
Switching Protocols` on `/orbit`, and an SSH login through TLS -> Nginx ->
relay -> sshd returned `TLS_NGINX_RELAY_SSH_OK` / `orbitrelay`. The
release-gate run then repeated the managed site on booted Ubuntu 22.04.5/24.04.3
and used the real `systemctl reload nginx`; the site, the SSH login through
Nginx -> relay -> sshd and the service survived reboot (ORB-014).

`deizzen tls status` used `openssl x509`, `openssl pkey` and `openssl verify` to
report dates, subject/issuer, key match and chain. A certificate/key mismatch
and an expired certificate are refused before the site is written. The
self-signed run reported `29` days remaining and `key_matches True`. No ACME
issuance or renewal is implemented (ORB-015).

### Welcome banner

A temporary `sshd_config` included a temporary `sshd_config.d/*.conf`. The
manager wrote `Banner <managed file>`, `sshd -t` accepted the configuration and
`sshd -T` reported the managed path. A real SSH login displayed the rendered
message before the shell output; `welcome disable` removed the drop-in and
`sshd -T` returned `banner none`. The message is static and pre-authentication;
proxy clients do not display it (ORB-008).

### Automated checks

```bash
ruff check .
ruff format --check .
mypy
pytest
```

Result on 2026-12-18: lint, format and strict typing clean; `pytest` 861 passed
on Python 3.12.16 and on Python 3.10.22. The post-gate proxy-accounting drift fix
added three regression tests (864). The later production-integration follow-up
takes the suite to 954 and passes on both development Pythons. The 797-test
Phase 7 suite had passed on Python 3.10.12 and 3.12.3 in the Ubuntu
22.04.5/24.04.3 userspaces. The release-gate section above then ran the scripted
operational matrix inside the booted guests.

### What the release gate still did not verify

* A third-party HTTP Custom/HTTP Injector/Android client, so the quick field and
  both payloads remain reference text in `docs/CLIENT_COMPATIBILITY.md`.
* ACME issuance/renewal, encrypted archives, off-host backup copy, automatic
  Linux-user/Xray-client reconstruction after a disaster, and an external
  firewall/NAT or public DNS change.

## Production integration follow-up (2026-12-18)

This section records a code-level follow-up, not a production deployment. No
Contabo VPS, CyberPanel site, X-UI engine or public DNS record was accessed.

### What was added

* `deizzen provision plan`: read-only OpenSSH/OpenLiteSpeed/CyberPanel/X-UI/
  Nginx/Xray/relay inventory, listener-owner report, port-conflict report,
  certificate discovery and next actions.
* `deizzen provision xray --archive ... --sha256 ...`: reviewed archive only,
  checksum verified, one `xray` member, API-only first configuration, dedicated
  `deizzen-xray` account and hardened unit, binary backup and rollback.
* `deizzen provision tls [--cert --key]`: discovery under `/etc/deizzen/tls`,
  Let's Encrypt and acme.sh; refuses unreadable/mismatched/expired pairs; saves
  paths and rewrites existing managed Xray inbound TLS settings. It does not
  issue or renew a certificate.
* `deizzen ssh-port ws-add <port>` / `ws-remove`: a marked
  `ListenAddress 127.0.0.1:<port>` listener for the relay, with `sshd -t`,
  reload, both-listener verification, a timestamped backup and rollback. The
  loopback address prevents a second public SSH entrance. The direct SSH
  listener is not changed.
* `relay install` now refuses to start when the configured relay target is not
  listening; `relay status` shows the target socket.
* `xray verify` now separately checks the TLS material embedded in each managed
  inbound. `xray uninstall` stops and removes only the DEIZZEN unit.

### Automated evidence

```bash
python3 -m pytest -q                 # 921 passed at the time: Python 3.10.22 and 3.12.16
python3 -m ruff check .
python3 -m ruff format --check .
python3 -m mypy                       # strict
```

New tests cover checksum mismatch, ambiguous archives, a binary that does not
run, an existing unmanaged unit, a replaced binary backup, invalid configuration
rollback, API-only configuration, TLS path selection and matching, multi-inbound
certificate staging in one transaction, certificate rollback, the binary-update
restart warning, the SSH-WS listener add/remove/refusal paths, relay target
refusal and the integration plan's conflict reporting.

Two syntax-level checks were also run locally:

* `systemd-analyze verify` accepted the generated `deizzen-xray.service` on
  systemd 252.23.
* A temporary OpenSSH 9.9p1 instance with `Port 2222`,
  `ListenAddress 0.0.0.0` and `ListenAddress 127.0.0.1:10022` opened both
  listeners. This confirms the preservation strategy: a bare `ListenAddress`
  keeps the main wildcard port, while the explicit loopback port is separate.
  The DEIZZEN command itself was exercised by the simulated tests, not by
  starting the development host's sshd.

### What is still not verified

The tests use a simulated host. The following require the owner's environment
and explicit approval: running `provision plan` on the Contabo VPS, installing
the reviewed Xray archive there, changing the dedicated sshd listener, issuing or
renewing a real certificate, an HTTP Custom/Android client connection, a
CyberPanel/OpenLiteSpeed reverse-proxy route, the external firewall/NAT, and a
real public DNS change. Those remain open and are not claimed as working.

## Production repair update (2026-12-18)

This section records code-level and disposable-engine checks. No Contabo VPS,
CyberPanel site, X-UI engine, public DNS record or production service was
accessed.

### Account names and password entry

* `useradd` from the development host's shadow-utils accepted `Home`, `Deizzen`,
  `DEIZZEN`, `HomeUser` and `homeuser` as five distinct accounts using
  `--prefix`, so the case-preserving validation matches the host tool. The
  real-account lifecycle test remains the earlier Amazon Linux/Ubuntu run.
* The interactive menu now reads the account password once with visible input
  (`input`, not `getpass`), and no longer asks for a repeat. Administrator login
  and administrator creation keep the hidden prompt and confirmation. Unit
  tests drive the menu with typed input and assert exactly one password prompt.
* A mixed-case account completed create, suspend, activate and delete against
  the simulated host; `fake_host` confirms `HomeUser` and `homeuser` are
  different entries.
* On the disposable development host (Amazon Linux 2023, OpenSSH 9.9p1), ORBIT
  created a real Linux account named `OrbitHome`. `getent passwd` showed the
  exact name and `chage --list` showed the 30-day expiry. A real password login
  on port 2222 returned `uid=1001(OrbitHome)`; suspend changed the shell to
  `/usr/sbin/nologin` and the next login was refused; activate restored login;
  delete removed the user. The password came from the receipt and never
  appeared in the argv of any command.

### Xray provisioning and activation

* The pinned release resolver returned
  `v26.11.9 Xray-linux-64.zip sha256=b651f7e1…95f82`; `download_release`
  downloaded the official archive (16,754,078 bytes) and accepted it only after
  the digest matched. A tampered fake response was discarded by the unit test.
* `deizzen provision xray --download --no-unit` then installed that archive to
  a temporary binary path: the binary reported `Xray 26.11.9`, `xray run -test`
  accepted the generated API configuration, and the file modes were `0755` for
  the binary and `0600` for the configuration.
* A real `XrayAccountService` run on that engine created a VLESS account named
  `HomeUser`, reported the engine identity, showed the user through
  `xray api inbounduser`, and kept the configured listener open. Suspend removed
  the client from the engine, activate added it back, and delete removed it
  again. This confirms the account path is real, not a database-only record.
* The relay's new CONNECT transport was driven end to end: a real `ssh` client
  used a CONNECT tunnel to the relay, the relay forwarded raw bytes to a real
  sshd on port 2222, and the account printed by ORBIT authenticated
  (`CONNECT_LOGIN_OK`). The relay validates the CONNECT target but always dials
  its configured loopback target, so it is not an open proxy. A third-party
  HTTP Custom/Injector app was still not driven.
* Real Xray 26.11.9, run as an unprivileged process on high ports, accepted
  `xray api adi` with the managed VLESS inbound. `xray api lsi` listed
  `deizzen-vless`, port 18445 appeared in `/proc/net/tcp6`, and StatsService
  answered. The new engine methods were exercised directly, not through a
  systemd unit.
* A failed live add falls back to a unit restart; a missing listener restores
  the previous configuration and removes the live inbound. Both paths are
  covered by `tests/test_xray_setup.py`.

### Ports and status

* Proxy defaults are now 8443, 8444 and 8445 so three inbounds do not collide.
  `xray setup --port` moves an inbound and writes the new setting.
* The dashboard now requires the configured port to appear in the host LISTEN
  table before it reports ACTIVE. A running unit with no socket is INACTIVE and
  says which port is missing. `xray status` marks each managed inbound
  `listening` or `NOT listening`; `xray verify` already checks the listeners.

### Commands and results

```bash
PYTHONPATH=src python -m pytest -q
# 978 passed on Python 3.10.22 and 3.12.16

PYTHONPATH=src python -m pytest -q --ignore=tests/test_nginx.py
# 971 passed without an Nginx binary; the remaining seven tests exec it.
# After installing nginx in the sandbox, the complete suite passed.

ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean
```

## Client configuration and ACME follow-up (2026-12-18)

This run covered the importable proxy client files, the certbot wrapper and the
installer's domain summary. It did not repeat the booted Ubuntu matrix.

```bash
pytest -q tests/test_clientconfig.py tests/test_config_export.py tests/test_acme.py
# 18 passed
pytest -q
# 978 passed on Python 3.10.22 and 3.12.16
ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean
```

* A Trojan client JSON contains `protocol: trojan`, the administrator's
  password, the real port, SNI, WS path and host header; VLESS and VMess use
  `vnext` with the generated UUID. All three parse as JSON and the receipt
  embeds the same document.
* `client-config --output` wrote a regular file with mode 0600, audited
  `proxy.config_export` with the path (not the secret), refused an existing
  file without `--force` and refused a symlink.
* `tls issue` built the certbot webroot argv with the domain, email and webroot;
  a missing certbot produced a clear error before any change; `--staging`
  returned without calling the deployment path; `tls renew` used `--cert-name`
  and validated the expected live pair before deployment.
* The installer completion report printed `domain : panel.example.com`; an
  upgrade that preserved the old configuration reported the preserved domain.
* Terminal QA at 78 and 54 columns: the clocked title, five panels, protocol
  table, two-column main menu, `[L] MORE ACTIONS` with icons/subtitles/Back and
  the footer rendered without overflow; an invalid `99` was reported and the
  menu continued; `B` returned to the dashboard.
* Xray 26.11.9 `run -test` accepted one generated client file per protocol
  (`trojan.json`, `vless.json`, `vmess.json`), reporting `Configuration OK`.
  The warnings were Xray's deprecation notices for Trojan/VMess and the
  `headers.host` WS form, not parse failures. See
  `docs/CLIENT_COMPATIBILITY.md`.
* **Not run:** a public CA issuance, a real HTTP-01 challenge, import of the
  generated JSON into a third-party app, or a live import/connect test.

### Still unverified

The owner's VPS, Xray under the `deizzen-xray` systemd unit, a live TLS
certificate path, a third-party HTTP Custom/Android client and the real
CyberPanel/OpenLiteSpeed/NAT/firewall path were not touched. ORB-001, ORB-006,
ORB-007 and ORB-015 remain open at their recorded status.

## One-command install and setup verification (2026-12-18)

This follow-up changed the installer, so the checks below were run again. They
were executed in the development container on **Amazon Linux 2023**, Python
3.12.11, with no booted Ubuntu/systemd host and no public DNS. A clean Ubuntu
guest was therefore **not** available, and this section does not claim one.

### Installer tree

A real `installer.install()` run (temporary root, real venv and pip, simulated
preflight and listener data) produced:

```
DEIZZEN ORBIT installation
  version : 0.8.0
  config  : /tmp/orbit-install-demo/etc/deizzen/deizzen.yaml
  data    : /tmp/orbit-install-demo/var/lib/deizzen
  launcher: /tmp/orbit-install-demo/usr/local/bin/deizzen
  schema  : 8
  domain  : panel.example.com
  ports   : SSH-WS public 8080, SSH-WS sshd 127.0.0.1:10022, Trojan 8446, VLESS 8444, VMess 8445, Xray API 127.0.0.1:10085
  dns     : panel.example.com resolves to 203.0.113.10, which matches this host.
  warning : SSH-WS: port 80 is already in use by nginx; using 8080
  warning : Xray trojan: port 8443 is already in use by old-xray; using 8446
```

The generated launcher answered `deizzen 0.8.0`, and `deizzen status` rendered
the dashboard from the installed tree. The preflight import was also run with
`python3 -S` (no site-packages, therefore no PyYAML) and succeeded; this fixed a
real fresh-host failure where `python3 -m deizzen.installer preflight` crashed
with `ModuleNotFoundError: yaml` before the virtual environment existed.

### Pinned Xray release and configuration

`xray_install.provision_xray_release(..., install_unit=False)` against the
official pinned release:

```
installed: Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)
binary: /tmp/xray-verify/bin/xray bytes 35434620
warning : downloaded .../v26.11.9/Xray-linux-64.zip and verified its SHA-256
managed: [('vless', 18444)]
config test: True ... Configuration OK.
listener 18444: listening
stats api rc: 0 output: {}
```

The same command was run twice; the second run did not replace the binary and
reported no restart warning. This proves the digest check, config generation,
`xray run -test`, a real listener and the loopback Stats API. It does not prove a
real client transfer; that evidence is earlier in this record.

### Dashboard

The rendered dashboard was checked at 78, 54 and 40 columns. Panels and tables
stay inside the width. The 40-column header previously cut the subtitle to
`VPS MANA`; it now drops the subtitle and keeps the product name and live state:

```
┌──────────────────────────────────────┐
│ ◷ 13:44:58  DEIZZEN ORBIT   ● Online │
└──────────────────────────────────────┘
```

### Automated checks

```bash
pytest
# 996 passed, 3 failed on both Python 3.10.18 and 3.12.11.
# The three failures are tests/test_nginx.py, which execs /usr/sbin/nginx;
# this container has no Nginx binary. The suite passed in full on the earlier
# Nginx-equipped verification host.
ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean
```

### What this run does not prove

* A clean booted Ubuntu 22.04/24.04 install, systemd timer activation, or a
  reboot after the new `deizzen setup` path.
* Certbot issuance/renewal against a public CA, or a third-party HTTP Custom /
  Android client.
* A relay/Nginx/Xray run on the owner's production VPS. None was touched.

The previous booted-Ubuntu evidence for relay, Nginx, Xray, timers and reboot
remains the reference for those components; the new installer orchestration is
covered by unit tests and the tree run above, not by a new guest boot.


## Final Nginx and CI correction (2026-12-18)

This pass investigated the three CI failures, fixed them, and re-ran the
complete suite with Nginx installed.

### Root cause

`tests/test_nginx.py` deliberately execs the real `/usr/sbin/nginx`. The two
release images used for the previous checks had Nginx, but the CI runner and
the final development container did not. The tests therefore failed before they
could validate the generated site, not because the site was invalid. The
earlier log-path defect (`/var/log/nginx/access.log` opened by `nginx -t`) had
already been fixed by writing access and error logs under pytest's temporary
directory.

### Code and test changes

* `.github/workflows/ci.yml` installs the distribution `nginx` package before
  running pytest. The tests remain unskipped and still use real Nginx.
* `NginxManager.status()` now catches a missing Nginx binary and reports
  `config_valid=False` with the underlying reason. Previously `deizzen nginx
  status` exited non-zero with only the backend error when the binary was
  missing; it now prints the full status report. `apply()` still raises,
  because it must not claim a site was activated.
* `tests/test_nginx.py` adds a regression test for that missing-binary status.
  Of the eight tests, three exercise the real Nginx binary (site acceptance,
  include check and reload rollback), one simulates the missing binary, and four
  cover rendering, certificate/key refusal and TLS reading without Nginx.

### Commands and results

```bash
# Amazon Linux 2023, nginx 1.30.7
pytest -q tests/test_nginx.py
# 8 passed on Python 3.10.22 and 3.12.16

pytest
# 1011 passed on Python 3.10.22 and 3.12.16

ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean (100 source files)
```

The four remaining warnings are the pre-existing `tarfile` extraction warnings
in the backup tests; they are unrelated to Nginx and do not fail the suite.

### Installer smoke run (not Ubuntu)

A current-tree temporary-root install used a real venv and real pip:

```
schema 8
domain : panel.example.com
ports  : SSH-WS public 8080, SSH-WS sshd 127.0.0.1:10023,
         Trojan 8443, VLESS 8444, VMess 8445, Xray API 127.0.0.1:10085
verify : 4/4 PASS
config mode 0600, secrets mode 0700, launcher mode 0755
```

The simulated listeners on 80 and 10022 produced the expected warnings and
free replacements; a deliberately mismatched DNS answer was reported as a
warning, not an install failure. The installed launcher rendered the dashboard,
including the saved domain.

### Still not proven by this pass

* No booted Ubuntu 22.04 or 24.04 guest was available, so the full one-command
  package + Xray + relay + timer installation on a clean boot remains ORB-010.
  The temporary-root run above is not a substitute for that.
* GitHub Actions was not observable from this sandbox; the workflow now installs
  Nginx, but the first real CI run is the proof.
* No third-party HTTP Custom/Android client, public ACME issuance, or production
  VPS was used.


## Final installation repair (2026-12-18)

The preceding follow-up reported a 12-file fix for four defects found by a
genuine booted-Ubuntu install. That working tree was never committed: this
repository at `320b661` still had all four defects and `git status` was clean,
so the claimed fix could not be re-verified or preserved. The four were
re-implemented here, each with a regression test.

### Defects and corrections

1. **Installer deadline.** Every command inherited the 60-second default, so a
   slow `python -m venv` or pip download could be killed mid-install. `Command`
   now carries an optional `timeout`; only the venv and pip steps get the
   installer's 900-second deadline. A hung `ss` or `systemctl` still stops after
   the short default.
2. **Setup did not install the relay.** `deizzen setup --relay` called
   `relay set-port <configured port>`. The installer had just written that same
   port to `deizzen.yaml`, and `set-port` returned "nothing changed" before
   writing or starting `deizzen-ssh-ws.service`. Setup now calls
   `relay install`, which writes, enables, starts and verifies the unit.
3. **Socket-activated hosts.** `ssh-port ws-add` refused every host running
   `ssh.socket` (stock Ubuntu 24.04). It now writes a managed
   `ssh.socket.d/99-deizzen-ssh-ws.conf` containing one loopback
   `ListenStream`, reloads systemd, restarts `ssh.socket`, verifies that both
   the public and loopback listeners exist, and restores the previous drop-in
   on failure. The public SSH socket is untouched and a main-port change still
   refuses socket activation.
4. **SSH port on stock Ubuntu.** There is no active `Port` line in the shipped
   `sshd_config`, so receipts and the dashboard showed "SSH port: not
   configured". `resolved_ssh_port` now asks `sshd -T` when the file has no
   directive, excluding the dedicated relay listener. If the daemon cannot be
   read the value stays `None`, never a guess.

### Commands and results

```bash
# Amazon Linux 2023, nginx 1.30.7, Python 3.10.22 and 3.12.16
pytest
# 1011 passed on both (1000 before; 11 new regression tests)
ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean (101 source files)
```

A real CLI check on this Amazon Linux host used a temporary `deizzen.yaml`, a
comment-only `sshd_config` (`#Port 22`) and a generated host key:

```bash
DEIZZEN_CONFIG=/tmp/orbit-smoke/deizzen.yaml deizzen ssh-port status
# Port       : 22
# Source     : sshd -T
```

New tests cover a per-command timeout and the enforced default
(`tests/test_run.py`), the long venv/pip deadline (`tests/test_installer.py`),
setup installing rather than re-setting the relay
(`tests/test_bootstrap.py`), the `sshd -T` port fallback
(`tests/test_commands.py`, `tests/test_ssh_port.py`), and the socket drop-in
add/remove, unmanaged-file refusal, busy-port refusal and restart rollback
(`tests/test_ssh_port.py`). No test uses a real `ssh.socket`; the socket runner
is simulated.

### Still not proven by this pass

* A booted Ubuntu 22.04/24.04 guest with `ssh.socket` active for the new relay
  drop-in, and a full clean one-command install that includes it. ORB-010 stays
  `IMPLEMENTED BUT NOT FULLY VERIFIED`.
* A public-CA ACME issuance, a third-party HTTP Custom/Android client, an
  encrypted or off-host backup, and a clean-host restore.
* The owner's production VPS. It was not accessed, and nothing was merged,
  pushed or deployed from the development sandbox.

## Dropbear follow-up (2026-12-18)

This follow-up added the optional second SSH daemon described in
[`DROPBEAR.md`](DROPBEAR.md) and migration 9. It did not change OpenSSH, the
SSH-WebSocket relay or Xray behaviour.

### What was exercised

The environment was the Amazon Linux 2023 development sandbox, with Python
3.10.22 and 3.12.16 installed through `uv`. It has **no `dropbear-bin`, no
systemd and no booted Ubuntu guest**, so the Dropbear daemon itself could not be
started here. The following are therefore unit and simulated tests, not live
Dropbear evidence:

| Check | Evidence |
| --- | --- |
| Settings and port validation | `tests/test_dropbear.py::test_settings_defaults_and_validation` |
| Unit and environment rendering from one source | `test_unit_and_environment_file_are_rendered_from_one_source` |
| Host-key creation, 0600 modes, idempotent install | `test_install_creates_host_key_unit_and_private_environment`, `test_install_is_idempotent_and_keeps_an_existing_host_key` |
| Invalid existing key is refused, not overwritten | `test_an_invalid_existing_host_key_is_never_overwritten` |
| Distribution Dropbear / busy port / role conflict refusal | three `test_install_refuses_*` tests |
| Failed restart restores the previous unit and environment | `test_a_failed_restart_restores_the_previous_unit_and_environment` |
| ACTIVE vs INACTIVE vs NOT CONFIGURED, and the unsupported limit | `test_status_distinguishes_inactive_from_active`, `test_pam_linkage_is_reported_but_not_claimed_as_a_limit` |
| Root handler mapped through its managed shell child; ambiguous handler left unmapped | `test_dropbear_handlers_are_mapped_through_the_managed_shell_child` |
| Quota termination includes the handler | `test_session_termination_includes_the_dropbear_handler` |
| Separate `dropbear` ledger row, replay adds zero | `test_dropbear_traffic_is_a_separate_ledger_transport`, `test_a_replayed_dropbear_sample_adds_nothing` |
| Migration 9 preserves old rows and accepts `dropbear` | `test_migration_nine_preserves_existing_usage_and_accepts_dropbear` |
| Host key and environment are in the backup manifest | `test_backup_includes_the_dropbear_host_key_and_environment` |
| Installer selects a free Dropbear port | `tests/test_installer.py::test_a_busy_dropbear_port_is_replaced_and_explained` |

The unit was not passed to `systemd-analyze verify`: systemd is not installed in
this sandbox. A syntax check must be repeated on a booted Ubuntu host.

### Test counts

```bash
# Python 3.12.16 and Python 3.10.22
PYTHONPATH=src pytest --ignore=tests/test_nginx.py
# 1030 passed on each

ruff check .                  # clean
ruff format --check .         # clean
mypy --strict                 # clean (103 source files)
```

`tests/test_nginx.py` is omitted here only because this sandbox has no `nginx`
binary; the three tests exec the real binary and are covered by the CI workflow
that installs Nginx. The suite's other 1030 tests pass on both interpreters.

### Still not proven

* A real `dropbear-bin` daemon on booted Ubuntu 22.04 LTS or 24.04 LTS: unit
  start, `SSH-2.0-dropbear` banner, password login, session accounting, quota
  disconnect, reboot recovery and coexistence with OpenSSH/relay/Xray.
* A distribution Dropbear host (where `dropbear.service` already exists). The
  refusal is tested with a simulated systemd; the real unit was not present.
* Any third-party client. Dropbear uses the standard SSH protocol, so an
  ordinary OpenSSH client is the intended check, but it was not run against a
  real Dropbear listener here.
* Per-account Dropbear connection limits. Dropbear has no such limit, and the
  UI/status/diagnostics say so instead of pretending.

ORB-020 therefore stays `IMPLEMENTED BUT NOT FULLY VERIFIED`.

## Post-installation component setup fix (2026-12-18)

A real Ubuntu 22.04 installation completed the core tree but failed three
requested components. The evidence supplied with the report was:

```text
FAIL  Xray engine       no authenticated administrator for this session; run 'deizzen login'
FAIL  SSH-WS relay      ssh_ws_listener_port and ssh_ws_port must be set in deizzen.yaml
FAIL  Automatic timers  no authenticated administrator for this session; run 'deizzen login'
Installation finished with component failures.
```

### Root causes

1. **Installer authorization.** `scripts/install.sh` called `deizzen setup`
   as root, but the preserved database already contained an administrator. The
   setup commands are ordinary privileged operations and correctly refused to
   run without a session; the installer had no stage that established one.
   On a fresh database there is no administrator and root is the gate, which is
   why the same path works on a clean host.
2. **Missing relay settings.** An upgrade preserves `deizzen.yaml`. A
   configuration created before the relay did not contain `ssh_ws_port` or
   `ssh_ws_listener_port`, and nothing added them before setup. The relay
   command then refused to guess.
3. **Domain reporting.** The installer correctly kept the existing
   `sni.deizzen.net` rather than replacing it with the supplied
   `bolt.deizzen.net`, but the warning did not name both values or tell the
   operator how to make the change deliberately. DNS was then checked for the
   domain that was actually still in force, which read as a failure of the
   supplied name.
4. **False completion look.** The installer printed the dashboard and then a
   component-failure line. The component report was accurate, but the overall
   order made a failed optional setup look like a successful installation.

### What now happens

| Defect | Fix |
| --- | --- |
| Authentication dead end | `deizzen whoami --check` returns `0` when setup is allowed and `2` when a login is required. Setup checks authorization once, before touching a component. An interactive install prompts for `deizzen login`; a non-interactive one refuses with the exact recovery command. Roles are still enforced in the backend. |
| Missing relay keys | An upgrade adds only missing `ssh_ws_port` / `ssh_ws_listener_port` to the preserved file, choosing from real listeners or from explicitly requested ports. Existing values and comments are untouched. `--dry-run` previews it. |
| Domain confusion | Both the preserved and supplied names are printed. Keeping the existing name is the default; replacing it needs an interactive `y` or `--set-domain`. The preserved name is explicitly reported as **not applied**. A changed domain is applied through audited `deizzen domain set`, which re-checks DNS. |
| Misleading completion | On any requested-component failure the installer skips the dashboard, lists the requested components, prints a repeat-safe recovery command and exits non-zero. |

### Tests executed

```bash
# Amazon Linux 2023 development sandbox, Nginx 1.30.7 installed
.venv/bin/pytest -o addopts="" -q
# 1050 passed, 4 pre-existing tarfile warnings

.venv310/bin/pytest -o addopts="" -q
# 1050 passed on Python 3.10.22

.venv/bin/ruff check .            # clean
.venv/bin/ruff format --check .   # clean
.venv/bin/mypy                    # clean (103 source files)
# The same three checks are clean with .venv310 (Python 3.10.22).

bash -n scripts/install.sh        # clean
```

An end-to-end temporary-prefix run built the real virtual environment and
launcher, then upgraded a configuration from before the relay existed while
port 80 was reported occupied by another service. The upgrade wrote
`ssh_ws_port: 8080` and `ssh_ws_listener_port: 10022`, kept the existing
`sni.example.com` domain and printed both domain names with a
`deizzen domain set bolt.example.com` instruction. The same launcher then
reported `whoami --check` exit `0` with no administrator, exit `2` after
`admin add` created one, and exit `0` (`authorized as owner (Owner)`) after a
real `login`. No host service was installed or changed in that run.

New regression tests:

| Failure | Test |
| --- | --- |
| Existing administrator, no session | `tests/test_bootstrap.py::test_an_existing_administrator_blocks_setup_without_a_session` asserts a single `Administrator session` FAIL, no component command is called, and the render names `deizzen login` |
| Authenticated owner | `test_an_authenticated_owner_can_still_provision_components` |
| Operator/viewer cannot provision | `test_an_operator_role_cannot_provision_components` |
| `whoami --check` exit codes | `tests/test_cli.py::test_whoami_check_explains_when_component_setup_needs_a_login` (0 with no administrator, 2 after one is created, 0 after login) |
| Missing relay keys | `tests/test_installer.py::test_upgrade_adds_missing_relay_ports_without_rewriting_the_config` checks the two keys are added exactly once, the old domain and every other setting survive, and the report names the added ports |
| Dry-run preview | `test_upgrade_dry_run_previews_missing_relay_ports_without_writing` confirms the file is byte-identical |
| Existing relay values | `test_upgrade_keeps_existing_relay_ports` confirms 8080/10023 are not changed |
| Different domain | `test_upgrade_explains_a_domain_it_did_not_replace` asserts both names, "not applied" and the `deizzen domain set` command |
| Occupied candidate ports | Existing `test_installer.py` port tests and `_pick_port` cover explicit busy-port refusal and fallback for an automatic choice; `test_upgrade_backfill_uses_a_free_alternative_when_the_preferred_port_is_busy` and `test_upgrade_backfill_refuses_an_explicitly_busy_relay_port` cover the upgrade path |
| Administrators survive upgrade | `test_upgrade_preserves_existing_administrators` stores an owner, upgrades and re-reads the same scrypt hash and role |

### Environment and limits

This run used the Amazon Linux 2023 development sandbox with Python 3.10.22 and
3.12.16. **No booted Ubuntu 22.04/24.04 host was available this turn**, so the
new shell integration (login prompt, domain confirmation, final-report branch)
was syntax-checked and its Python pieces were tested, but not executed against a
real installer on Ubuntu. The three originally failing components were not
installed on a live host here. A clean booted Ubuntu one-command install remains
the release check for ORB-010; this fix does not close it.

## Installer, setup, relay and protocol follow-up (2026-12-18)

This pass did not open a new phase. It fixed the installer/setup deadlock, port
backfill, relay compatibility with HTTP Custom-style payloads, SSH forwarding
and firewall diagnostics, Xray outbound and plain-WebSocket setup, and menu
configuration refresh. No Ubuntu host was available for this run, so the
booted-system evidence above remains the reference and is not repeated here.

### Automated checks

```bash
# Amazon Linux 2023 sandbox, Nginx 1.30.7 installed
.venv312/bin/python -m pytest
# 1065 passed, 4 pre-existing tarfile warnings, Python 3.12.16

.venv310/bin/python -m pytest
# 1065 passed, Python 3.10.22

.venv312/bin/ruff check .            # clean
.venv312/bin/ruff format --check .   # clean
.venv312/bin/python -m mypy          # clean (103 source files)
# The same three checks are clean with .venv310 (Python 3.10.22).

bash -n scripts/install.sh           # clean
```

### What the new tests cover

| Area | Test |
| --- | --- |
| Installer root authorization | `tests/test_bootstrap.py::test_installer_mode_authorizes_root_without_a_session` creates an owner row, runs setup with installer authorization and asserts the actor is `root`; the companion test shows the same setup is refused without it |
| Missing component keys | `test_setup_backfills_missing_relay_and_xray_ports` removes the SSH-WS and Xray port keys, runs `setup --relay`, and asserts every key was written and the relay used the selected listener |
| Relay configure persistence | `tests/test_commands.py::test_relay_configure_persists_ports_bind_and_path` writes public port, listener, bind and path in one change and checks the audit row |
| Raw HTTP Custom payload | `tests/test_relay.py::test_raw_ssh_after_a_101_without_a_key_reaches_the_target` and the `..._with_a_key` variant use a real loopback target and the relay's real asyncio listener; both send unframed `SSH-2.0-...` bytes after `101` and receive the target banner. The existing masked-frame and ping tests still pass |
| Payload parsing | POST and HEAD upgrades are accepted; a missing `Sec-WebSocket-Key` is accepted; a wrong WebSocket version and a non-upgrade request are still refused |
| SSH port and forwarding | `tests/test_diagnostics.py` returns `port 2200 from sshd -T` from a comment-only `sshd_config`, fails forwarding when `AllowTcpForwarding no`, and fails when `DisableForwarding yes` overrides it |
| Xray outbound | `test_setup_adds_a_freedom_outbound_that_prefers_ipv4` asserts the `freedom` outbound and `UseIPv4` strategy |
| Plain VLESS/VMess | `test_plain_vless_and_vmess_use_websocket_without_tls` asserts `network: ws`, `security: none` and the configured path |
| Firewall ports | `test_firewall_check_lists_every_orbit_port` names SSH, relay, Dropbear and the three Xray ports |

### Manual checks in this run

* A real OpenSSH 9.9p1 `sshd` listened on loopback 22222 behind the relay on
  18080. A raw client sent `GET / HTTP/1.1` with `Upgrade: websocket`, read
  `101`, and received `SSH-2.0-OpenSSH_9.9` both without `Sec-WebSocket-Key` and
  with a valid key plus an immediate `SSH-2.0-...` client banner. This is a real
  SSH server behind the relay, not only the echo target used by the tests.
* A temporary-prefix CLI run of `relay configure --port ... --bind ... --path /ws`
  rewrote only `ssh_ws_*` values and wrote a `relay.configure` audit row. The
  menu flow `[L] -> [12] -> [05]` performed the same change and the refreshed
  screen showed the new path without restarting the menu.
* `deizzen setup --dry-run --relay` on a configuration missing both SSH-WS keys
  reported the backfill instead of the old missing-key failure.

### Not verified in this run

* No booted Ubuntu 22.04/24.04 host, so the new systemd/relay path and the
  one-command installer were not re-executed here.
* No HTTP Custom/HTTP Injector/Android client was driven; the raw-after-101 test
  uses the relay's real listener but not a third-party application.
* No public CA issuance, no external firewall/NAT change, and no production VPS
  access.


## Production integration follow-up (2026-12-19)

This run was executed on the Amazon Linux 2023 development host with Python
3.10.17 and 3.12.16. No booted Ubuntu host, public ACME issuer, Android client
or production VPS was available, so the claims below are limited to what the
commands actually showed.

### Commands

```bash
.venv310/bin/python -m pytest -o addopts='' -q
# 1087 passed, 8 skipped (tests/test_nginx.py: /usr/sbin/nginx is absent here)

.venv/bin/python -m pytest -o addopts='' -q
# 1087 passed, 8 skipped

.venv310/bin/ruff check src tests scripts
.venv310/bin/ruff format --check src tests scripts
.venv310/bin/mypy
# clean on both interpreters

bash -n scripts/install.sh
# clean
```

### What the new tests prove

| Area | Test evidence |
| --- | --- |
| One-question installer | `tests/test_installer_shell.py`: exactly one `read -r -p`, the domain prompt; no `[Y/n]`; all runtime packages and `--all` are present |
| Port choice and config merge | `tests/test_installer.py`: busy 80 -> 8080, busy 8443 -> 9443, Nginx on 443, an upgrade backfills missing keys, a supplied new domain is written |
| Relay compatibility | `tests/test_relay.py`: POST/HEAD, no `Sec-WebSocket-Key`, raw `SSH-` after 101, `CONNECT host:GET`, two-stage CONNECT + GET (headers never reach sshd), per-IP 429 |
| Xray SSRF rules | `tests/test_xray.py`: freedom + blocked + api outbounds; private ranges blackholed; UDP gateway exception |
| Tunnel-only accounts | `tests/test_tunnel.py`: `Match Group`, `PermitTTY no`, `ForceCommand nologin`, validate-and-restore |
| UDP gateway | `tests/test_udpgw.py`: IPv4/IPv6 framing, keepalive, live UDP echo through the gateway |
| Theme | `tests/test_theme.py`: truecolor values, 256-colour fallback, rounded frames, solid bars at 0/50/100% |
| Bootstrap TLS | `tests/test_certificates_bootstrap.py`: real OpenSSL self-signed pair at 0644/0640, existing pair untouched |
| Login brute force | `tests/test_auth.py`: five failures lock the actor out of the next attempt |

### Still unverified

* A clean booted Ubuntu 22.04/24.04 run of the new `install.sh` (one question,
  packages, Nginx, UDP gateway, tunnel drop-in, fail2ban, firewall).
* A public-CA certificate issuance/renewal through the relay webroot.
* A third-party HTTP Custom/HTTP Injector/Android client; the relay was driven
  with a real OpenSSH server and raw/framed payloads, not the app.
* A real `ssh -N` login to a tunnel-only account and a real UDP client through
  the gateway.
* A production VPS. Nothing was pushed, merged or deployed by this run.

## Cyber-Blue dashboard, clean receipts and UDPGW row (2026-12-19)

This run refreshed the terminal presentation and the account receipt without
changing the account, quota or protocol back ends. It was executed on the
Amazon Linux 2023 development host with Python 3.10.22 and 3.12.16.

### Commands

```bash
PYTHONPATH=src python3.12 -m pytest
# 1101 passed, 8 skipped (the Nginx tests need /usr/sbin/nginx)

PYTHONPATH=src python3.10 -m pytest
# 1101 passed, 8 skipped

ruff check src tests
ruff format --check src tests
mypy
# clean
```

### What this run proves

| Area | Evidence |
| --- | --- |
| Responsive Cyber-Blue layout | `tests/test_theme.py` checks the 46–54 cell phone width, the 96 cell desktop width and the single-codepoint width maths; `tests/test_dashboard.py` renders the dashboard at 40, 54, 78, 96 and 120 columns with zero lines wider than the terminal |
| Dashboard content | the dashboard test asserts the clocked `🚀 DEIZZEN ORBIT │ VPS CONSOLE` title, `🟢 ONLINE`, the emoji section headings, the protocol table, the newest SSH accounts card, both ready payloads, the two-column wide menu and the `👑 Powered by DEIZZEN` footer |
| Protocol table | `tests/test_commands.py` asserts the UDPGW row is present on its configured 7300 listener in addition to SSH, SSH-WS, Dropbear, Trojan, VLESS and VMess |
| Clean receipts | `tests/test_dashboard.py` asserts both payloads, the `/orbit` path, the public-IP fallback, the password shown once, and the absence of `COMPATIBILITY`, `REFERENCE ONLY` and the old password warning |
| Every screen keeps rounded frames | `tests/test_console.py` and `tests/test_theme.py` build a themed panel and check the corners and visible width; `console.section_title()` supplies the section icon for panels, tables and boxes |
| Account creation flow | the menu tests drive username, one visible password prompt, expiry, connection limit and quota in that order; proxy tests drive only username and expiry and check the generated Trojan password/UUID |

### Still unverified

* A real terminal-emulator screenshot or recording; the renders above are
  captured text at several widths, not images.
* A third-party HTTP Custom/HTTP Injector/Android client and Termux tap-to-copy.
* A clean booted Ubuntu install with this exact UI build. No VPS was accessed,
  and nothing was merged or deployed by this run.

## Post-installation failure repair (2026-12-19)

A real Ubuntu 22.04 one-command install completed its core installation but
three requested components failed and the Nginx TLS step was skipped. Each
failure had a code cause; none was a missing operator step.

### Root causes and fixes

| Failure in the install | Root cause | Fix |
| --- | --- | --- |
| `Xray engine` failed with `illegal ip rule: geoip:private ... geoip.dat: no such file` | DEIZZEN wrote a `geoip:private` routing rule, but Xray 26.x does not bundle `geoip.dat`. The failed first install leaves that invalid configuration behind. | `xray.py` now uses explicit loopback, link-local/metadata, RFC1918, CGNAT and IPv6 local CIDRs. `xray_install._validate_config()` repairs an old `geoip:private` rule in a validated transaction so a re-run recovers instead of failing forever. |
| `UDP gateway` installed but `127.0.0.1:7300/udp` was not listening | The unit restricted `RestrictAddressFamilies` to `AF_INET AF_INET6`, but Python's selector event loop creates an `AF_UNIX` self-pipe at startup. The process exited before binding. | `deizzen-udpgw.service` now allows `AF_INET AF_INET6 AF_UNIX`, the same correction already used by the relay unit. |
| `Dropbear SSH` and `fail2ban` missing | `install.sh` installed packages only when the base preflight failed. `nginx`, `fail2ban`, `certbot` and `dropbear-bin` are not base preflight checks, so the installer skipped apt entirely and the component steps had no binaries. | `install.sh` checks the selected packages and installs the missing ones on every non-dry run, then re-runs the preflight only if it originally failed. |
| `Nginx TLS front end` skipped for lack of a certificate | TLS setup was gated on a successful Xray install, so one engine failure also suppressed the self-signed bootstrap certificate and the relay's HTTPS front end. | Full setup now configures TLS independently of the proxy engine; a DNS mismatch still produces the self-signed bootstrap pair and an explicit warning. |

### Evidence collected

* Generated a fresh configuration with the new explicit CIDRs and validated it
  with the real pinned engine:

  ```bash
  /tmp/xray-bin/xray run -test -c /tmp/xray-config-test/config.json
  # Configuration OK.
  ```

* Reproduced the old `geoip:private` rule, ran the repair path, and validated the
  rewritten file with the same engine:

  ```bash
  /tmp/xray-bin/xray run -test -c /tmp/xray-repair-test/config.json
  # Configuration OK.
  ```

* The same engine accepted the fresh rule, the repaired old rule and a config
  that already had an unrelated custom blocked rule:

  ```bash
  /tmp/xray-bin/xray run -test -c /tmp/xray-check-custom-rule/config.json
  # Configuration OK.
  ```

* A real `--dry-run` against a stale `geoip:private` config validated the
  repaired candidate and left the live file and its backup path untouched.

* Added regression tests for the fresh rule, the old-rule repair, the custom
  blocked rule, the installer package path, the UDP gateway address families and
  TLS proceeding when Xray fails during a full setup.

### Commands

```bash
python3.12 -m pytest
# 1108 passed, 8 skipped (the Nginx tests need /usr/sbin/nginx)

python3.10 -m pytest
# 1108 passed, 8 skipped

ruff check .
ruff format --check .
mypy
# clean on both interpreters
```

### Still unverified

* A fresh booted Ubuntu 22.04/24.04 run of this exact installer revision. The
  failures above were reproduced from the reported host output and the repaired
  Xray configuration was checked with the real pinned engine, not on a VPS.
* A real `dropbear-bin` login and a real UDP gaming/call client; the package is
  now installed, but the live services were not available in this environment.
* The operator's domain was supplied as the literal placeholder
  `yourdomain.com`, which resolves elsewhere. The installer correctly reported
  the DNS mismatch. With this repair a mismatch produces the self-signed
  bootstrap pair; rerun with the real domain to obtain a matching certificate.

## Post-install runtime repair (2026-12-19)

The reported host still had failing component setup and a tunnel that carried
no internet. Three separate causes were found and fixed; none is a documentation
change.

| Reported symptom | Root cause | Fix |
| --- | --- | --- |
| `Xray engine` failed with `geoip:private ... geoip.dat` and later setup reported the files as already installed | The repair existed, but setup skipped the engine step whenever the binary, config and unit files existed. An interrupted install left exactly that combination with an invalid config, so the broken engine was never repaired or started | `bootstrap._install_xray_engine()` now validates the existing config and checks the managed unit state. If either is unhealthy it calls the new `deizzen` command `commands.xray_repair()`, which rewrites the managed API/routing section through the validated transaction path and restarts the unit without downloading a replacement |
| `Nginx TLS front end` never became active even though files and a certificate existed | `NginxManager.apply()` wrote the site and then ran `systemctl reload nginx`; reload on a freshly installed, never-started unit fails. The subsequent `enable --now` was never reached because `apply()` had already raised | `apply()` now reloads an active unit and starts an inactive one, but only after `systemctl is-active` confirms it is genuinely stopped. A real reload failure on a running unit is still raised and rolled back. Setup also moves a stopped Nginx off a public port now owned by another server (OpenLiteSpeed, for example) instead of failing at bind time |
| SSH accounts connected but could not tunnel, and the `CONNECT` payload used a port that refused it | The tunnel drop-in relied on `AllowTcpForwarding yes` alone; a global `DisableForwarding yes` still won. The forced `nologin` also exits immediately when a client opens a session channel, which can tear down the forwarding connection. Receipts sent the `CONNECT` payload to the Nginx TLS port, but Nginx's standard HTTP module does not proxy `CONNECT` | The drop-in now sets `DisableForwarding no` and `AllowTcpForwarding yes`, and uses a managed no-input shell (`/usr/local/sbin/deizzen-tunnel-shell`) that sleeps instead of exiting. The shell is listed in `/etc/shells`, is treated as non-login when verifying accounts, and never exposes input. Receipts and the dashboard label the `CONNECT` payload with the relay's direct public port; only the WebSocket `GET` payload uses the TLS port |
| `UDP gateway` installed but `127.0.0.1:7300/udp` was not listening | The unit restricted `RestrictAddressFamilies` to `AF_INET AF_INET6`; Python's asyncio selector loop creates an `AF_UNIX` self-pipe at startup and the process exited before binding | The unit allows `AF_INET AF_INET6 AF_UNIX`, matching the relay unit |
| `Dropbear` and `fail2ban` were missing | `install.sh` installed distribution packages only when the base preflight failed, and neither is a base preflight check | `install.sh` now installs the selected packages on every non-dry run, then repeats the preflight only when it originally failed |

### Regression coverage

* `tests/test_bootstrap.py`: an installed-but-invalid Xray config is routed to
  repair rather than reported OK; a valid running engine is kept; a stopped
  Nginx moves off a port owned by another process.
* `tests/test_tunnel.py`: both forwarding overrides, the managed shell and its
  `/etc/shells` entry, validate-and-restore.
* `tests/test_nginx.py`: apply starts a stopped unit after a reload failure, and
  a reload failure on a running unit still raises and restores the previous site.
* `tests/test_dashboard.py`: the quick field and `CONNECT` payload use the relay
  port while the WebSocket label advertises the TLS port.
* `tests/test_installer_shell.py`: only the untouched stock Nginx default site is
  removed, and component packages are installed even when the base preflight
  passes.

### Commands

```bash
python3.10 -m pytest --ignore=tests/test_nginx.py
# 1113 passed

python3.12 -m pytest --ignore=tests/test_nginx.py
# 1113 passed, 4 warnings (pre-existing tarfile extraction warnings)

ruff check .
ruff format --check .
mypy
# clean
```

`tests/test_nginx.py` needs the real `/usr/sbin/nginx`; this environment does
not have it, so those tests were not run here. CI installs Nginx and runs them.

### Still unverified

* No live Ubuntu 22.04/24.04 host or production VPS was available for this
  correction, so a real `systemctl start nginx`, a real `xray_repair` on the
  reported host, and a real tunnel from a third-party client were not observed.
  The first applied fix (`0.8.0` commit `d99dc58`) used files copied from the
  host log; this correction is test-backed but not host-backed.
* The managed tunnel shell and `ForceCommand` have not been exercised through a
  real sshd login in this environment. A real `ssh -N` login against an OpenSSH
  server with the drop-in is the required next verification.
* Public ACME issuance, the Android HTTP Custom client, encrypted/off-host
  backups and clean-host restore remain unverified as recorded in
  [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
