# How DEIZZEN measures per-account bandwidth

This page explains where every per-account number comes from, how a quota is
enforced, and what the measurement cannot see. The rule from `AGENTS.md` applies
throughout: a number is only shown when something measured it.

## 1. The measurement source

The Linux kernel keeps byte counters on every TCP connection (the `tcp_info`
structure):

| Counter | Meaning | Direction for a hosted account |
| --- | --- | --- |
| `bytes_acked` | bytes this end sent that the peer acknowledged | **download** (server to client) |
| `bytes_received` | bytes this end received from the peer | **upload** (client to server) |

`ss` from iproute2 prints both counters, so one read-only command reports every
live connection and its volume. Proxy accounts have a different source: the Xray
StatsService reports cumulative per-user uplink and downlink counters, read
through the official `xray api statsquery` command on loopback. Section 2a covers
that source.

```
ss -H -t -n -p -i
```

that is: no header, TCP only, numeric addresses, owning processes, and the
`tcp_info` counters. Nothing is installed, no packet capture runs, no extra
daemon listens, and no firewall rule is touched.

Measured on Ubuntu 22.04.5 with a real SSH session (3 MiB of text pushed to the
client), verbatim:

```
ESTAB 0 0 127.0.0.1:2222 127.0.0.1:51858 users:(("sshd",pid=5461,fd=4),("sshd",pid=5450,fd=4))
     ... bytes_sent:4936606 bytes_acked:4936606 bytes_received:4993 ...
```

## 1b. The Xray proxy source

Each proxy account is one Xray client identity, stored in `xray_account_map` as
the engine `email`. `statsquery` names its counters:

```
user>>><email>>>traffic>>>uplink
user>>><email>>>traffic>>>downlink
```

`xray_counters` stores the last cumulative value per `(protocol, email)` and the
engine identity derived from `statssys` `Uptime`. The next sample adds only the
increase. A counter that went backwards, or an engine identity that changed
because Xray restarted, is counted from zero. The start epoch is derived from a
whole-second uptime and the local clock, so a drift of up to two seconds is
treated as the same engine; that avoids recounting the full counter when a
sample lands on the other side of a clock tick. An engine client that has no
`xray_account_map` row is counted as unmapped and never charged to an account.
The source is only marked measured after a successful sample; before that the
protocol is `UNKNOWN`, not zero. The same StatsService online map
(`statsonline`, `statsonlineiplist`) supplies the session counts and source
addresses used by the session screen and by targeted termination; it is enabled
by `statsUserOnline` in the managed policy, which `xray setup` writes. An older
configuration without that flag is reported as unavailable, not as zero.

## 2. How a connection is attributed to an account

An SSH login is one TCP connection to sshd. sshd forks a session process that
drops to the account's uid and keeps the connection socket, so `ss -p` lists two
processes for the same socket: the privileged monitor (uid 0) and the session
process (the account's uid). DEIZZEN reads the uid of every listed process from
`/proc/<pid>/status` and matches it against the uid stored when the account was
created (`ssh_account_map.linux_uid`).

Only connections are counted where:

* the kernel reported counters for the socket;
* the **local** port is the SSH service port - a connection the account opens
  outwards (`ssh` *from* the server, a download the account runs) is not usage
  of the hosted account;
* the owning process name is `sshd` or `sshd-session` (OpenSSH 9.8 and later
  renamed the per-connection helper);
* the local port is the normal SSH port (transport `ssh`), the configured
  `ssh_ws_listener_port` (transport `ssh-ws`) or `dropbear_port` (transport
  `dropbear`). A connection on any other port is not attributed, even when its
  process belongs to a managed account.

Dropbear is different from OpenSSH: the socket stays in a root-owned connection
handler and privileges are dropped only in the shell child. DEIZZEN maps the
handler to the managed uid of its shell child (`ssh_manager.
dropbear_session_owners`). A handler with no managed child - a forwarding-only
`-N` session or one that has not authenticated - is left unattributed and
reported, never guessed. The `dropbear` ledger row is separate from `ssh` and
`ssh-ws`, but all three count against the same account and quota.

Attribution therefore rests on kernel facts, not on parsing a username out of a
log line. Reading the sockets of *other* users requires root; without it `ss`
lists no owning processes, and DEIZZEN reports the measurement as unavailable
instead of showing zero.

Checks that make this claim testable:

| Check | Where |
| --- | --- |
| The parser handles the record line, the continuation line, IPv6 (`[::1]:22`), a socket with no counters and a line it cannot read | `tests/test_usage.py` |
| The client side of the same connection, a non-`sshd` process and a different uid are all rejected | `tests/test_usage.py` |
| Two accounts never receive each other's traffic | `tests/test_usage.py` |
| A live session on a real host is attributed to the right account, to the byte | section 6 below |

## 3. What is included, and what is not

Included - everything that crosses the SSH connection, in both directions:

* interactive shell traffic, `scp`/`sftp` transfers, command output;
* everything inside `-L`, `-R` and `-D` tunnels, because it all travels through
  that one connection.

The counters measure TCP payload, so SSH framing, padding and retransmissions
make them a few percent higher than the file size a client reports. The 3 MiB
transfer above measured 4,936,606 bytes.

Not counted, with the reason:

| Traffic | Why |
| --- | --- |
| A connection that ends between two samples, beyond the last sample | the counters die with the connection; the loss is at most one sampling interval |
| Traffic the account generates outside its SSH sessions (a daemon it runs, an outbound `ssh`) | not usage of the hosted SSH account; those sockets are not on the SSH service port |
| SSH-WebSocket separately | available when the relay forwards to a dedicated local sshd port (`ssh_ws_listener_port`). The local port sshd accepted the login on is the classification fact: that port is `ssh-ws`, the normal SSH port is `ssh`. Without a dedicated listener the WebSocket login is the same sshd connection and is counted as SSH; the screen says so (ORB-002) |
| Trojan, VLESS, VMess | measured from the Xray StatsService, per engine identity. As of Phase 5 a quota/suspend/delete also closes the identity's established TCP sockets with a targeted `ss -K` when its source address is unique; a shared address is skipped and reported |
| Server-wide traffic as account traffic | server totals come from interface counters and are never divided between accounts |

## 4. The ledger and why repeated sampling is safe

Three tables carry the state:

* `usage_sockets` - the last counters seen for each SSH connection, keyed by
  protocol, boot id and the connection's 4-tuple;
* `xray_counters` - the last cumulative counters seen for each proxy identity,
  plus the engine identity that produced them;
* `usage_daily` - one row per account per local day, the immutable history.

plus `accounts.used_down_bytes` / `used_up_bytes` / `used_bytes`, which count
traffic against the **current quota period** and are the only values
`reset usage` clears.

The rules that keep totals honest:

1. **First sighting counts in full.** The counters start at zero when a
   connection is opened, so a connection first observed mid-session contributes
   everything it has already carried. (Interface counters are different: those
   start at boot, which is why the server ledger only records a baseline first.)
2. **A repeat sample adds only the increase**, because the baseline is stored.
3. **A replayed sample adds nothing.** The sample key is a primary key; a second
   run with the same key is refused, and the byte baselines are updated in the
   same transaction, so processing the same snapshot twice yields zero.
4. **A counter that went backwards** means the 4-tuple was closed and reused;
   the new connection's traffic is counted from zero, never as a negative delta.
5. **A baseline is never dropped while its connection still exists**: every
   measured socket refreshes its row, even when it could not be attributed. Rows
   for connections unseen for seven days are pruned, so the table stays small.
6. **A new boot is a new key**, so a reused 4-tuple after a reboot cannot be
   confused with the old connection.
7. **An Xray restart is a new engine identity.** The uptime from `statssys`
   changes, so the next counter is counted in full even if it is already larger
   than the old baseline. Because uptime has one-second resolution, a start
   epoch within two seconds is treated as the same engine rather than as a
   restart; a restart inside that window is still caught by the backwards
   counter rule.

Restarting DEIZZEN changes nothing: the ledger is SQLite on disk. A reboot does
not lose history either; it only means open connections are gone. This was
verified with real reboots of booted Ubuntu 22.04.5 and 24.04.5 guests: the
schema, SSH usage rows, quota/expiry state and timers survived, sampling resumed,
and the boot id separated old connection baselines from new ones.

## 5. Quotas and enforcement

Thresholds are configurable (`quota_warn_percent` 80 and `quota_alert_percent` 90
by default). The state of an account is:

| State | Meaning |
| --- | --- |
| `NORMAL` | below the warning threshold, or an unlimited account |
| `WARNING` | at or above the warning threshold, including the alert threshold |
| `EXHAUSTED` | at or above 100% of the quota |
| `UNKNOWN` | a quota exists but usage for that protocol is not measured |

`UNKNOWN` is never treated as `EXHAUSTED`: an account is never locked on a guess.

When a sweep finds an exhausted SSH account it:

1. locks the account on the host - the same revocation as a manual suspension
   (`usermod --lock` plus a non-login shell), verified by re-reading the account;
2. ends the account's open sessions. Locking the password only stops the *next*
   login; an authenticated tunnel keeps transferring. Only processes whose uid
   is the account's **and** whose name is an SSH session process are signalled;
3. records the status, the reason `quota`, an `operations` row and an
   `ssh.quota_suspend` audit event, and logs a JSON line;
4. reports it in the console: the dashboard shows `N over quota`, the bandwidth
   screen shows the state, and the sweep prints `locked <user>: quota exhausted`.

When a sweep finds an exhausted proxy account it stages and validates the
configuration without the client, removes the user from the running Xray engine
and verifies the user is gone, writes the configuration and records
`<protocol>.quota_suspend`. The next connection is refused. It then captures the
identity's online addresses before removal, checks that no other online Xray
identity shares them, and destroys the matching established TCP sockets with
`ss -K` (exact peer address and inbound port). A shared address is left alone and
reported, because killing it could disconnect an unrelated client. A UDP/QUIC
session has no TCP socket to destroy, and a hidden engine client that is not in
the StatsService online map cannot be ruled out as a sharer; both remain stated
limitations. This is still sample-time enforcement, not a byte-exact cutoff.

The sweep is idempotent: an account already suspended for its quota is reported,
not touched again, and unrelated accounts are never affected. `quota_enforcement:
false` in `deizzen.yaml` measures without locking.

Restoring service is explicit: raise the quota (`deizzen usage set`), reset the
counters (`deizzen usage reset`) or renew the account, then `deizzen activate`.
A quota change never silently restores access.

## 6. Verified on a real host

### Xray proxy traffic

On this development host with Xray 26.11.9, real Xray clients fetched
`https://example.com` through three TLS inbounds. The StatsService reported:

| Identity | Down | Up |
| --- | --- | --- |
| `orbit-vless-...` | 5398 B | 871 B |
| `orbit-vmess-...` | 5399 B | 871 B |
| `orbit-trojan-...` | 5375 B | 871 B |

The ledger stored exactly those deltas. Replaying the sample added zero. After
restarting Xray, the VLESS counter was 32256/5226; the next sample counted that
in full, because the engine identity had changed. Removing the VLESS client made
the next VLESS connection fail while VMess still returned HTTP 200. At that
point an existing VLESS download kept growing until it closed; Phase 5 adds the
targeted close described below and keeps the shared-address/UDP limitations.

### SSH traffic and quota

Run inside a real Ubuntu 22.04.5 root filesystem with a real `sshd` on port 2222
and a real SSH client. Full commands in `docs/VERIFICATION.md`.

| Step | Result |
| --- | --- |
| Push 4 MiB of base64 text to a logged-in account, then sample | `qa-bw: down 5.4 MiB, up 5.8 KiB`; the kernel reported `bytes_acked:5681942 bytes_received:5929`, stored exactly as `5681942`/`5929` |
| Sample again three seconds later | `0 B attributed`; totals unchanged |
| `usage set qa-bw 1M`, then sample | `1 suspended`, `locked qa-bw: quota exhausted` |
| Host after enforcement | shell `/usr/sbin/nologin`, password locked (`!` in `/etc/shadow`), both open SSH sessions gone, a fresh login refused (`Permission denied`, exit 5) |
| `usage set qa-bw 5G` then `activate` | audit `ssh.quota`, `ssh.activate`; a fresh login succeeded |
| `deizzen status` | `Daily Download 11.8 KiB`, `Daily Upload 1.1 MiB` (interface counters) next to `Accounts Measured: 1 account(s) measured` |
| A quota crossed by the very sample that sees it | a fresh database, a 1 MiB quota and a single 3 MiB transfer: one `usage sample` attributed 4.0 MiB *and* locked the account in that same run - the quota reading is taken after the sample is stored |
| Password in the logs | none: `grep` over `application.log` and `audit.log` found nothing |

### Dropbear transport

Dropbear has its own listener, so its bytes are classified by the local port
rather than by piggybacking on the OpenSSH listener. Migration 9 adds the
`dropbear` value to the `usage_daily` transport constraint without changing any
existing row. Unit tests cover handler-to-uid mapping, separate ledger rows,
replay protection, the migration and quota-handler termination. A real
`dropbear-bin` transfer and quota lock remains ORB-020 because this change had
no booted Ubuntu host with Dropbear installed.

### SSH-WS transport split

On this development host a real `sshd` listened on the direct port 2222 and a
second local port 10022, configured as `ssh_ws_listener_port`. Two real SSH
sessions ran at the same time: one on 2222 and one on 10022, both for `qa-ws`.

| Step | Result |
| --- | --- |
| First `usage sample` with both sessions open | `2 account connection(s) measured, 4.1 MiB attributed` |
| Ledger rows | `('ssh', 1,421,349 down, 3,045 up)` and `('ssh-ws', 2,835,321 down, 3,981 up)` for the same account |
| Account/quota counters | one total (`4,256,670` down), not two separate accounts; the transport split does not double count |
| Second sample with idle sessions | `0 B attributed`; both rows unchanged |
| `usage show qa-ws` | `SSH direct today 1.4 MiB`, `SSH-WS today 2.7 MiB` |
| No dedicated listener | the same login is attributed to `ssh` and the screen states that the split is unavailable (ORB-002) |

Phase 8 repeated this through the real relay: a 1 MiB direct session and a 2 MiB
session through `deizzen-ssh-ws.service` stored `ssh 3201/1052065` and
`ssh-ws 3237/2101793` bytes for one account, with no duplicate bytes. This is
the live relay path for ORB-002. The remaining client gap is HTTP Custom itself,
not the relay.

### Targeted Xray session termination

With Xray 26.11.9, two real clients connected through separate network
namespaces (`10.200.0.2` VLESS/alice and `10.200.1.2` VMess/bob). Both kept a
slow download open.

| Step | Result |
| --- | --- |
| `deizzen disconnect alice --protocol vless` | `1 established socket(s) closed ... engine still reports 0 session(s)` |
| Server sockets | the VLESS socket disappeared; the VMess socket from the other address stayed established |
| Reconnect | a new VLESS connection succeeded (the account was only disconnected, not suspended) |
| `usage set bob 1M --protocol vmess`, then `usage sample` | bob suspended, `16.1 MiB over quota`, audit recorded the measured overshoot and one closed socket; the VMess socket disappeared |
| Unrelated client | the VLESS client stayed connected and a fresh VLESS request returned HTTP 200; a fresh VMess request after suspension failed (`000`) |
| Shared address | alice and carol both online from `10.200.0.2`; `disconnect alice` reported `1 shared address(es) left alone` and closed no socket; both sessions remained online |

This closes the "new connection is refused but the established one survives"
gap for a unique source address. It does not promise a disconnect when the
address is shared or when the engine does not report the client.

### Quota overshoot at controlled intervals

The original 2 MiB / 1-second / ~1 MiB/s run measured about 1.008 MiB over
quota three times (3,154,266 / 3,154,230 / 3,154,230 bytes at lock). The
release-gate run used larger quotas so several samples happened before the lock:

| Transport | Rate | Interval | Quota | Used at lock | Over quota |
| --- | --- | --- | --- | --- | --- |
| SSH | 1 MiB/s | 1 s | 8 MiB | 8,897,214 B | 508,606 B |
| SSH | 1 MiB/s | 2 s | 8 MiB | 9,525,198 B | 1,136,590 B |
| SSH | 1 MiB/s | 5 s | 8 MiB | 13,465,458 B | 5,076,850 B |
| SSH | 4 MiB/s | 1 s | 12 MiB | 13,940,522 B | 1,357,610 B |
| SSH | 4 MiB/s | 2 s | 12 MiB | 13,098,862 B | 515,950 B |
| SSH-WS listener | 1 MiB/s | 1 s | 8 MiB | 8,897,214 B | 508,606 B |

The host then had a non-login shell, a locked password and no session. The
spread shows the phase effect: the 4 MiB/s/2 s run happened to take its first
sample closer to the quota, so its overshoot was smaller than the 1 s run. The
largest observed overshoot was 4.84 MiB at the 5-second interval. This is a
measurement, not a guarantee for another link or a manual sampler.

A booted 24.04 Xray run with a server-side 1 MiB/s source measured 4,456,750 B
over at 1 s and 5,046,423 B at 5 s against an 8 MiB quota. The guest's sampler
process takes seconds under TCG, so that is a sample-time illustration, not a
rate guarantee.

## 7. Operating it

```bash
sudo deizzen usage                       # server traffic and every account
sudo deizzen usage show alice            # one account: quota, day, month, lifetime, history
sudo deizzen usage sample                # measure now and lock whoever is over quota
sudo deizzen usage sample --no-enforce   # measure only
sudo deizzen usage set alice 50G         # change the quota (0 or unlimited removes it)
sudo deizzen usage reset alice --yes     # clear the quota counters, keep the history
```

Install the systemd timer instead of adding a cron entry:

```bash
sudo deizzen schedule install
sudo deizzen schedule interval 60      # 15s, 30s, 1m, 2m, 5m, 10m, 15m, 30m, 1h
sudo deizzen schedule status
```

The collector runs `deizzen usage sample --scheduled` on the configured interval.
It measures SSH and Xray, records the ledger and enforces quotas in one idempotent
run. A manual run or dashboard render cannot overlap it: a non-blocking process
lock makes the second run `skipped`, so the same bytes are never counted twice.
Do not add a second cron entry for the same command.

The dashboard records a server-wide interface sample whenever it is drawn (a
database write, never a host change); it does not sample per-account usage. The
bandwidth screen offers the full sweep as an explicit action.

## 8. Open items and the accuracy of the cutoff

Phase 3 is complete for SSH, Phase 4 added the Xray proxy source and Phase 5
added the SSH-WS transport split, measured overshoot, proxy session counts and
targeted termination. The remaining work is tracked by ID in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md):

| ID | Item | Current state |
| --- | --- | --- |
| ORB-001 | Trojan, VLESS and VMess accounting | Implemented and exercised on a real engine and under systemd on booted Ubuntu: per-user counters, restart handling, quota revocation and targeted session termination. A third-party client remains; shared addresses are not disconnected |
| ORB-002 | SSH-WS separated from direct SSH | Implemented and verified end to end: a real relay forwards to the dedicated `ssh_ws_listener_port`, direct 1 MiB and WebSocket 2 MiB produced separate rows, and neither counted the public framing twice |
| ORB-003 | Exact quota cutoff | Enforcement is at sample time, not at the byte limit. Measured 0.50-4.84 MiB over on SSH at 1/2/5 s and 1/4 MiB/s; the guarantee is still the first sample at or above the quota |
| ORB-004 | Automatic sampling | Implemented and verified on booted Ubuntu 22.04.5/24.04.3: timer firing, `Persistent` catch-up, failure recovery, disable/re-enable, interval change and removal, including Xray samples |
| ORB-005 | Reboot recovery | Implemented and verified with real reboots on both booted Ubuntu releases: ledger, Xray counters, baselines, quota/expiry state and timers survived; no double counting |

### What the current enforcement guarantees

Let `T` be the interval between samples in seconds and `R` the throughput of a
connection in bytes per second. The sweep can only act on a measurement it has
taken, so:

* an open session can add up to `R x T` after the sample that last saw it below
  the quota before the sample that locks it;
* a session that closes between samples loses its final interval, also up to
  `R x T` if it was sampled at least once in that interval;
* a session that opens and closes entirely between two samples is never seen at
  all, so all of its traffic is lost from the ledger.

If the collector timer is disabled, `T` is whatever the operator chooses, so
there is no standing maximum overshoot. The timer supplies a fixed `T`, but the
overshoot at its default 60-second interval was not saturated. The release-gate
measurements at 1/2/5 s and 1/4 MiB/s ranged from **0.49 to 4.84 MiB** over
quota; the original 2 MiB / 1-second / ~1 MiB/s run measured about 1.008 MiB
three times. Each lock was real: the host had a non-login shell, a locked
password and no open session. These are measurements at those rates and
intervals, not a promise for another link. At ~1 MiB/s and the 60-second default
the worst case is about 60 MiB, so a contract must not call this byte-exact.

The only general guarantee remains: the account is locked on the first sample
that observes it at or above its quota. The lock is real - the host shell,
password and open sessions are changed - but it is not a byte-exact cutoff, and
the documentation must not describe it as one.

### What the proxy protocols still need

The collector, identity mapping, replay protection, restart handling, online
session counts and targeted disconnect exist and were exercised against a real
engine and under systemd on booted Ubuntu (see section 6). What remains is a
third-party client check and a per-account simultaneous-connection limit (Xray
exposes no such limit in the selected API). Sharing a source address correctly
causes the disconnect to be refused rather than risking another account; that is
ORB-013.

### What automatic sampling changes

The collector timer replaces the operator cron line with a fixed, persistent
interval (60 seconds by default). That narrows the lost tail and makes the
`R x T` bound meaningful: at ~1 MiB/s and a 60-second interval the worst case is
about 60 MiB, far larger than the measured points. The timer itself fires on
booted Ubuntu hosts (ORB-004), but the overshoot at the default interval was not
saturated; ORB-003 remains partial. A fixed interval does not turn sampling into
an exact cutoff.
