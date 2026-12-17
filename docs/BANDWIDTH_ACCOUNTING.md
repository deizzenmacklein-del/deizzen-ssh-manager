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
live connection and its volume:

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
  renamed the per-connection helper).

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
| SSH-WebSocket separately | the relay (when it exists) terminates a WebSocket and opens a plain SSH connection, so the login is the same sshd connection and is counted as SSH. It cannot be separated from a direct login |
| Trojan, VLESS, VMess | those need the Xray statistics API (StatsService with per-user counters), which arrives with the protocol integration. Their usage is reported as **not measured**, never as zero |
| Server-wide traffic as account traffic | server totals come from interface counters and are never divided between accounts |

## 4. The ledger and why repeated sampling is safe

Two tables carry the state:

* `usage_sockets` - the last counters seen for each connection, keyed by
  protocol, boot id and the connection's 4-tuple;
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

Restarting DEIZZEN changes nothing: the ledger is SQLite on disk. A reboot does
not lose history either; it only means open connections are gone.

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

When a sweep finds an exhausted account it:

1. locks the account on the host - the same revocation as a manual suspension
   (`usermod --lock` plus a non-login shell), verified by re-reading the account;
2. ends the account's open sessions. Locking the password only stops the *next*
   login; an authenticated tunnel keeps transferring. Only processes whose uid
   is the account's **and** whose name is an SSH session process are signalled;
3. records the status, the reason `quota`, an `operations` row and an
   `ssh.quota_suspend` audit event, and logs a JSON line;
4. reports it in the console: the dashboard shows `N over quota`, the bandwidth
   screen shows the state, and the sweep prints `locked <user>: quota exhausted`.

The sweep is idempotent: an account already suspended for its quota is reported,
not touched again, and unrelated accounts are never affected. `quota_enforcement:
false` in `deizzen.yaml` measures without locking.

Restoring service is explicit: raise the quota (`deizzen usage set`), reset the
counters (`deizzen usage reset`) or renew the account, then `deizzen activate`.
A quota change never silently restores access.

## 6. Verified on a real host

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

## 7. Operating it

```bash
sudo deizzen usage                       # server traffic and every account
sudo deizzen usage show alice            # one account: quota, day, month, lifetime, history
sudo deizzen usage sample                # measure now and lock whoever is over quota
sudo deizzen usage sample --no-enforce   # measure only
sudo deizzen usage set alice 50G         # change the quota (0 or unlimited removes it)
sudo deizzen usage reset alice --yes     # clear the quota counters, keep the history
```

Run `deizzen usage sample` from cron or a systemd timer while no administrator is
looking: the more often it runs, the smaller the part of a closing session that
goes unseen. The dashboard samples opportunistically whenever it is drawn (a
database write, never a host change), and the bandwidth screen offers the full
sweep as an explicit action.

One sweep also checks quotas, so a single timer entry covers measurement and
enforcement:

```
*/5 * * * * root /usr/local/bin/deizzen usage sample >/dev/null 2>&1
```

The installer and the systemd timer itself belong to a later phase; until then
that line is the documented way to schedule it.
