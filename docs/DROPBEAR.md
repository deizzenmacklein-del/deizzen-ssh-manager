# Dropbear: the optional second SSH daemon (ORB-020)

DEIZZEN ORBIT uses OpenSSH as its primary SSH server. This document describes
the optional Dropbear transport: a second daemon with its own listener, host key
and usage ledger row. It does **not** replace OpenSSH, and it is not the
SSH-WebSocket relay.

## What is shared, and what is separate

| Item | OpenSSH | Dropbear |
| --- | --- | --- |
| Linux users, uid, home, shell | shared | shared |
| Password, expiry, `chage` | shared | shared |
| Create/suspend/activate/delete | one SSH lifecycle | same lifecycle |
| Listener | `sshd_config` port | `dropbear_port` (default 2222) |
| Host key | `/etc/ssh/*` | `/etc/deizzen/dropbear/dropbear_ed25519_host_key` |
| Unit | distro `ssh.service`/`sshd.service` | `deizzen-dropbear.service` |
| Ledger transport | `ssh` | `dropbear` |
| Per-account quota | shared | shared |
| Per-account `max_connections` | PAM `maxlogins` | **unsupported** (see below) |

A connection received on the Dropbear port is recorded as transport
`dropbear`. It counts against the same account and the same quota as direct SSH,
but it is never merged into the `ssh` row. Migration 9 extends the
`usage_daily` CHECK constraint to `('ssh', 'ssh-ws', 'dropbear', 'xray')` and
copies every existing row unchanged.

## Installation

The package must be installed first; DEIZZEN does not run an unpinned installer.
The daemon version follows Ubuntu's `dropbear-bin` security updates rather than
a DEIZZEN-pinned release.

```bash
sudo apt-get install dropbear-bin
sudo deizzen dropbear install
sudo deizzen dropbear status
```

`deizzen setup --dropbear` performs the same install as part of the component
setup. `scripts/install.sh --with-dropbear` (included in `--with-all`) adds the
package to the distribution install list. Nothing is installed by the core
console alone.

`dropbear install` refuses to continue when:

* `/usr/sbin/dropbear` or `/usr/bin/dropbearkey` is missing;
* a distribution `dropbear.service` exists and the DEIZZEN unit does not;
* `/etc/default/dropbear` exists and the DEIZZEN unit does not;
* the configured port is already listening and is not the managed daemon;
* the port is already assigned to SSH, the relay, the relay's sshd listener or
  an Xray inbound;
* an existing host key is not a valid Dropbear key.

The last rule is deliberate: a bad key is reported, never overwritten, because
replacing it would change the server identity for every client.

## Managed files

| Path | Mode | Purpose |
| --- | --- | --- |
| `/etc/deizzen/dropbear/dropbear_ed25519_host_key` | 0600 | host identity |
| `/etc/deizzen/dropbear/dropbear.env` | 0600 | port and key path read by the unit |
| `/etc/systemd/system/deizzen-dropbear.service` | 0644 | the one managed unit |
| `/run/deizzen-dropbear/dropbear.pid` | runtime | pid file |

The unit runs as root because Dropbear must read `/etc/shadow`, allocate a pty,
switch to the account uid and (if configured) bind a low port. It is not a
`DynamicUser` service and it does not set `NoNewPrivileges`, which would prevent
`sudo` from working inside an account shell. It is confined with
`ProtectSystem=full`, protected kernel interfaces, `RestrictAddressFamilies` and
a private runtime directory.

Dropbear is started with `-w -j -k`: root logins are refused, and local/remote
port forwarding is disabled. OpenSSH remains the daemon for tunnels and root
administration. This avoids the root-owned forwarding path that older Dropbear
releases have had; it is a deliberate least-privilege limitation of the ORBIT
transport, not a claim that Dropbear itself is hardened.

## Changing the port

```bash
sudo deizzen dropbear set-port 2223
```

The command installs the new unit first, verifies the listener and its Dropbear
banner, then writes `dropbear_port` to `deizzen.yaml`. If the configuration
write fails, the previous unit is reinstalled. A busy port is refused before
anything is written. The installer also chooses a free candidate from
`2222, 2223, 2022, 4022, 22222` when the default is occupied.

## Accounts and authentication

There is no separate Dropbear account type. An SSH account created in ORBIT is a
Linux user; Dropbear authenticates that user with the same password and honours
the same `chage` expiry and locked-password suspension. This means:

* create, renew, suspend, activate, expire and delete are the existing SSH
  lifecycle operations;
* a suspended account cannot log in through either daemon;
* deleting the user removes access through both daemons.

`deizzen dropbear status` verifies the binary, unit, listener and the
`SSH-2.0-dropbear...` banner. It does not claim that a password was accepted:
only a real login can prove authentication. Use the account receipt and a client
such as `ssh -p 2222 user@host` for that check.

## Bandwidth and quota enforcement

Attribution uses the same kernel `ss`/`tcp_info` source as SSH. Dropbear keeps
the connection socket in a root-owned handler and only drops privileges in the
shell child, so the handler is mapped through the managed uid below it:

```
dropbear (daemon, root)
└── dropbear (connection handler, root)
    └── bash (account uid)  <- this uid attributes the socket
```

That mapping is implemented in `ssh_manager.dropbear_session_owners`. A handler
with no managed shell child - for example a forwarding-only `-N` session or a
connection that has not finished authenticating - is **not guessed**. Its bytes
are left unattributed and reported, so account usage is never inflated with
someone else's traffic.

Quota suspension performs the normal host lock, then signals the Dropbear
connection handler. This closes the live connection as well as refusing the next
login. The same limitation applies as for any sampling mechanism: a session can
overshoot by up to one sampling interval (ORB-003).

## Connection limits are unsupported

Dropbear has no per-account simultaneous-session option. DEIZZEN therefore does
**not** claim that `max_connections` is enforced for Dropbear. The account list
and receipt may still show the value because it is enforced by the PAM
`maxlogins` rule DEIZZEN writes for OpenSSH; `deizzen dropbear status`,
`deizzen diagnose` and the account receipt all add the limitation in words. The
binary may be linked against `libpam` (status reports the link), but DEIZZEN does
not configure or verify a Dropbear PAM stack, so a link is not proof that a
per-user maxlogins rule is active and is not relied on.

## Backup and restore

`deizzen backup create` includes `/etc/deizzen/dropbear` (host key and
environment) in the archive, and `backup verify` checks their SHA-256 values.
`backup restore` writes them back with mode 0600; it does not overwrite a
different host key unless the administrator explicitly restores that archive.
Systemd units are archived but not written by restore, so re-run
`deizzen dropbear install` after a restore if the unit is missing.

## Coexistence

* OpenSSH keeps its port and configuration.
* The relay keeps its own port and sshd listener.
* Xray keeps its inbounds and API.
* CyberPanel/OpenLiteSpeed and X-UI are not inspected for modification and are
  never stopped. If one of them owns the Dropbear port, `dropbear install`
  refuses and suggests `dropbear set-port`.
* A distribution Dropbear service is never adopted, stopped or overwritten.

## Verification status

Implemented and unit-tested: host-key generation and validation, unit and
environment rendering, port conflict refusal, system-Dropbear refusal, failed
restart rollback, status honesty, handler attribution, quota handler
termination, migration 9 and backup inclusion.

Not live-verified in this change: a real `dropbear-bin` daemon on booted Ubuntu
22.04/24.04, an actual Dropbear password login, and a real quota disconnect
through a Dropbear session. Those require a disposable Ubuntu host with the
package installed; they remain part of ORB-020.
