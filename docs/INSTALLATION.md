# Installation and upgrade

DEIZZEN ORBIT installs on **Ubuntu Server 22.04 LTS or 24.04 LTS**, x86_64 or
aarch64. Other releases, including 26.04, are refused by the preflight rather
than half-supported.

## One command

```bash
sudo ./scripts/install.sh --domain <your-domain>
```

The installer asks for the domain when it was not supplied, checks the host,
installs the distribution packages, builds the virtual environment, writes the
configuration and database, verifies the tree and then runs
`deizzen setup --all`. It finishes by printing the dashboard.

The one-command install includes:

| Component | What it installs |
| --- | --- |
| managed Xray engine | pinned `deizzen-xray` unit, loopback stats API and VLESS/VMess/Trojan WebSocket inbounds |
| SSH-WebSocket relay | dedicated `127.0.0.1:10022` sshd listener and the public relay (port 80 when free) |
| UDP gateway | `deizzen-udpgw.service` on `127.0.0.1:7300`, BadVPN framing |
| Nginx/TLS | managed site on `nginx_port` (443 when free), self-signed bootstrap pair until a public CA is possible |
| Dropbear | `dropbear-bin`, a managed second daemon on a free port (default 2222), its own host key and `dropbear` ledger transport |
| automatic timers | collector, expiry and health systemd timers |
| host protection | fail2ban SSH jail, tunnel-only account group drop-in, firewall ports opened when ufw/firewalld is active |

Non-interactive examples:

```bash
# Accept the default component set. --yes is explicit authorisation.
sudo ./scripts/install.sh --domain <your-domain> --yes

# Core console only; install components later with 'deizzen setup'.
sudo ./scripts/install.sh --domain <your-domain> --no-components --yes

# Fresh host with no web server: issue a certificate first, with Certbot
# binding port 80. The relay automatically moves to 8080 so renewal keeps
# port 80 free.
sudo ./scripts/install.sh --domain <your-domain> \
  --acme-email admin@example.com --yes

# An existing web server keeps port 80; use its webroot.
sudo ./scripts/install.sh --domain <your-domain> \
  --acme-email admin@example.com --acme-webroot /var/www/html --yes

# Deploy a certificate your panel/ACME client already maintains.
sudo ./scripts/install.sh --domain <your-domain> \
  --tls-cert /etc/letsencrypt/live/<your-domain>/fullchain.pem \
  --tls-key /etc/letsencrypt/live/<your-domain>/privkey.pem --yes
```

`--help` lists the component, port, TLS and upgrade flags. `--yes` never skips a
failed check: it only removes the questions.

## Preflight

The installer prints one `PASS`/`WARN`/`FAIL` row per check:

| Check | Failure means |
| --- | --- |
| operating system | Not Ubuntu 22.04/24.04 |
| architecture | Not x86_64/aarch64 |
| python | Not 3.10, 3.11 or 3.12 |
| venv module | Install `python3-venv` |
| timezone data | Install `tzdata`; `zoneinfo` cannot resolve `UTC` without it |
| privileges | Re-run with `sudo` |
| host commands | One of `useradd`, `usermod`, `userdel`, `chpasswd`, `chage`, `ss`, `systemctl`, `sshd` is missing |
| disk space | Less than 512 MiB free |
| memory | Less than 256 MiB (warning) |
| internet access | No outbound TCP; apt and the pinned Xray download will fail (warning) |
| firewall | A host firewall is active; open the selected ports there (warning) |
| application source | The checkout has no `src/deizzen` |
| watched ports | 22, 80 or 443 already listening (warning; nothing is stopped) |

The preflight itself uses only the distribution Python and the standard library,
so it works before `python3-venv` or PyYAML exists. `--install-packages` is the
default and installs `python3-venv`, `python3-pip`, `sqlite3`, `iproute2`,
`passwd`, `openssh-server`, `ca-certificates`, `tzdata`, `nginx`, `fail2ban`,
`certbot`, `openssl` and `dropbear-bin`. Pass `--no-install-packages` to fail
instead of changing the package set.

## Ports

The installer reads the real listeners from `ss` (falling back to `/proc`) and
chooses a free port for every ORBIT role. A preferred port that is already in
use is replaced with the next candidate and the change is printed. A port the
administrator named explicitly is refused when busy, rather than silently
ignored.

| Role | Preferred | Fallbacks |
| --- | --- | --- |
| SSH-WS public | 80 | 8080, 2082, 8880, 8081 (80 is skipped for a standalone ACME setup) |
| SSH-WS sshd listener | 10022 (loopback only) | 10023, 10024, 10025 |
| Nginx TLS | 443 | 8446, 8447, 8448, 9443 |
| Trojan / VLESS / VMess | 8443 / 8444 / 8445 | 9443/9444/9445 then 10443/10444/10445 |
| Xray API | 10085 (loopback only) | 10086-10095 |
| Dropbear | 2222 | 2223, 2022, 4022, 22222 |
| UDP gateway | 7300 (loopback only) | fixed |

The three proxy inbounds never share one socket. Ports on an existing
OpenLiteSpeed, CyberPanel, X-UI or other service are never taken; use a free
public port or create a deliberate reverse-proxy/SNI route in that product. The
provider firewall/NAT is outside DEIZZEN and is never changed automatically.

## What is written

| Path | Content | Mode |
| --- | --- | --- |
| `/opt/deizzen/venv-<version>` | virtual environment with the package | 0755 |
| `/opt/deizzen/venv` | symlink to the current environment | - |
| `/etc/deizzen/deizzen.yaml` | configuration, once | 0600 |
| `/etc/deizzen/secrets` | root-only engine credentials | 0700 |
| `/etc/deizzen/tls` | published certificate pair for the managed engine | 0750, key 0640 |
| `/var/lib/deizzen/database/deizzen.db` | SQLite database | 0600 |
| `/var/log/deizzen` | application and audit logs | 0750 |
| `/usr/local/bin/deizzen` | generated launcher | 0755 |

The completion report prints the effective domain, the chosen ports and the DNS
reading. DNS is read-only: a missing or mismatched record is a warning, not a
failed install, because DNS is often configured after the package. The domain is
saved once and reused by every receipt and payload; an upgrade keeps it unless
a new `--domain` is supplied explicitly.

When an upgrade supplies a different domain, the installer prints both names and
asks whether to replace the existing one. Keeping it is the default; the supplied
name is then explicitly reported as **not applied**. A non-interactive run
(`--yes`) also keeps the existing domain unless `--set-domain` is passed as a
second, explicit authorization. Changing a domain is audited and re-checks DNS:

```bash
sudo deizzen domain set bolt.example.com
```

An existing installation with no configured domain receives the supplied domain
before component setup, so TLS and receipts use the final name.

## What `deizzen setup` does

`scripts/install.sh` calls `deizzen setup` after the core tree exists. The steps
run in dependency order and are safe to repeat:

1. Install the pinned Xray release and its managed unit (if selected and absent).
2. Validate and publish a certificate pair where the `deizzen-xray` group can
   read it. `--acme-email` drives Certbot (standalone or webroot); an existing
   pair is discovered under `/etc/deizzen/tls`, Let's Encrypt and the common
   acme.sh locations.
3. Create the VLESS, VMess and Trojan inbounds. Without a certificate the two
   VLESS/VMess inbounds use plain WebSocket (`security: none`, `network: ws`)
   and Trojan is skipped, not faked. Each inbound is validated and its live
   listener is verified. The generated outbound is `freedom` with
   `domainStrategy: UseIPv4`, so a connected client can actually reach the
   internet on a host whose IPv6 route is unusable.
4. Add the dedicated loopback sshd listener, then install the relay on the
   public port.
5. Install `dropbear-bin` when requested, create one Ed25519 host key, then
   write, enable and start the managed `deizzen-dropbear` unit. A busy port, an
   existing distribution Dropbear service or a bad host key is a `FAIL`, not a
   silent overwrite.
6. Install the collector, expiry and health units.

A failed requested component is printed as `FAIL` and the command exits non-zero;
completed components are kept. The installer then skips the dashboard, prints the
requested component list and a recovery command, and exits non-zero. Nothing is
reported as installed because a configuration file exists: each component step
checks the service or listener it just created.

### Administrator authorization on an upgrade

The first installation has no administrator row, so host root remains the gate
for `deizzen setup`, as it does for the rest of the bootstrap. Once an
administrator exists, an ordinary `deizzen setup` is a privileged operation and
requires an owner/admin session:

```bash
sudo deizzen login
sudo deizzen setup --all
```

During installation, `scripts/install.sh` already runs as root and sets its own
installer authorization. It calls `deizzen setup --installer` (and marks the
environment for `deizzen domain set`), so a preserved administrator row cannot
make the one-command install stop at a login prompt that no one is present to
answer. Every resulting action is audited as `root`. The installer marker is
refused unless the process is root; a normal terminal session still goes through
the role check.

The relay's loopback listener is added to the
managed sshd configuration on a normal `ssh.service` host, or to a managed
`ssh.socket` drop-in on a socket-activated host (stock Ubuntu 24.04, for
example). The drop-in adds only a loopback `ListenStream`; the public SSH socket
is left alone and restarting the socket does not end established sessions. A
main-port change through `ssh-port set` still refuses socket activation. The
same work is available manually:

```bash
sudo deizzen setup --all
sudo deizzen setup --xray --tls-cert ... --tls-key ...
sudo deizzen setup --relay
sudo deizzen setup --dropbear
sudo deizzen setup --schedule
```

The individual commands remain available for repair and inspection:
`deizzen provision plan`, `deizzen provision xray --download`,
`deizzen xray setup <protocol>`, `deizzen ssh-port ws-add`, `deizzen relay
set-port|configure`, `deizzen dropbear status|install|set-port`, `deizzen nginx apply`,
`deizzen welcome set`, `deizzen tls issue`, `deizzen tls renew` and
`deizzen client-config`. Dropbear is documented in
[`DROPBEAR.md`](DROPBEAR.md).

## Upgrade

```bash
sudo ./scripts/install.sh --upgrade
```

The installer refuses `--upgrade` when no configuration exists, takes a
consistent SQLite safety copy under `/var/lib/deizzen/backups/` before touching
the database, builds a new versioned virtual environment, swaps the `venv`
symlink atomically, applies pending migrations and verifies the tree. Accounts,
usage history, audit rows and settings are kept. When the source fingerprint has
changed, the new environment gets a suffix and the previous one is not deleted,
so a failed new environment can be inspected without losing the old one. Remove
old `venv-*` directories manually after a successful upgrade if disk space
matters; the database and secrets are not inside them.

A second run without `--upgrade` is refused when a database already exists; this
prevents an accidental reinstall from being mistaken for an upgrade. A preserved
configuration is never rewritten wholesale. If it predates the relay and has no
`ssh_ws_port` or `ssh_ws_listener_port`, or predates managed Xray and has no
`xray_trojan_port`/`xray_vless_port`/`xray_vmess_port`/`xray_api`, the installer
adds only the missing keys (choosing free ports from real listeners, or using the
ports the administrator named) and leaves every other setting, comment and value
intact. The same backfill runs in `deizzen setup`, so a manual setup on an old
file no longer stops with a "must be set in deizzen.yaml" message. `--dry-run`
previews the addition without writing it.

Re-running the component setup is idempotent: an unchanged Xray binary is not
replaced and an already configured inbound is left alone.

## Verification and recovery

```bash
deizzen diagnose
deizzen whoami --check          # 0 = setup allowed, 2 = login required
deizzen provision plan
deizzen xray verify
python3 -m deizzen.installer verify
deizzen db status
```

`deizzen provision plan` is read-only and reports every component, listener,
ORBIT port, certificate candidate and the exact next command. A protocol is
`ACTIVE` only when its actual service/listener is present; a configured port or a
database row is not proof of a working protocol.

The release-gate run installed and exercised relay, Nginx, Xray, the health timer,
the SSH port change and a real reboot on booted Ubuntu 22.04.5 and 24.04.3. The
one-command component setup is covered by tests; a fresh public-CA issuance and a
third-party HTTP Custom client remain unverified. See
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
