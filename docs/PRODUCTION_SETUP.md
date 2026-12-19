# Production integration and coexistence

This page is the operational path from an installed ORBIT console to working
SSH-WebSocket, Trojan, VLESS and VMess listeners on a VPS that already runs
other software. It describes code that exists in this repository; it does not
claim that the exact steps were executed on the owner's production VPS.

The safe rule is simple: **inspect first, change one integration at a time, and
never bind a port that another service owns.**

> **2026-12-19 update.** The one-command installer now chooses the free ports
> below from the real listeners and installs the complete stack. On a host where
> OpenLiteSpeed owns 80/443, the relay falls back to a free port (8080, 2082,
> 8880, 8081), Nginx to 8446-8448/9443, and Xray to 8443-8445 or the next free
> range. The relay always forwards only to the configured loopback sshd
> listener. Nginx serves `/` and `/orbit` to the relay and `/vless`, `/vmess`,
> `/trojan` to the proxy inbounds. `deizzen-udpgw.service` stays on
> `127.0.0.1:7300`. Nothing here authorises disabling OpenLiteSpeed, CyberPanel
> or X-UI; when the preferred public ports are taken, use the printed fallback
> ports or add a deliberate reverse-proxy route in the existing panel.

## 1. Inspect the host (read-only)

```bash
sudo deizzen provision plan
```

The plan reports:

* OpenSSH, OpenLiteSpeed, CyberPanel, X-UI, Nginx, the managed Xray engine,
  the SSH-WebSocket relay and Dropbear, with `RUNNING`, `STOPPED`, `NOT INSTALLED` or
  `UNKNOWN` rather than a guess;
* every listening TCP port and its owning process when `ss` can see it;
* ORBIT's configured public and internal ports and whether each is free, in use
  by the expected process, or a conflict;
* certificate pairs found under `/etc/deizzen/tls`, Let's Encrypt and the usual
  `acme.sh` locations;
* the exact next commands.

Nothing in `provision plan` writes a file, starts a service, stops a service or
changes a firewall. `deizzen diagnose`, `deizzen xray verify`, `deizzen tls
status` and `deizzen ssh-port ws-status` are the other read-only checks.

## 2. Coexistence with OpenLiteSpeed, CyberPanel and X-UI

A typical CyberPanel VPS has OpenLiteSpeed on 80 and 443. X-UI may have its own
Xray engine on another port. ORBIT must not bind either panel's port.

| Public port | Owned by | ORBIT rule |
| --- | --- | --- |
| 22 | OpenSSH | Preserve; never change implicitly |
| 80 | OpenLiteSpeed | Do not bind a relay here |
| 443 | OpenLiteSpeed | Do not bind Xray or the relay here |
| X-UI's port | X-UI | Leave X-UI alone; ORBIT uses a separate engine and paths |
| A free port | ORBIT | Recommended fallback for SSH-WS and Xray |

There are two legitimate designs:

1. **Dedicated public ports (implemented fallback).** Choose free ports such as
   `8080` for SSH-WS and `8443`, `8444`, `8445` for the proxy inbounds. Clients
   connect to those ports. The external firewall/NAT must allow them; DEIZZEN
   cannot verify that firewall.
2. **Route through the existing web server (manual, not implemented).** An
   OpenLiteSpeed reverse-proxy route or SNI routing on 443 would preserve the
   usual ports, but ORBIT does not edit OpenLiteSpeed vhosts and has no verified
   SNI-routing implementation. Make that change deliberately in CyberPanel, or
   accept the dedicated-port fallback.

Do not “fix” a conflict by stopping OpenLiteSpeed. Do not point ORBIT at X-UI's
`/usr/local/x-ui/bin/config.json` or `x-ui.service`: those belong to X-UI.

The three proxy inbounds also need **distinct** ports. One TCP listener cannot
serve VLESS and VMess at the same time. The shipped defaults are 8443, 8444 and
8445; the plan warns when configured values collide. Use a preferred public port
such as 443 once with `deizzen xray setup <protocol> --port 443` if it is free,
or keep distinct values, for example:

```yaml
ssh_ws_port: 8080
ssh_ws_listener_port: 10022
ssh_ws_bind: 0.0.0.0
xray_trojan_port: 8443
xray_vless_port: 8444
xray_vmess_port: 8445
```

## 3. Install the managed Xray engine

The first-run path is one command; it installs the pinned engine, publishes a
certificate and creates the three inbounds in dependency order:

```bash
sudo deizzen setup --xray --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
# or on a fresh host with no web server:
sudo deizzen setup --xray --acme-email admin@example.com --acme-standalone
```

On an installation that already has an administrator, a manual `deizzen setup`
is subject to the normal role check. The one-command installer runs as root and
uses its installer authorization instead, recording the actor as `root`.

```bash
sudo deizzen whoami --check   # 0 = ready, 2 = run 'sudo deizzen login'
sudo deizzen login            # only for manual setup, not the installer
```

The individual commands below remain the repair/manual path. ORBIT does not
download an unpinned installer. Install the pinned official release with its
reviewed digest, or review an archive yourself:

```bash
sudo deizzen provision xray --download
sha256sum Xray-linux-64.zip
sudo deizzen provision xray --archive Xray-linux-64.zip --sha256 <digest>
```

This command:

* refuses a mismatched digest, more than one `xray` member, or a different
  existing binary without `--force`;
* keeps the previous binary at `xray.deizzen-backup` when replacing one;
* creates a first configuration that contains the loopback API inbound and the
  `StatsService`/`HandlerService`;
* validates that configuration with `xray run -test`;
* creates the `deizzen-xray` system account and a hardened
  `deizzen-xray.service` with `CAP_NET_BIND_SERVICE` instead of root;
* enables and starts the unit, and restores the previous binary if the unit
  cannot start.

It does **not** create a Trojan/VLESS/VMess inbound by itself. Choose the
protocols explicitly (or use `deizzen setup --xray`, which does the following
for all three):

When an existing binary is replaced while the managed unit is already installed,
the command prints a warning instead of restarting the engine unexpectedly. Run
`sudo systemctl restart deizzen-xray` to run the new binary; until then the old
process keeps running.

```bash
sudo deizzen xray setup vless --port 8444
sudo deizzen xray setup vmess --port 8445
sudo deizzen xray setup trojan --port 8443
sudo deizzen xray verify
```

`xray setup` validates the whole candidate file, keeps the previous file at
`config.json.deizzen-backup`, and refuses a port already owned by another
service. A new inbound is added to the running engine through the API, so
existing clients are not disconnected; a port change restarts the unit. The
command verifies the listener and rolls the file back if it never appears. `xray verify` checks the binary, version, configuration test, managed
inbounds, listeners, statistics API, TLS material and the unit. A listening
port alone is not reported as a working protocol.

The debug API stays on `127.0.0.1:10085`. Do not expose it publicly.

## 4. TLS certificate hand-off

DEIZZEN can wrap the host's `certbot` for issuance/renewal, or deploy a pair an
existing ACME client already maintains. Find what the host already has first:

```bash
sudo deizzen provision tls
```

The discovery checks the configured paths, `/etc/deizzen/tls`, Let's Encrypt
`live/<domain>` (including `_ecc`) and the common `acme.sh` locations. If a
pair exists, validate and save it:

```bash
sudo deizzen provision tls --cert /etc/letsencrypt/live/sni.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/sni.example.com/privkey.pem --restart
```

This refuses an unreadable, mismatched or expired pair. It updates the Nginx
and/or Xray paths and rewrites the TLS settings of existing managed Xray
inbounds. `deizzen setup` goes one step further: it copies the pair to
`/etc/deizzen/tls` with owner root and group read for `deizzen-xray`, because
the unprivileged engine cannot traverse the root-only `/etc/letsencrypt` tree.
Deploy the Nginx side separately:

```bash
sudo deizzen nginx status
sudo deizzen nginx apply
```

If the host has certbot, DEIZZEN can request the certificate itself. Use the
webroot of an existing web server, or `--standalone` on a host where port 80 is
free (the relay is then placed on 8080 so renewal can bind 80 again):

```bash
# Review the plan first; the real request needs a public, resolving domain.
sudo deizzen tls issue --email admin@example.com --webroot /var/www/html --staging
sudo deizzen tls issue --email admin@example.com --webroot /var/www/html
sudo deizzen tls issue --email admin@example.com --standalone
sudo deizzen tls renew
```

`--staging` uses an isolated `/etc/letsencrypt-staging` config/archive and
deliberately does not deploy the untrusted certificate. A real issue/renew
validates the new pair (existence, key match,
expiry, chain) before saving paths or updating managed Xray inbounds. Certbot
must already be installed, the webroot must be the one the existing web server
serves on port 80, and DNS/firewall access must be correct. DEIZZEN does not
install certbot, take over port 80, or change DNS or firewall rules. If the web
server owns 80/443, use its webroot and keep it running; do not stop
OpenLiteSpeed or CyberPanel.

The older manual hand-off remains supported.

The managed Xray unit runs as `deizzen-xray` with `ProtectHome=yes`. `deizzen
setup` publishes the pair under `/etc/deizzen/tls` (certificate 0644, key 0640,
owner root, group `deizzen-xray`), so the original Let's Encrypt tree can remain
root-only. A manual `provision tls` only records the supplied paths; if you use
it without the setup publisher, make the key readable by the engine group and
keep it outside `/root` and `/home`.

CyberPanel's certificate paths are not assumed to be Certbot's; discovery looks
for both, and the explicit `--cert/--key` arguments take precedence.

## 5. Enable the SSH-WebSocket relay

The relay needs a second sshd listener so SSH-WS traffic can be separated from
direct SSH. Add it with a validated, reversible command:

```bash
sudo deizzen ssh-port ws-status
sudo deizzen ssh-port ws-add 10022 --yes
```

This writes one marked `ListenAddress 127.0.0.1:10022` block (or a marked
global block when the host has no `sshd_config.d` include), runs `sshd -t`,
reloads SSH, verifies that both the direct and relay ports answer, and restores
the previous file on failure. On a socket-activated host it instead writes a
managed `ssh.socket.d/99-deizzen-ssh-ws.conf` with one loopback
`ListenStream`, restarts `ssh.socket`, checks both listeners, and restores the
drop-in if the restart fails; the public SSH socket is not changed. The explicit loopback address is deliberate: a
bare `Port 10022` would be a second public SSH entrance. If the existing config
has no `ListenAddress`, DEIZZEN first writes the addresses sshd currently uses
for the direct port, so the new loopback line cannot replace the main public
listener. It refuses if those addresses cannot be observed. `ws-remove --yes`
removes only that block.

Then install the relay and choose the public port. `deizzen setup --relay`
installs the unit for the port already in `deizzen.yaml`; on a manual host,
`relay set-port` works when `ssh_ws_port` is still unset, so this is the
first-time setup path:

```bash
sudo deizzen relay set-port 8080
sudo deizzen relay status
```

Both `relay set-port` and `relay install` refuse to start when
`127.0.0.1:10022` is not listening, so a unit that forwards nowhere cannot look
healthy. Bind the dedicated sshd port to
loopback in the firewall; it is an internal target, not a second public portal.

With Nginx, the relay binds loopback and Nginx owns the public TLS port. Without
Nginx, the relay itself owns the public port. A plain relay on public 443 is not
TLS and should not be sold as HTTPS.

## 6. Account formats

The SSH receipt uses the configured primary domain and the actual SSH/WS ports.
It includes the quick field, the Nginx payload and the HTTP Custom WebSocket
payload. Those payloads were exercised against the real relay with an OpenSSH
client; a third-party HTTP Custom/Android client has **not** been driven, so its
compatibility row remains unverified in
[`CLIENT_COMPATIBILITY.md`](CLIENT_COMPATIBILITY.md).

Proxy receipts use the actual inbound port, transport, TLS/SNI and path. Generate
a fresh receipt after changing a port or certificate; do not edit an old link by
hand.

## 7. Safe rollout and rollback

Before a change:

```bash
sudo deizzen provision plan
sudo deizzen diagnose
sudo deizzen backup create --label before-integration
```

Apply one step at a time and verify after each. Roll back with the component's
own boundary:

| Change | Rollback |
| --- | --- |
| Xray unit | `sudo deizzen xray uninstall --yes` (keeps binary/config/data) |
| Replaced Xray binary | restore `<xray>.deizzen-backup` |
| Xray configuration | restore `config.json.deizzen-backup` |
| Managed SSH-WS listener | `sudo deizzen ssh-port ws-remove --yes` |
| Relay unit | `sudo deizzen relay remove --yes` |
| Dropbear unit | `sudo deizzen dropbear remove --yes` (host keys are kept) |
| Managed Nginx site | `sudo deizzen nginx remove` |
| TLS paths | restore the previous `deizzen.yaml` from a backup, then `nginx apply` |

Do not delete an account or a backup during rollback. A failed change should
leave the previous working file and the account database intact.

## 8. What remains unverified

The setup, Xray installer, certificate hand-off, SSH-WS listener and relay-target
checks have automated tests. They were not run against a production VPS, a
third-party HTTP Custom client, an ACME issuer, or a CyberPanel/OpenLiteSpeed
reverse-proxy route. Those remain explicit limitations in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md) and
[`VERIFICATION.md`](VERIFICATION.md).

## Optional Dropbear transport

Dropbear is a second SSH daemon, not a replacement for OpenSSH and not the
WebSocket relay. Install the package first, then let ORBIT create the unit,
host key and port:

```bash
sudo apt-get install dropbear-bin
sudo deizzen dropbear install          # default port 2222
sudo deizzen dropbear status
```

`deizzen setup --dropbear` (and `--with-dropbear` in `scripts/install.sh`) runs
the same install. It refuses a distribution `dropbear.service`, a busy port, a
port assigned to SSH/relay/Xray, an invalid existing host key or a non-dedicated
key directory. The unit starts with `-w -j -k` (no root logins, no port
forwarding) and shares the Linux accounts, expiry and quota with SSH.

Move it with `sudo deizzen dropbear set-port 2223`; the new unit is started and
its banner verified before `deizzen.yaml` is written, and the old unit is
restored on failure. `dropbear remove --yes` stops and deletes only the managed
unit, keeping host keys and accounts. Dropbear has no per-account simultaneous
session limit; the receipt and `dropbear status` say so. See
[`DROPBEAR.md`](DROPBEAR.md) for the full contract.
