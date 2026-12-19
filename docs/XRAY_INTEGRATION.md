# Xray integration

DEIZZEN ORBIT manages Trojan, VLESS and VMess accounts inside one Xray engine.
Xray executes the protocols; DEIZZEN owns the account lifecycle, the mapping to
an engine identity, the configuration and the accounting.

This page describes exactly what is implemented. The real-engine evidence is in
[`VERIFICATION.md`](VERIFICATION.md); the open items are tracked as ORB-001,
ORB-006 and ORB-013 in [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).

## 1. Prerequisites and explicit setup

DEIZZEN never downloads an unpinned installer, enables a unit or opens a firewall
port without an explicit command. The first-run installer calls this sequence for
you (`sudo deizzen setup --xray --tls-cert ... --tls-key ...`), in dependency
order, and publishes the certificate pair where the unprivileged engine can read
it. The manual paths are:

```bash
sudo deizzen provision xray --download       # pinned release, SHA-256 verified
sha256sum Xray-linux-64.zip                  # or a locally reviewed archive
sudo deizzen provision xray --archive Xray-linux-64.zip --sha256 <digest>
```

The `--download` path uses the reviewed release and digest in
`xray_install.py`; any other version requires an administrator-supplied
`--sha256`. The binary is written only after the archive digest matches. The command creates
a first loopback-API configuration, a dedicated `deizzen-xray` account and the
`deizzen-xray.service` unit, validates the configuration with `xray run -test`,
and restores the previous binary if the unit cannot start. A replacement keeps
the old binary at `<xray>.deizzen-backup`. When a replacement is installed while
the managed unit already exists, the command prints a restart warning instead of
restarting a live engine unexpectedly; run `systemctl restart deizzen-xray` to
activate the new binary. It never edits X-UI's `/usr/local/x-ui/bin/config.json`
or `x-ui.service`.

Choose the managed inbounds after that:

```bash
sudo deizzen xray setup vless
sudo deizzen xray setup vmess
sudo deizzen xray setup trojan     # needs xray_tls_cert and xray_tls_key
```

`deizzen setup --xray` also copies a validated pair to `/etc/deizzen/tls` with
group read for `deizzen-xray`; a manual `provision tls` only saves the supplied
paths, so keep that key readable by the engine group.

The three protocol ports must be distinct; one TCP listener cannot serve two
inbounds. Configure free values before setup and run `sudo deizzen provision plan`
to see who owns each port.

`deizzen xray setup`:

1. reads the existing JSON configuration;
2. adds or preserves the loopback API inbound, the `StatsService` and
   `HandlerService`, the statistics policy (including `statsUserOnline`) and the
   routing rule for the API;
3. adds one inbound with the configured tag (`deizzen-vless`, `deizzen-vmess`,
   `deizzen-trojan`) and port, or verifies the existing one;
4. validates the candidate with `xray run -test -config <temporary file>`;
5. keeps the previous file at `<config>.deizzen-backup` (mode 0600) and replaces
   the live file atomically; an existing configuration from an older phase needs
   one `xray setup` run and an engine restart to gain `statsUserOnline`;
6. adds a `xray.setup.<protocol>` audit event.

The running engine is not reloaded unless `--restart` is passed. A restart is
explicit because it disconnects every proxy client.

An existing inbound with the same tag is reused, not overwritten. Unrelated
inbounds and clients are preserved. If the configuration uses a different API
tag, a non-loopback API listener or a different API port, setup refuses with an
explanation instead of silently rerouting it.

## 1a. Operational check

```bash
sudo deizzen xray verify
```

This is read-only. It reports, separately:

* the binary and its version;
* the managed configuration file;
* `xray run -test` on the current file;
* the managed inbounds and their configured client counts;
* whether each inbound port is actually listening;
* the certificate/key pair embedded in each managed inbound (dates, key match
  and expiry);
* the StatsService on the loopback API;
* the configured unit (`deizzen-xray` or `xray`) through systemd.

`UNKNOWN` is used when systemd cannot be queried or no configuration exists; a
missing binary, failed config test or unreachable statistics API is `FAIL`. The
command exits 2 if any check failed. A configuration file alone is never treated
as proof that the engine runs.

## 2. Configuration keys

| Key | Default | Meaning |
| --- | --- | --- |
| `xray_binary` | `/usr/local/bin/xray` | Engine executable |
| `xray_config` | `/usr/local/etc/xray/config.json` | Managed JSON configuration |
| `xray_unit` | `deizzen-xray` | Unit restarted when a setup needs a restart; the installer only creates `deizzen-*` units |
| `xray_api` | `127.0.0.1:10085` | Loopback API address; non-loopback is rejected |
| `xray_trojan_port` | `8443` | Port used when setup creates the inbound; choose a free, distinct port |
| `xray_vless_port` | `8444` | idem |
| `xray_vmess_port` | `8445` | idem |
| `xray_trojan_tag` | `deizzen-trojan` | Managed inbound tag |
| `xray_vless_tag` | `deizzen-vless` | idem |
| `xray_vmess_tag` | `deizzen-vmess` | idem |
| `xray_tls_cert` | unset | Certificate used by a newly created inbound |
| `xray_tls_key` | unset | Key used by a newly created inbound |
| `xray_ws_path` | `/orbit` | Path used by a managed WebSocket inbound |
| `xray_domain_strategy` | `UseIPv4` | Outbound address family; `UseIPv4`, `UseIPv6`, `UseIP` or `AsIs` |

The API address is deliberately restricted to loopback in
`Config.__post_init__`. A public API would let anyone read counters and add or
remove users.

### Plain WebSocket before a certificate exists

Trojan always needs TLS. VLESS and VMess do not: when no certificate pair is
configured, a newly created inbound uses `network: ws`, `security: none` and
`xray_ws_path`, and the generated client configuration carries the same path.
This makes the account testable before ACME, a CDN or a web server certificate
is arranged. Adding a certificate later updates the existing inbound to TLS in
one validated transaction; do not create a second inbound for the same account.

Every managed configuration has at least one `freedom` outbound. DEIZZEN adds
one with `settings.domainStrategy` set from `xray_domain_strategy` (default
`UseIPv4`) when the outbound is missing, and fills only a missing value on an
existing freedom outbound. Without it Xray accepts the client and drops every
request, which looks like a broken account.

## 3. One account, one engine identity

Every proxy account has:

* an `accounts` row with `protocol` set to `trojan`, `vless` or `vmess`;
* an `xray_account_map` row containing the engine `email`, the inbound tag and
  the account id. The email is unique across the database.
* a root-only credential file under `paths.secrets_dir / "xray"`, mode 0600 in a
  0700 directory. The file holds the UUID (VLESS/VMess) or password (Trojan).

The `email` is generated as `orbit-<protocol>-<random>` and never changes on
renewal. A new account gets a new email, so an old subscription's counters
cannot be inherited. The credential is **not** stored in SQLite and never appears
in argv, audit rows or logs.

## 4. How a change is applied

The HandlerService lets DEIZZEN add or remove one user while the engine keeps
running, without restarting and disconnecting every other client.

Create:

1. read the managed inbound and confirm the API is reachable;
2. generate the credential and save it to the secret store;
3. stage the inbound with the new client and validate the whole document;
4. back up the previous configuration and write the validated one;
5. call `xray api adu` and verify the user with `xray api inbounduser -email`;
6. insert the account and mapping in one database transaction;
7. on any failure, remove the live user, restore the previous configuration and
   delete the credential again.

Suspend/expire/delete:

1. stage the inbound without the client and validate it;
2. call `xray api rmu` and verify the user is gone;
3. write the validated configuration;
4. update the record (tombstone for delete, mapping and counter removal);
5. on a database failure, re-add the user and restore the previous file.

Activate/renew-from-inactive:

1. read the credential from the root-only store;
2. stage and validate the inbound if the client is missing from the file;
3. add the user through the API and verify it;
4. update the record.

The configuration write is atomic (`mkstemp` in the same directory, `fsync`,
`chmod 0600`, `os.replace`). A candidate that does not validate never replaces
the live file.

## 5. Accounting

The collector runs the official CLI against the loopback API:

```bash
xray api statsquery --server 127.0.0.1:10085 -pattern 'user>>>'
xray api statssys   --server 127.0.0.1:10085
```

`statsquery` returns counters named
`user>>><email>>>traffic>>>uplink` and `...>>>downlink`. The collector:

1. matches the email against `xray_account_map`; an engine client DEIZZEN does
   not own is counted as unmapped and never attributed to an account;
2. stores the last cumulative reading per `(protocol, email)` in
   `xray_counters`, together with an engine identity derived from `statssys`
   `Uptime`;
3. adds only the increase to `accounts.used_*` and `usage_daily`;
4. counts from zero when the counter went backwards or the engine identity
   changed. This handles an engine restart even when the new counter has already
   passed the old baseline. The identity is derived from a whole-second uptime,
   so a start-epoch drift of up to two seconds is treated as the same engine; a
   restart inside the window is still caught by the backwards-counter rule;
5. uses the existing `usage_samples` primary key so a replayed sample adds
   nothing.

The source is cumulative and belongs to the engine process, not to an ORBIT
account. That is why the mapping and the engine identity are persisted.

## 6. Quotas

`quotas.enforce` uses the same states for every protocol. A proxy account is
`UNKNOWN` until the Xray collector has actually run; it is never locked on a
guess. When it is `EXHAUSTED`:

* the client is removed from the running engine and from the configuration, so
  the next connection is refused;
* the record is marked suspended with reason `quota`;
* the action is audited as `<protocol>.quota_suspend`;
* usage history is kept.

Removing the client stops new authentications but not an established tunnel. In
Phase 5 the service therefore captures the identity's online addresses before
removal and closes the matching established TCP sockets with `ss -K`, filtered
by the exact peer address and the inbound port. It first checks every other
online Xray identity: if one shares the address, that address is skipped and the
action is reported instead of disconnecting an unrelated client. The engine is
never restarted to disconnect everyone, and a UDP/QUIC session has no TCP socket
for this mechanism to close.

The online map is only trusted when the managed policy enables
`statsUserOnline`; otherwise the screen says the session source is unavailable
rather than showing zero.

## 7. What is verified

On the development host with Xray 26.11.9:

* `xray setup` created the API inbound, statistics policy and three managed
  TLS inbounds; every candidate passed `xray run -test`.
* Real Xray clients connected through VLESS, VMess and Trojan and fetched
  `https://example.com`; `statsquery` reported each identity separately, and
  `record_xray_sample` stored exactly those down/up deltas.
* A replayed sample added nothing.
* After an engine restart, the first sample counted the new counter in full
  (VLESS `32256` down / `5226` up) instead of subtracting the old baseline.
* Removing the VLESS client made the next VLESS connection fail while VMess on
  the same engine still returned `200`.
* The full create, suspend, activate, renew and delete lifecycle worked against
  the live engine, with the credential file at mode 0600 and removed on delete.
* Phase 5, with two clients in separate network namespaces: `statsonlineiplist`
  reported both identities and their source addresses; `deizzen disconnect`
  closed the VLESS socket while the VMess socket stayed established; a quota
  suspension closed the exhausted VMess socket and refused its next connection
  while a fresh VLESS request still returned 200. Two VLESS clients from the same
  address were both left online and the shared address was reported.
* A shared address is refused, and a per-account simultaneous-connection limit is
  still not offered because the selected Xray API has no such enforcement.

Release-gate run, booted Ubuntu 22.04.5 and 24.04.3 with Xray 26.11.9 under
systemd:

* `deizzen xray verify` passed for the binary, `xray run -test`, managed
  inbounds, listener and StatsService; the unit row was `ACTIVE`.
* A real VLESS client transferred 4 MiB (4,194,596 bytes stored); after
  `systemctl restart deizzen-xray` another 4 MiB took the account to 8,389,192
  bytes with no replay.
* A 100 B quota suspended the live client; the account and usage row were
  byte-identical after reboot, and the first post-boot sample added 0.

What is **not** verified: a third-party Android/desktop client, ACME certificate
issuance, and a production VPS. The newer `provision xray` installer and
`provision tls` hand-off are covered by simulated tests only; they were not run
on the owner's Contabo VPS. Xray is not installed on a production VPS by this
work.
