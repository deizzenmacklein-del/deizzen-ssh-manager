# Client compatibility

This document answers one question for every connection format DEIZZEN prints:
**what was actually verified?**

The rule is simple: generating a string is not proof that a client can connect
with it. A format is only marked *tested* here when a real client was driven
against a real server. Xray share links were exercised with a real Xray client
and the SSH-WebSocket relay was exercised with a real OpenSSH client through a
small WebSocket bridge, including through the managed Nginx site on booted
Ubuntu 22.04/24.04 and after reboot; no third-party phone application was
driven. The relay is implemented; the HTTP Custom/Injector test is still tracked
as ORB-007 in [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).

## What DEIZZEN prints

The SSH creation receipt (`receipt.build_ssh_receipt`) prints, between plain
`────` rules so a phone terminal can copy the values without a side border:

1. A quick connection field: `host:port@username:password`.
2. A reverse-proxy `CONNECT` payload:
   `CONNECT host:GET HTTP/1.1[crlf]` + `Host:host:relay-port[crlf][crlf]`.
   The literal `:GET` and the missing space after `Host:` are intentional: the
   relay accepts them for HTTP Custom/HTTP Injector compatibility. This payload
   targets the relay's direct public port. Nginx's standard HTTP module does
   not proxy `CONNECT`, so it cannot be sent to the TLS front end.
3. An HTTP Custom WebSocket payload:
   `GET / HTTP/1.1[crlf]` + `Host: domain[crlf]` +
   `Upgrade: websocket[crlf]` + `Connection: Upgrade[crlf][crlf]`.

The proxy receipt (`receipt.build_proxy_receipt`) prints the account details, a
VLESS/Trojan URI or a VMess JSON link, the individual client fields for the
selected inbound, and a complete Xray/v2ray client JSON document. The document
has one local SOCKS inbound (`127.0.0.1:10808`) and one outbound built from the
real inbound settings. `deizzen client-config <user> --protocol ... --output
<path>` writes the same document as a root-only (0600) file.

The domain comes from `primary_domain`, or from `payload_host` when the
administrator configured a separate Host header. If the domain does not resolve
to this host yet, the receipt uses the detected public address for the
copy-ready value and still displays the configured name. The ports come from the actual
configuration: SSH from `sshd_config` (or the `ssh_port` override), SSH-WS from
`ssh_ws_port`, proxy from the managed Xray inbound. No address, port or
credential is invented.

## Compatibility matrix

| Format | Target client | Status | Evidence / limitation |
| --- | --- | --- | --- |
| `host:port@username:password` | HTTP Custom (Android) | **Documented format, not tested by DEIZZEN** | Independent setup guides (listed below) describe this exact field for HTTP Custom's SSH screen. The values DEIZZEN puts in it (host, port, username, password) were confirmed against a real SSH login; the app's own parsing path was not exercised. |
| WebSocket payload with `[crlf]` | HTTP Custom (Android) | **Relay-verified with OpenSSH, app not tested** | The relay accepts this upgrade on the configured path with or without `Sec-WebSocket-Key`. After the `101`, it detects a raw `SSH-` banner and forwards the unframed stream such payloads send; RFC 6455 masked frames still work. A real OpenSSH client logged in through a WebSocket bridge, including through Nginx on booted Ubuntu and after reboot. HTTP Custom itself was not driven, so the app row stays unverified. |
| `CONNECT host:GET HTTP/1.1` + `Host:host:port` | Relay direct port | **Relay-verified with OpenSSH** | The relay accepts CONNECT with any non-empty host/port-shaped target (including the literal `:GET`), replies `200 Connection Established` and tunnels raw bytes to its configured loopback target. A following `GET ... Upgrade: websocket` is answered with `101` before bridging, so HTTP headers never reach sshd. The client-supplied target is validated but never dialled. A two-stage payload is covered by `tests/test_relay.py`; a third-party app was still not driven. Use the relay's public port, not the Nginx TLS port: Nginx's standard HTTP module does not proxy the CONNECT method. |
| Importable `.hc` profile | HTTP Custom | **Not offered** | No HTTP Custom profile format has been verified. DEIZZEN generates Xray/v2ray JSON, not `.hc`. |
| Xray/v2ray JSON client file | Xray/v2ray-compatible clients | **Generated and parser-validated, not imported by a third-party app** | Contains the real port, transport, TLS/SNI, path, UUID/password and a local SOCKS inbound. Unit tests parse the document, and Xray 26.11.9 `run -test` reported `Configuration OK` for one file per protocol (with deprecation warnings for Trojan/VMess and the WS `headers.host` form). No Android/desktop client was driven. |
| Direct SSH on the Dropbear port | Standard SSH client | **Not live-verified** | The receipt prints the Dropbear port only when the managed unit exists. A real Dropbear daemon/login was not available in this environment (ORB-020); the unit and attribution are tested with simulated systemd and captured `ss` data. |
| Any format for HTTP Injector, Dark Tunnel or another client | Those clients | **Not verified** | No client was tested. No format is claimed for them. |
| `vless://uuid@host:port?...` | Xray client | **Engine-verified** | A real Xray 26.11.9 client authenticated and fetched HTTPS through the generated inbound; the fields came from the actual engine configuration. No Android/desktop app was driven. |
| `trojan://password@host:port?...` | Xray client | **Engine-verified** | Same engine client test; TLS certificate pinning was required for the test certificate. A standard client must trust the real certificate. |
| `vmess://` base64 JSON | Xray client | **Engine-verified** | The JSON fields matched a real VMess inbound and the client connected. No third-party app was driven. |

## Proxy share links

The proxy receipt (`receipt.build_proxy_receipt`) prints a VLESS/Trojan URI or a
VMess base64 JSON link, plus the individual fields. They are generated from the
inbound that the engine is actually configured with: port, transport
(`tcp`/`ws`), security (`none`/`tls`), SNI and path. The UUID/password comes from
the root-only credential store. If an inbound uses a transport or security
feature the receipt does not understand, it still prints the fields but the
client may need extra options; test it before handing it to a customer.

A Trojan inbound without TLS is called out on the receipt because standard
Trojan clients expect TLS. `deizzen xray setup trojan` refuses to create one
without certificate paths. The generated Trojan client file uses the protocol's
`servers` block with the password, port, SNI, transport and path; a regression
test asserts those fields and the receipt's embedded JSON.

## Sources for the HTTP Custom field

The field shape was checked against published setup guides, not against the app:

* LitronSSH, "Set up an SSH or SSH SSL account in HTTP Custom on Android":
  <https://litronssh.com/guides/http-custom-ssh-setup>
* SSHSUPER tutorial: <https://sshsuper.net/tutorial>
* SmartBuzzing, "How To Setup HTTP Custom With Free GLOBAL SSH Account", which
  shows the app's SSH tab filled as `IP Address:Port@Username:Password`:
  <https://smartbuzzing.com/setup-http-custom-with-free-global-ssh-account/>
* VPN Configs, "How to Create HTTP Custom Config Files (.hc)":
  <https://www.vpnconfigs.com/guides/how-to-create-http-custom-config-files>

These pages are third-party documentation. They are enough to say the shape is
the one HTTP Custom users are told to enter; they are not proof that a DEIZZEN
account connects. The Android app, its version and the network path would all
need to be exercised for that. What DEIZZEN did confirm on a real host is the
content of the field: the printed port accepted an SSH login and the printed
password authenticated it, so a failure to connect would point at the transport,
not at the values.

## What would change a row to "tested"

A real verification requires:

1. ~~an SSH-WebSocket relay that terminates the WebSocket request and forwards
   it to the local sshd~~ (done; a real OpenSSH client passed through it);
2. a DEIZZEN account created against that relay (done in the accounting test);
3. a physical or emulated Android device with the named client installed;
4. a successful login, a data transfer through the tunnel and a clean
   disconnect in that client;
5. the expiry and revocation steps repeated while the client is connected.

Until the client steps are done, the receipt and this page keep saying
*documented* or *not tested*. No README or dashboard text upgrades a format on the strength of
the code that formats it.

## Related limits

* The quick field includes the password. DEIZZEN shows it once, never stores it
  and does not print the field on a screen that does not know the password.
* The SSH-WS port can be configured while the relay unit is absent. In that
  state the receipt prints the port and payloads but explicitly says the relay
  is not running, so the strings are not mistaken for a working configuration.
  `relay set-port`/`relay install` are explicit administrator actions.
* Both relay transports have been exercised with a real OpenSSH client. The
  HTTP Custom/Injector applications themselves remain untested.
* A registered account is not proof of a working connection; the dashboard
  counts authenticated sessions from `who`, not open TCP connections.
