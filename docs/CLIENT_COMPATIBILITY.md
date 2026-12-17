# Client compatibility

This document answers one question for every connection format DEIZZEN prints:
**what was actually verified?**

The rule is simple: generating a string is not proof that a client can connect
with it. A format is only marked *tested* here when a real client was driven
against a real server. Xray share links were exercised with a real Xray client;
no third-party phone application was driven, and the SSH-WebSocket relay still
does not exist. The relay and the HTTP Custom test are tracked as ORB-007 in
[`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).

## What DEIZZEN prints

The SSH creation receipt (`receipt.build_ssh_receipt`) prints:

1. A quick connection field: `host:port@username:password`.
2. An Nginx `CONNECT` payload:
   `CONNECT host:port HTTP/1.1[crlf]` + `Host: host:port[crlf][crlf]`.
3. An HTTP Custom WebSocket payload:
   `GET / HTTP/1.1[crlf]` + `Host: domain[crlf]` +
   `Upgrade: websocket[crlf]` + `Connection: Upgrade[crlf][crlf]`.

The proxy receipt (`receipt.build_proxy_receipt`) prints the account details, a
VLESS/Trojan URI or a VMess JSON link, and the individual client fields for the
selected inbound.

The domain comes from `primary_domain`, or from `payload_host` when the
administrator configured a separate Host header. The ports come from the actual
configuration: SSH from `sshd_config` (or the `ssh_port` override), SSH-WS from
`ssh_ws_port`, proxy from the managed Xray inbound. No address, port or
credential is invented.

## Compatibility matrix

| Format | Target client | Status | Evidence / limitation |
| --- | --- | --- | --- |
| `host:port@username:password` | HTTP Custom (Android) | **Documented format, not tested by DEIZZEN** | Independent setup guides (listed below) describe this exact field for HTTP Custom's SSH screen. The values DEIZZEN puts in it (host, port, username, password) were confirmed against a real SSH login; the app's own parsing path was not exercised. |
| WebSocket payload with `[crlf]` | HTTP Custom (Android) | **Constructed, not tested** | The headers match published SSH-WS payload examples. It cannot work until the SSH-WebSocket relay exists and runs; the receipt marks it reference-only while the relay is inactive. |
| `CONNECT host:port HTTP/1.1` + `Host: host:port` | Nginx / HTTP relay | **Constructed from the project specification, not tested** | No relay is implemented in this release, so no request can reach a server that accepts this form. |
| Importable `.hc` profile | HTTP Custom | **Not offered** | No profile format has been verified. DEIZZEN does not generate one. |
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
without certificate paths.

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

1. an SSH-WebSocket relay that terminates the WebSocket request and forwards it
   to the local sshd;
2. a DEIZZEN account created against that relay;
3. a physical or emulated Android device with the named client installed;
4. a successful login, a data transfer through the tunnel and a clean
   disconnect;
5. the expiry and revocation steps repeated while the client is connected.

Until all five are done, the receipt and this page keep saying *documented* or
*not tested*. No README or dashboard text upgrades a format on the strength of
the code that formats it.

## Related limits

* The quick field includes the password. DEIZZEN shows it once, never stores it
  and does not print the field on a screen that does not know the password.
* The SSH-WS port can be configured while the relay is absent. In that state the
  receipt prints the port and payloads but explicitly says the relay is not
  running, so the strings are not mistaken for a working configuration.
* A registered account is not proof of a working connection; the dashboard
  counts authenticated sessions from `who`, not open TCP connections.
