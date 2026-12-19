"""Account receipts and copy-ready connection formats.

A receipt only prints values that DEIZZEN actually knows: the configured domain,
the detected public address, the detected SSH port, the configured relay port.
Where something is not configured the receipt says so instead of inventing a
placeholder that an administrator might hand to a customer.

The connection formats are descriptive, not a promise of client compatibility:

* the ``host:port@user:password`` field is used by HTTP Custom and documented by
  its published setup guides, but DEIZZEN has not driven the Android app itself;
* the payloads are the HTTP request a WebSocket relay expects. They only work
  once the SSH-WebSocket relay is installed and running; that is a separate,
  explicit administrator action;
* an SSH receipt never generates an HTTP Custom ``.hc`` profile. A proxy receipt
  includes an Xray/v2ray JSON client file, built from the real inbound.

``docs/CLIENT_COMPATIBILITY.md`` records exactly what was and was not verified.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from .clientconfig import render_client_config
from .console import PLAIN, Theme
from .models import Account, AccountStatus, Protocol
from .timeutil import format_local, human_duration
from .validation import format_bytes
from .xray import Inbound, XrayCredential

NOT_CONFIGURED = "not configured"
WIDTH = 78


@dataclass(frozen=True)
class ReceiptContext:
    """Server side values needed to describe how to connect."""

    host: str | None
    ip_address: str | None
    ssh_port: int | None
    ssh_ws_port: int | None = None
    payload_host: str | None = None
    ssh_ws_path: str = "/"
    ssh_port_source: str = ""
    #: Whether the SSH-WebSocket relay service is running. ``None`` means the
    #: state could not be read, which is different from "not running".
    ssh_ws_active: bool | None = None
    ssh_ws_detail: str = ""
    #: Only set when a managed Dropbear unit exists. ``None`` means this host
    #: has no second SSH daemon, not that it is down.
    dropbear_port: int | None = None
    dropbear_active: bool | None = None
    dropbear_detail: str = ""
    #: False when the configured domain does not resolve to this host yet; the
    #: public address is then printed instead of a name that cannot connect.
    host_usable: bool = True
    #: Public Nginx TLS port, when the managed front end is configured.
    tls_port: int | None = None
    #: Loopback UDP gateway used by SSH clients for UDP forwarding.
    udpgw_port: int = 7300

    def missing(self) -> tuple[str, ...]:
        missing: list[str] = []
        if not self.host:
            missing.append("primary domain")
        if not self.ip_address:
            missing.append("public address")
        if self.ssh_port is None:
            missing.append("SSH port")
        return tuple(missing)

    @property
    def quick_host(self) -> str | None:
        """Host used in receipts: the domain when it resolves, else the address."""
        if self.host and self.host_usable:
            return self.host
        return self.ip_address or self.host


def format_host_port(host: str, port: int) -> str:
    """Join a host and port, bracketing IPv6 literals correctly."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def build_quick_connection(host: str, port: int, username: str, password: str) -> str:
    """The one-line SSH field used by HTTP Custom: ``host:port@user:password``."""
    return f"{format_host_port(host, port)}@{username}:{password}"


def build_http_custom_payload(host: str, path: str = "/") -> str:
    """HTTP Custom style payload for the SSH-WebSocket relay.

    The ``[crlf]`` tokens are the literal text those clients expect.
    """
    return (
        f"GET {path} HTTP/1.1[crlf]"
        f"Host: {host}[crlf]"
        "Upgrade: websocket[crlf]"
        "Connection: Upgrade[crlf]"
        "[crlf]"
    )


def build_nginx_payload(host: str, port: int) -> str:
    """Reverse-proxy CONNECT payload used by HTTP Custom and HTTP Injector.

    The literal ``:GET`` marker and the missing space after ``Host:`` are what
    those clients send; the relay accepts the target for compatibility but
    always forwards to its configured loopback listener. The port must be the
    relay's direct public port: Nginx's standard HTTP module does not proxy the
    CONNECT method, so this payload cannot use the TLS front end.
    """
    target = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"CONNECT {target}:GET HTTP/1.1[crlf]Host:{format_host_port(host, port)}[crlf][crlf]"


def expiry_days(account: Account, tz: ZoneInfo) -> int | None:
    """Whole days between the creation date and the expiry date."""
    if account.expires_on is None:
        return None
    created = account.created_at.astimezone(tz).date()
    return max((account.expires_on - created).days, 0)


def _append_wrapped(lines: list[str], text: str, prefix: str = "") -> None:
    for index, piece in enumerate(textwrap.wrap(text, width=WIDTH - len(prefix)) or [""]):
        lines.append(f"{prefix}{piece}" if index == 0 else f"{' ' * len(prefix)}{piece}")


def _connection_warnings(context: ReceiptContext) -> list[str]:
    """Point out values the receipt could not fill in, with the fix for each."""
    warnings: list[str] = []
    if not context.host:
        warnings.append("No host name on this receipt: set one with 'deizzen domain set <domain>'.")
    if not context.ip_address:
        warnings.append(
            "No IP address on this receipt: the primary address could not be detected "
            "on this host (the 'ip' command is needed)."
        )
    if context.ssh_port is None:
        warnings.append(
            "No SSH port on this receipt: sshd_config has no Port, 'sshd -T' could not "
            "be read, and 'ssh_port' is not set in deizzen.yaml."
        )
    return warnings


def _rule(theme: Theme = PLAIN, width: int = WIDTH) -> str:
    return theme.dim("─" * max(20, width))


def _field(icon: str, label: str, value: str) -> str:
    return f"{icon} {label:<18}: {value}"


def _status_badge(account: Account, theme: Theme) -> str:
    text = account.status.value
    if account.status is AccountStatus.ACTIVE:
        return theme.green(f"🟢 {text}")
    if account.status is AccountStatus.SUSPENDED:
        return theme.yellow(f"🟡 {text}")
    if account.status is AccountStatus.EXPIRED:
        return theme.red(f"🔴 {text}")
    return theme.yellow(f"🟡 {text}")


def build_ssh_receipt(
    account: Account,
    password: str | None,
    context: ReceiptContext,
    tz: ZoneInfo,
    now: datetime,
    dry_run: bool = False,
    theme: Theme = PLAIN,
) -> str:
    """Render the clean, copy-friendly confirmation shown after creation."""
    title = (
        "🧪 SSH ACCOUNT DRY RUN — NOTHING WAS CREATED"
        if dry_run
        else "🎉 SSH ACCOUNT CREATED SUCCESSFULLY"
    )
    lines = [theme.heading(title), "", theme.heading("👤 ACCOUNT INFORMATION"), _rule(theme)]
    lines.append(_field("👤", "Username", account.username))
    if password is not None:
        lines.append(_field("🔑", "Password", password))
    else:
        lines.append(_field("🔑", "Password", "(set previously, not stored by DEIZZEN)"))

    days = expiry_days(account, tz)
    if account.expires_on is None:
        lines.append(_field("📅", "Expiry", "no expiry"))
        lines.append(_field("📅", "Expires On", "never"))
    else:
        lines.append(_field("📅", "Expiry", f"{days} day(s)"))
        lines.append(_field("📅", "Expires On", account.expires_on.isoformat()))
        remaining = account.remaining(now, tz)
        if remaining is not None and remaining.total_seconds() > 0:
            lines.append(_field("🕒", "Remaining", human_duration(remaining)))
    lines.append(_field("📦", "Bandwidth Quota", format_bytes(account.quota_bytes)))
    lines.append(_field("📱", "Max Connections", _connections_text(account, dry_run)))
    lines.append(_field("🟢", "Status", _status_badge(account, theme)))
    if account.max_connections is not None and context.dropbear_port is not None:
        lines.append(_field("🐻", "Dropbear Limit", "not enforced; OpenSSH only"))
    if account.notes:
        lines.append(_field("📝", "Note", account.notes))

    lines.extend(["", theme.heading("🌐 CONNECTION INFORMATION"), _rule(theme)])
    lines.append(_field("🌍", "Host / Domain", context.quick_host or NOT_CONFIGURED))
    if context.host and context.quick_host and context.quick_host != context.host:
        lines.append(_field("🌐", "Configured Domain", context.host))
    lines.append(_field("📍", "Server IP", context.ip_address or NOT_CONFIGURED))
    if context.ssh_port is not None:
        source = f" (detected from {context.ssh_port_source})" if context.ssh_port_source else ""
        lines.append(_field("🔐", "SSH Port", f"{context.ssh_port}{source}"))
    else:
        lines.append(_field("🔐", "SSH Port", NOT_CONFIGURED))
    if context.ssh_ws_port is not None:
        lines.append(
            _field("🌐", "SSH-WS Port", f"{context.ssh_ws_port} ({_relay_state(context)})")
        )
    else:
        lines.append(_field("🌐", "SSH-WS Port", "not configured"))
    if context.dropbear_port is not None:
        lines.append(
            _field("🐻", "Dropbear Port", f"{context.dropbear_port} ({_dropbear_state(context)})")
        )
    lines.append(_field("🎮", "UDPGW Port", f"{context.udpgw_port} (loopback UDP gateway)"))
    if context.tls_port is not None:
        lines.append(_field("🔒", "TLS Port", f"{context.tls_port} (Nginx front end)"))

    _append_quick_connection(lines, account, password, context, theme)
    _append_payloads(lines, context, theme)

    for problem in _connection_warnings(context):
        lines.append(theme.yellow(f"🚨  {problem}"))
    lines.extend(["", f"🕒 Generated {format_local(now, tz)}"])
    return "\n".join(lines)


def _connections_text(account: Account, dry_run: bool) -> str:
    if account.max_connections is None:
        return "unlimited"
    if dry_run:
        return f"{account.max_connections} simultaneous login(s), planned PAM maxlogins"
    return f"{account.max_connections} simultaneous login(s), enforced by PAM maxlogins"


def _relay_state(context: ReceiptContext) -> str:
    if context.ssh_ws_active is True:
        return "relay running"
    if context.ssh_ws_active is False:
        return "relay is NOT running"
    return f"relay state unknown: {context.ssh_ws_detail or 'not probed'}"


def _dropbear_state(context: ReceiptContext) -> str:
    if context.dropbear_active is True:
        return "managed daemon running"
    if context.dropbear_active is False:
        return f"managed unit present but {context.dropbear_detail or 'not running'}"
    return f"state unknown: {context.dropbear_detail or 'not probed'}"


def _append_quick_connection(
    lines: list[str],
    account: Account,
    password: str | None,
    context: ReceiptContext,
    theme: Theme = PLAIN,
) -> None:
    if password is None:
        return
    host = context.quick_host
    # The relay's own port is the universal SSH-WS entrance: it works for both
    # the WebSocket GET and the CONNECT payload. The TLS front end is shown as
    # a separate field because a single quick string cannot encode both.
    port = context.ssh_ws_port or context.ssh_port
    if host is None or port is None:
        return
    transport = "SSH-WS" if context.ssh_ws_port is not None else "SSH"
    lines.extend(["", theme.heading(f"🚀 QUICK CONNECTION ({transport})"), _rule(theme)])
    lines.append(build_quick_connection(host, port, account.username, password))
    lines.append(_rule(theme))


def _append_payloads(
    lines: list[str],
    context: ReceiptContext,
    theme: Theme = PLAIN,
) -> None:
    host = context.payload_host or context.quick_host
    if host is None:
        return
    relay_port = context.ssh_ws_port or 80
    ws_port = context.tls_port or relay_port
    lines.extend(["", theme.heading("🔗 READY PAYLOADS"), _rule(theme)])
    lines.append(theme.label(f"📥 Payload 1 — GET WebSocket (port {ws_port})"))
    lines.append(build_http_custom_payload(host, context.ssh_ws_path))
    lines.append(_rule(theme))
    lines.append(theme.label(f"🔁 Payload 2 — CONNECT :GET (direct relay port {relay_port})"))
    lines.append(build_nginx_payload(host, relay_port))
    lines.append(_rule(theme))


def account_lines(account: Account, tz: ZoneInfo, now: datetime) -> list[tuple[str, str]]:
    """Field/value pairs used by the account detail view."""
    remaining = account.remaining(now, tz)
    if account.expires_on is None:
        remaining_text = "no expiry"
    elif remaining is None or remaining.total_seconds() <= 0:
        remaining_text = "expired"
    else:
        remaining_text = human_duration(remaining)
    return [
        ("Username", account.username),
        ("Protocol", account.protocol.label),
        ("Status", account.status.value),
        ("Created", format_local(account.created_at, tz)),
        ("Expires on", account.expires_on.isoformat() if account.expires_on else "never"),
        ("Remaining", remaining_text),
        ("Quota", format_bytes(account.quota_bytes)),
        ("Max connections", account.connections_label),
        ("Used", format_bytes(account.used_bytes) if account.used_bytes else "not collected"),
        ("Notes", account.notes or "-"),
    ]


def build_proxy_receipt(
    account: Account,
    credential: XrayCredential,
    inbound: Inbound,
    context: ReceiptContext,
    tz: ZoneInfo,
    now: datetime,
    dry_run: bool = False,
    heading: str | None = None,
    theme: Theme = PLAIN,
) -> str:
    """Render the clean confirmation for one Trojan, VLESS or VMess account."""
    protocol = account.protocol
    title = heading or (
        f"🧪 {protocol.label} ACCOUNT DRY RUN — NOTHING WAS CREATED"
        if dry_run
        else f"🎉 {protocol.label} ACCOUNT CREATED SUCCESSFULLY"
    )
    lines = [theme.heading(title), "", theme.heading("👤 ACCOUNT INFORMATION"), _rule(theme)]
    lines.append(_field("👤", "Username", account.username))
    lines.append(_field("🧩", "Protocol", protocol.label))
    if credential.uuid:
        lines.append(_field("🔑", "UUID", credential.uuid))
    if credential.password:
        lines.append(_field("🔑", "Password", credential.password))
    days = expiry_days(account, tz)
    if account.expires_on is None:
        lines.append(_field("📅", "Expiry", "no expiry"))
        lines.append(_field("📅", "Expires On", "never"))
    else:
        lines.append(_field("📅", "Expiry", f"{days} day(s)"))
        lines.append(_field("📅", "Expires On", account.expires_on.isoformat()))
        remaining = account.remaining(now, tz)
        if remaining is not None and remaining.total_seconds() > 0:
            lines.append(_field("🕒", "Remaining", human_duration(remaining)))
    lines.append(_field("📦", "Bandwidth Quota", format_bytes(account.quota_bytes)))
    lines.append(_field("📱", "Max Connections", "unlimited (Xray has no session limit)"))
    lines.append(_field("🟢", "Status", _status_badge(account, theme)))
    lines.append(_field("🧾", "Engine Identity", credential.email))
    lines.append(_field("🔌", "Inbound", f"{inbound.tag} (port {inbound.port}, {inbound.network})"))

    host = context.quick_host
    lines.extend(["", theme.heading("🌐 CONNECTION INFORMATION"), _rule(theme)])
    lines.append(_field("🌍", "Host / Domain", context.quick_host or NOT_CONFIGURED))
    if context.host and context.quick_host and context.quick_host != context.host:
        lines.append(_field("🌐", "Configured Domain", context.host))
    lines.append(_field("📍", "Server IP", context.ip_address or NOT_CONFIGURED))
    lines.append(_field("🔐", "Port", str(inbound.port)))
    lines.append(_field("🚀", "Transport", inbound.network))
    lines.append(_field("🛡", "Security", inbound.security))
    if inbound.path:
        lines.append(_field("🛤", "Path", inbound.path))
    if inbound.security == "tls":
        lines.append(_field("🏷", "SNI", context.host or host or NOT_CONFIGURED))

    if host is None:
        lines.extend(
            [
                "",
                "🚨  No connection link can be generated without a host. "
                "Set the primary domain with 'deizzen domain set <domain>'.",
            ]
        )
        return "\n".join(lines)

    sni = context.host or host
    lines.extend(["", theme.heading("🔗 SHARE LINK"), _rule(theme)])
    lines.append(_share_link(protocol, credential, inbound, host, account.username, sni))
    lines.append(_rule(theme))

    lines.extend(["", "🧾 CLIENT FIELDS"])
    for label, value in _client_fields(protocol, credential, inbound, host, sni).items():
        lines.append(f"• {label}: {value}")

    lines.extend(["", "📄 CLIENT CONFIGURATION (JSON)"])
    _append_wrapped(
        lines,
        "A complete Xray/v2ray client file with a local SOCKS inbound on 127.0.0.1:10808. "
        "It contains the account secret, so store it as an administrator-only file.",
        "  ",
    )
    config = render_client_config(
        protocol, credential, inbound, host, account.username, server_name=sni
    )
    lines.extend(config.splitlines())

    lines.extend(["", f"🕒 Generated {format_local(now, tz)}"])
    return "\n".join(lines)


def theme_rule(width: int = WIDTH) -> str:
    """A clean blue horizontal rule with no side walls, safe to copy.

    Colour is added only on a real terminal; a captured or piped receipt stays
    plain so the value a customer copies contains no escape sequences.
    """
    from . import console

    return console.stream_theme().paint("─" * max(20, width), "dim")


def _share_link(
    protocol: Protocol,
    credential: XrayCredential,
    inbound: Inbound,
    host: str,
    username: str,
    server_name: str | None = None,
) -> str:
    from urllib.parse import quote, urlencode

    label = quote(f"{username}-{protocol.value}", safe="")
    secret = quote(credential.password if protocol is Protocol.TROJAN else credential.uuid, safe="")
    query: dict[str, str] = {"type": inbound.network}
    sni = server_name or host
    if inbound.security and inbound.security != "none":
        query["security"] = inbound.security
        query["sni"] = sni
    if protocol is Protocol.VLESS:
        query["encryption"] = "none"
    if inbound.network == "ws":
        query["host"] = sni
        query["path"] = inbound.path or "/"
    if protocol is Protocol.TROJAN:
        return (
            f"trojan://{secret}@{format_host_port(host, inbound.port)}?{urlencode(query)}#{label}"
        )
    if protocol is Protocol.VLESS:
        return f"vless://{secret}@{format_host_port(host, inbound.port)}?{urlencode(query)}#{label}"
    import base64
    import json

    payload = {
        "v": "2",
        "ps": f"{username}-{protocol.value}",
        "add": host,
        "port": str(inbound.port),
        "id": credential.uuid,
        "aid": "0",
        "scy": "auto",
        "net": inbound.network,
        "type": "none",
        "host": sni if inbound.network == "ws" else "",
        "path": inbound.path if inbound.network == "ws" else "",
        "tls": inbound.security if inbound.security != "none" else "",
        "sni": sni if inbound.security == "tls" else "",
    }
    encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode(
        "ascii"
    )
    return "vmess://" + encoded


def _client_fields(
    protocol: Protocol,
    credential: XrayCredential,
    inbound: Inbound,
    host: str,
    server_name: str | None = None,
) -> dict[str, str]:
    fields = {
        "Server": host,
        "Port": str(inbound.port),
        "Protocol": protocol.label,
        "Transport": inbound.network,
        "Security": inbound.security,
    }
    if protocol is Protocol.VLESS:
        fields["UUID"] = credential.uuid
        fields["Encryption"] = "none"
    elif protocol is Protocol.VMESS:
        fields["UUID"] = credential.uuid
        fields["Alter ID"] = "0"
        fields["Cipher"] = "auto"
    else:
        fields["Password"] = credential.password
    sni = server_name or host
    if inbound.security == "tls":
        fields["SNI"] = sni
    if inbound.network == "ws":
        fields["Host header"] = sni
        fields["Path"] = inbound.path or "/"
    return fields
