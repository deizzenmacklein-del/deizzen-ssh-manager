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
from .models import Account, Protocol
from .timeutil import format_local, human_duration
from .validation import format_bytes, password_warnings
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
        """Host used in the one-line connection field (domain, else address)."""
        return self.host or self.ip_address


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
    """CONNECT payload from the project specification.

    The relay that accepts this request is a later phase. Keeping the generator
    here means the receipt never prints a hand-typed, drifting example.
    """
    host_port = format_host_port(host, port)
    return f"CONNECT {host_port} HTTP/1.1[crlf]Host: {host_port}[crlf][crlf]"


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


def build_ssh_receipt(
    account: Account,
    password: str | None,
    context: ReceiptContext,
    tz: ZoneInfo,
    now: datetime,
    dry_run: bool = False,
) -> str:
    """Render the full confirmation shown after creating an account."""
    title = (
        "SSH ACCOUNT DRY RUN - NOTHING WAS CREATED"
        if dry_run
        else "SSH ACCOUNT CREATED SUCCESSFULLY"
    )
    lines = [title, "", "ACCOUNT INFORMATION"]
    lines.append(f"Username: {account.username}")
    if password is not None:
        lines.append(f"Password: {password}")
    else:
        lines.append("Password: (set previously, not stored by DEIZZEN)")

    days = expiry_days(account, tz)
    if account.expires_on is None:
        lines.append("Expiry: no expiry")
        lines.append("Expires on: never")
    else:
        lines.append(f"Expiry: {days} day(s)")
        lines.append(f"Expires on: {account.expires_on.isoformat()}")
        remaining = account.remaining(now, tz)
        if remaining is not None and remaining.total_seconds() > 0:
            lines.append(f"Time remaining: {human_duration(remaining)}")
    lines.append(f"Bandwidth quota: {format_bytes(account.quota_bytes)}")
    lines.append(f"Maximum connections: {_connections_text(account, dry_run)}")
    if account.max_connections is not None and context.dropbear_port is not None:
        lines.append(
            "  Dropbear: this limit applies to OpenSSH only; Dropbear has no "
            "per-account session limit"
        )
    lines.append(f"Status: {account.status.value}")

    lines.extend(["", "CONNECTION INFORMATION"])
    lines.append(f"IP address: {context.ip_address or NOT_CONFIGURED}")
    lines.append(f"Host: {context.host or NOT_CONFIGURED}")
    if context.ssh_port is not None:
        source = f" (detected from {context.ssh_port_source})" if context.ssh_port_source else ""
        lines.append(f"SSH port: {context.ssh_port}{source}")
    else:
        lines.append(f"SSH port: {NOT_CONFIGURED}")

    ws_port = context.ssh_ws_port
    if ws_port is not None:
        lines.append(f"SSH-WS port: {ws_port} ({_relay_state(context)})")
    else:
        lines.append("SSH-WS port: not configured (no relay port is set in deizzen.yaml)")
    if context.dropbear_port is not None:
        lines.append(f"Dropbear port: {context.dropbear_port} ({_dropbear_state(context)})")
    relay_configured = ws_port is not None and bool(context.payload_host)

    _append_quick_connection(lines, account, password, context)
    _append_payloads(lines, context, relay_configured)

    lines.extend(["", "COMPATIBILITY"])
    _append_wrapped(
        lines,
        "The quick connection field uses the host:port@username:password form that "
        "HTTP Custom documents for its SSH screen. Published setup guides confirm the "
        "form; DEIZZEN has not tested the string with the Android app itself.",
        "  ",
    )
    if relay_configured:
        _append_wrapped(
            lines,
            "The payloads only work through the SSH-WebSocket relay. Treat them as "
            "reference text until the dashboard shows SSH-WS as ACTIVE.",
            "  ",
        )
    else:
        _append_wrapped(
            lines,
            "No Nginx or HTTP Custom payload is offered because no SSH-WebSocket relay "
            "port or payload host is configured; a payload without both cannot connect.",
            "  ",
        )
    _append_wrapped(
        lines,
        "No importable profile (.hc or similar) is generated: no client import format "
        "has been verified by DEIZZEN.",
        "  ",
    )
    _append_wrapped(
        lines,
        "This receipt is for an SSH account only. No Trojan, VLESS or VMess account was created.",
        "  ",
    )

    if password is not None:
        warnings = password_warnings(password, account.username)
        if warnings:
            lines.append("")
            lines.append("PASSWORD WARNING")
            for warning in warnings:
                _append_wrapped(lines, f"Password {warning}.", "  ")
        lines.extend(["", "Store the password securely; DEIZZEN cannot show it again."])
    for problem in _connection_warnings(context):
        lines.append(problem)
    lines.extend(["", f"Generated {format_local(now, tz)}"])
    return "\n".join(lines)


def _connections_text(account: Account, dry_run: bool) -> str:
    if account.max_connections is None:
        return "unlimited"
    if dry_run:
        return f"{account.max_connections} simultaneous login(s), planned PAM maxlogins entry"
    return f"{account.max_connections} simultaneous login(s), enforced by PAM maxlogins"


def _relay_state(context: ReceiptContext) -> str:
    if context.ssh_ws_active is True:
        return "relay service running"
    if context.ssh_ws_active is False:
        return "relay service is NOT running"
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
) -> None:
    lines.extend(["", "QUICK CONNECTION FORMAT (HTTP CUSTOM)"])
    if password is None:
        lines.append(
            "Not shown: DEIZZEN does not know the password, and a connection field "
            "without it would be a broken example."
        )
        return
    host = context.quick_host
    port = context.ssh_ws_port if context.ssh_ws_port is not None else context.ssh_port
    if host is None or port is None:
        lines.append(
            "Not available: the receipt has no host or no port. "
            "Set a domain and check the SSH port first."
        )
        return
    transport = "SSH-WS" if context.ssh_ws_port is not None else "SSH"
    lines.append(build_quick_connection(host, port, account.username, password))
    warning = ""
    if context.ssh_ws_port is not None and context.ssh_ws_active is not True:
        warning = " - the relay service is not running, so this will not connect yet"
    lines.append(f"Transport: {transport} on port {port}{warning}.")


def _append_payloads(
    lines: list[str],
    context: ReceiptContext,
    relay_configured: bool,
) -> None:
    if not relay_configured or context.payload_host is None or context.ssh_ws_port is None:
        return
    lines.extend(["", "NGINX PAYLOAD"])
    lines.append(build_nginx_payload(context.payload_host, context.ssh_ws_port))
    lines.extend(["", "HTTP CUSTOM PAYLOAD"])
    lines.append(build_http_custom_payload(context.payload_host, context.ssh_ws_path))
    if context.ssh_ws_active is not True:
        lines.append("")
        _append_wrapped(
            lines,
            "REFERENCE ONLY: the relay service is not running, so this payload will not "
            "connect until the SSH-WebSocket relay is installed and started.",
            "  ",
        )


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
) -> str:
    """Render the confirmation for one Trojan, VLESS or VMess account."""
    protocol = account.protocol
    title = heading or (
        f"{protocol.label} ACCOUNT DRY RUN - NOTHING WAS CREATED"
        if dry_run
        else f"{protocol.label} ACCOUNT CREATED SUCCESSFULLY"
    )
    lines = [title, "", "ACCOUNT INFORMATION"]
    lines.append(f"Username: {account.username}")
    lines.append(f"Protocol: {protocol.label}")
    if credential.uuid:
        lines.append(f"UUID: {credential.uuid}")
    if credential.password:
        lines.append(f"Password: {credential.password}")
    days = expiry_days(account, tz)
    if account.expires_on is None:
        lines.append("Expiry: no expiry")
        lines.append("Expires on: never")
    else:
        lines.append(f"Expiry: {days} day(s)")
        lines.append(f"Expires on: {account.expires_on.isoformat()}")
        remaining = account.remaining(now, tz)
        if remaining is not None and remaining.total_seconds() > 0:
            lines.append(f"Time remaining: {human_duration(remaining)}")
    lines.append(f"Bandwidth quota: {format_bytes(account.quota_bytes)}")
    lines.append("Maximum connections: not supported by Xray (no limit is stored)")
    lines.append(f"Status: {account.status.value}")
    lines.append(f"Engine identity: {credential.email}")
    lines.append(f"Inbound: {inbound.tag} (port {inbound.port}, {inbound.network})")

    host = context.host or context.ip_address
    lines.extend(["", "CONNECTION INFORMATION"])
    lines.append(f"IP address: {context.ip_address or NOT_CONFIGURED}")
    lines.append(f"Host: {context.host or NOT_CONFIGURED}")
    lines.append(f"Port: {inbound.port}")
    lines.append(f"Transport: {inbound.network}")
    lines.append(f"Security: {inbound.security}")
    if inbound.path:
        lines.append(f"Path: {inbound.path}")
    if inbound.security == "tls":
        lines.append(f"SNI: {host or NOT_CONFIGURED}")
    if host is None:
        lines.extend(
            [
                "",
                "No connection link can be generated without a host. Set the primary "
                "domain with 'deizzen domain set <domain>'.",
            ]
        )
        return "\n".join(lines)

    lines.extend(["", "SHARE LINK"])
    lines.append(_share_link(protocol, credential, inbound, host, account.username))
    lines.extend(["", "CLIENT FIELDS"])
    for label, value in _client_fields(protocol, credential, inbound, host).items():
        lines.append(f"{label}: {value}")

    lines.extend(["", "CLIENT CONFIGURATION (JSON)"])
    _append_wrapped(
        lines,
        "A complete Xray/v2ray client file with a local SOCKS inbound on 127.0.0.1:10808. "
        "It contains the account secret, so store it as an administrator-only file.",
        "  ",
    )
    config = render_client_config(protocol, credential, inbound, host, account.username)
    lines.extend(config.splitlines())

    lines.extend(["", "COMPATIBILITY"])
    _append_wrapped(
        lines,
        "The link and fields are generated from the inbound that Xray is actually "
        "configured with. The server and credential were exercised with an Xray client; "
        "no third-party phone application was driven, so test your intended client "
        "before handing this account to a customer.",
        "  ",
    )
    if inbound.security == "none" and protocol is Protocol.TROJAN:
        _append_wrapped(
            lines,
            "This Trojan inbound has no TLS. Standard Trojan clients expect TLS, so this "
            "account is not usable by them until the inbound has a certificate.",
            "  ",
        )
    if inbound.security not in {"none", "tls"}:
        _append_wrapped(
            lines,
            f"The inbound uses {inbound.security!r} security. The share link carries the "
            "common fields only; complete the protocol-specific client values from the "
            "engine configuration before use.",
            "  ",
        )
    if inbound.network not in {"tcp", "ws"}:
        _append_wrapped(
            lines,
            f"The inbound uses the {inbound.network!r} transport. The share link names the "
            "transport but not every transport-specific field; check the client fields.",
            "  ",
        )
    if credential.uuid or credential.password:
        lines.extend(
            [
                "",
                "Store this credential securely. DEIZZEN keeps it in a root-only file; "
                "this console shows it only to an administrator.",
            ]
        )
    lines.extend(["", f"Generated {format_local(now, tz)}"])
    return "\n".join(lines)


def _share_link(
    protocol: Protocol,
    credential: XrayCredential,
    inbound: Inbound,
    host: str,
    username: str,
) -> str:
    from urllib.parse import quote, urlencode

    label = quote(f"{username}-{protocol.value}", safe="")
    secret = quote(credential.password if protocol is Protocol.TROJAN else credential.uuid, safe="")
    query: dict[str, str] = {"type": inbound.network}
    if inbound.security and inbound.security != "none":
        query["security"] = inbound.security
        query["sni"] = host
    if protocol is Protocol.VLESS:
        query["encryption"] = "none"
    if inbound.network == "ws":
        query["host"] = host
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
        "host": host if inbound.network == "ws" else "",
        "path": inbound.path if inbound.network == "ws" else "",
        "tls": inbound.security if inbound.security != "none" else "",
        "sni": host if inbound.security == "tls" else "",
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
    if inbound.security == "tls":
        fields["SNI"] = host
    if inbound.network == "ws":
        fields["Host header"] = host
        fields["Path"] = inbound.path or "/"
    return fields
