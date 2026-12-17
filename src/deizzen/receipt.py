"""Account receipts.

A receipt only prints values that DEIZZEN actually knows: the configured domain,
the detected public address, the detected SSH port. Where something is not
configured the receipt says so instead of inventing a placeholder that an
administrator might hand to a customer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from .models import Account
from .timeutil import format_local, human_duration
from .validation import format_bytes

NOT_CONFIGURED = "not configured"


@dataclass(frozen=True)
class ReceiptContext:
    """Server side values needed to describe how to connect."""

    host: str | None
    ip_address: str | None
    ssh_port: int | None
    ssh_ws_port: int | None = None
    payload_host: str | None = None
    ssh_port_source: str = ""

    def missing(self) -> tuple[str, ...]:
        missing: list[str] = []
        if not self.host:
            missing.append("primary domain")
        if not self.ip_address:
            missing.append("public address")
        if self.ssh_port is None:
            missing.append("SSH port")
        return tuple(missing)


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


def build_ssh_receipt(
    account: Account,
    password: str | None,
    context: ReceiptContext,
    tz: ZoneInfo,
    now: datetime,
    dry_run: bool = False,
) -> str:
    """Render the receipt shown after creating an account."""
    title = "SSH ACCOUNT DRY RUN - NOTHING WAS CREATED" if dry_run else "SSH ACCOUNT CREATED"
    lines = [title, ""]
    lines.append(f"Username: {account.username}")

    if password is not None:
        lines.append(f"Password: {password}")
    else:
        lines.append("Password: (set previously, not stored by DEIZZEN)")

    expires = account.expires_on.isoformat() if account.expires_on else "never"
    lines.append(f"Expires on: {expires}")
    if account.expires_on is not None:
        remaining = account.remaining(now, tz)
        if remaining is not None:
            lines.append(f"Time remaining: {remaining.days} day(s)")
    lines.append(f"Bandwidth quota: {format_bytes(account.quota_bytes)}")
    lines.append(f"Status: {account.status.value}")

    lines.append("")
    lines.append(f"IP address: {context.ip_address or NOT_CONFIGURED}")
    lines.append(f"Host: {context.host or NOT_CONFIGURED}")
    if context.ssh_port is not None:
        source = f" (detected from {context.ssh_port_source})" if context.ssh_port_source else ""
        lines.append(f"SSH port: {context.ssh_port}{source}")
    else:
        lines.append(f"SSH port: {NOT_CONFIGURED}")

    if context.ssh_ws_port is not None and context.payload_host:
        lines.append(f"SSH-WebSocket port: {context.ssh_ws_port}")
        lines.append("")
        lines.append("Payload (copy into HTTP Custom):")
        lines.append(build_http_custom_payload(context.payload_host))
    else:
        lines.append("SSH-WebSocket: not configured (no relay port is set in deizzen.yaml)")

    if password is not None:
        lines.append("")
        lines.append("Store the password securely; DEIZZEN cannot show it again.")
    for problem in _connection_warnings(context):
        lines.append(problem)
    lines.append("")
    lines.append(f"Generated {format_local(now, tz)}")
    return "\n".join(lines)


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
            "No SSH port on this receipt: sshd_config could not be read and 'ssh_port' "
            "is not set in deizzen.yaml."
        )
    return warnings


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
        ("Used", format_bytes(account.used_bytes) if account.used_bytes else "not collected"),
        ("Notes", account.notes or "-"),
    ]
