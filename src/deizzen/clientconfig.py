"""Client configuration files for Xray-backed proxy accounts.

The share link and the fields on a receipt are convenient, but a standard Xray
or v2ray client is configured with a JSON document. This module builds that
document from the same values the engine actually uses: the inbound port,
transport, TLS mode, SNI and path, plus the credential read from the root-only
store. No value is inferred from a default.

The document contains the account secret, so callers must treat the returned
text as sensitive. Nothing here writes to disk or logs the secret; the command
layer decides where an administrator may save it.
"""

from __future__ import annotations

import json
from typing import Any

from .errors import ValidationError
from .models import Protocol
from .xray import PROXY_PROTOCOLS, Inbound, XrayCredential

#: Local SOCKS port used by the generated standalone client config. It is a
#: normal client-side port, not something the server binds.
DEFAULT_SOCKS_PORT = 10808


def _stream_settings(inbound: Inbound, host: str, server_name: str | None = None) -> dict[str, Any]:
    settings: dict[str, Any] = {"network": inbound.network}
    name = server_name or host
    if inbound.security == "tls":
        settings["security"] = "tls"
        settings["tlsSettings"] = {"serverName": name, "allowInsecure": False}
    elif inbound.security == "none":
        settings["security"] = "none"
    else:
        # Keep the value visible instead of pretending an unknown mode is TLS.
        settings["security"] = inbound.security
    if inbound.network == "ws":
        settings["wsSettings"] = {
            "path": inbound.path or "/",
            "headers": {"Host": name},
        }
    return settings


def build_client_config(
    protocol: Protocol,
    credential: XrayCredential,
    inbound: Inbound,
    host: str,
    username: str,
    socks_port: int = DEFAULT_SOCKS_PORT,
    server_name: str | None = None,
) -> dict[str, Any]:
    """Build a complete, importable Xray/v2ray client configuration.

    The generated file has one local SOCKS inbound and one proxy outbound. A
    client can therefore start with it directly, and an administrator can copy
    the outbound into an existing client profile.
    """
    if protocol not in PROXY_PROTOCOLS:
        raise ValidationError(f"{protocol.value} is not an Xray proxy protocol")
    if credential.protocol is not protocol:
        raise ValidationError(
            f"the credential belongs to {credential.protocol.value}, not {protocol.value}"
        )
    if not host or any(character.isspace() for character in host):
        raise ValidationError("a client configuration needs a valid host name")
    if not 1 <= inbound.port <= 65535:
        raise ValidationError("the inbound port is not valid")
    if not 1 <= socks_port <= 65535:
        raise ValidationError("the local SOCKS port is not valid")
    if protocol is Protocol.TROJAN:
        if not credential.password:
            raise ValidationError("the Trojan credential has no password")
        outbound: dict[str, Any] = {
            "tag": "orbit-proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": host,
                        "port": inbound.port,
                        "password": credential.password,
                        "email": username,
                    }
                ]
            },
            "streamSettings": _stream_settings(inbound, host, server_name),
        }
    else:
        if not credential.uuid:
            raise ValidationError(f"the {protocol.value} credential has no UUID")
        user: dict[str, Any] = {
            "id": credential.uuid,
            "email": username,
        }
        if protocol is Protocol.VMESS:
            user["alterId"] = 0
            user["security"] = "auto"
        else:
            user["encryption"] = "none"
        outbound = {
            "tag": "orbit-proxy",
            "protocol": protocol.value,
            "settings": {"vnext": [{"address": host, "port": inbound.port, "users": [user]}]},
            "streamSettings": _stream_settings(inbound, host, server_name),
        }
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "orbit-socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [outbound],
    }


def render_client_config(
    protocol: Protocol,
    credential: XrayCredential,
    inbound: Inbound,
    host: str,
    username: str,
    socks_port: int = DEFAULT_SOCKS_PORT,
    server_name: str | None = None,
) -> str:
    """Render a client configuration as UTF-8 JSON with a trailing newline."""
    document = build_client_config(
        protocol, credential, inbound, host, username, socks_port, server_name
    )
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
