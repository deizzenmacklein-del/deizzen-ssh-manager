"""The Cyber-Blue + Emoji look, defined once.

Every screen shares this palette, these frame glyphs and these emoji labels, so
the dashboard, the menus, the lists and the receipts look like one product.

The design is phone-first. The content width follows the terminal: a narrow
Termux session gets a compact frame, a wide desktop terminal gets a wider one.
A wide emoji is measured as two columns, so a coloured panel cannot go ragged.

Colour is optional. :data:`PLAIN` renders the same text with no escape
sequences, which is what logs, files and tests use.
"""

from __future__ import annotations

import os
import shutil
import sys
import unicodedata
from typing import TextIO

RESET = "\x1b[0m"

# -- Cyber-Blue palette (true color) --------------------------------------- #
#: Vivid electric blue: the panel border.
BORDER = "38;2;0;136;255"
#: Royal blue: the divider between rows.
DIVIDER = "38;2;29;78;216"
#: Sky cyan: a section header.
HEADING = "1;38;2;56;189;248"
#: Soft sky blue: a label.
LABEL = "38;2;125;211;252"
#: Ice blue-white: a value.
VALUE = "38;2;224;242;254"
#: Aqua cyan: a highlight.
ACCENT = "1;38;2;34;211;238"
#: Mint cyan: ACTIVE or ONLINE.
ACTIVE = "1;38;2;45;212;191"
#: Coral red: INACTIVE or an error.
ERROR = "1;38;2;248;113;113"
#: Cobalt blue: a menu key.
KEY = "1;38;2;96;165;250"
#: Deep navy: the empty part of a bar.
TRACK = "38;2;30;58;138"
#: Amber: a warning that is not an error.
WARN = "1;38;2;250;204;21"

BOLD = "1"
DIM = "2"

#: 256-colour equivalent of each style, for a terminal without true color.
FALLBACK: dict[str, str] = {
    BORDER: "38;5;33",
    DIVIDER: "38;5;26",
    HEADING: "1;38;5;45",
    LABEL: "38;5;117",
    VALUE: "38;5;195",
    ACCENT: "1;38;5;51",
    ACTIVE: "1;38;5;44",
    ERROR: "1;38;5;203",
    KEY: "1;38;5;75",
    TRACK: "38;5;18",
    WARN: "1;38;5;221",
    BOLD: "1",
    DIM: "2",
}

# -- Frame glyphs ---------------------------------------------------------- #
TOP_LEFT = "╭"
TOP_RIGHT = "╮"
BOTTOM_LEFT = "╰"
BOTTOM_RIGHT = "╯"
HORIZONTAL = "─"
VERTICAL = "│"
LEFT_TEE = "├"
RIGHT_TEE = "┤"

#: A wide terminal is at least this many columns wide.
WIDE_COLUMNS = 106
#: The widest content frame, used on a desktop terminal.
WIDE_WIDTH = 96
#: The narrowest content frame, so a long label still has room on a phone.
NARROW_MIN_WIDTH = 46
#: The widest frame before the terminal itself limits it.
NARROW_MAX_WIDTH = 54

# -- Emoji labels ---------------------------------------------------------- #
#: One icon per menu action. The key is the action the menu dispatches on.
ACTION_ICONS: dict[str, str] = {
    "ssh": "🔐",
    "protocol:trojan": "🔷",
    "protocol:vless": "🚀",
    "protocol:vmess": "💎",
    "engagement": "📈",
    "server": "🌐",
    "bandwidth": "📊",
    "online": "👥",
    "diagnostics": "🔧",
    "backup": "📦",
    "settings": "🔒",
    "exit": "🚪",
    "more": "🌟",
    "back": "←",
    "ssh.create": "➕",
    "ssh.renew": "📅",
    "ssh.suspend": "⏸",
    "ssh.activate": "▶",
    "ssh.delete": "🗑",
    "ssh.list": "📋",
    "ssh.online": "👥",
    "ssh.expired": "⌛",
    "ssh.bandwidth": "📊",
    "ssh.limits": "📱",
    "ssh.history": "📜",
    "ssh.detail": "🔍",
    "ssh.password": "🔑",
    "ssh.usage": "📈",
    "ssh.quota": "📦",
    "ssh.reset": "♻",
    "proxy.create": "➕",
    "proxy.renew": "📅",
    "proxy.suspend": "⏸",
    "proxy.activate": "▶",
    "proxy.delete": "🗑",
    "proxy.list": "📋",
    "proxy.detail": "🔍",
    "proxy.bandwidth": "📊",
    "proxy.quota": "📦",
    "proxy.reset": "♻",
    "proxy.config": "🔗",
    "proxy.status": "🩺",
    "proxy.sessions": "👥",
    "proxy.disconnect": "⛔",
    "proxy.setup": "🛠",
    "more.domain": "🌐",
    "more.welcome": "💬",
    "more.server": "⚙",
    "more.protocols": "🧩",
    "more.maintenance": "📅",
    "more.logs": "📜",
    "more.database": "🗄",
    "more.admin": "👤",
    "more.relay": "🔌",
    "more.nginx": "🛡",
    "more.sshport": "🔑",
    "more.integration": "🚀",
    "version": "ℹ",
    "welcome.status": "💬",
    "welcome.set": "✏",
    "welcome.preview": "👁",
    "welcome.disable": "🚫",
    "welcome.clear": "🗑",
    "relay.status": "🔌",
    "relay.install": "🛠",
    "relay.restart": "♻",
    "relay.port": "🔢",
    "relay.remove": "🗑",
    "relay.ws": "🔍",
    "relay.ws_add": "➕",
    "relay.ws_remove": "➖",
    "nginx.status": "🛡",
    "nginx.apply": "🛠",
    "nginx.remove": "🗑",
    "nginx.tls": "🔒",
    "integration.plan": "🗺",
    "integration.xray": "🚀",
    "integration.certificates": "🔍",
    "integration.tls": "🔒",
    "integration.verify": "🩺",
    "integration.xray_remove": "🗑",
    "integration.xray_download": "📥",
    "sshport.status": "🔍",
    "sshport.set": "🔢",
    "admin.list": "📋",
    "admin.add": "➕",
    "admin.password": "🔑",
    "admin.role": "👤",
    "admin.disable": "🚫",
    "admin.enable": "✅",
    "admin.remove": "🗑",
    "admin.status": "🩺",
    "automation.status": "🩺",
    "automation.enable": "✅",
    "automation.disable": "🚫",
    "automation.interval": "⏱",
    "automation.sample": "📈",
    "automation.history": "📜",
    "automation.install": "🛠",
    "automation.remove": "🗑",
    "automation.expire": "⌛",
    "automation.health": "🩺",
    "backup.create": "💾",
    "backup.list": "📋",
    "backup.verify": "🩺",
    "backup.restore": "♻",
    "backup.status": "🩺",
}

#: Badge icons per service state.
STATUS_ICONS: dict[str, str] = {
    "ACTIVE": "🟢",
    "ONLINE": "🟢",
    "RUNNING": "🟢",
    "INACTIVE": "🔴",
    "OFFLINE": "🔴",
    "FAILED": "🔴",
    "ERROR": "🔴",
    "UNKNOWN": "🟡",
    "WARN": "🟡",
    "SKIP": "⚪",
}


def icon_for(action: str) -> str:
    """The emoji label of a menu action, or empty when it has none."""
    return ACTION_ICONS.get(action, "")


def status_badge(state: str) -> str:
    """Prefix a state word with its badge, e.g. ``🟢 ACTIVE``."""
    icon = STATUS_ICONS.get(state.upper())
    return f"{icon} {state}" if icon else state


# -- Measuring ------------------------------------------------------------- #


def display_width(text: str) -> int:
    """Terminal columns a plain string occupies, counting a wide emoji as two."""
    total = 0
    for character in text:
        if not character or unicodedata.combining(character):
            continue
        if (
            unicodedata.east_asian_width(character) in {"W", "F"}
            or 0x1F000 <= ord(character) <= 0x1FAFF
        ):
            total += 2
        else:
            total += 1
    return total


def pad_right(text: str, width: int) -> str:
    """Pad ``text`` to ``width`` terminal columns."""
    return text + " " * max(0, width - display_width(text))


def content_width(stream: TextIO | None = None) -> int:
    """The content frame width for the current terminal, phone-first.

    A phone or tablet terminal narrows the frame; a wide desktop terminal uses
    the full designed width. The result is never wider than the terminal.
    """
    target = stream if stream is not None else sys.stdout
    columns: int | None = None
    try:
        columns = shutil.get_terminal_size((56, 24)).columns
    except (OSError, ValueError):  # pragma: no cover - unusual stdlib failure
        columns = None
    if columns is None:  # pragma: no cover - defensive
        columns = 56
    env_columns = os.environ.get("COLUMNS", "")
    if not getattr(target, "isatty", None):
        columns = int(env_columns) if env_columns.isdigit() else columns
    if columns >= WIDE_COLUMNS:
        return WIDE_WIDTH
    return min(max(columns - 2, NARROW_MIN_WIDTH), NARROW_MAX_WIDTH)


def divider(width: int, glyph: str = HORIZONTAL) -> str:
    """A clean horizontal rule, used above and below copy-ready text."""
    return glyph * max(width, 1)


def truecolor_supported(environ: dict[str, str] | None = None) -> bool:
    """Whether the terminal claims 24-bit colour support."""
    env = os.environ if environ is None else environ
    if getattr(os, "name", "") == "nt":  # pragma: no cover - not a target host
        return False
    if env.get("NO_COLOR"):
        return False
    return env.get("COLORTERM", "").lower() in {"truecolor", "24bit"} or env.get(
        "TERM", ""
    ).startswith(("xterm-256color", "screen-256color", "tmux-256color"))


def code(style: str, truecolor: bool = True) -> str:
    """The ANSI parameters for one style, with a 256-colour fallback."""
    if truecolor:
        return style
    return FALLBACK.get(style, style)
