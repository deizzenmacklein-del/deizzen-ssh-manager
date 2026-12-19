"""The DEIZZEN ORBIT "Cyber-Blue" terminal theme.

Every screen is rendered through this module so the palette, the rounded box
characters and the display-width maths are defined exactly once. The colours are
truecolor RGB values; :func:`palette` returns a 256-colour approximation for
terminals that cannot render 24-bit colour.

The helpers are deliberately small and side-effect free. They return strings
that already include their reset sequence, so callers never have to know which
colour is in force.
"""

from __future__ import annotations

import os
import re
import shutil
import unicodedata
from collections.abc import Mapping

# TrueColor Cyber-Blue palette.
B = "\033[38;2;0;136;255m"  # Vivid Electric Blue border
D = "\033[38;2;29;78;216m"  # Royal Blue divider
H = "\033[1;38;2;56;189;248m"  # Bright Sky Cyan section header
L = "\033[38;2;125;211;252m"  # Soft Sky Blue label (never gray)
V = "\033[38;2;224;242;254m"  # Ice Blue-White value
C = "\033[1;38;2;34;211;238m"  # Bright Aqua Cyan highlight
G = "\033[1;38;2;45;212;191m"  # Mint-Cyan ACTIVE / ONLINE
E = "\033[1;38;2;248;113;113m"  # Coral Red INACTIVE / ERROR
K = "\033[1;38;2;96;165;250m"  # Cobalt Blue menu key ([01]..[12], [L])
T = "\033[38;2;30;58;138m"  # Deep Navy bar track
R = "\033[0m"

#: 256-colour approximations used when truecolor is unavailable.
FALLBACK_256: Mapping[str, str] = {
    "B": "\033[38;5;33m",
    "D": "\033[38;5;26m",
    "H": "\033[1;38;5;45m",
    "L": "\033[38;5;153m",
    "V": "\033[38;5;231m",
    "C": "\033[1;38;5;51m",
    "G": "\033[1;38;5;43m",
    "E": "\033[1;38;5;203m",
    "K": "\033[1;38;5;75m",
    "T": "\033[38;5;18m",
    "R": "\033[0m",
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def responsive(columns: int | None = None) -> tuple[int, bool, int]:
    """Return ``(columns, wide, content_width)`` for the current terminal.

    Phones and Termux usually get fewer than 106 columns; there the content is
    capped at 54 cells so a card never runs off the screen. A desktop terminal
    gets the wider 96-cell reference layout.
    """
    if columns is None:
        columns = shutil.get_terminal_size((56, 24)).columns
    columns = max(20, int(columns))
    is_wide = columns >= 106
    width = 96 if is_wide else min(max(columns - 2, 46), 54)
    return columns, is_wide, width


#: Live terminal dimensions, also exported as the reference did. Screens that
#: take an explicit width keep using that; these values are the default.
cols, wide, W = responsive()


def truecolor(environ: Mapping[str, str] | None = None) -> bool:
    """Whether the current terminal advertises 24-bit colour."""
    env = os.environ if environ is None else environ
    if env.get("NO_COLOR"):
        return False
    value = (env.get("COLORTERM") or "").lower()
    term = (env.get("TERM") or "").lower()
    return bool(
        "truecolor" in value
        or "24bit" in value
        or "direct" in term
        or "truecolor" in term
        or env.get("TERM_PROGRAM") == "iTerm.app"
    )


def palette(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the active palette, falling back to 256 colours."""
    if truecolor(environ):
        return {
            "B": B,
            "D": D,
            "H": H,
            "L": L,
            "V": V,
            "C": C,
            "G": G,
            "E": E,
            "K": K,
            "T": T,
            "R": R,
        }
    return dict(FALLBACK_256)


def vlen(s: str) -> int:
    """Display width of a string, ignoring ANSI escapes and emoji width."""
    clean = _ANSI_RE.sub("", s)
    return sum(
        2 if unicodedata.east_asian_width(c) in ("W", "F") or ord(c) >= 0x1F300 else 1
        for c in clean
    )


def pad_right(s: str, width: int) -> str:
    return s + " " * max(0, width - vlen(s))


def top(title: str, w: int) -> str:
    if not title:
        return f"{B}╭{'─' * w}╮{R}"
    t = f" {title} "
    return f"{B}╭─{H}{t}{B}{'─' * max(0, w - 1 - vlen(t))}╮{R}"


def sep(w: int) -> str:
    return f"{B}├{'─' * w}┤{R}"


def bot(w: int) -> str:
    return f"{B}╰{'─' * w}╯{R}"


def row(txt: str, w: int) -> str:
    return f"{B}│{R} {pad_right(txt, w - 2)} {B}│{R}"


def kv(icon: str, k: str, v: str, w: int, kw: int = 11, vc: str = C) -> str:
    return row(f"{icon} {L}{k:<{kw}}: {vc}{v}{R}", w)


def bar(pct: float, length: int = 12) -> str:
    filled = max(0, min(length, round(pct / 100 * length)))
    return f"{C}{'█' * filled}{T}{'░' * (length - filled)}{R}"


def rule(width: int = 78, char: str = "─") -> str:
    """A plain horizontal rule, safe to copy without box characters."""
    return char * max(1, width)
