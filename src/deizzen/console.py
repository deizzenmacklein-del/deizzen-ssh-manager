"""Terminal rendering primitives.

Everything the dashboard and the menu print is built here, so the colour
scheme, the panel frames and the width handling are defined in exactly one
place. The DEIZZEN ORBIT look is deep navy, cyan frames, green live values.

Colour is optional and off by default outside a real terminal: piping the
dashboard into a file, a log or a test must produce plain text. The frame
characters are ASCII on purpose, so the layout survives any font the operator's
terminal or phone happens to use.
"""

from __future__ import annotations

import os
import re
import sys
import textwrap
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TextIO

RESET = "\x1b[0m"

#: Style names map to the Cyber-Blue palette in :mod:`deizzen.theme`. Logical
#: names are kept so callers do not have to know which RGB value a heading uses.
_CODES = {
    "bold": "B",
    "dim": "D",
    "cyan": "H",
    "green": "G",
    "yellow": "C",
    "red": "E",
    "white": "V",
    "label": "L",
    "value": "C",
    "key": "K",
    "track": "T",
    "border": "B",
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

DEFAULT_WIDTH = 78
MIN_WIDTH = 40
MAX_WIDTH = 100

BAR_WIDTH = 18
BAR_FILLED = "█"
BAR_EMPTY = "░"

#: Box drawing characters for the ORBIT panels. They are single width on the
#: terminals DEIZZEN supports; the ASCII frame is deliberately not used because
#: the console is a product surface, not a log dump.
FRAME_TOP_LEFT = "╭"
FRAME_TOP_RIGHT = "╮"
FRAME_BOTTOM_LEFT = "╰"
FRAME_BOTTOM_RIGHT = "╯"
FRAME_HORIZONTAL = "─"
FRAME_VERTICAL = "│"
FRAME_LEFT_TEE = "├"
FRAME_RIGHT_TEE = "┤"

#: Section icons keep every screen recognisable without changing a title that
#: callers and tests already rely on. The first matching fragment wins.
_SECTION_ICONS: tuple[tuple[str, str], ...] = (
    ("SERVER INFORMATION", "🌐"),
    ("HOST INFORMATION", "🌐"),
    ("SYSTEM PERFORMANCE", "💻"),
    ("NETWORK PERFORMANCE", "📡"),
    ("PROTOCOL & SERVICE STATUS", "📊"),
    ("MAIN MENU", "🧭"),
    ("MORE ACTIONS", "🌟"),
    ("ACCOUNT ENGAGEMENT", "📈"),
    ("SSH ACCOUNT", "🔐"),
    ("SSH-WEBSOCKET", "🌐"),
    ("SSH SERVICE", "🔑"),
    ("SSH SESSIONS", "👥"),
    ("ONLINE", "👥"),
    ("TROJAN", "🔷"),
    ("VLESS", "🚀"),
    ("VMESS", "💎"),
    ("DROPBEAR", "🐻"),
    ("XRAY", "🚀"),
    ("UDP", "🎮"),
    ("RELAY", "🔌"),
    ("NGINX", "🛡"),
    ("TLS", "🛡"),
    ("CERTIFICATE", "🛡"),
    ("DIAGNOSTIC", "🔧"),
    ("HEALTH", "🩺"),
    ("SETTINGS", "🔒"),
    ("CONFIGURATION", "🛠"),
    ("LOG", "📜"),
    ("AUDIT", "📜"),
    ("BACKUP", "📦"),
    ("RESTORE", "♻"),
    ("DATABASE", "🗄"),
    ("AUTOMATION", "📅"),
    ("SCHEDUL", "📅"),
    ("WELCOME", "💬"),
    ("ADMIN", "👤"),
    ("VERSION", "📘"),
    ("TRAFFIC", "📊"),
    ("BANDWIDTH", "📊"),
    ("USAGE", "📊"),
    ("QUOTA", "📊"),
    ("ACCOUNT", "👥"),
    ("SESSION", "👥"),
    ("TIMEZONE", "🕒"),
)


def section_title(title: str) -> str:
    """Prefix a panel title with its section icon, once.

    A title may already carry an icon (the dashboard does); in that case it is
    returned untouched so a caller can choose a more specific symbol.
    """
    if not title:
        return title
    if any(ord(character) >= 0x1F000 for character in title):
        return title
    upper = title.upper()
    for fragment, icon in _SECTION_ICONS:
        if fragment in upper:
            return f"{icon} {title}"
    return title


@dataclass(frozen=True)
class Theme:
    """A colour scheme that can be switched off without touching callers."""

    enabled: bool = False

    def paint(self, text: str, style: str) -> str:
        if not self.enabled or not text:
            return text
        from . import theme as palette

        code = palette.palette().get(_CODES.get(style, "V"), "")
        return f"{code}{text}{RESET}" if code else text

    def border(self, text: str) -> str:
        return self.paint(text, "border")

    def label(self, text: str) -> str:
        return self.paint(text, "label")

    def key(self, text: str) -> str:
        return self.paint(text, "key")

    def track(self, text: str) -> str:
        return self.paint(text, "track")

    def cyan(self, text: str) -> str:
        return self.paint(text, "cyan")

    def green(self, text: str) -> str:
        return self.paint(text, "green")

    def yellow(self, text: str) -> str:
        return self.paint(text, "yellow")

    def red(self, text: str) -> str:
        return self.paint(text, "red")

    def dim(self, text: str) -> str:
        return self.paint(text, "dim")

    def bold(self, text: str) -> str:
        return self.paint(text, "bold")

    def heading(self, text: str) -> str:
        return self.paint(text, "cyan")

    def value(self, text: str) -> str:
        return self.paint(text, "green")


#: Theme used for logs, files and tests.
PLAIN = Theme(enabled=False)


def colour_enabled(
    stream: TextIO | None = None,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Whether ANSI colour should be used on ``stream``.

    ``NO_COLOR`` (any value) and ``TERM=dumb`` disable colour; ``FORCE_COLOR``
    turns it on for a terminal that reports itself as a pipe.
    """
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env:
        return False
    if env.get("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    isatty = getattr(target, "isatty", None)
    if not callable(isatty) or not isatty():
        return False
    return env.get("TERM", "") not in {"", "dumb"}


def stream_theme(stream: TextIO | None = None) -> Theme:
    return Theme(enabled=colour_enabled(stream))


def _character_width(character: str) -> int:
    """Terminal columns used by one character.

    East Asian wide characters and emoji occupy two cells. Counting them as one
    would make a coloured panel visibly ragged on a phone terminal.
    """
    if not character:
        return 0
    if unicodedata.combining(character):
        return 0
    code = ord(character)
    if unicodedata.east_asian_width(character) in {"W", "F"}:
        return 2
    if 0x1F000 <= code <= 0x1FAFF:
        return 2
    return 1


def display_width(text: str) -> int:
    """Columns a plain string occupies, independent of any styling."""
    return sum(_character_width(character) for character in text)


def visible_len(text: str) -> int:
    """Display width of ``text`` once ANSI escape sequences are removed."""
    return display_width(_ANSI_RE.sub("", text))


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def terminal_width(stream: TextIO | None = None, default: int = DEFAULT_WIDTH) -> int:
    """Content width for the current terminal, clamped to a readable range."""
    columns: int | None = None
    target = stream if stream is not None else sys.stdout
    try:
        columns = os.get_terminal_size(target.fileno()).columns
    except (OSError, AttributeError, ValueError):
        columns = None
    if columns is None:
        env_columns = os.environ.get("COLUMNS", "")
        columns = int(env_columns) if env_columns.isdigit() else None
    if not columns:
        return default
    return max(MIN_WIDTH, min(columns, MAX_WIDTH))


def pad(text: str, width: int) -> str:
    """Pad ``text`` to ``width`` terminal columns, counting ANSI sequences."""
    gap = width - visible_len(text)
    return text + " " * gap if gap > 0 else text


def fit(text: str, width: int) -> str:
    """Pad or cut ``text`` so it occupies exactly ``width`` terminal columns.

    Cutting walks whole characters so an ANSI sequence or a wide glyph is never
    split in the middle.
    """
    if visible_len(text) <= width:
        return pad(text, width)
    plain = strip_ansi(text)
    kept: list[str] = []
    used = 0
    for character in plain:
        cell = _character_width(character)
        if used + cell > max(width - 1, 0):
            break
        kept.append(character)
        used += cell
    return "".join(kept) + " " * max(0, width - used)


def wrap(text: str, width: int) -> list[str]:
    """Wrap one paragraph to ``width`` visible columns, keeping colour when it fits."""
    return _wrap_value(text, width)


def usage_bar(ratio: float | None, width: int = BAR_WIDTH) -> str:
    """A measured usage track that reads clearly at 0%, mid and 100%.

    Filled cells are solid blocks; the remainder is a light track. No padding
    brackets are used, so the bar lines up with the value beside it.
    """
    if ratio is None:
        return BAR_EMPTY * width
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    return BAR_FILLED * filled + BAR_EMPTY * (width - filled)


def bar_colour(theme: Theme, ratio: float | None) -> str:
    """Green while a resource is comfortable, yellow from 75%, red from 90%."""
    if ratio is None:
        return "dim"
    if ratio >= 0.90:
        return "red"
    if ratio >= 0.75:
        return "yellow"
    return "green"


def coloured_bar(theme: Theme, ratio: float | None, width: int = BAR_WIDTH) -> str:
    return theme.paint(usage_bar(ratio, width), bar_colour(theme, ratio))


def _top(width: int, theme: Theme = PLAIN, title: str = "") -> str:
    inner = max(width - 2, 0)
    if not title:
        return theme.border(FRAME_TOP_LEFT + FRAME_HORIZONTAL * inner + FRAME_TOP_RIGHT)
    label = f" {section_title(title)} "
    dashes = max(inner - 1 - visible_len(label), 0)
    return (
        theme.border(FRAME_TOP_LEFT + FRAME_HORIZONTAL)
        + theme.heading(label)
        + theme.border(FRAME_HORIZONTAL * dashes + FRAME_TOP_RIGHT)
    )


def _middle(width: int, theme: Theme = PLAIN) -> str:
    return theme.border(FRAME_LEFT_TEE + FRAME_HORIZONTAL * max(width - 2, 0) + FRAME_RIGHT_TEE)


def _bottom(width: int, theme: Theme = PLAIN) -> str:
    return theme.border(
        FRAME_BOTTOM_LEFT + FRAME_HORIZONTAL * max(width - 2, 0) + FRAME_BOTTOM_RIGHT
    )


def _frame(content: str, width: int, theme: Theme) -> str:
    return (
        theme.border(FRAME_VERTICAL)
        + " "
        + fit(content, width - 4)
        + " "
        + theme.border(FRAME_VERTICAL)
    )


def _wrap_value(value: str, width: int) -> list[str]:
    """Split a value to fit the panel.

    Wrapping measures the text without its ANSI escape sequences, so a coloured
    value wraps where it is actually long. A value that fits stays coloured; one
    that has to be split is returned plain, because cutting a colour span in the
    middle would leave escape sequences behind.
    """
    plain = strip_ansi(value)
    if width < 8:
        return [plain]
    pieces: list[str] = []
    for raw in plain.splitlines() or [""]:
        wrapped = textwrap.wrap(raw, width=width, break_long_words=True) or [""]
        pieces.extend(wrapped)
    if len(pieces) == 1 and "\n" not in plain:
        return [value]
    return pieces


def boxed(
    title: str,
    content: Sequence[str],
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
    notes: Sequence[str] = (),
) -> list[str]:
    """A titled frame around already rendered lines.

    Long lines wrap instead of being cut, so a narrow terminal never hides part
    of a message.
    """
    lines = [_top(width, theme, title)]
    if not content:
        lines.append(_frame(theme.dim("no data"), width, theme))
    for line in content:
        lines.extend(_frame(piece, width, theme) for piece in _wrap_value(line, width - 4))
    if notes:
        lines.append(_middle(width, theme))
        for note in notes:
            lines.extend(_frame(piece, width, theme) for piece in _wrap_value(note, width - 4))
    lines.append(_bottom(width, theme))
    return lines


def panel(
    title: str,
    rows: Sequence[tuple[str, str]],
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
) -> list[str]:
    """A titled, bordered information panel.

    Long values wrap onto continuation lines, so a narrow terminal (a phone
    session, for instance) still shows the whole value instead of cutting it.
    """
    label_width = max((len(label) for label, _ in rows), default=0)
    value_width = max(8, width - 4 - label_width - 3)
    content: list[str] = []
    for label, value in rows:
        wrapped = _wrap_value(value, value_width)
        content.append(f"{label:<{label_width}} : {wrapped[0]}")
        for extra in wrapped[1:]:
            content.append(" " * label_width + "   " + extra)
    return boxed(title, content, theme, width)


def table(
    headers: Sequence[str],
    rows: Iterable[Sequence[str]],
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
    title: str = "",
    notes: Sequence[str] = (),
) -> list[str]:
    """A bordered table, optionally with a title row and footnotes.

    When the cells do not fit side by side the table is rendered as one block
    per row instead of cutting a value: a truncated date or status is worse than
    a taller table.
    """
    body = [[str(cell) for cell in row] for row in rows]
    widths = [visible_len(header) for header in headers]
    for row in body:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], visible_len(cell))
    natural = sum(widths) + 3 * (len(headers) - 1)
    if natural > width - 4:
        return _vertical_table(headers, body, theme, width, title, notes)

    def render(cells: Sequence[str], header: bool = False) -> str:
        parts: list[str] = []
        for index, cell in enumerate(cells):
            piece = fit(cell, widths[index])
            parts.append(theme.heading(piece) if header else piece)
        separator = " " + theme.border(FRAME_VERTICAL) + " "
        return _frame(separator.join(parts), width, theme)

    lines = [_top(width, theme, title)]
    lines.extend([render(list(headers), header=True), _middle(width, theme)])
    lines.extend(render(row) for row in body)
    if notes:
        lines.append(_middle(width, theme))
        for note in notes:
            lines.extend(_frame(piece, width, theme) for piece in _wrap_value(note, width - 4))
    lines.append(_bottom(width, theme))
    return lines


def _vertical_table(
    headers: Sequence[str],
    body: Sequence[Sequence[str]],
    theme: Theme,
    width: int,
    title: str,
    notes: Sequence[str],
) -> list[str]:
    """One framed block per row, so nothing is truncated and nothing is lost."""
    label_width = max((visible_len(header) for header in headers), default=0)
    content: list[str] = []
    rule = theme.dim(FRAME_HORIZONTAL * 20)
    for position, row in enumerate(body):
        if position:
            content.extend(["", rule, ""])
        for index, header in enumerate(headers):
            cell = row[index] if index < len(row) else ""
            content.append(f"{header:<{label_width}} : {cell}")
    if not body:
        content.append(theme.dim("no records"))
    return boxed(title, content, theme, width, notes=notes)


def columns(
    entries: Sequence[str],
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
    count: int = 2,
) -> list[str]:
    """Lay short entries out in evenly sized columns.

    Entries that would be cut by the column width force a single column layout,
    so an option label is never truncated.
    """
    if not entries:
        return []
    if count == 1:
        # One column is the readable fallback: no padding, no truncation, the
        # frame wraps anything that is still too long.
        return [theme.cyan(entry) for entry in entries]
    budget = width - 4
    column_width = budget // count
    if max(visible_len(entry) for entry in entries) > column_width:
        return columns(entries, theme, width, count=1)
    per_column = -(-len(entries) // count)
    lines: list[str] = []
    for index in range(per_column):
        cells = [
            theme.cyan(entries[index + offset * per_column])
            if index + offset * per_column < len(entries)
            else ""
            for offset in range(count)
        ]
        lines.append("".join(fit(cell, column_width) for cell in cells))
    return lines


def banner(
    title: str,
    subtitle: str,
    right: str,
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
    left: str = "",
) -> list[str]:
    """The DEIZZEN ORBIT title bar: clock, name, subtitle and live state."""
    left_text = theme.dim(left) if left else ""
    left = theme.bold(theme.cyan(title))
    if left_text:
        left = f"{left_text}  {left}"
    centre = theme.green(subtitle)
    right_text = theme.green(f"🟢 {right}") if right else ""
    budget = width - 4
    gap = budget - visible_len(left) - visible_len(centre) - visible_len(right_text)
    lines = [_top(width, theme)]
    if gap < 2:
        if visible_len(left) + 2 + visible_len(centre) <= budget:
            lines.append(_frame(f"{left}  {centre}", width, theme))
            if right_text:
                lines.append(_frame(right_text, width, theme))
        else:
            # A narrow terminal drops the subtitle before it truncates the
            # product name or the live state.
            between = budget - visible_len(left) - visible_len(right_text)
            if between >= 0:
                lines.append(_frame(f"{left}{' ' * between}{right_text}", width, theme))
            else:
                lines.append(_frame(left, width, theme))
                if right_text:
                    lines.append(_frame(right_text, width, theme))
    else:
        spacer_left = " " * (gap // 2)
        spacer_right = " " * (gap - gap // 2)
        lines.append(_frame(f"{left}{spacer_left}{centre}{spacer_right}{right_text}", width, theme))
    lines.append(_bottom(width, theme))
    return lines
