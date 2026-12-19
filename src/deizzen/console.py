"""Terminal rendering primitives.

Everything the dashboard and the menu print is built here, so the panel frames
and the width handling are defined in exactly one place. The Cyber-Blue palette
and the emoji labels live in :mod:`deizzen.theme`; this module applies them.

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

from . import theme as palette

RESET = palette.RESET

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

DEFAULT_WIDTH = 78
MIN_WIDTH = 40
MAX_WIDTH = 100

BAR_WIDTH = 18
BAR_FILLED = "█"
BAR_EMPTY = "░"

#: Rounded single-width frame glyphs. The ASCII ``+---+`` box is not used: the
#: console is a product surface, not a log dump.
FRAME_TOP_LEFT = palette.TOP_LEFT
FRAME_TOP_RIGHT = palette.TOP_RIGHT
FRAME_BOTTOM_LEFT = palette.BOTTOM_LEFT
FRAME_BOTTOM_RIGHT = palette.BOTTOM_RIGHT
FRAME_HORIZONTAL = palette.HORIZONTAL
FRAME_VERTICAL = palette.VERTICAL
FRAME_LEFT_TEE = palette.LEFT_TEE
FRAME_RIGHT_TEE = palette.RIGHT_TEE


@dataclass(frozen=True)
class Theme:
    """The Cyber-Blue scheme, switchable off without touching callers."""

    enabled: bool = False
    #: True color needs a terminal that supports it; the 256-color fallback
    #: keeps the same meaning on an older terminal.
    truecolor: bool = True

    def paint(self, text: str, style: str) -> str:
        if not self.enabled or not text:
            return text
        return f"\x1b[{palette.code(style, self.truecolor)}m{text}{RESET}"

    #: Vivid electric blue border.
    def cyan(self, text: str) -> str:
        return self.paint(text, palette.BORDER)

    #: Mint cyan: a live, healthy value.
    def green(self, text: str) -> str:
        return self.paint(text, palette.ACTIVE)

    #: Amber: a warning that is not an error.
    def yellow(self, text: str) -> str:
        return self.paint(text, palette.WARN)

    #: Coral red: an error or an inactive service.
    def red(self, text: str) -> str:
        return self.paint(text, palette.ERROR)

    def dim(self, text: str) -> str:
        return self.paint(text, palette.DIM)

    def bold(self, text: str) -> str:
        return self.paint(text, palette.BOLD)

    #: Sky cyan section header.
    def heading(self, text: str) -> str:
        return self.paint(text, palette.HEADING)

    #: Ice blue-white value.
    def value(self, text: str) -> str:
        return self.paint(text, palette.VALUE)

    #: Soft sky blue label.
    def label(self, text: str) -> str:
        return self.paint(text, palette.LABEL)

    #: Royal blue divider between two cells.
    def divider(self, text: str) -> str:
        return self.paint(text, palette.DIVIDER)

    #: Cobalt blue menu key.
    def key(self, text: str) -> str:
        return self.paint(text, palette.KEY)

    def border(self, text: str) -> str:
        return self.paint(text, palette.BORDER)

    #: Aqua cyan highlight.
    def accent(self, text: str) -> str:
        return self.paint(text, palette.ACCENT)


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


def content_width(stream: TextIO | None = None) -> int:
    """Content frame width for the current terminal, phone-first."""
    return palette.content_width(stream)


def stream_theme(stream: TextIO | None = None) -> Theme:
    return Theme(
        enabled=colour_enabled(stream),
        truecolor=palette.truecolor_supported(dict(os.environ)),
    )


def _character_width(character: str) -> int:
    """Terminal columns used by one character.

    East Asian wide characters and emoji occupy two cells. Counting them as one
    would make a coloured panel visibly ragged on a phone terminal.
    """
    if not character:
        return 0
    if unicodedata.combining(character):
        return 0
    return palette.display_width(character)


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
    """Mint while a resource is comfortable, amber from 75%, coral from 90%."""
    if ratio is None:
        return palette.DIM
    if ratio >= 0.90:
        return palette.ERROR
    if ratio >= 0.75:
        return palette.WARN
    return palette.ACTIVE


def coloured_bar(theme: Theme, ratio: float | None, width: int = BAR_WIDTH) -> str:
    return theme.paint(usage_bar(ratio, width), bar_colour(theme, ratio))


def _rule(width: int, left: str, right: str, theme: Theme = PLAIN) -> str:
    return theme.border(left + FRAME_HORIZONTAL * max(width - 2, 0) + right)


def _top(width: int, theme: Theme = PLAIN, title: str = "") -> str:
    """The top border, with the bold section title set inside it."""
    if not title:
        return _rule(width, FRAME_TOP_LEFT, FRAME_TOP_RIGHT, theme)
    available = max(0, width - 3)
    label = f" {title} "
    if display_width(label) > available:
        label = fit(label, available)
    fill = max(0, available - display_width(label))
    return (
        theme.border(FRAME_TOP_LEFT + FRAME_HORIZONTAL)
        + theme.heading(label)
        + theme.border(FRAME_HORIZONTAL * fill + FRAME_TOP_RIGHT)
    )


def _middle(width: int, theme: Theme = PLAIN) -> str:
    return _rule(width, FRAME_LEFT_TEE, FRAME_RIGHT_TEE, theme)


def _bottom(width: int, theme: Theme = PLAIN) -> str:
    return _rule(width, FRAME_BOTTOM_LEFT, FRAME_BOTTOM_RIGHT, theme)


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
    label_width = max((visible_len(label) for label, _ in rows), default=0)
    value_width = max(8, width - 4 - label_width - 3)
    content: list[str] = []
    indent = " " * label_width + "   "
    for label, value in rows:
        wrapped = _wrap_value(value, value_width)
        head = wrapped[0]
        styled = head if _ANSI_RE.search(head) else theme.value(head)
        content.append(f"{theme.label(pad(label, label_width))} : {styled}")
        content.extend(indent + extra for extra in wrapped[1:])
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
    rule = theme.border(FRAME_HORIZONTAL * 20)
    for position, row in enumerate(body):
        if position:
            content.extend(["", rule, ""])
        for index, header in enumerate(headers):
            cell = row[index] if index < len(row) else ""
            content.append(f"{header:<{label_width}} : {cell}")
    if not body:
        content.append(theme.dim("no records"))
    return boxed(title, content, theme, width, notes=notes)


def menu_entry(entry: str, theme: Theme = PLAIN) -> str:
    """Paint one menu line: a bold cobalt key, then an ice-blue label."""
    prefix, separator, rest = entry.partition(" ")
    if not separator:
        return theme.value(entry)
    return f"{theme.key(prefix)} {theme.value(rest)}"


def columns(
    entries: Sequence[str],
    theme: Theme = PLAIN,
    width: int = DEFAULT_WIDTH,
    count: int = 2,
) -> list[str]:
    """Lay short menu entries out in evenly sized columns.

    Entries that would be cut by the column width force a single column layout,
    so an option label is never truncated. With two columns a royal-blue rule
    separates them, exactly as the design reference shows.
    """
    if not entries:
        return []
    painted = [menu_entry(entry, theme) for entry in entries]
    if count == 1:
        # One column is the readable fallback: no padding, no truncation, the
        # frame wraps anything that is still too long.
        return painted
    separator = " " + theme.divider(FRAME_VERTICAL) + " "
    budget = width - 4
    column_width = budget // count
    if max(visible_len(entry) for entry in painted) > column_width - 3:
        return columns(entries, theme, width, count=1)
    per_column = -(-len(painted) // count)
    lines: list[str] = []
    for index in range(per_column):
        cells = [
            painted[index + offset * per_column]
            if index + offset * per_column < len(painted)
            else ""
            for offset in range(count)
        ]
        cells[0] = fit(cells[0], column_width)
        for offset in range(1, count):
            cells[offset] = fit(cells[offset], column_width - 3)
        lines.append(separator.join(cells))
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
    if FRAME_VERTICAL in title:
        name, _, suffix = title.partition(FRAME_VERTICAL)
        left = (
            theme.heading(name.rstrip())
            + " "
            + theme.divider(FRAME_VERTICAL)
            + " "
            + theme.value(suffix.strip())
        )
    else:
        left = theme.heading(title)
    if left_text:
        left = f"{left_text}  {left}"
    centre = theme.green(subtitle)
    right_text = theme.green(right) if right else ""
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
