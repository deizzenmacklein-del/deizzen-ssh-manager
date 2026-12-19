"""Console rendering primitives: colour, frames, bars and width handling.

These primitives decide whether the dashboard is readable, so the tests pin the
promises the rest of the application relies on: colour is opt-in, colour never
changes the width of a line, and a value that is too long is wrapped instead of
being cut off.
"""

from __future__ import annotations

import io

from deizzen import console
from deizzen import theme as palette
from deizzen.console import PLAIN, Theme, strip_ansi


def test_colour_is_off_for_a_pipe() -> None:
    assert console.colour_enabled(io.StringIO(), {}) is False


def test_no_color_disables_colour_even_for_a_terminal() -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    assert console.colour_enabled(Tty(), {"TERM": "xterm"}) is True
    assert console.colour_enabled(Tty(), {"TERM": "xterm", "NO_COLOR": ""}) is False


def test_dumb_terminal_disables_colour_and_force_wins() -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    assert console.colour_enabled(Tty(), {"TERM": "dumb"}) is False
    assert console.colour_enabled(io.StringIO(), {"FORCE_COLOR": "1"}) is True


def test_plain_theme_adds_nothing() -> None:
    assert PLAIN.cyan("x") == "x"
    assert PLAIN.green("x") == "x"
    assert PLAIN.red("x") == "x"


def test_coloured_text_has_the_same_visible_width() -> None:
    loud = Theme(enabled=True)
    coloured = loud.green("12%")
    assert coloured != "12%"
    assert console.visible_len(coloured) == 3
    assert console.pad(coloured, 6) == coloured + "   "
    assert strip_ansi(coloured) == "12%"


def test_fit_never_returns_more_than_the_requested_width() -> None:
    assert console.fit("abcdef", 4) == "abc "
    assert console.fit("ab", 4) == "ab  "
    assert console.visible_len(console.fit(Theme(enabled=True).cyan("abcdef"), 4)) == 4


def test_usage_bar_and_its_colours() -> None:
    assert console.usage_bar(0.5, 4) == "██░░"
    assert console.usage_bar(0.0, 4) == "░░░░"
    assert console.usage_bar(1.0, 4) == "████"
    assert console.usage_bar(None, 4) == "░░░░"
    assert console.bar_colour(PLAIN, None) == palette.DIM
    assert console.bar_colour(PLAIN, 0.10) == palette.ACTIVE
    assert console.bar_colour(PLAIN, 0.80) == palette.WARN
    assert console.bar_colour(PLAIN, 0.95) == palette.ERROR
    assert strip_ansi(console.coloured_bar(Theme(enabled=True), 0.5, 4)) == "██░░"


def test_panel_draws_a_frame_and_aligns_the_labels() -> None:
    lines = console.panel("SYSTEM", [("OS", "Ubuntu 24.04"), ("Kernel", "6.8.0")], PLAIN, 40)
    assert lines[0] == "╭" + "─" * 38 + "╮"
    assert all(len(line) == 40 for line in lines)
    assert lines[1].startswith("│ SYSTEM")
    assert lines[3].startswith("│ OS     : Ubuntu 24.04")


def test_panel_wraps_a_long_value_instead_of_cutting_it() -> None:
    value = "word " * 20
    lines = console.panel("LONG", [("Value", value)], PLAIN, 40)
    for line in lines:
        assert len(line) == 40
    joined = " ".join(strip_ansi(line) for line in lines[3:-1])
    assert joined.count("word") == 20


def test_panel_keeps_colour_only_where_the_line_fits() -> None:
    short = console.panel("T", [("K", Theme(enabled=True).green("ok"))], Theme(enabled=True), 40)
    assert f"\x1b[{palette.ACTIVE}m" in short[3]
    long = console.panel("T", [("K", Theme(enabled=True).green("x" * 80))], Theme(enabled=True), 40)
    # A split colour span would leave escape codes behind, so the wrapped value
    # is printed plain.
    assert f"\x1b[{palette.ACTIVE}m" not in "\n".join(long[3:])


def test_table_fits_the_width_and_colours_headers() -> None:
    rows = [["SSH", "ACTIVE"], ["SSH-WS", "INACTIVE"]]
    lines = console.table(["Protocol", "Status"], rows, Theme(enabled=True), 40)
    assert all(console.visible_len(line) == 40 for line in lines)
    assert f"\x1b[{palette.BORDER}m" in lines[1]
    assert "INACTIVE" in strip_ansi("\n".join(lines))


def test_a_table_that_cannot_fit_falls_back_to_one_block_per_row() -> None:
    # Seven columns of real account data do not fit 40 columns; the table must
    # show every value in full rather than cut a date or a status.
    rows = [
        ["qaalpha", "2026-12-17 15:52 UTC", "2027-01-16", "active", "25.0 GiB", "not measured"],
    ]
    headers = ["Username", "Created", "Expires", "Status", "Quota", "Used"]
    lines = console.table(headers, rows, PLAIN, 40)
    assert all(len(line) == 40 for line in lines)
    joined = "\n".join(lines)
    assert "2026-12-17 15:52 UTC" in joined
    assert "25.0 GiB" in joined
    assert "not measured" in joined


def test_a_table_that_fits_stays_horizontal() -> None:
    lines = console.table(["Protocol", "Status"], [["SSH", "ACTIVE"]], PLAIN, 40)
    assert any("Protocol │ Status" in line for line in lines)


def test_table_notes_are_wrapped_not_truncated() -> None:
    note = "note " * 30
    lines = console.table(["A"], [["1"]], PLAIN, 40, notes=[note])
    for line in lines:
        assert len(line) == 40
    assert "\n".join(lines).count("note") == 30


def test_columns_use_the_requested_number_of_columns() -> None:
    entries = ["[01] ONE", "[02] TWO", "[03] THREE", "[04] FOUR"]
    two = console.columns(entries, PLAIN, 40, count=2)
    assert len(two) == 2
    assert "[01] ONE" in two[0] and "[03] THREE" in two[0]
    one = console.columns(entries, PLAIN, 40, count=1)
    assert len(one) == 4


def test_columns_fall_back_to_one_column_when_an_entry_would_be_cut() -> None:
    long_entry = "[01] " + "very long label " * 3
    entries = [long_entry, "[02] SHORT"]
    lines = console.columns(entries, PLAIN, 40, count=2)
    assert lines == entries
    # Inside a frame the long entry wraps instead of losing its tail.
    boxed = console.boxed("MENU", lines, PLAIN, 40)
    assert all(len(line) == 40 for line in boxed)
    assert "[02] SHORT" in "\n".join(boxed).replace("\n|", "")


def test_banner_keeps_the_state_indicator() -> None:
    lines = console.banner("DEIZZEN ORBIT", "VPS MANAGEMENT CONSOLE", "Online", PLAIN, 78)
    assert lines[0].startswith("╭") and lines[-1].startswith("╰")
    assert "DEIZZEN ORBIT" in lines[1]
    assert "Online" in lines[1]
    narrow = console.banner("DEIZZEN ORBIT", "VPS MANAGEMENT CONSOLE", "Online", PLAIN, 40)
    assert "Online" in strip_ansi(narrow[-2])


def test_clock_and_emoji_keep_the_frame_aligned() -> None:
    lines = console.banner(
        "DEIZZEN ORBIT", "VPS MANAGEMENT CONSOLE", "Online", PLAIN, 60, left="◷ 21:45:32"
    )
    assert "21:45:32" in lines[1]
    assert all(console.visible_len(line) == 60 for line in lines)
    # A wide emoji is counted as two columns, not one.
    assert console.visible_len("🌐") == 2
    assert console.visible_len(console.fit("🌐 x", 5)) == 5


def test_visible_length_ignores_escape_sequences() -> None:
    assert console.visible_len("\x1b[36mcyan\x1b[0m") == 4
    assert strip_ansi("\x1b[1m\x1b[36mX\x1b[0m") == "X"
