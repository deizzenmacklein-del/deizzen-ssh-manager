"""The shared Cyber-Blue palette and the primitives every screen uses."""

from __future__ import annotations

from deizzen import console, theme


def test_truecolor_palette_is_the_documented_cyber_blue() -> None:
    assert theme.B == "\033[38;2;0;136;255m"
    assert theme.H == "\033[1;38;2;56;189;248m"
    assert theme.G == "\033[1;38;2;45;212;191m"
    assert theme.E == "\033[1;38;2;248;113;113m"
    assert theme.K == "\033[1;38;2;96;165;250m"
    assert theme.palette({"COLORTERM": "truecolor"})["B"] == theme.B


def test_the_256_colour_fallback_is_used_when_truecolor_is_absent() -> None:
    assert theme.palette({})["B"] == "\033[38;5;33m"
    assert theme.palette({"TERM": "xterm-256color"})["G"] == "\033[1;38;5;43m"


def test_width_math_counts_ansi_and_emoji_without_breaking_a_frame() -> None:
    assert theme.vlen("\033[38;5;33m╭─╮\033[0m") == 3
    assert theme.vlen("🌐") == 2
    assert theme.pad_right("🌐", 4) == "🌐  "
    assert theme.vlen(theme.row("🌐 x", 10)) == 12


def test_rounded_top_embeds_the_title_and_stays_aligned() -> None:
    line = theme.top("SYSTEM", 40)
    assert line.startswith("\033[38;2;0;136;255m╭─\033[1;38;2;56;189;248m SYSTEM ")
    assert theme.vlen(line) == 42


def test_solid_usage_bar_is_correct_at_zero_mid_and_full() -> None:
    assert theme.bar(0, 8).endswith("\033[0m")
    assert "\u2588" not in theme.bar(0, 8)
    assert theme.bar(50, 8).count("\u2588") == 4
    assert theme.bar(100, 8).count("\u2588") == 8
    assert "\u2591" not in theme.bar(100, 8)


def test_console_uses_the_shared_palette_and_rounded_frames() -> None:
    lines = console.panel("SYSTEM", [("OS", "Ubuntu")], console.Theme(enabled=True), 40)
    assert lines[0].startswith(theme.palette()["B"] + "╭─")
    assert "\u256d" in lines[0] and "\u256e" in lines[0]
    assert "\u250c" not in lines[0] and "\u2510" not in lines[0]
    assert all(console.visible_len(line) == 40 for line in lines)


def test_responsive_width_is_phone_first_and_desktop_wide() -> None:
    assert theme.responsive(120) == (120, True, 96)
    assert theme.responsive(78) == (78, False, 54)
    assert theme.responsive(54) == (54, False, 52)
    assert 46 <= theme.W <= 96
    assert isinstance(theme.wide, bool)


def test_section_titles_get_an_icon_once() -> None:
    assert console.section_title("SERVER INFORMATION") == "🌐 SERVER INFORMATION"
    assert console.section_title("🖥 SERVER INFORMATION") == "🖥 SERVER INFORMATION"
