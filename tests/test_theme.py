"""The Cyber-Blue theme: palette, emoji labels and phone-first width."""

from __future__ import annotations

import io

from deizzen import navigation, theme


def test_palette_has_a_256_colour_fallback_for_every_style() -> None:
    for style in (
        theme.BORDER,
        theme.DIVIDER,
        theme.HEADING,
        theme.LABEL,
        theme.VALUE,
        theme.ACCENT,
        theme.ACTIVE,
        theme.ERROR,
        theme.KEY,
        theme.TRACK,
        theme.WARN,
    ):
        assert style in theme.FALLBACK
    assert theme.code(theme.BORDER, truecolor=False) == theme.FALLBACK[theme.BORDER]
    assert theme.code(theme.BORDER, truecolor=True) == theme.BORDER


def test_wide_emoji_counts_as_two_columns() -> None:
    assert theme.display_width("🟢") == 2
    assert theme.display_width("SSH") == 3
    assert theme.display_width("🟢 SSH") == 6
    assert theme.pad_right("🟢", 4) == "🟢  "


def test_width_is_phone_first() -> None:
    # A pipe is not a terminal, so the frame stays in the compact phone range.
    width = theme.content_width(io.StringIO())
    assert theme.NARROW_MIN_WIDTH <= width <= theme.NARROW_MAX_WIDTH


def test_every_main_menu_entry_has_an_emoji_label() -> None:
    for option in navigation.MAIN_WITH_MORE:
        assert theme.icon_for(option.action), option.action
    assert navigation.MAIN_MENU[0].labelled().startswith("[01] 🔐 SSH ACCOUNT MANAGEMENT")
    assert navigation.MAIN_WITH_MORE[-1].labelled().startswith("[L] 🌟 MORE ACTIONS")
    # The plain render stays icon-free so a text consumer cannot drift.
    assert navigation.MAIN_MENU[0].render() == "[01] SSH ACCOUNT MANAGEMENT"


def test_status_badges() -> None:
    assert theme.status_badge("ACTIVE") == "🟢 ACTIVE"
    assert theme.status_badge("INACTIVE") == "🔴 INACTIVE"
    assert theme.status_badge("governed") == "governed"
