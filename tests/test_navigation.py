"""Menu definition invariants.

The specification is explicit that navigation must not waste a number on "back"
and that every option must do something real. These tests pin the layout so a
later change cannot quietly break either rule.
"""

from __future__ import annotations

from deizzen import navigation


def test_main_menu_has_twelve_numbered_functions() -> None:
    numbered = [option for option in navigation.MAIN_MENU if option.numbered]
    assert len(numbered) == 12
    assert [option.key for option in numbered] == [str(index) for index in range(1, 13)]
    assert navigation.MAIN_MENU[-1].label == "EXIT"


def test_more_actions_is_a_letter_shortcut_included_in_the_main_menu() -> None:
    assert navigation.MORE_ACTIONS.key == "L"
    assert navigation.MORE_ACTIONS.numbered is False
    assert navigation.MORE_ACTIONS in navigation.MAIN_WITH_MORE
    assert navigation.MORE_ACTIONS not in navigation.MAIN_MENU


def test_back_is_a_letter_and_never_numbered() -> None:
    for menu in (navigation.SSH_MENU, navigation.MORE_ACTIONS_MENU, navigation.MAINTENANCE_MENU):
        back = menu[-1]
        assert back.action == "back"
        assert back.numbered is False
        assert back.key == "B"
        assert sum(1 for option in menu if option.action == "back") == 1


def test_no_menu_spends_a_number_on_navigation() -> None:
    for menu in (
        navigation.MAIN_MENU,
        navigation.SSH_MENU,
        navigation.MORE_ACTIONS_MENU,
        navigation.MAINTENANCE_MENU,
    ):
        for option in menu:
            if option.numbered:
                assert option.action != "back"


def test_keys_are_unique_inside_each_menu() -> None:
    for menu in (
        navigation.MAIN_MENU,
        navigation.SSH_MENU,
        navigation.MORE_ACTIONS_MENU,
        navigation.MAINTENANCE_MENU,
    ):
        keys = [option.key for option in menu]
        assert len(keys) == len(set(keys))


def test_ssh_menu_covers_the_required_functions() -> None:
    actions = {option.action for option in navigation.SSH_MENU}
    assert {
        "ssh.create",
        "ssh.renew",
        "ssh.suspend",
        "ssh.activate",
        "ssh.delete",
        "ssh.list",
        "ssh.online",
        "ssh.expired",
        "ssh.bandwidth",
        "ssh.limits",
        "ssh.history",
    } <= actions


def test_more_actions_covers_the_additional_administration_topics() -> None:
    actions = {option.action for option in navigation.MORE_ACTIONS_MENU}
    assert {
        "more.domain",
        "more.welcome",
        "more.server",
        "more.protocols",
        "more.maintenance",
        "more.logs",
        "more.database",
        "backup",
        "diagnostics",
        "version",
    } <= actions


def test_maintenance_menu_covers_the_automation_controls() -> None:
    actions = {option.action for option in navigation.MAINTENANCE_MENU}
    assert {
        "automation.status",
        "automation.enable",
        "automation.disable",
        "automation.interval",
        "automation.sample",
        "automation.history",
        "automation.install",
        "automation.remove",
        "automation.expire",
    } <= actions


def test_find_accepts_the_forms_an_operator_types() -> None:
    assert navigation.find(navigation.MAIN_MENU, "7") is navigation.MAIN_MENU[6]
    assert navigation.find(navigation.MAIN_MENU, "07") is navigation.MAIN_MENU[6]
    assert navigation.find(navigation.MAIN_WITH_MORE, "l") is navigation.MORE_ACTIONS
    assert navigation.find(navigation.MAIN_WITH_MORE, " L ") is navigation.MORE_ACTIONS
    assert navigation.find(navigation.SSH_MENU, "b") is navigation.SSH_MENU[-1]


def test_find_rejects_unknown_input() -> None:
    assert navigation.find(navigation.MAIN_MENU, "") is None
    assert navigation.find(navigation.MAIN_MENU, "13") is None
    assert navigation.find(navigation.MAIN_MENU, "x") is None
    assert navigation.find(navigation.SSH_MENU, "B2") is None


def test_option_rendering_pads_the_number() -> None:
    assert navigation.MAIN_MENU[0].render() == "[01] SSH ACCOUNT MANAGEMENT"
    assert navigation.MAIN_MENU[-1].render() == "[12] EXIT"
    assert navigation.BACK.render() == "[B] BACK TO MAIN MENU"


def test_labels_returns_one_line_per_option() -> None:
    labels = navigation.labels(navigation.MAIN_MENU)
    assert len(labels) == len(navigation.MAIN_MENU)
    assert labels[0].startswith("[01]")
