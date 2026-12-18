"""The interactive menu.

Two kinds of test live here. The coverage tests prove that every option in the
menu definition has a handler, which is how a dead menu entry is made
impossible. The journey tests drive the menu with typed input and check that the
navigation rules (numbers select, B returns, 12 exits) really behave that way.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deizzen import commands, navigation
from deizzen.config import Config
from deizzen.console import visible_len
from deizzen.database import Database
from deizzen.menu import InteractiveMenu
from deizzen.models import Protocol
from deizzen.paths import Paths
from tests.conftest import FakeHost

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_host: FakeHost
) -> commands.AppContext:
    config_file = tmp_path / "deizzen.yaml"
    config_file.write_text(
        "primary_domain: panel.example.com\nssh_port: 22\ntimezone: UTC\nenvironment: lab\n",
        encoding="utf-8",
    )
    pam_dir = tmp_path / "pam.d"
    pam_dir.mkdir()
    (pam_dir / "sshd").write_text("session required pam_limits.so\n", encoding="utf-8")
    utmp_file = tmp_path / "utmp"
    utmp_file.touch()
    sshd_config = tmp_path / "ssh" / "sshd_config"
    sshd_config.parent.mkdir()
    sshd_config.write_text("# managed by tests\n", encoding="utf-8")
    paths = Paths(
        config_file=config_file,
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        sshd_config=sshd_config,
        limits_file=tmp_path / "limits.d" / "deizzen.conf",
        pam_dir=pam_dir,
        utmp_file=utmp_file,
        systemd_dir=tmp_path / "systemd",
    )
    configured = Config(
        paths=paths,
        primary_domain="panel.example.com",
        ssh_port=22,
        timezone="UTC",
        environment="lab",
    )
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    return commands.AppContext(
        config=configured,
        database=Database(configured.db_file),
        runner=fake_host,
        actor="tester",
        now=NOW,
        lookup=fake_host.lookup,
        host_root=tmp_path,
        fixed_time=True,
    )


def drive(
    context: commands.AppContext,
    monkeypatch: pytest.MonkeyPatch,
    keys: list[str],
) -> tuple[int, str]:
    """Run the menu with ``keys`` typed in and return the exit code and output."""
    pending = iter(keys)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(pending))
    stream = io.StringIO()
    code = InteractiveMenu(context, width=78, stream=stream).run()
    return code, stream.getvalue()


def test_every_main_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.main_actions()
    assert set(handlers) == {option.action for option in navigation.MAIN_MENU}
    assert all(callable(handler) for handler in handlers.values())


def test_every_ssh_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.ssh_actions()
    expected = {option.action for option in navigation.SSH_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_every_more_action_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.more_actions()
    expected = {option.action for option in navigation.MORE_ACTIONS_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_every_ssh_port_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.ssh_port_actions()
    expected = {option.action for option in navigation.SSH_PORT_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_every_relay_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.relay_actions()
    expected = {option.action for option in navigation.RELAY_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_every_integration_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.integration_actions()
    expected = {option.action for option in navigation.INTEGRATION_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_integration_plan_is_read_only_and_renders(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, output = drive(context, monkeypatch, ["L", "15", "1", "B", "B", "12"])
    assert code == 0
    assert "production integration plan" in output
    assert "OpenSSH" in output


def test_every_maintenance_option_has_a_handler(context: commands.AppContext) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.maintenance_actions()
    expected = {option.action for option in navigation.MAINTENANCE_MENU if option.action != "back"}
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_exit_option_closes_the_menu(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["12"])
    assert code == 0
    assert "Goodbye." in out


def test_dashboard_is_shown_first_and_after_each_action(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["9", "12"])
    assert code == 0
    assert out.count("VPS MANAGEMENT CONSOLE") == 2
    assert "CHECK" in out  # the diagnostics table


def test_unknown_option_is_reported_and_the_menu_continues(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["zz", "12"])
    assert code == 0
    assert "Unknown option 'zz'" in out


def test_a_blank_line_is_ignored(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["", "12"])
    assert code == 0
    assert "Unknown option" not in out


def test_b_returns_from_the_ssh_menu(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["1", "B", "12"])
    assert code == 0
    assert "SSH ACCOUNT MANAGEMENT" in out
    # Dashboard, SSH menu, dashboard again.
    assert out.count("VPS MANAGEMENT CONSOLE") == 2


def test_ssh_account_list_runs_from_the_menu(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["1", "6", "", "B", "12"])
    assert code == 0
    assert "ACCOUNT LIST" in out
    assert "No account matches this listing" in out


def test_expired_listing_runs_from_the_menu(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["1", "8", "B", "12"])
    assert code == 0
    assert "ACCOUNT LIST" in out


def test_connection_limits_screen_reports_pam_state_and_needs_no_prompt(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["1", "10", "B", "12"])
    assert code == 0
    flat = " ".join(out.replace("|", " ").split())
    assert "CONNECTION LIMITS" in flat
    assert "PAM enforcement" in flat
    assert "confirmed" in flat


def test_more_actions_menu_opens_and_returns(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["L", "B", "12"])
    assert code == 0
    assert out.count("MORE ACTIONS") >= 1
    assert "CHANGE SERVER DOMAIN" in out


def test_more_actions_uses_the_reference_layout_without_overflow(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["L", "B", "12"])
    assert code == 0
    assert "🌐" in out
    assert "[B] ← BACK TO MAIN MENU" in out
    assert "Return to dashboard" in out
    assert all(visible_len(line) <= 78 for line in out.splitlines())


def test_automation_status_runs_from_more_actions(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["L", "5", "1", "B", "B", "12"])
    assert code == 0
    assert "AUTOMATIC SAMPLING" in out
    assert "SCHEDULED EXPIRY" in out
    assert "Configured timezone" in out
    assert "Host timezone" in out
    assert "not installed" in " ".join(out.replace("|", " ").split())


def test_disabling_sampling_requires_confirmation(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["L", "5", "3", "n", "B", "B", "12"])
    assert code == 0
    assert "cancelled" in out


def test_version_information_runs_from_more_actions(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["L", "10", "B", "12"])
    assert code == 0
    assert "VERSION INFORMATION" in out
    assert "not implemented in this release" in " ".join(out.replace("|", " ").split())


def test_an_invalid_username_is_rejected_before_the_password_prompt(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    def must_not_prompt(username: str = "", confirm: bool = True, visible: bool = False) -> str:
        raise AssertionError("the password must not be requested for an invalid username")

    monkeypatch.setattr("deizzen.menu.prompt_password", must_not_prompt)
    code, out = drive(context, monkeypatch, ["1", "1", "1alice", "B", "12"])
    assert code == 0
    assert "username must start" in out

    code, out = drive(context, monkeypatch, ["1", "1", "ROOT", "B", "12"])
    assert code == 0
    assert "reserved by the operating system" in out


def test_end_of_input_leaves_the_menu(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    def raise_eof(prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", raise_eof)
    with pytest.raises(SystemExit):
        InteractiveMenu(context, width=78, stream=io.StringIO()).run()


def test_menu_prints_no_colour_by_default(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["12"])
    assert code == 0
    assert "\x1b[" not in out


def test_create_ssh_account_asks_for_and_applies_a_connection_limit(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "deizzen.menu.prompt_password",
        lambda username="", confirm=True, visible=False: "secret1",
    )
    # username, expiry, quota, maximum connections, note, then back and exit
    code, out = drive(context, monkeypatch, ["1", "1", "alice", "30", "0", "2", "", "B", "12"])
    assert code == 0
    assert "Maximum connections: 2 simultaneous login(s)" in out
    assert context.service().get_account("alice").max_connections == 2


def test_account_list_pages_when_the_estate_is_large(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    for index in range(12):
        commands.create_ssh_account(context, f"user{index}", "correct-horse-battery", "30d")
    # SSH menu -> list -> all statuses -> next -> previous -> back -> back -> exit
    code, out = drive(context, monkeypatch, ["1", "6", "", "N", "P", "B", "B", "12"])
    assert code == 0
    assert "ACCOUNT LIST (PAGE 1 OF 2)" in out
    assert "ACCOUNT LIST (PAGE 2 OF 2)" in out
    assert "Showing 11-12 of 12 accounts" in out


# --------------------------------------------------------------------------- #
# Bandwidth usage and quotas
# --------------------------------------------------------------------------- #


def test_change_quota_prompts_confirms_and_applies(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.create_ssh_account(context, "alice", "correct-horse-battery", "30d", "1G")
    # SSH menu -> change quota -> username -> quota -> confirm -> back -> exit
    code, out = drive(context, monkeypatch, ["1", "15", "alice", "5", "y", "B", "12"])
    assert code == 0
    assert "About to set the bandwidth quota for alice to 5" in out
    assert "quota 5.0 GiB" in out
    assert context.service().get_account("alice").quota_bytes == 5 * 1024**3


def test_change_quota_cancelled_changes_nothing(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.create_ssh_account(context, "alice", "correct-horse-battery", "30d", "1G")
    code, out = drive(context, monkeypatch, ["1", "15", "alice", "5", "n", "B", "12"])
    assert code == 0
    assert "cancelled" in out
    assert context.service().get_account("alice").quota_bytes == 1024**3


def test_reset_usage_asks_before_clearing_the_counters(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.create_ssh_account(context, "alice", "correct-horse-battery", "30d", "1G")
    account = context.service().get_account("alice")
    with context.database.session() as connection:
        connection.execute(
            "UPDATE accounts SET used_bytes = 100, used_down_bytes = 100 WHERE id = ?",
            (account.id,),
        )
    code, out = drive(context, monkeypatch, ["1", "16", "alice", "y", "B", "12"])
    assert code == 0
    assert "The daily usage history is kept" in out
    assert context.service().get_account("alice").used_bytes == 0


def test_account_usage_screen_reports_a_measured_account(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.create_ssh_account(context, "alice", "correct-horse-battery", "30d", "1G")
    code, out = drive(context, monkeypatch, ["1", "14", "alice", "B", "12"])
    assert code == 0
    assert "USAGE - ALICE" in out
    assert "Usage source" in out
    assert "ss tcp_info" in out


def test_bandwidth_screen_offers_a_quota_sweep(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.create_ssh_account(context, "alice", "correct-horse-battery", "30d", "1G")
    # Server menu -> bandwidth usage -> take a sample -> back -> exit
    code, out = drive(context, monkeypatch, ["7", "y", "12"])
    assert code == 0
    assert "SERVER BANDWIDTH" in out
    assert "ACCOUNT BANDWIDTH" in out
    assert "Usage sample" in out or "Usage sampling unavailable" in out


@pytest.mark.parametrize("protocol", [Protocol.TROJAN, Protocol.VLESS, Protocol.VMESS])
def test_every_protocol_option_has_a_handler(
    context: commands.AppContext, protocol: Protocol
) -> None:
    menu = InteractiveMenu(context)
    handlers = menu.protocol_actions(protocol)
    expected = {
        option.action
        for option in navigation.protocol_options(protocol.label)
        if option.action != "back"
    }
    assert set(handlers) == expected
    assert all(callable(handler) for handler in handlers.values())


def test_protocol_menu_opens_and_returns_to_the_dashboard(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = drive(context, monkeypatch, ["3", "12", "B", "12"])
    assert code == 0
    flat = " ".join(out.replace("|", " ").split())
    assert "VLESS MANAGEMENT" in flat
    assert "CREATE VLESS ACCOUNT" in flat
    assert "VPS MANAGEMENT CONSOLE" in out


def test_create_accepts_a_mixed_case_username_and_asks_for_the_password_once(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompts: list[str] = []
    pending = iter(
        # menu, create, username, password, expiry, quota, connections, note
        ["1", "1", "HomeUser", "secret1", "30", "0", "", "", "B", "12"]
    )

    def fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(pending)

    monkeypatch.setattr("builtins.input", fake_input)
    stream = io.StringIO()
    code = InteractiveMenu(context, width=78, stream=stream).run()
    out = stream.getvalue()
    assert code == 0
    password_prompts = [prompt for prompt in prompts if prompt.startswith("Password for")]
    assert password_prompts == ["Password for HomeUser: "]
    assert not any("Repeat" in prompt for prompt in prompts)
    assert "SSH ACCOUNT CREATED SUCCESSFULLY" in out
    assert context.service().get_account("HomeUser").username == "HomeUser"
