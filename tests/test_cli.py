"""End-to-end command tests.

These exercise the real CLI entry point against a temporary installation. Host
commands are never executed: the tests either use ``--dry-run`` (which only
records commands) or inject a simulated host.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from deizzen import cli as cli_module
from deizzen import commands
from deizzen.commands import AppContext
from deizzen.config import Config
from deizzen.config_writer import write_setting
from deizzen.errors import ConfigError
from deizzen.system_monitor import TextReading
from tests.conftest import FakeHost


@pytest.fixture
def host() -> FakeHost:
    return FakeHost()


@pytest.fixture
def installation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: FakeHost) -> Path:
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("DEIZZEN_STATE_DIR", str(state))
    monkeypatch.setenv("DEIZZEN_LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setenv("DEIZZEN_SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.delenv("DEIZZEN_DB", raising=False)
    config = state / "deizzen.yaml"
    pam_dir = state / "pam.d"
    pam_dir.mkdir()
    (pam_dir / "sshd").write_text("session required pam_limits.so\n", encoding="utf-8")
    (pam_dir / "utmp").touch()
    sshd_config = state / "ssh" / "sshd_config"
    sshd_config.parent.mkdir()
    sshd_config.write_text("# managed by tests\n", encoding="utf-8")
    config.write_text(
        "primary_domain: panel.example.com\n"
        "ssh_port: 22\n"
        "ssh_ws_port: 80\n"
        "timezone: UTC\n"
        "environment: lab\n"
        f"sshd_config_path: {sshd_config}\n"
        f"limits_file: {state / 'limits.d' / 'deizzen.conf'}\n"
        f"pam_dir: {pam_dir}\n"
        f"utmp_file: {pam_dir / 'utmp'}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DEIZZEN_CONFIG", str(config))
    monkeypatch.setattr(
        "deizzen.commands.primary_ip", lambda runner: TextReading.of("203.0.113.10", "test")
    )
    # No CLI command may reach the real host, not even in a failure path: the
    # command runner and the user lookups both point at the simulated machine.
    original_build = AppContext.build

    def build_with_fake_host(**kwargs: object) -> AppContext:
        return original_build(
            runner=host,
            lookup=host.lookup,
            actor="tester",
            host_root=tmp_path,
            **kwargs,  # type: ignore[arg-type]
        )

    monkeypatch.setattr(AppContext, "build", staticmethod(build_with_fake_host))
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    return state


def run(capsys: pytest.CaptureFixture[str], *args: str, stdin: str = "") -> tuple[int, str, str]:
    code = cli_module.main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def create_account(
    capsys: pytest.CaptureFixture[str], username: str = "alice", *extra: str
) -> tuple[int, str, str]:
    return run(
        capsys,
        "--dry-run",
        "create",
        "ssh",
        "-u",
        username,
        "-e",
        "30d",
        "--password-stdin",
        *extra,
    )


def test_version_exits_cleanly(installation: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli_module.main(["--version"])
    assert exit_info.value.code == 0
    assert "deizzen" in capsys.readouterr().out


def test_db_migrate_then_status(installation: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "db", "migrate")
    assert code == 0
    assert "Applied migration" in out

    code, out, _ = run(capsys, "db", "status")
    assert code == 0
    assert "up to date" in out


def test_dry_run_create_prints_a_receipt(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, out, _ = create_account(capsys, "alice", "-q", "100G")

    assert code == 0
    assert "DRY RUN" in out
    assert "alice" in out
    assert "panel.example.com" in out
    assert "203.0.113.10" in out
    assert "22" in out
    assert "QUICK CONNECTION" in out
    assert "203.0.113.10:80@alice:correct-horse-battery" in out
    assert "READY PAYLOADS" in out
    assert "GET / HTTP/1.1[crlf]" in out


def test_dry_run_creates_no_account_record(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    create_account(capsys, "alice")
    code, out, _ = run(capsys, "list", "ssh")
    assert code == 0
    assert "No SSH accounts recorded" in out


def test_dry_run_is_audited(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    create_account(capsys, "alice")
    code, out, _ = run(capsys, "audit")
    assert code == 0
    assert "ssh.create" in out
    assert "dry-run" in out
    assert "correct-horse-battery" not in out


def test_audit_log_file_receives_the_event_without_secrets(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    create_account(capsys, "alice")

    audit_log = Path(installation).parent / "log" / "audit.log"
    assert audit_log.is_file()
    content = audit_log.read_text()
    assert "ssh.create" in content
    assert "correct-horse-battery" not in content
    assert (Path(installation).parent / "log" / "application.log").is_file()


def test_operations_can_be_listed(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    create_account(capsys, "alice")
    code, out, _ = run(capsys, "audit", "--operations")
    assert code == 0
    assert "alice" in out
    assert "create" in out
    assert "skipped" in out  # the dry run recorded the attempt without changing anything
    assert "dry-run" in out


def test_full_lifecycle_through_the_cli(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    host: FakeHost,
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, out, _ = run(capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin")
    assert code == 0
    assert "SSH ACCOUNT CREATED" in out
    assert "alice" in host.users

    code, out, _ = run(capsys, "list", "ssh")
    assert code == 0
    assert "alice" in out and "active" in out

    code, out, _ = run(capsys, "show", "alice")
    assert code == 0
    assert "/bin/bash" in out

    code, out, _ = run(capsys, "suspend", "alice")
    assert code == 0
    assert host.users["alice"].shell == "/usr/sbin/nologin"

    code, out, _ = run(capsys, "activate", "alice")
    assert code == 0
    assert host.users["alice"].shell == "/bin/bash"

    code, out, _ = run(capsys, "renew", "alice", "-e", "90d")
    assert code == 0
    assert "expires" in out

    code, out, _ = run(capsys, "delete", "alice", "--yes")
    assert code == 0
    assert "alice" not in host.users
    assert "deleted" in out

    code, out, _ = run(capsys, "list", "ssh")
    assert "alice" not in out


def test_delete_without_confirmation_is_refused(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    host: FakeHost,
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    run(capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin")

    def no_input(prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", no_input)
    code, _, err = run(capsys, "delete", "alice")
    assert code == 1
    assert "no confirmation available" in err
    assert "alice" in host.users


def test_dry_run_says_that_nothing_changed(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    run(capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin")

    code, out, _ = run(capsys, "--dry-run", "suspend", "alice")
    assert code == 0
    assert "DRY RUN: no change was made" in out
    assert "would run: usermod --lock alice" in out
    assert "would run: usermod --shell /usr/sbin/nologin alice" in out


def test_dry_run_create_lists_the_planned_commands(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, out, _ = create_account(capsys, "alice")
    assert code == 0
    assert "would run: useradd --create-home" in out
    assert "would run: chpasswd" in out
    assert "correct-horse-battery" not in out.split("would run: chpasswd")[1]


def test_dry_run_expiry_sweep_does_not_claim_a_revocation(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import datetime, timedelta, timezone

    from deizzen.commands import AppContext as Context

    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    run(capsys, "create", "ssh", "-u", "alice", "-e", "1d", "--password-stdin")
    assert "0 suspended" in run(capsys, "expire")[1]

    later = datetime.now(tz=timezone.utc) + timedelta(days=5)
    context = Context.build(dry_run=True, clock=later)
    report = commands.run_expiry_sweep(context)

    assert "nothing changed" in report
    assert "would revoke alice" in report
    assert "revoked alice" not in report
    # the account is untouched, both in the database and on the host
    code, out, _ = run(capsys, "show", "alice")
    assert code == 0
    assert "active" in out


def test_operations_are_recorded_for_a_real_run(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    run(capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin")
    code, out, _ = run(capsys, "audit", "--operations")
    assert code == 0
    assert "succeeded" in out
    assert "dry-run" not in out


def test_invalid_username_is_reported(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, _, err = create_account(capsys, "1alice")
    assert code == 1
    assert "username" in err


def test_short_password_is_accepted_without_a_warning(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("1234\n"))
    code, out, _ = create_account(capsys, "alice")
    assert code == 0
    assert "PASSWORD WARNING" not in out
    assert "1234" in out


def test_mutations_need_root_unless_dry_run(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code = cli_module.main(["create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin"])
    err = capsys.readouterr().err
    assert code == 1
    assert "requires root" in err


def test_unknown_account_is_reported(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(capsys, "show", "ghost")
    assert code == 1
    assert "no ssh account named" in err.lower()


def test_domain_show_and_set(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out, _ = run(capsys, "domain", "show")
    assert code == 0
    assert "panel.example.com" in out

    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    code, out, _ = run(capsys, "domain", "set", "new.example.com")
    assert code == 0
    assert "new.example.com" in out
    assert "new.example.com" in (installation / "deizzen.yaml").read_text()


def test_domain_change_is_audited(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    run(capsys, "domain", "set", "new.example.com")
    code, out, _ = run(capsys, "audit")
    assert code == 0
    assert "config.domain_set" in out
    assert "new.example.com" in out


def test_domain_set_rejects_invalid_input(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(capsys, "domain", "set", "not-a-domain")
    assert code == 1
    assert "domain" in err


def test_expire_sweep_without_accounts(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    code, out, _ = run(capsys, "expire")
    assert code == 0
    assert "0 account(s) checked" in out


def test_status_renders_the_dashboard(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(capsys, "status")
    assert code == 0
    assert "SERVER INFORMATION" in out
    assert "PROTOCOL & SERVICE STATUS" in out
    assert "MAIN MENU" in out
    assert "panel.example.com" in out


def test_diagnose_reports_checks(installation: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "diagnose")
    assert "CHECK" in out
    assert "Summary:" in out
    assert code in {0, 2}


def test_unknown_command_exits_with_usage_error(installation: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli_module.main(["nonsense"])
    assert exit_info.value.code == 2


def test_passwd_requires_an_existing_account(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, _, err = run(capsys, "passwd", "ghost", "--password-stdin")
    assert code == 1
    assert "ghost" in err


class TestConfigWriter:
    def test_creates_the_file_when_missing(self, tmp_path: Path) -> None:
        target = tmp_path / "nested" / "deizzen.yaml"
        config = Config.defaults()
        write_setting(config, "primary_domain", "panel.example.com", path=target)
        assert "primary_domain: panel.example.com" in target.read_text()
        assert target.stat().st_mode & 0o777 == 0o600

    def test_preserves_other_keys(self, tmp_path: Path) -> None:
        target = tmp_path / "deizzen.yaml"
        target.write_text("timezone: Europe/Berlin\nssh_port: 2222\n", encoding="utf-8")
        write_setting(Config.defaults(), "primary_domain", "panel.example.com", path=target)
        loaded = Config.load(target)
        assert loaded.primary_domain == "panel.example.com"
        assert loaded.timezone == "Europe/Berlin"
        assert loaded.ssh_port == 2222

    def test_rejects_a_non_mapping_file(self, tmp_path: Path) -> None:
        target = tmp_path / "deizzen.yaml"
        target.write_text("- a\n- b\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            write_setting(Config.defaults(), "primary_domain", "panel.example.com", path=target)


def test_create_with_a_connection_limit_prints_and_stores_it(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, out, _ = run(
        capsys,
        "create",
        "ssh",
        "-u",
        "alice",
        "-e",
        "30d",
        "--max-connections",
        "2",
        "--password-stdin",
    )
    assert code == 0
    assert "2 simultaneous login(s)" in out
    assert "alice hard maxlogins 2" in (installation / "limits.d" / "deizzen.conf").read_text()


def test_limits_command_lists_and_changes_an_account(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    run(capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--password-stdin")

    code, out, _ = run(capsys, "limits")
    assert code == 0
    assert "CONNECTION LIMITS (PAM maxlogins)" in out
    assert "confirmed" in out

    code, out, _ = run(capsys, "limits", "alice", "--max", "3")
    assert code == 0
    assert "3 simultaneous" in out
    assert "alice hard maxlogins 3" in (installation / "limits.d" / "deizzen.conf").read_text()

    code, out, _ = run(capsys, "limits", "alice", "--unlimited")
    assert code == 0
    assert "unlimited" in out
    assert "alice" not in (installation / "limits.d" / "deizzen.conf").read_text()


# --------------------------------------------------------------------------- #
# Usage and quotas
# --------------------------------------------------------------------------- #


def make_account(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, quota: str = "1G"
) -> None:
    """Create one account through the CLI, against the simulated host."""
    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, _, err = run(
        capsys, "create", "ssh", "-u", "alice", "-e", "30d", "--quota", quota, "--password-stdin"
    )
    assert code == 0, err


def test_usage_show_without_accounts(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(capsys, "usage")
    assert code == 0
    assert "SERVER BANDWIDTH" in out
    assert "ACCOUNT BANDWIDTH" in out


def test_usage_show_for_one_account(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    code, out, _ = run(capsys, "usage", "show", "alice")
    assert code == 0
    assert "USAGE - ALICE" in out


def test_usage_set_changes_the_quota(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    code, out, err = run(capsys, "usage", "set", "alice", "5G")
    assert code == 0, err
    assert "quota 5.0 GiB" in out

    code, out, err = run(capsys, "usage", "set", "alice", "0")
    assert code == 0, err
    assert "quota unlimited" in out


def test_usage_set_rejects_a_bad_quota(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    code, _, err = run(capsys, "usage", "set", "alice", "10 bananas")
    assert code == 1
    assert "unknown quota unit" in err


def test_usage_reset_asks_for_confirmation(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    code, out, _ = run(capsys, "usage", "reset", "alice")
    assert code == 1
    assert "cancelled" in out


def test_usage_reset_with_yes_clears_the_counters(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    code, out, err = run(capsys, "usage", "reset", "alice", "--yes")
    assert code == 0, err
    assert "quota usage cleared" in out


def test_usage_sample_reports_the_measurement_state(
    installation: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_account(capsys, monkeypatch)
    code, out, _ = run(capsys, "usage", "sample", "--no-enforce")
    assert code == 0
    # The simulated host has no sockets, so the sample records zero and says so.
    assert "Usage sample" in out


def test_usage_sample_says_why_it_cannot_measure(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    host: FakeHost,
) -> None:
    make_account(capsys, monkeypatch)
    host.ss_missing = True
    code, out, _ = run(capsys, "usage", "sample")
    assert code == 0
    assert "Usage sampling unavailable" in out


def test_cli_parser_accepts_each_proxy_create_command() -> None:
    parser = cli_module.build_parser()
    for name in ("trojan", "vless", "vmess"):
        args = parser.parse_args(["create", name, "-u", "alice", "-e", "30d", "-q", "50G"])
        assert args.protocol == name
        assert args.username == "alice"
        assert args.quota == "50G"


def test_cli_parser_selects_a_protocol_for_lifecycle_commands() -> None:
    parser = cli_module.build_parser()
    for command in ("show", "renew", "suspend", "activate", "delete"):
        extra = ["-e", "30d"] if command == "renew" else []
        args = parser.parse_args([command, "alice", "--protocol", "vless", *extra])
        assert args.protocol == "vless"


def test_cli_parser_accepts_xray_setup_and_status() -> None:
    parser = cli_module.build_parser()
    setup = parser.parse_args(["xray", "setup", "trojan", "--restart"])
    assert setup.action == "setup"
    assert setup.protocol == "trojan"
    assert setup.restart is True
    assert parser.parse_args(["xray", "status"]).action == "status"


def test_sessions_command_shows_ssh_and_reports_xray_unavailable(
    capsys: pytest.CaptureFixture[str], installation: Path
) -> None:
    code, out, err = run(capsys, "sessions")
    assert code == 0
    assert "SSH SESSIONS" in out
    assert "PROXY SESSIONS (XRAY)" in out
    assert "could not be read" in out
    assert err == ""


def test_disconnect_requires_a_proxy_protocol() -> None:
    parser = cli_module.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["disconnect", "alice"])


def test_schedule_status_reports_the_configuration(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(capsys, "schedule", "status")
    assert code == 0
    assert "AUTOMATIC SAMPLING" in out
    assert "SCHEDULED EXPIRY" in out
    assert "not installed" in out


def test_schedule_install_interval_enable_and_remove(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    host: FakeHost,
) -> None:
    host.systemd_available = True
    systemd = Path(installation).parent / "systemd"

    code, out, _ = run(capsys, "schedule", "install")
    assert code == 0
    assert "Installed unit files" in out
    assert (systemd / "deizzen-collector.timer").is_file()
    assert (systemd / "deizzen-expiry.timer").is_file()

    code, out, _ = run(capsys, "schedule", "interval", "5m")
    assert code == 0
    assert "5 minutes" in out
    timer = (systemd / "deizzen-collector.timer").read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* *:0/5:00" in timer

    code, out, _ = run(capsys, "schedule", "disable", "--yes")
    assert code == 0
    assert "disabled" in out
    assert host.systemd_units["deizzen-collector.timer"] == "inactive"

    code, out, _ = run(capsys, "schedule", "enable")
    assert code == 0
    assert "enabled" in out
    assert host.systemd_units["deizzen-collector.timer"] == "active"

    code, out, _ = run(capsys, "schedule", "remove", "--yes")
    assert code == 0
    assert "Removed unit files" in out
    assert not (systemd / "deizzen-collector.timer").exists()


def test_schedule_disable_without_confirmation_is_refused(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    host: FakeHost,
) -> None:
    host.systemd_available = True
    run(capsys, "schedule", "install")

    def no_input(prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", no_input)
    code, _, err = run(capsys, "schedule", "disable")
    assert code == 1
    assert "no confirmation available" in err
    assert host.systemd_units["deizzen-collector.timer"] == "active"


def test_an_unsupported_schedule_interval_is_rejected(
    installation: Path, capsys: pytest.CaptureFixture[str], host: FakeHost
) -> None:
    host.systemd_available = True
    code, _, err = run(capsys, "schedule", "interval", "90m")
    assert code == 1
    assert "sampling interval" in err


def test_scheduled_flag_is_recorded_as_a_timer_run(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from deizzen import scheduler
    from deizzen.database import Database

    code, out, _ = run(capsys, "expire", "--scheduled")
    assert code == 0
    assert "Expiry sweep" in out
    database = Database(Path(installation) / "database" / "deizzen.db")
    with database.session() as connection:
        run_record = scheduler.last_run(connection, scheduler.JOB_EXPIRY, scheduler.RUN_SUCCESS)
    assert run_record is not None
    assert run_record.source == "timer"


def test_ssh_port_set_requires_explicit_confirmation(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _out, err = run(capsys, "ssh-port", "set", "2222")
    assert code == 1
    assert "--yes" in err


def test_cli_parser_accepts_provision_and_ws_listener_commands() -> None:
    parser = cli_module.build_parser()
    plan = parser.parse_args(["provision", "plan"])
    assert plan.action == "plan"
    xray = parser.parse_args(
        ["provision", "xray", "--archive", "/tmp/xray.zip", "--sha256", "a" * 64]
    )
    assert xray.archive == Path("/tmp/xray.zip")
    download = parser.parse_args(["provision", "xray", "--download"])
    assert download.download is True
    setup = parser.parse_args(["xray", "setup", "vless", "--port", "8444"])
    assert setup.port == 8444
    ws_status = parser.parse_args(["ssh-port", "ws-status"])
    assert ws_status.action == "ws-status"
    ws_add = parser.parse_args(["ssh-port", "ws-add", "10022", "--yes"])
    assert ws_add.port == 10022 and ws_add.yes is True


def test_ws_listener_add_and_remove_require_confirmation(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _out, err = run(capsys, "ssh-port", "ws-add", "10022")
    assert code == 1
    assert "--yes" in err
    code, _out, err = run(capsys, "ssh-port", "ws-remove")
    assert code == 1
    assert "--yes" in err


def test_provision_plan_is_read_only(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(capsys, "provision", "plan")
    assert code == 0
    assert "production integration plan" in out
    assert "COMPONENTS" in out and "ORBIT PORTS" in out


def test_provision_tls_without_arguments_only_discovers(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(capsys, "provision", "tls")
    assert code == 0
    assert "certificate discovery" in out


def test_provision_tls_rejects_a_half_supplied_pair(
    installation: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(capsys, "provision", "tls", "--cert", "/tmp/cert.pem")
    assert code == 1
    assert out == ""
    assert "--cert and --key" in err


def test_tls_issue_reports_a_missing_certbot_without_writing(
    capsys: pytest.CaptureFixture[str], installation: Path
) -> None:
    code, out, err = run(
        capsys, "tls", "issue", "--email", "admin@example.com", "--webroot", str(installation)
    )
    assert code == 1
    assert "certbot is not installed" in err or "certbot is not installed" in out


def test_client_config_requires_a_known_proxy_account(
    capsys: pytest.CaptureFixture[str], installation: Path
) -> None:
    code, out, err = run(
        capsys,
        "client-config",
        "missing",
        "--protocol",
        "vless",
        "--output",
        str(installation / "missing.json"),
    )
    assert code == 1
    assert "missing" in (out + err).lower()


def test_cli_parser_accepts_dropbear_management() -> None:
    parser = cli_module.build_parser()
    status = parser.parse_args(["dropbear", "status"])
    assert status.command == "dropbear"
    assert status.action == "status"
    set_port = parser.parse_args(["dropbear", "set-port", "2223"])
    assert set_port.port == 2223
    remove = parser.parse_args(["dropbear", "remove", "--yes"])
    assert remove.yes is True
    setup = parser.parse_args(["setup", "--dropbear"])
    assert setup.dropbear is True


def test_whoami_check_explains_when_component_setup_needs_a_login(
    installation: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, out, _ = run(capsys, "whoami", "--check")
    assert code == 0
    assert "root authorization" in out

    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, _out, err = run(capsys, "admin", "add", "owner", "--role", "owner", "--password-stdin")
    assert code == 0, err

    # root may run setup directly; only an unprivileged caller needs a session.
    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    code, out, _ = run(capsys, "whoami", "--check")
    assert code == 2
    assert "deizzen login" in out

    monkeypatch.setattr("sys.stdin", io.StringIO("correct-horse-battery\n"))
    code, _out, err = run(capsys, "login", "--username", "owner", "--password-stdin")
    assert code == 0, err

    code, out, _ = run(capsys, "whoami", "--check")
    assert code == 0
    assert "authorized as owner (Owner)" in out
