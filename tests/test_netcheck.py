"""DNS comparison and passive port inspection."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from deizzen import commands
from deizzen.config import Config
from deizzen.netcheck import (
    Answer,
    check_domain,
    check_ports,
    listening_ports,
    udp_listening_ports,
)
from deizzen.paths import Paths
from deizzen.system_monitor import TextReading
from tests.conftest import FakeHost


def test_domain_match_mismatch_and_unresolved() -> None:
    match = check_domain("panel.example.com", ["203.0.113.10"], lambda name: ["203.0.113.10"])
    assert match.answer is Answer.MATCH and match.ok
    mismatch = check_domain("panel.example.com", ["203.0.113.10"], lambda name: ["198.51.100.9"])
    assert mismatch.answer is Answer.MISMATCH
    assert "does not change DNS" in mismatch.summary()
    unresolved = check_domain(
        "panel.example.com",
        ["203.0.113.10"],
        lambda name: (_ for _ in ()).throw(socket.gaierror("not found")),
    )
    assert unresolved.answer is Answer.UNRESOLVED
    assert "could not be resolved" in unresolved.summary()


def test_domain_check_accepts_a_mixed_a_and_aaaa_answer() -> None:
    result = check_domain(
        "panel.example.com", ["203.0.113.10"], lambda name: ["2001:db8::1", "203.0.113.10"]
    )
    assert result.answer is Answer.MATCH
    assert result.resolved == ("2001:db8::1", "203.0.113.10")


def test_listening_ports_parses_proc_without_running_anything(tmp_path: Path) -> None:
    tcp = tmp_path / "tcp"
    tcp.write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n"
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n"
        "   2: 00000000:0050 00000000:0000 01 00000000:00000000\n",
        encoding="utf-8",
    )
    ports = listening_ports({"tcp": tcp, "missing": tmp_path / "none"})
    assert ports == {22: "tcp", 8080: "tcp"}


def test_udp_listening_ports_parses_bound_sockets(tmp_path: Path) -> None:
    udp = tmp_path / "udp"
    udp.write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 0100007F:1C84 00000000:0000 07 00000000:00000000\n"
        "   1: 0100007F:0035 00000000:0000 01 00000000:00000000\n",
        encoding="utf-8",
    )
    assert udp_listening_ports({"udp": udp}) == {7300: "udp"}


def test_port_checks_report_use_without_changing_anything() -> None:
    checks = check_ports([22, 80, 443], {22: "sshd", 443: "xray"})
    assert [check.in_use for check in checks] == [True, False, True]
    assert "in use (sshd)" in checks[0].summary()
    assert "free" in checks[1].summary()


@pytest.fixture
def context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_host: FakeHost
) -> commands.AppContext:
    paths = Paths(
        config_file=tmp_path / "deizzen.yaml",
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "log",
        utmp_file=tmp_path / "utmp",
        secrets_dir=tmp_path / "secrets",
        systemd_dir=tmp_path / "systemd",
    )
    paths.utmp_file.touch()
    configured = Config(paths=paths, primary_domain="panel.example.com", timezone="UTC")
    monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        commands, "primary_ip", lambda runner: TextReading.of("203.0.113.10", "test")
    )
    monkeypatch.setattr(
        Config, "load", classmethod(lambda cls, path=None, environ=None: configured)
    )
    context = commands.AppContext.build(
        runner=fake_host, actor="tester", lookup=fake_host.lookup, proc_root=tmp_path / "proc"
    )
    context.database.migrate()
    return context


def test_domain_set_reports_the_dns_answer_without_claiming_success(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        commands,
        "check_domain",
        lambda domain, expected: check_domain(domain, expected, lambda name: ["198.51.100.9"]),
    )
    report = commands.domain_set(context, "new.example.com")
    assert "Primary domain set to new.example.com" in report
    assert "198.51.100.9" in report
    assert "Update the DNS record" in report


def test_domain_check_without_a_domain_is_honest(context: commands.AppContext) -> None:
    context.config = Config(paths=context.config.paths, timezone="UTC")
    assert "No primary domain configured" in commands.domain_check(context)


def test_port_report_lists_every_managed_port(
    context: commands.AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(commands, "check_ports", lambda values: check_ports(values, {22: "sshd"}))
    report = commands.port_report(context)
    assert "SSH" in report and "SSH-WS relay" in report
    assert "in use" in report
    assert "did not stop or change" in report


def test_xray_verify_reports_missing_binary_and_config(context: commands.AppContext) -> None:
    configured = Config(
        paths=context.config.paths,
        timezone="UTC",
        xray_binary=context.config.paths.state_dir / "missing-xray",
        xray_config=context.config.paths.state_dir / "missing-config.json",
    )
    context.config = configured
    report, failed = commands.xray_verify(context)
    assert failed is True
    assert "engine binary" in report
    assert "managed configuration" in report
    assert "statistics API" in report
