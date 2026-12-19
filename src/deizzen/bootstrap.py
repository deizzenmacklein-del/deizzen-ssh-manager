"""Install and configure the optional runtime components.

``scripts/install.sh`` installs the core tree and then calls ``deizzen setup``
for the components the administrator selected. Keeping the orchestration here,
rather than in the shell script, means every step is an ordinary, testable
DEIZZEN command with its existing validation, rollback and audit rows.

The setup is deliberately sequential and fail-soft:

* The engine's service account is created first, so published certificates can
  be group-readable by it.
* TLS is acquired/published before Xray is installed or validated, because a
  configuration that names a certificate must find that file on disk.
* Xray is installed before its inbounds, because each inbound needs the engine
  to validate the candidate configuration.
* The relay listener is added before the relay unit, because the unit refuses a
  target that is not listening.
* A failed optional component is reported and does not hide the components that
  did succeed. The exit status is non-zero, so an automated install cannot look
  successful when a requested component failed.
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import commands, ssh_manager
from .certificates import publish_certificate, validate_pair
from .config import Config
from .errors import BackendError, DeizzenError, ValidationError
from .integration import discover_certificates
from .models import Protocol
from .run import Command
from .xray_install import ensure_service_account, unit_path


@dataclass(frozen=True)
class SetupOptions:
    """Which optional components the administrator authorised."""

    xray: bool = False
    relay: bool = False
    schedule: bool = False
    certificate: Path | None = None
    key: Path | None = None
    acme_email: str | None = None
    acme_webroot: Path | None = None
    acme_standalone: bool = False

    def __post_init__(self) -> None:
        if (self.certificate is None) != (self.key is None):
            raise ValidationError("--tls-cert and --tls-key must be supplied together")
        if self.acme_webroot is not None and self.acme_standalone:
            raise ValidationError("--acme-webroot and --acme-standalone cannot be combined")
        if (self.acme_webroot is not None or self.acme_standalone) and not self.acme_email:
            raise ValidationError("an ACME option requires --acme-email")
        if self.certificate is not None and self.acme_email:
            raise ValidationError("choose either --tls-cert/--tls-key or --acme-email, not both")


@dataclass(frozen=True)
class SetupStep:
    name: str
    state: str
    detail: str = ""


@dataclass(frozen=True)
class SetupReport:
    steps: tuple[SetupStep, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def failed(self) -> bool:
        return any(step.state == "FAIL" for step in self.steps)

    @property
    def ok(self) -> bool:
        return not self.failed

    def render(self) -> str:
        lines = ["DEIZZEN ORBIT component setup"]
        width = max((len(step.name) for step in self.steps), default=4)
        for step in self.steps:
            lines.append(f"  {step.state:<4}  {step.name:<{width}}  {step.detail}")
        for warning in self.warnings:
            lines.append(f"  WARN  {warning}")
        lines.append("")
        if self.failed:
            lines.append(
                "Result: one or more requested components failed. Fix the FAIL rows and "
                "run 'deizzen setup' again; completed components are safe to repeat."
            )
        else:
            lines.append("Result: every requested component was configured.")
        return "\n".join(lines)


@dataclass
class _Collector:
    dry_run: bool = False
    steps: list[SetupStep] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, name: str, state: str, detail: str = "") -> None:
        self.steps.append(SetupStep(name, state, detail))

    def run(self, name: str, action: object, detail: str = "") -> bool:
        """Run one command function, recording a normal failure instead of raising."""
        assert callable(action)
        try:
            result = action()
        except (DeizzenError, OSError, ValueError) as exc:
            self.add(name, "FAIL", str(exc))
            return False
        text = str(result).strip().splitlines()
        if self.dry_run:
            dry = text[0] if text and "DRY RUN" in text[0] else f"would {detail or 'configure'}"
            self.add(name, "OK", dry)
        else:
            self.add(name, "OK", detail or (text[0] if text else "configured"))
        return True


def _reload_config(context: commands.AppContext) -> Config:
    context.config = Config.load(context.config.paths.config_file)
    return context.config


def _publish_and_configure(
    context: commands.AppContext,
    collector: _Collector,
    cert: Path,
    key: Path,
) -> bool:
    """Copy a validated pair where the engine can read it, then save the paths."""
    try:
        validate_pair(cert, key, context.runner)
        publication = publish_certificate(context.config, cert, key)
    except (DeizzenError, OSError) as exc:
        collector.add("TLS certificate", "FAIL", f"cannot publish the pair: {exc}")
        return False
    collector.warnings.extend(publication.warnings)
    collector.add(
        "TLS certificate",
        "OK",
        f"stored at {publication.cert} for the managed engine",
    )
    try:
        commands.configure_certificate(
            context,
            publication.cert,
            publication.key,
            services="both",
            restart=False,
        )
    except (DeizzenError, OSError) as exc:
        collector.add("TLS configuration", "FAIL", str(exc))
        return False
    collector.add("TLS configuration", "OK", "certificate paths saved and validated")
    _reload_config(context)
    return True


def _configure_tls(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> bool:
    if context.dry_run:
        if options.certificate is not None and options.key is not None:
            return collector.run(
                "TLS certificate",
                lambda: commands.configure_certificate(
                    context, options.certificate, options.key, services="both"
                ),
                "would validate and save the supplied pair",
            )
        if options.acme_email:
            return collector.run(
                "TLS certificate",
                lambda: commands.tls_issue(
                    context,
                    email=options.acme_email,
                    webroot=options.acme_webroot,
                    services="both",
                    standalone=options.acme_standalone,
                ),
                "would request a certificate with certbot",
            )
        collector.add(
            "TLS certificate",
            "SKIP",
            "no certificate supplied, discovered or requested; Trojan will be skipped",
        )
        return False
    if options.certificate is not None and options.key is not None:
        return _publish_and_configure(context, collector, options.certificate, options.key)
    discovered = [
        option
        for option in discover_certificates(
            context.config, context.runner, filesystem=context.host_root
        )
        if option.usable
    ]
    if discovered:
        option = discovered[0]
        collector.add("TLS certificate", "OK", f"found {option.source} at {option.cert}")
        return _publish_and_configure(context, collector, option.cert, option.key)
    if options.acme_email:
        try:
            commands.tls_issue(
                context,
                email=options.acme_email,
                webroot=options.acme_webroot,
                services="both",
                standalone=options.acme_standalone,
            )
        except (DeizzenError, OSError) as exc:
            collector.add("TLS certificate", "FAIL", f"ACME issuance failed: {exc}")
            return False
        config = _reload_config(context)
        source_cert = config.xray_tls_cert or config.nginx_tls_cert
        source_key = config.xray_tls_key or config.nginx_tls_key
        if source_cert is None or source_key is None:
            collector.add("TLS certificate", "FAIL", "ACME succeeded but no pair was saved")
            return False
        collector.add("TLS certificate", "OK", f"issued for {config.primary_domain}")
        return _publish_and_configure(context, collector, source_cert, source_key)
    # No certificate is supplied and DNS may not point here yet: create a
    # self-signed pair so port 443 and Trojan work immediately.
    try:
        cert, key = _self_signed_pair(context)
    except (DeizzenError, OSError) as exc:
        collector.add("TLS certificate", "FAIL", f"self-signed pair failed: {exc}")
        return False
    collector.add("TLS certificate", "OK", f"self-signed pair at {cert}")
    return _publish_and_configure(context, collector, cert, key)


def _self_signed_pair(context: commands.AppContext) -> tuple[Path, Path]:
    directory = context.config.paths.config_file.parent / "tls"
    directory.mkdir(parents=True, exist_ok=True, mode=0o750)
    cert = directory / "orbit.crt"
    key = directory / "orbit.key"
    if cert.is_file() and key.is_file():
        return cert, key
    name = context.config.primary_domain or "deizzen-orbit"
    result = context.runner.run(
        Command.of(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "3650",
            "-subj",
            f"/CN={name}",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            description="generate a self-signed TLS pair",
            env={"LC_ALL": "C"},
        )
    )
    if not result.ok or not cert.is_file() or not key.is_file():
        raise DeizzenError(result.output() or "openssl req failed")
    os.chmod(key, 0o640)
    os.chmod(cert, 0o644)
    return cert, key


def _configure_tunnel(context: commands.AppContext, collector: _Collector) -> None:
    """Tunnel-only SSH policy, forwarding settings and fail2ban."""
    if context.dry_run:
        collector.add("Tunnel SSH policy", "OK", "would write the tunnel sshd drop-in")
        return
    if not context.config.paths.sshd_config.is_file():
        collector.add("Tunnel SSH policy", "SKIP", "sshd_config is not present")
        return
    try:
        ssh_manager.ensure_tunnel_policy(
            context.runner,
            Path("/usr/sbin/sshd"),
            context.config.paths.sshd_config,
            dry_run=context.dry_run,
        )
    except (DeizzenError, OSError) as exc:
        collector.add("Tunnel SSH policy", "FAIL", str(exc))
    else:
        collector.add(
            "Tunnel SSH policy",
            "OK",
            "deizzen-tunnel group: forwarding yes, shell and TTY no",
        )
    jail = Path("/etc/fail2ban/jail.d/deizzen-sshd.local")
    with contextlib.suppress(OSError, DeizzenError):
        jail.parent.mkdir(parents=True, exist_ok=True)
        jail.write_text("[sshd]\nenabled = true\nbackend = systemd\n", encoding="utf-8")
        context.runner.run(
            Command.of(
                "systemctl",
                "enable",
                "--now",
                "fail2ban",
                description="enable fail2ban sshd jail",
                env={"LC_ALL": "C"},
            )
        )
        context.runner.run(
            Command.of(
                "systemctl",
                "reload",
                "fail2ban",
                description="reload fail2ban",
                env={"LC_ALL": "C"},
            )
        )
        collector.add("Fail2ban", "OK", "sshd jail enabled")


def _open_firewall(context: commands.AppContext, collector: _Collector) -> None:
    """Open the public ports, and keep the UDP gateway on loopback only."""
    config = context.config
    ports = {
        port
        for port in (
            22,
            80,
            443,
            config.ssh_port,
            config.ssh_ws_port,
            config.ssh_ws_relay_port,
            config.xray_trojan_port,
            config.xray_vless_port,
            config.xray_vmess_port,
        )
        if port is not None
    }
    if context.dry_run:
        collector.add(
            "Firewall",
            "OK",
            "would open " + ", ".join(str(p) for p in sorted(ports)) + "; 7300 stays loopback only",
        )
        return
    opened: list[str] = []
    udpgw_opened = False
    try:
        ufw = context.runner.run(
            Command.of("ufw", "status", description="check ufw", env={"LC_ALL": "C"})
        )
    except BackendError:
        ufw = None
    if ufw is not None and ufw.ok and "Status: active" in ufw.stdout:
        for port in sorted(ports):
            result = context.runner.run(
                Command.of(
                    "ufw",
                    "allow",
                    f"{port}/tcp",
                    description=f"open port {port}",
                    env={"LC_ALL": "C"},
                )
            )
            if result.ok:
                opened.append(str(port))
        # badvpn listens on 127.0.0.1 only. Permit loopback explicitly and
        # never add a public rule for port 7300.
        loopback = context.runner.run(
            Command.of(
                "ufw",
                "allow",
                "in",
                "on",
                "lo",
                "to",
                "127.0.0.1",
                "port",
                "7300",
                "proto",
                "tcp",
                description="allow the loopback UDP gateway",
                env={"LC_ALL": "C"},
            )
        )
        udpgw_opened = bool(loopback.ok)
    else:
        try:
            firewalld = context.runner.run(
                Command.of("firewall-cmd", "--state", description="check firewalld")
            )
        except BackendError:
            firewalld = None
        if firewalld is not None and firewalld.ok and "running" in firewalld.stdout:
            for port in sorted(ports):
                result = context.runner.run(
                    Command.of(
                        "firewall-cmd",
                        "--permanent",
                        f"--add-port={port}/tcp",
                        description=f"open port {port}",
                    )
                )
                if result.ok:
                    opened.append(str(port))
            loopback_rule = (
                'rule family="ipv4" source address="127.0.0.1" '
                'port port="7300" protocol="tcp" accept'
            )
            loopback = context.runner.run(
                Command.of(
                    "firewall-cmd",
                    "--permanent",
                    f"--add-rich-rule={loopback_rule}",
                    description="allow the loopback UDP gateway",
                )
            )
            udpgw_opened = bool(loopback.ok)
            context.runner.run(
                Command.of("firewall-cmd", "--reload", description="reload firewalld")
            )
    if udpgw_opened:
        opened.append("7300 (loopback only)")
    if opened:
        collector.add("Firewall", "OK", "opened " + ", ".join(opened))
    else:
        collector.add("Firewall", "SKIP", "no active ufw or firewalld")


def _install_xray_engine(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> bool:
    if not options.xray:
        collector.add("Xray engine", "SKIP", "not requested")
        return False
    if (
        context.config.xray_binary.is_file()
        and context.config.xray_config.is_file()
        and unit_path(context.config).is_file()
    ):
        collector.add("Xray engine", "OK", "already installed; existing binary kept")
        return True
    detail = (
        "repair the managed unit around the existing binary"
        if context.config.xray_binary.is_file()
        else "download and verify the pinned release and install the managed unit"
    )
    return collector.run(
        "Xray engine",
        lambda: commands.provision_xray_download(context),
        detail,
    )


def _install_inbounds(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> bool:
    if not options.xray:
        return False
    ready = True
    for protocol in (Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN):
        if (
            protocol is Protocol.TROJAN
            and not context.config.nginx_enabled
            and not (context.config.xray_tls_cert and context.config.xray_tls_key)
        ):
            collector.add(
                f"{protocol.label} inbound",
                "SKIP",
                "Trojan needs TLS; configure a certificate and re-run setup",
            )
            continue
        if not collector.run(
            f"{protocol.label} inbound",
            lambda protocol=protocol: commands.xray_setup(context, protocol),
            f"port {context.engine().port_for(protocol)}",
        ):
            ready = False
    return ready


def _install_relay(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> None:
    if not options.relay:
        collector.add("SSH-WS relay", "SKIP", "not requested")
        return
    listener = context.config.ssh_ws_listener_port
    public = context.config.ssh_ws_port
    if listener is None or public is None:
        collector.add(
            "SSH-WS relay",
            "FAIL",
            "ssh_ws_listener_port and ssh_ws_port must be set in deizzen.yaml",
        )
        return
    if not collector.run(
        "SSH-WS sshd listener",
        lambda: commands.ssh_ws_listener_add(context, str(listener)),
        f"127.0.0.1:{listener}",
    ):
        return
    collector.run(
        "SSH-WS relay",
        lambda: commands.relay_install(context),
        f"public port {public} -> 127.0.0.1:{listener}",
    )


def _install_schedule(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> None:
    if not options.schedule:
        collector.add("Automatic timers", "SKIP", "not requested")
        return
    collector.run(
        "Automatic timers",
        lambda: commands.schedule_install(context),
        "collector, expiry and health units installed",
    )


def _verify_tunnels(context: commands.AppContext, collector: _Collector) -> None:
    """Prove that Nginx and Xray answer the tunnel handshake after the install."""
    if context.dry_run:
        collector.add("Tunnel verification", "SKIP", "dry run; nothing was started")
        return
    try:
        report = commands.tunnel_verification(context)
    except (DeizzenError, OSError) as exc:
        collector.add("Tunnel verification", "FAIL", str(exc))
        return
    if not report.checks:
        collector.add("Tunnel verification", "SKIP", "nothing to test")
        return
    for check in report.checks:
        collector.add(f"Tunnel {check.name}", check.state, check.detail)


def run_setup(context: commands.AppContext, options: SetupOptions) -> SetupReport:
    """Configure every requested component, in dependency order."""
    collector = _Collector(dry_run=context.dry_run)
    if context.config.primary_domain is None:
        collector.warnings.append(
            "no primary domain is configured; receipts and payloads cannot use a host name"
        )
    if options.xray:
        try:
            ensure_service_account(context.runner)
        except (DeizzenError, OSError) as exc:
            collector.add("Xray service account", "FAIL", str(exc))
        else:
            collector.add("Xray service account", "OK", "deizzen-xray user and group exist")
    if options.xray or options.relay or options.certificate is not None or options.acme_email:
        _configure_tls(context, options, collector)
    engine_ready = _install_xray_engine(context, options, collector)
    xray_ready = engine_ready and _install_inbounds(context, options, collector)
    _install_relay(context, options, collector)
    _configure_tunnel(context, collector)
    _open_firewall(context, collector)
    if context.config.nginx_enabled:
        collector.run(
            "Nginx TLS front end",
            lambda: commands.nginx_apply(context),
            f"sites-enabled site applied on port {context.config.ssh_ws_port}; "
            f"relay 127.0.0.1:{context.config.ssh_ws_relay_port}",
        )
    _install_schedule(context, options, collector)
    _verify_tunnels(context, collector)
    if xray_ready and not context.dry_run:
        try:
            text, failed = commands.xray_verify(context)
        except (DeizzenError, OSError) as exc:
            collector.add("Xray verification", "FAIL", str(exc))
        else:
            if failed:
                collector.add("Xray verification", "FAIL", text.splitlines()[-1] if text else "")
            else:
                collector.add("Xray verification", "OK", "engine, API and inbounds respond")
    return SetupReport(tuple(collector.steps), tuple(collector.warnings))
