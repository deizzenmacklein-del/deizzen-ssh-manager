"""Install and configure the optional runtime components.

``scripts/install.sh`` installs the core tree and then calls ``deizzen setup``
for the components the administrator selected. Keeping the orchestration here,
rather than in the shell script, means every step is an ordinary, testable
DEIZZEN command with its existing validation, rollback and audit rows.

The setup is deliberately sequential and fail-soft:

* TLS is acquired/published first, because Trojan refuses to start without it.
* Xray is installed before the certificate is published, so the service group
  that must read the private key exists.
* The relay listener is added before the relay unit, because the unit refuses a
  target that is not listening.
* Dropbear is installed after the relay, so a busy port is reported against the
  real listeners rather than assumed free.
* A failed optional component is reported and does not hide the components that
  did succeed. The exit status is non-zero, so an automated install cannot look
  successful when a requested component failed.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import auth, commands, firewall, installer, netcheck, ssh_manager, tunnel, udpgw
from .auth import Permission
from .certificates import ensure_self_signed, publish_certificate, validate_pair
from .config import Config
from .config_writer import write_setting
from .errors import DeizzenError, ValidationError
from .integration import discover_certificates
from .models import Protocol
from .run import Command
from .services import ServiceSpec, ServiceState
from .system_monitor import primary_ip, primary_ipv6
from .xray_install import unit_path


@dataclass(frozen=True)
class SetupOptions:
    """Which optional components the administrator authorised."""

    xray: bool = False
    relay: bool = False
    dropbear: bool = False
    schedule: bool = False
    certificate: Path | None = None
    key: Path | None = None
    acme_email: str | None = None
    acme_webroot: Path | None = None
    acme_standalone: bool = False
    #: The complete tunnel stack (`setup --all` / the one-command installer):
    #: Nginx, the UDP gateway, fail2ban, the tunnel policy and firewall ports.
    full: bool = False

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
            if any(step.name == "Administrator session" for step in self.steps):
                lines.append("Next: run 'deizzen login', then repeat the same setup command.")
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


def provisioning_authorization(
    context: commands.AppContext, *, installer_mode: bool = False
) -> tuple[bool, str]:
    """Whether this process may install or change the managed components.

    A host with no administrator row is still gated by root, exactly like the
    rest of the pre-authentication bootstrap. Once an administrator exists the
    setup commands are ordinary privileged operations, so the installer must
    establish a session instead of bypassing the role check. ``installer_mode``
    is the narrow exception used by ``scripts/install.sh``: root running the
    installation may provision the components it just installed, and every
    action is still audited as ``root``. It is refused for any other user.
    """
    if context.dry_run:
        return True, "dry run: no change is made"
    # `sudo deizzen setup` is an explicit root action. It is the same narrow
    # installer path scripts/install.sh uses; an unprivileged caller still has
    # to authenticate and pass the administrator role check below.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True, "root authorization for setup; actions are audited as root"
    environment_installer = os.environ.get("DEIZZEN_INSTALLER") == "1"
    if installer_mode or environment_installer:
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return False, "installer mode requires root"
        return True, "installer mode: root authorization"
    try:
        if not auth.configured(context):
            return True, "no administrator is configured; host root is the gate"
        admin = auth.current(context)
    except DeizzenError as exc:
        return False, str(exc)
    if admin is None:
        return False, (
            "no authenticated administrator session; run 'deizzen login' to authorize "
            "component setup"
        )
    required = (Permission.SETTINGS_WRITE, Permission.MAINTENANCE_WRITE)
    missing = [permission.value for permission in required if not admin.can(permission)]
    if missing:
        return False, (f"{admin.label()} lacks {', '.join(missing)}; sign in as an owner or admin")
    return True, f"authorized as {admin.label()}"


def _reload_config(context: commands.AppContext) -> Config:
    context.config = Config.load(context.config.paths.config_file)
    return context.config


def _ensure_component_settings(context: commands.AppContext, collector: _Collector) -> None:
    """Persist missing relay/Xray ports before a component reads them.

    ``install.sh`` preserves an existing ``deizzen.yaml``. Older files predate
    the relay and some Xray keys, so setup would otherwise print the plan and
    then fail with "ssh_ws_listener_port and ssh_ws_port must be set". Only the
    missing keys are added; every existing value and comment is kept.
    """
    path = context.config.paths.config_file
    if not path.is_file():
        return
    try:
        occupied = installer.listening_ports_with_owners(context.runner)
        assignments, warnings = installer.ensure_component_settings(
            path, occupied, write=not context.dry_run
        )
    except (DeizzenError, OSError, ValueError) as exc:
        collector.add("Configuration ports", "FAIL", str(exc))
        return
    collector.warnings.extend(warnings)
    if assignments:
        if context.dry_run:
            # Make the preview coherent: later steps must see the ports that
            # would have been written, without touching deizzen.yaml.
            current = context.config
            public = assignments.get("ssh_ws_port")
            listener = assignments.get("ssh_ws_listener_port")
            trojan = assignments.get("xray_trojan_port")
            vless = assignments.get("xray_vless_port")
            vmess = assignments.get("xray_vmess_port")
            api = assignments.get("xray_api")
            context.config = replace(
                current,
                ssh_ws_port=int(public) if public is not None else current.ssh_ws_port,
                ssh_ws_listener_port=(
                    int(listener) if listener is not None else current.ssh_ws_listener_port
                ),
                xray_trojan_port=(int(trojan) if trojan is not None else current.xray_trojan_port),
                xray_vless_port=int(vless) if vless is not None else current.xray_vless_port,
                xray_vmess_port=int(vmess) if vmess is not None else current.xray_vmess_port,
                xray_api=str(api) if api is not None else current.xray_api,
                nginx_port=(
                    int(assignments["nginx_port"])
                    if assignments.get("nginx_port") is not None
                    else current.nginx_port
                ),
            )
            collector.add(
                "Configuration ports",
                "OK",
                "would add " + ", ".join(f"{key} {value}" for key, value in assignments.items()),
            )
        else:
            _reload_config(context)
            collector.add(
                "Configuration ports",
                "OK",
                "added " + ", ".join(f"{key} {value}" for key, value in assignments.items()),
            )


def _check_forwarding(context: commands.AppContext, collector: _Collector) -> None:
    """Fail setup when sshd would accept the login but refuse every tunnel."""
    settings = ssh_manager.sshd_effective_settings(context.config.paths.sshd_config, context.runner)
    allowed, detail = ssh_manager.forwarding_policy(settings)
    if allowed is None:
        collector.add("SSH forwarding", "WARN", detail)
    elif not allowed:
        collector.add(
            "SSH forwarding",
            "FAIL",
            f"TCP forwarding is disabled ({detail}); logins will work but internet "
            "tunneling will not. Set AllowTcpForwarding yes and DisableForwarding no, "
            "then reload sshd and re-run setup.",
        )
    else:
        collector.add("SSH forwarding", "OK", f"enabled ({detail})")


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
    automatic = False
    if options.acme_email:
        try:
            commands.tls_issue(
                context,
                email=options.acme_email,
                webroot=options.acme_webroot,
                services="both",
                standalone=options.acme_standalone,
            )
            automatic = True
        except (DeizzenError, OSError) as exc:
            collector.add("TLS certificate", "FAIL", f"ACME issuance failed: {exc}")
    else:
        # Try a public certificate only when the name already resolves here and
        # port 80 can actually answer the HTTP-01 challenge. Otherwise issue a
        # bootstrap self-signed pair so TLS and the Xray protocols work at once.
        domain = context.config.primary_domain
        addresses = [
            value
            for value in (
                primary_ip(context.runner).value,
                primary_ipv6(context.runner).value,
            )
            if value
        ]
        resolves = bool(domain and addresses and netcheck.check_domain(domain, addresses).ok)
        certbot = shutil.which("certbot") is not None
        if resolves and certbot:
            relay_on_80 = context.config.ssh_ws_port == 80
            occupied = netcheck.check_ports([80])[0].in_use
            if relay_on_80:
                webroot = context.config.acme_webroot
                for directory in (
                    webroot,
                    webroot / ".well-known",
                    webroot / ".well-known" / "acme-challenge",
                ):
                    directory.mkdir(parents=True, exist_ok=True)
                    os.chmod(directory, 0o755)
                try:
                    commands.tls_issue(
                        context, email="", webroot=webroot, services="both", standalone=False
                    )
                    automatic = True
                except (DeizzenError, OSError) as exc:
                    collector.warnings.append(f"automatic ACME issuance failed: {exc}")
            elif not occupied:
                try:
                    commands.tls_issue(context, email="", services="both", standalone=True)
                    automatic = True
                except (DeizzenError, OSError) as exc:
                    collector.warnings.append(f"automatic ACME issuance failed: {exc}")
        elif domain:
            collector.warnings.append(
                f"{domain} does not resolve to this host yet or certbot is unavailable; "
                "using a self-signed bootstrap certificate"
            )
    if automatic:
        config = _reload_config(context)
        source_cert = config.xray_tls_cert or config.nginx_tls_cert
        source_key = config.xray_tls_key or config.nginx_tls_key
        if source_cert is None or source_key is None:
            collector.add("TLS certificate", "FAIL", "ACME succeeded but no pair was saved")
            return False
        collector.add("TLS certificate", "OK", f"issued for {config.primary_domain}")
        return _publish_and_configure(context, collector, source_cert, source_key)
    try:
        publication = ensure_self_signed(
            context.config, context.runner, domain=context.config.primary_domain
        )
        collector.warnings.extend(publication.warnings)
        collector.add(
            "TLS certificate",
            "OK",
            f"self-signed bootstrap pair at {publication.cert}; replace with 'deizzen tls issue'",
        )
        return _publish_and_configure(context, collector, publication.cert, publication.key)
    except (DeizzenError, OSError) as exc:
        collector.add("TLS certificate", "FAIL", f"cannot create a certificate pair: {exc}")
        return False


def _xray_engine_ready(context: commands.AppContext) -> bool:
    """Whether the existing binary, config and unit are actually usable.

    File existence is not readiness: an interrupted install can leave a config
    the current engine rejects (or a stopped unit) behind. Validation and the
    unit state are therefore checked before setup skips the engine step.
    """
    config = context.config
    if not (config.xray_binary.is_file() and config.xray_config.is_file()):
        return False
    if not unit_path(config).is_file():
        return False
    try:
        text = config.xray_config.read_text(encoding="utf-8")
        context.engine().validate_text(text)
    except (OSError, DeizzenError):
        return False
    status = context.probe().status(ServiceSpec(config.xray_unit, "Xray engine", required=False))
    return status.state is ServiceState.RUNNING


def _install_xray_engine(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> bool:
    if not options.xray:
        collector.add("Xray engine", "SKIP", "not requested")
        return False
    if _xray_engine_ready(context):
        collector.add("Xray engine", "OK", "already installed, valid and running")
        return True
    installed = (
        context.config.xray_binary.is_file()
        and context.config.xray_config.is_file()
        and unit_path(context.config).is_file()
    )
    if installed:
        # The files exist but the engine is unhealthy. Repair the managed
        # section and start the existing unit; do not download a replacement.
        return collector.run(
            "Xray engine",
            lambda: commands.xray_repair(context),
            "repair the existing configuration and start the managed unit",
        )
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
        if protocol is Protocol.TROJAN and not (
            context.config.xray_tls_cert and context.config.xray_tls_key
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


def _install_dropbear(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> bool:
    """Install the managed second SSH daemon only when it was requested."""
    if not options.dropbear:
        collector.add("Dropbear SSH", "SKIP", "not requested")
        return False
    if not context.config.dropbear_binary.is_file():
        collector.add(
            "Dropbear SSH",
            "FAIL",
            f"{context.config.dropbear_binary} is missing; install dropbear-bin first",
        )
        return False
    return collector.run(
        "Dropbear SSH",
        lambda: commands.dropbear_install(context),
        "managed daemon unit installed and listening",
    )


_NGINX_FALLBACK_PORTS = (8446, 8447, 8448, 9443, 2083, 8082, 4430)


def _ensure_nginx_port(context: commands.AppContext, collector: _Collector) -> Config:
    """Move Nginx off a port another service already owns.

    The installer picks a free port on a fresh host, but an upgrade preserves
    the old ``deizzen.yaml``. If 443 has since been claimed by OpenLiteSpeed or
    another server, ``nginx -t`` still passes and the reload fails at bind
    time. Only a stopped/failed Nginx is moved; a working service is never
    disturbed.
    """
    config = _reload_config(context)
    occupied = netcheck.listening_ports()
    if config.nginx_port not in occupied:
        return config
    try:
        if commands.nginx_manager(context).status().active:
            return config
    except (DeizzenError, OSError):
        pass
    reserved = {
        value
        for value in (
            config.ssh_port,
            config.ssh_ws_port,
            config.ssh_ws_listener_port,
            config.ssh_ws_relay_port,
            config.xray_trojan_port,
            config.xray_vless_port,
            config.xray_vmess_port,
            config.dropbear_port,
            config.udpgw_port,
        )
        if value is not None
    }
    for candidate in _NGINX_FALLBACK_PORTS:
        if candidate in occupied or candidate in reserved:
            continue
        if context.dry_run:
            collector.add(
                "Nginx TLS front end",
                "OK",
                f"would move Nginx from occupied port {config.nginx_port} to {candidate}",
            )
            return replace(config, nginx_port=candidate)
        write_setting(context.config, "nginx_port", candidate)
        collector.warnings.append(
            f"Nginx TLS port {config.nginx_port} is already in use; moved to {candidate}"
        )
        return _reload_config(context)
    collector.add(
        "Nginx TLS front end",
        "FAIL",
        f"port {config.nginx_port} is in use and none of "
        f"{', '.join(str(port) for port in _NGINX_FALLBACK_PORTS)} is free",
    )
    return config


def _install_nginx(
    context: commands.AppContext, options: SetupOptions, collector: _Collector
) -> None:
    """Enable the managed reverse proxy once a certificate exists."""
    if not options.full:
        return
    config = _reload_config(context)
    if not config.primary_domain:
        collector.add("Nginx TLS front end", "SKIP", "no primary domain is configured")
        return
    if not config.nginx_tls_cert or not config.nginx_tls_key:
        collector.add("Nginx TLS front end", "SKIP", "no certificate is configured")
        return
    if not config.nginx_binary.is_file():
        collector.add(
            "Nginx TLS front end",
            "FAIL",
            f"{config.nginx_binary} is missing; install the nginx package",
        )
        return
    config = _ensure_nginx_port(context, collector)
    try:
        if not config.nginx_enabled:
            if context.dry_run:
                collector.add("Nginx TLS front end", "OK", "would enable the managed site")
                return
            write_setting(context.config, "nginx_enabled", True)
            _reload_config(context)
        if context.dry_run:
            collector.add("Nginx TLS front end", "OK", "would validate and reload Nginx")
            return
        commands.nginx_apply(context)
        enabled = context.runner.run(
            Command.of(
                "systemctl", "enable", "--now", "nginx", description="enable and start Nginx"
            )
        )
        if not enabled.ok:
            raise ValidationError(
                "Nginx is serving the managed site but could not be enabled for reboot: "
                f"{enabled.output() or 'systemctl enable --now failed'}"
            )
        status = commands.nginx_manager(context).status()
        if not status.active:
            raise ValidationError(
                f"Nginx did not become active ({status.state_label}); the site is written but "
                "the service is not serving it"
            )
        collector.add(
            "Nginx TLS front end",
            "OK",
            f"port {context.config.nginx_port} serves the relay and Xray WebSocket routes",
        )
    except (DeizzenError, OSError) as exc:
        collector.add("Nginx TLS front end", "FAIL", str(exc))


def _install_udpgw(context: commands.AppContext, collector: _Collector) -> None:
    if context.dry_run:
        collector.add("UDP gateway", "OK", "would install the loopback UDP gateway")
        return
    collector.run(
        "UDP gateway",
        lambda: udpgw.UdpgwManager(
            context.config, context.runner, context.config.paths.systemd_dir
        ).install(),
        f"127.0.0.1:{context.config.udpgw_port}",
    )


def _install_fail2ban(context: commands.AppContext, collector: _Collector) -> None:
    binary = shutil.which("fail2ban-client")
    if binary is None:
        collector.add("fail2ban sshd jail", "SKIP", "fail2ban-client is not installed")
        return
    port, _source = commands.resolved_ssh_port(context)
    directory = Path("/etc/fail2ban/jail.d")
    target = directory / "deizzen-sshd.local"
    text = "\n".join(
        [
            "# Managed by DEIZZEN ORBIT.",
            "[sshd]",
            "enabled = true",
            f"port = {port or 22}",
            "backend = systemd",
            "",
        ]
    )
    if context.dry_run:
        collector.add("fail2ban sshd jail", "OK", f"would write {target}")
        return
    try:
        directory.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        os.chmod(target, 0o644)
        result = context.runner.run(
            Command.of("fail2ban-client", "-t", description="validate the fail2ban jail")
        )
        if not result.ok:
            raise ValidationError(f"fail2ban rejected the jail: {result.output()}")
        context.runner.run(
            Command.of("systemctl", "enable", "--now", "fail2ban", description="enable fail2ban")
        )
        context.runner.run(
            Command.of("systemctl", "restart", "fail2ban", description="reload fail2ban")
        )
        collector.add("fail2ban sshd jail", "OK", f"enabled for SSH port {port or 22}")
    except (DeizzenError, OSError) as exc:
        collector.add("fail2ban sshd jail", "FAIL", str(exc))


def _apply_tunnel_policy(context: commands.AppContext, collector: _Collector) -> None:
    if not context.config.tunnel_only_accounts:
        collector.add("Tunnel-only SSH policy", "SKIP", "disabled in configuration")
        return
    try:
        policy = tunnel.TunnelPolicy.from_config(context.config)
        detail = tunnel.apply(policy, context.runner, dry_run=context.dry_run)
        collector.add("Tunnel-only SSH policy", "OK", detail)
    except (DeizzenError, OSError) as exc:
        collector.add("Tunnel-only SSH policy", "FAIL", str(exc))


def _open_firewall(context: commands.AppContext, collector: _Collector) -> None:
    port, _source = commands.resolved_ssh_port(context)
    config = context.config
    ports = [
        port or 22,
        config.ssh_ws_port or 0,
        config.nginx_port,
        config.xray_vless_port,
        config.xray_vmess_port,
        config.xray_trojan_port,
        config.dropbear_port,
    ]
    try:
        report = firewall.open_ports(context.runner, ports, dry_run=context.dry_run)
    except (DeizzenError, OSError) as exc:
        collector.add("Firewall", "FAIL", str(exc))
        return
    collector.add("Firewall", "OK" if report.active else "SKIP", report.render())


def run_setup(
    context: commands.AppContext,
    options: SetupOptions,
    *,
    installer_mode: bool = False,
) -> SetupReport:
    """Configure every requested component, in dependency order."""
    collector = _Collector(dry_run=context.dry_run)
    authorized, authorization_detail = provisioning_authorization(
        context, installer_mode=installer_mode
    )
    if not authorized:
        collector.add("Administrator session", "FAIL", authorization_detail)
        return SetupReport(tuple(collector.steps), tuple(collector.warnings))
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    if installer_mode or os.environ.get("DEIZZEN_INSTALLER") == "1" or root:
        # The installer itself is root; component commands then pass their own
        # role check, and the audit trail records the actor as root.
        context.actor = "root"
        context.service_mode = True
    if options.xray or options.relay:
        _ensure_component_settings(context, collector)
    if options.relay:
        _check_forwarding(context, collector)
    if context.config.primary_domain is None:
        collector.warnings.append(
            "no primary domain is configured; receipts and payloads cannot use a host name"
        )
    engine_ready = _install_xray_engine(context, options, collector)
    _install_relay(context, options, collector)
    tls_ready = False
    if options.full or engine_ready or options.certificate is not None or options.acme_email:
        # TLS does not depend on the proxy engine. A failed Xray install must
        # not leave the SSH-WebSocket relay without its managed Nginx front end.
        tls_ready = _configure_tls(context, options, collector)
    if tls_ready:
        _reload_config(context)
    xray_ready = engine_ready and _install_inbounds(context, options, collector)
    _install_nginx(context, options, collector)
    if options.full:
        # These belong to the complete tunnel stack. A narrow repair run such as
        # `setup --xray` or `setup --schedule` must not install unrelated
        # listeners or firewall rules behind the operator's back.
        _install_udpgw(context, collector)
        _install_fail2ban(context, collector)
        _apply_tunnel_policy(context, collector)
        _open_firewall(context, collector)
    _install_dropbear(context, options, collector)
    _install_schedule(context, options, collector)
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
