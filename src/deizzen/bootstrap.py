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
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import auth, commands, installer, ssh_manager
from .auth import Permission
from .certificates import publish_certificate, validate_pair
from .config import Config
from .errors import DeizzenError, ValidationError
from .integration import discover_certificates
from .models import Protocol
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
    collector.add(
        "TLS certificate",
        "SKIP",
        "no certificate supplied, discovered or requested; Trojan will be skipped",
    )
    return False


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
    if installer_mode or os.environ.get("DEIZZEN_INSTALLER") == "1":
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
    if engine_ready or options.certificate is not None or options.acme_email:
        _configure_tls(context, options, collector)
    xray_ready = engine_ready and _install_inbounds(context, options, collector)
    _install_relay(context, options, collector)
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
