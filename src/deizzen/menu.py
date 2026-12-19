"""Interactive terminal menu.

The menu is a thin front end: every entry calls the same operation the CLI
calls, so a menu action and ``deizzen <verb>`` can never behave differently.
There are no dead entries - :meth:`InteractiveMenu.main_actions` and
:meth:`InteractiveMenu.more_actions` are checked against the menu definition by
the test suite, so adding an option without a handler fails the build.

Navigation follows the specification: numbers select a function and ``B``
returns to the previous menu. ``B`` never takes a number and no number is spent
on going back.
"""

from __future__ import annotations

import getpass
import sys
from collections.abc import Callable
from functools import partial
from typing import TextIO

from . import auth, console, navigation, screens
from .commands import (
    AppContext,
    account_detail,
    activate_proxy_account,
    activate_ssh_account,
    add_admin,
    backup_entry,
    certificate_discovery_text,
    change_admin_password,
    change_ssh_password,
    collect_usage,
    configure_certificate,
    create_backup,
    create_proxy_account,
    create_ssh_account,
    current_admin,
    dashboard_text,
    delete_proxy_account,
    delete_ssh_account,
    diagnostics_report,
    disconnect_proxy_account,
    domain_set,
    domain_show,
    integration_plan_text,
    list_admins,
    list_backups,
    login,
    login_status,
    nginx_apply,
    nginx_remove,
    nginx_status_text,
    prompt_password,
    provision_xray_download,
    provision_xray_engine,
    proxy_connection_info,
    relay_configure,
    relay_install,
    relay_remove,
    relay_restart,
    relay_set_port,
    relay_status_text,
    remove_admin,
    renew_proxy_account,
    renew_ssh_account,
    reset_account_usage,
    restore_backup,
    run_expiry_sweep,
    run_health_check,
    schedule_install,
    schedule_remove,
    schedule_set_enabled,
    schedule_set_interval,
    set_account_quota,
    set_admin_disabled,
    set_admin_role,
    set_connection_limit,
    ssh_port_status_text,
    ssh_set_port,
    ssh_ws_listener_add,
    ssh_ws_listener_remove,
    ssh_ws_listener_status_text,
    suspend_proxy_account,
    suspend_ssh_account,
    tls_status_text,
    verify_backup,
    welcome_clear,
    welcome_disable,
    welcome_preview,
    welcome_set,
    welcome_status_text,
    xray_setup,
    xray_uninstall,
    xray_verify,
)
from .config import Config
from .errors import DeizzenError, ValidationError
from .models import Account, AccountStatus, Protocol
from .protocols import ProtocolKey
from .validation import validate_username

PROMPT = "\n➜ Select option: "
DEFAULT_WIDTH = console.DEFAULT_WIDTH


def _ask(prompt: str) -> str:
    """Read one line, treating end of input as "leave"."""
    try:
        return input(prompt).strip()
    except EOFError:
        raise SystemExit("end of input, leaving the menu") from None


def _option_icon(action: str) -> str:
    """One icon per action family, so every menu reads the same way."""
    rules = (
        ("create", "🆕"),
        ("add", "🆕"),
        ("install", "🛠"),
        ("setup", "🛠"),
        ("apply", "🛠"),
        ("config", "🛠"),
        ("set", "🛠"),
        ("change", "🛠"),
        ("reset", "🔄"),
        ("renew", "🔄"),
        ("restore", "🔄"),
        ("suspend", "🚫"),
        ("disable", "🚫"),
        ("activate", "✅"),
        ("enable", "✅"),
        ("verify", "✅"),
        ("delete", "🗑"),
        ("remove", "🗑"),
        ("list", "📋"),
        ("detail", "🔍"),
        ("show", "🔍"),
        ("status", "🔍"),
        ("password", "🔑"),
        ("quota", "📊"),
        ("usage", "📊"),
        ("bandwidth", "📊"),
        ("online", "👥"),
        ("session", "👥"),
        ("limit", "📱"),
        ("history", "📜"),
        ("log", "📜"),
        ("backup", "📦"),
        ("diagnostic", "🩺"),
        ("health", "🩺"),
        ("domain", "🌐"),
        ("welcome", "💬"),
        ("admin", "👤"),
        ("disconnect", "🔌"),
        ("relay", "🔌"),
        ("nginx", "🛡"),
        ("tls", "🛡"),
        ("xray", "🚀"),
        ("port", "🔑"),
        ("exit", "🚪"),
        ("back", "🚪"),
    )
    lowered = action.lower()
    for fragment, icon in rules:
        if fragment in lowered:
            return icon
    return "•"


class InteractiveMenu:
    """One interactive session against one :class:`AppContext`."""

    def __init__(
        self,
        context: AppContext,
        theme: console.Theme | None = None,
        width: int | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self.context = context
        self.theme = theme if theme is not None else console.PLAIN
        self.width = width or console.terminal_width()
        self.stream = stream or sys.stdout

    # -- output ------------------------------------------------------------ #

    def say(self, text: str) -> None:
        print(text, file=self.stream, flush=True)

    def show_dashboard(self) -> None:
        self.context.refresh_time()
        self.say(dashboard_text(self.context, self.theme, self.width))

    def show_menu(
        self, title: str, options: tuple[navigation.MenuOption, ...], count: int = 1
    ) -> None:
        labels = []
        for option in options:
            label = option.render()
            prefix = f"[{int(option.key):02d}]" if option.numbered else f"[{option.key}]"
            label = label.replace(prefix, f"{prefix} {_option_icon(option.action)}", 1)
            labels.append(label)
        content = console.columns(
            tuple(labels), theme=self.theme, width=self.width - 4, count=count
        )
        self.say("\n".join(console.boxed(title, content, self.theme, self.width)))

    def show_more_actions(self) -> None:
        self.context.refresh_time()
        clock = self.context.now.astimezone(self.context.config.tz).strftime("%H:%M:%S")
        self.say(
            "\n".join(
                console.banner(
                    "DEIZZEN ORBIT",
                    "MORE ACTIONS",
                    "Online",
                    self.theme,
                    self.width,
                    left=f"◷ {clock}",
                )
            )
        )
        lines: list[str] = []
        icons = {
            "more.domain": "🌐",
            "more.welcome": "💬",
            "more.server": "🛠",
            "more.protocols": "🧩",
            "more.maintenance": "📅",
            "more.logs": "📜",
            "more.database": "🗄",
            "backup": "💾",
            "diagnostics": "🩺",
            "version": "📘",
            "more.admin": "👤",
            "more.relay": "🔌",
            "more.nginx": "🛡",
            "more.sshport": "🔑",
            "more.integration": "🚀",
            "back": "←",
        }
        for option in navigation.MORE_ACTIONS_MENU:
            icon = icons.get(option.action, "•")
            prefix = f"[{int(option.key):02d}]" if option.numbered else f"[{option.key}]"
            label = option.render().replace(prefix, f"{prefix} {icon}", 1)
            lines.append(self.theme.cyan(label))
            if option.hint:
                for piece in console.wrap(option.hint, max(16, self.width - 12)):
                    lines.append("      " + self.theme.dim(piece))
            elif option.action == "back":
                lines.append("      " + self.theme.dim("Return to dashboard"))
        self.say("\n".join(console.boxed("", lines, self.theme, self.width)))

    def error(self, exc: DeizzenError) -> None:
        self.say(self.theme.red(f"error: {exc}"))

    # -- handlers ---------------------------------------------------------- #

    def main_actions(self) -> dict[str, Callable[[], object]]:
        """Every selectable action of the main menu, with the callable behind it."""
        return {
            "ssh": self.ssh_menu,
            "protocol:trojan": partial(self.protocol_menu, Protocol.TROJAN),
            "protocol:vless": partial(self.protocol_menu, Protocol.VLESS),
            "protocol:vmess": partial(self.protocol_menu, Protocol.VMESS),
            "engagement": self.show_engagement,
            "server": self.show_server,
            "bandwidth": self.show_bandwidth,
            "online": self.show_sessions,
            "diagnostics": self.show_diagnostics,
            "backup": self.backup_menu,
            "settings": self.settings_menu,
            "exit": self.exit,
        }

    def more_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "more.domain": self.change_domain,
            "more.welcome": self.welcome_menu,
            "more.server": self.show_server,
            "more.protocols": self.show_protocol_config,
            "more.maintenance": self.maintenance_menu,
            "more.logs": self.show_logs,
            "more.database": self.database_menu,
            "backup": self.backup_menu,
            "diagnostics": self.show_diagnostics,
            "version": self.show_version,
            "more.admin": self.admin_menu,
            "more.relay": self.relay_menu,
            "more.nginx": self.nginx_menu,
            "more.sshport": self.ssh_port_menu,
            "more.integration": self.integration_menu,
        }

    def admin_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "admin.list": self.show_admins,
            "admin.add": self.add_admin_now,
            "admin.password": self.change_admin_password_now,
            "admin.role": self.change_admin_role_now,
            "admin.disable": partial(self.set_admin_state, True),
            "admin.enable": partial(self.set_admin_state, False),
            "admin.remove": self.remove_admin_now,
            "admin.status": self.show_login_status,
        }

    def admin_menu(self) -> None:
        self._submenu("ADMINISTRATORS & PERMISSIONS", navigation.ADMIN_MENU, self.admin_actions())

    def welcome_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "welcome.status": self.show_welcome_status,
            "welcome.set": self.set_welcome,
            "welcome.preview": self.preview_welcome,
            "welcome.disable": self.disable_welcome,
            "welcome.clear": self.clear_welcome,
        }

    def welcome_menu(self) -> None:
        self._submenu("WELCOME MESSAGE", navigation.WELCOME_MENU, self.welcome_actions())

    def show_welcome_status(self) -> None:
        self.say(welcome_status_text(self.context))

    def set_welcome(self) -> None:
        self.say(welcome_status_text(self.context))
        text = _ask("New welcome text (blank to keep the saved message): ")
        if not text:
            self.say("unchanged")
            return
        self.say("The text is validated with 'sshd -t' and applied to the running service.")
        if _ask("Apply this welcome message? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(welcome_set(self.context, text))

    def preview_welcome(self) -> None:
        try:
            self.say(welcome_preview(self.context))
        except DeizzenError as exc:
            self.error(exc)

    def disable_welcome(self) -> None:
        answer = _ask("Remove the managed SSH banner? The saved message is kept. [y/N]: ")
        if answer.lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(welcome_disable(self.context))

    def clear_welcome(self) -> None:
        if _ask("Remove the banner and clear the saved message? [y/N]: ").lower() not in {
            "y",
            "yes",
        }:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(welcome_clear(self.context))

    def ssh_port_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "sshport.status": self.show_ssh_port,
            "sshport.set": self.change_ssh_port,
        }

    def ssh_port_menu(self) -> None:
        self._submenu("SSH SERVICE & PORT", navigation.SSH_PORT_MENU, self.ssh_port_actions())

    def show_ssh_port(self) -> None:
        self.say(ssh_port_status_text(self.context))

    def change_ssh_port(self) -> None:
        self.say(ssh_port_status_text(self.context))
        port = _ask("New SSH port: ")
        if not port:
            self.say("unchanged")
            return
        self.say(
            "DEIZZEN will back up the current sshd configuration, validate the new file "
            "with 'sshd -t', reload the SSH service without terminating your session, "
            "and verify the new listener. A failure restores the previous file. Open the "
            "new port in the firewall before closing the old one."
        )
        if _ask("Change the SSH port? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(ssh_set_port(self.context, port))
        self.refresh_config()
        self.say(ssh_port_status_text(self.context))

    def relay_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "relay.status": self.show_relay,
            "relay.install": self.install_relay,
            "relay.restart": self.restart_relay,
            "relay.port": self.change_relay_port,
            "relay.configure": self.configure_relay,
            "relay.remove": self.remove_relay,
            "relay.ws": self.show_ws_listener,
            "relay.ws_add": self.add_ws_listener,
            "relay.ws_remove": self.remove_ws_listener,
        }

    def relay_menu(self) -> None:
        self._submenu("SSH-WEBSOCKET RELAY", navigation.RELAY_MENU, self.relay_actions())

    def show_relay(self) -> None:
        self.say(relay_status_text(self.context))

    def nginx_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "nginx.status": self.show_nginx,
            "nginx.apply": self.apply_nginx,
            "nginx.remove": self.remove_nginx,
            "nginx.tls": self.show_tls,
        }

    def nginx_menu(self) -> None:
        self._submenu("NGINX & TLS", navigation.NGINX_MENU, self.nginx_actions())

    def show_nginx(self) -> None:
        self.say(nginx_status_text(self.context))

    def apply_nginx(self) -> None:
        self.say(nginx_status_text(self.context))
        if _ask("Apply the managed Nginx site now? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(nginx_apply(self.context))
        self.say(nginx_status_text(self.context))

    def remove_nginx(self) -> None:
        self.say(
            "This removes only the DEIZZEN-managed site and symlink, then reloads "
            "Nginx. Other sites are not changed."
        )
        if _ask("Remove the managed Nginx site? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(nginx_remove(self.context))

    def show_tls(self) -> None:
        self.say(tls_status_text(self.context))

    def integration_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "integration.plan": self.show_integration_plan,
            "integration.xray": self.install_xray,
            "integration.xray_download": self.install_pinned_xray,
            "integration.certificates": self.show_certificates,
            "integration.tls": self.apply_certificate_paths,
            "integration.verify": self.verify_xray,
            "integration.xray_remove": self.remove_xray_unit,
        }

    def integration_menu(self) -> None:
        self._submenu(
            "PRODUCTION INTEGRATION", navigation.INTEGRATION_MENU, self.integration_actions()
        )

    def show_integration_plan(self) -> None:
        self.say(integration_plan_text(self.context))

    def install_xray(self) -> None:
        self.say(integration_plan_text(self.context))
        archive = _ask("Reviewed Xray release zip: ")
        if not archive:
            self.say("cancelled")
            return
        digest = _ask("SHA-256 of the zip: ")
        if not digest:
            self.say("cancelled")
            return
        if _ask("Install this binary and managed unit? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(provision_xray_engine(self.context, archive, digest))

    def install_pinned_xray(self) -> None:
        self.say(integration_plan_text(self.context))
        version = _ask("Xray release (blank for the pinned release): ")
        self.say(
            "Only the official GitHub release archive is used and its SHA-256 is checked "
            "before the binary is installed."
        )
        if _ask("Download and install this release? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(provision_xray_download(self.context, version=version))

    def show_certificates(self) -> None:
        self.say(certificate_discovery_text(self.context))

    def apply_certificate_paths(self) -> None:
        cert = _ask("Certificate/full chain PEM: ")
        key = _ask("Private key PEM: ")
        if not cert or not key:
            self.say("cancelled")
            return
        service = _ask("Apply to both, nginx or xray? [both]: ") or "both"
        restart = _ask("Restart the managed Xray unit now? [y/N]: ").lower() in {"y", "yes"}
        self.context.refresh_time()
        self.say(configure_certificate(self.context, cert, key, services=service, restart=restart))

    def verify_xray(self) -> None:
        report, failed = xray_verify(self.context)
        self.say(report)
        if failed:
            self.say("One or more Xray checks failed; nothing was changed by this check.")

    def remove_xray_unit(self) -> None:
        self.say(
            "This stops and removes only deizzen-xray.service. The binary, configuration, "
            "accounts and usage rows are kept."
        )
        if _ask("Remove the managed Xray unit? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(xray_uninstall(self.context))

    def ssh_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "ssh.create": self.create_account,
            "ssh.renew": self.renew_account,
            "ssh.suspend": self.suspend_account,
            "ssh.activate": self.activate_account,
            "ssh.delete": self.delete_account,
            "ssh.list": self.show_accounts,
            "ssh.online": self.show_sessions,
            "ssh.expired": self.show_expired,
            "ssh.bandwidth": self.show_bandwidth,
            "ssh.limits": self.show_limits,
            "ssh.history": self.show_history,
            "ssh.detail": self.show_detail,
            "ssh.password": self.change_password,
            "ssh.usage": self.show_account_usage,
            "ssh.quota": self.change_quota,
            "ssh.reset": self.reset_usage,
        }

    # -- loops ------------------------------------------------------------- #

    def authenticate(self) -> bool:
        """Require a login when administrators exist; bootstrap mode otherwise."""
        if not auth.configured(self.context):
            return True
        admin = current_admin(self.context)
        if admin is not None:
            self.context.admin = admin
            self.say(self.theme.dim(f"Signed in as {admin.label()}."))
            return True
        for attempt in range(3):
            try:
                username = input("Administrator: ").strip()
                password = getpass.getpass("Password: ")
            except EOFError:
                return False
            try:
                admin = login(self.context, username, password)
            except DeizzenError as exc:
                self.error(exc)
                continue
            self.say(self.theme.dim(f"Signed in as {admin.label()} (attempt {attempt + 1})."))
            return True
        self.say(self.theme.red("Too many failed login attempts."))
        return False

    def run(self) -> int:
        """Main loop. Returns the process exit code."""
        if not self.authenticate():
            return 1
        self.show_dashboard()
        keep_going = True
        while keep_going:
            choice = _ask(PROMPT)
            if not choice:
                continue
            option = navigation.find(navigation.MAIN_WITH_MORE, choice)
            if option is None:
                self.say(self.theme.yellow(f"Unknown option {choice!r}; choose 1-12 or L."))
                continue
            if option.action == "more":
                self.run_more_menu()
                self.show_dashboard()
                continue
            keep_going = self.dispatch(self.main_actions(), option)
            if keep_going:
                self.show_dashboard()
        return 0

    def dispatch(
        self, actions: dict[str, Callable[[], object]], option: navigation.MenuOption
    ) -> bool:
        """Run one menu entry. Returns False when the menu should close."""
        try:
            result = actions[option.action]()
        except DeizzenError as exc:
            self.error(exc)
            return True
        return result is not False

    def _submenu(
        self,
        title: str,
        options: tuple[navigation.MenuOption, ...],
        actions: dict[str, Callable[[], object]],
    ) -> None:
        while True:
            self.show_menu(title, options)
            choice = _ask(PROMPT)
            if not choice:
                continue
            option = navigation.find(options, choice)
            if option is None:
                self.say(self.theme.yellow(f"Unknown option {choice!r}."))
                continue
            if option.action == "back":
                return
            self.dispatch(actions, option)

    def ssh_menu(self) -> None:
        self._submenu("SSH ACCOUNT MANAGEMENT", navigation.SSH_MENU, self.ssh_actions())

    def protocol_actions(self, protocol: Protocol) -> dict[str, Callable[[], object]]:
        return {
            "proxy.create": partial(self.create_proxy, protocol),
            "proxy.renew": partial(self.renew_proxy, protocol),
            "proxy.suspend": partial(self.suspend_proxy, protocol),
            "proxy.activate": partial(self.activate_proxy, protocol),
            "proxy.delete": partial(self.delete_proxy, protocol),
            "proxy.list": partial(self.show_proxy_accounts, protocol),
            "proxy.detail": partial(self.show_proxy_detail, protocol),
            "proxy.bandwidth": partial(self.show_proxy_bandwidth, protocol),
            "proxy.quota": partial(self.change_proxy_quota, protocol),
            "proxy.reset": partial(self.reset_proxy_usage, protocol),
            "proxy.config": partial(self.show_proxy_config, protocol),
            "proxy.status": partial(self.show_protocol, ProtocolKey(protocol.value)),
            "proxy.sessions": partial(self.show_proxy_sessions, protocol),
            "proxy.disconnect": partial(self.disconnect_proxy_sessions, protocol),
            "proxy.setup": partial(self.setup_proxy_inbound, protocol),
        }

    def protocol_menu(self, protocol: Protocol) -> None:
        self._submenu(
            f"{protocol.label} MANAGEMENT",
            navigation.protocol_options(protocol.label),
            self.protocol_actions(protocol),
        )

    def run_more_menu(self) -> None:
        while True:
            self.show_more_actions()
            choice = _ask(PROMPT)
            if not choice:
                continue
            option = navigation.find(navigation.MORE_ACTIONS_MENU, choice)
            if option is None:
                self.say(self.theme.yellow(f"Unknown option {choice!r}."))
                continue
            if option.action == "back":
                return
            self.dispatch(self.more_actions(), option)

    def settings_menu(self) -> None:
        self.say(screens.settings_screen(self.context, self.theme, self.width))

    def maintenance_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "automation.status": self.show_automation,
            "automation.enable": self.enable_sampling,
            "automation.disable": self.disable_sampling,
            "automation.interval": self.change_sampling_interval,
            "automation.sample": self.run_sampling,
            "automation.history": self.show_sampling_history,
            "automation.install": self.install_timers,
            "automation.remove": self.remove_timers,
            "automation.expire": self.run_expiry_now,
            "automation.health": self.run_health_now,
        }

    def maintenance_menu(self) -> None:
        self._submenu(
            "SCHEDULED MAINTENANCE & AUTOMATION",
            navigation.MAINTENANCE_MENU,
            self.maintenance_actions(),
        )

    def run_health_now(self) -> None:
        self.context.refresh_time()
        report, failed = run_health_check(self.context)
        self.say(report)
        if failed:
            self.say(self.theme.red("The health run recorded a failure; see the FAIL rows."))

    def show_automation(self) -> None:
        self.context.refresh_time()
        self.say(screens.maintenance_screen(self.context, self.theme, self.width))

    def enable_sampling(self) -> None:
        self.context.refresh_time()
        self.say(schedule_set_enabled(self.context, True))
        self.say(screens.maintenance_screen(self.context, self.theme, self.width))

    def disable_sampling(self) -> None:
        self.context.refresh_time()
        self.say(
            "This stops automatic bandwidth sampling. Accounts are not changed and the "
            "stored ledger is kept, but quotas are only enforced when a sample runs."
        )
        if _ask("Disable automatic sampling? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(schedule_set_enabled(self.context, False))

    def change_sampling_interval(self) -> None:
        self.say(
            "Allowed intervals: 15s, 30s, 1m, 2m, 5m, 10m, 15m, 30m, 1h. "
            "The timer fires on this fixed period."
        )
        value = _ask("New sampling interval: ")
        if not value:
            self.say("unchanged")
            return
        self.context.refresh_time()
        self.say(schedule_set_interval(self.context, value))

    def run_sampling(self) -> None:
        self.context.refresh_time()
        self.say(collect_usage(self.context).summary())

    def show_sampling_history(self) -> None:
        self.say(screens.sampling_history_screen(self.context, self.theme, self.width))

    def install_timers(self) -> None:
        self.context.refresh_time()
        self.say(schedule_install(self.context))
        self.say(screens.maintenance_screen(self.context, self.theme, self.width))

    def remove_timers(self) -> None:
        self.say(
            "This stops and removes the DEIZZEN timers. The database, usage history and "
            "accounts are kept; automatic sampling stops."
        )
        if _ask("Remove the timers? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(schedule_remove(self.context))

    def run_expiry_now(self) -> None:
        self.context.refresh_time()
        self.say(run_expiry_sweep(self.context))

    def database_menu(self) -> None:
        self.say(screens.database_screen(self.context, self.theme, self.width))

    # -- informational actions -------------------------------------------- #

    def show_protocol(self, key: ProtocolKey) -> None:
        self.say(screens.protocol_screen(self.context, key.value, self.theme, self.width))

    def show_engagement(self) -> None:
        self.say(screens.engagement_screen(self.context, self.theme, self.width))

    def show_server(self) -> None:
        self.say(screens.server_screen(self.context, self.theme, self.width))

    def show_bandwidth(self) -> None:
        self.say(screens.bandwidth_screen(self.context, self.theme, self.width))
        if _ask("\nTake a usage sample and enforce exhausted quotas now? [y/N]: ").lower() in {
            "y",
            "yes",
        }:
            self.context.refresh_time()
            self.say(collect_usage(self.context).summary())

    def show_sessions(self) -> None:
        self.say(screens.sessions_screen(self.context, self.theme, self.width))

    def backup_actions(self) -> dict[str, Callable[[], object]]:
        return {
            "backup.create": self.create_backup_now,
            "backup.list": self.show_backups,
            "backup.verify": self.verify_backup_now,
            "backup.restore": self.restore_backup_now,
            "backup.status": self.show_backup,
        }

    def backup_menu(self) -> None:
        self._submenu("BACKUP & RESTORE", navigation.BACKUP_MENU, self.backup_actions())

    def show_admins(self) -> None:
        self.say(list_admins(self.context))

    def show_login_status(self) -> None:
        self.say(login_status(self.context))

    def add_admin_now(self) -> None:
        username = _ask("Administrator name: ")
        validate_username(username)
        role = _ask("Role (owner/admin/operator/viewer) [operator]: ") or "operator"
        password = prompt_password(username)
        admin = add_admin(self.context, username, role, password)
        self.say(f"{admin.username}: {admin.role.value}")

    def change_admin_password_now(self) -> None:
        username = _ask("Administrator name: ")
        password = prompt_password(username)
        change_admin_password(self.context, username, password)
        self.say(f"{username}: password updated")

    def change_admin_role_now(self) -> None:
        username = _ask("Administrator name: ")
        role = _ask("New role (owner/admin/operator/viewer): ")
        admin = set_admin_role(self.context, username, role)
        self.say(f"{admin.username}: {admin.role.value}")

    def set_admin_state(self, disabled: bool) -> None:
        username = _ask("Administrator name: ")
        admin = set_admin_disabled(self.context, username, disabled)
        self.say(f"{admin.username}: {'disabled' if admin.disabled else 'enabled'}")

    def remove_admin_now(self) -> None:
        username = _ask("Administrator name: ")
        if _ask(f"Remove administrator {username}? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        remove_admin(self.context, username)
        self.say(f"{username}: removed")

    def show_backup(self) -> None:
        self.say(screens.backup_screen(self.context, self.theme, self.width))

    def show_backups(self) -> None:
        self.say(list_backups(self.context))

    def create_backup_now(self) -> None:
        label = _ask("Label for this backup (optional): ")
        secrets = _ask("Include protocol credentials? [Y/n]: ").lower() not in {"n", "no"}
        self.context.refresh_time()
        result = create_backup(self.context, label=label, include_secrets=secrets)
        if isinstance(result, str):
            self.say(result)
            return
        self.say(f"Backup written: {result.entry.path}")
        self.say(f"Checksum: {result.entry.checksum}")
        for note in result.notes:
            self.say(f"note: {note}")

    def verify_backup_now(self) -> None:
        selector = _ask("Archive path or ID (blank for latest): ") or None
        self.say(verify_backup(self.context, selector).summary())

    def restore_backup_now(self) -> None:
        selector = _ask("Archive path or ID (blank for latest): ") or None
        entry = backup_entry(self.context, selector)
        if _ask(
            f"Restore {entry.path.name}? This replaces live data and takes a safety copy first. "
            "[y/N]: "
        ).lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        result = restore_backup(self.context, selector)
        self.say(result if isinstance(result, str) else result.summary())

    def install_relay(self) -> None:
        self.context.refresh_time()
        self.say(relay_install(self.context))
        self.say(screens.relay_screen(self.context, self.theme, self.width))

    def restart_relay(self) -> None:
        self.context.refresh_time()
        self.say(relay_restart(self.context))
        self.say(screens.relay_screen(self.context, self.theme, self.width))

    def change_relay_port(self) -> None:
        self.say(relay_status_text(self.context))
        port = _ask("New public SSH-WS port: ")
        if not port:
            self.say("unchanged")
            return
        self.say(
            "The relay unit is rewritten, restarted and its listener is verified. "
            "If anything fails, the previous unit and configuration are restored."
        )
        if _ask("Change the relay port? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(relay_set_port(self.context, port))
        self.refresh_config()
        self.say(relay_status_text(self.context))

    def configure_relay(self) -> None:
        self.say(relay_status_text(self.context))
        public = _ask(f"Public SSH-WS port [{self.context.config.ssh_ws_port or 'unset'}]: ")
        listener = _ask(
            f"Loopback sshd listener [{self.context.config.ssh_ws_listener_port or 'unset'}]: "
        )
        bind = _ask(f"Bind address [{self.context.config.ssh_ws_bind}]: ")
        path = _ask(f"WebSocket path [{self.context.config.ssh_ws_path}]: ")
        if not any((public, listener, bind, path)):
            self.say("unchanged")
            return
        self.say(
            "DEIZZEN validates the ports and path, adds the listener if needed, saves "
            "deizzen.yaml and restarts the relay only after the change is valid. A "
            "failure restores the previous settings and listener."
        )
        if _ask("Apply this relay configuration? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(
            relay_configure(
                self.context,
                port=public or None,
                listener_port=listener or None,
                bind=bind or None,
                path=path or None,
            )
        )
        self.refresh_config()
        self.say(relay_status_text(self.context))

    def refresh_config(self) -> None:
        """Pick up a configuration change without leaving the menu."""
        self.context.config = Config.load(self.context.config.paths.config_file)

    def show_ws_listener(self) -> None:
        self.say(ssh_ws_listener_status_text(self.context))

    def add_ws_listener(self) -> None:
        self.say(ssh_ws_listener_status_text(self.context))
        port = _ask("Dedicated sshd listener port: ")
        if not port:
            self.say("cancelled")
            return
        self.say(
            "DEIZZEN will add a second Port to sshd, validate it with 'sshd -t', reload "
            "SSH and verify that both the direct and relay listeners answer. The direct "
            "SSH port and its existing sessions are not changed."
        )
        if _ask("Add the relay listener? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(ssh_ws_listener_add(self.context, port))
        self.refresh_config()

    def remove_ws_listener(self) -> None:
        self.say(ssh_ws_listener_status_text(self.context))
        if _ask("Remove the DEIZZEN-managed relay listener? [y/N]: ").lower() not in {
            "y",
            "yes",
        }:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(ssh_ws_listener_remove(self.context))
        self.refresh_config()

    def remove_relay(self) -> None:
        self.say(
            "This stops and removes the DEIZZEN relay unit. Accounts, usage and the "
            "database are not changed; SSH-WS payloads will not connect until it is "
            "installed again."
        )
        if _ask("Remove the relay unit? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        self.say(relay_remove(self.context))
        self.say(screens.relay_screen(self.context, self.theme, self.width))

    def show_protocol_config(self) -> None:
        self.say(screens.protocol_config_screen(self.context, self.theme, self.width))

    def show_logs(self) -> None:
        self.say(screens.logs_screen(self.context, self.theme, self.width))

    def show_version(self) -> None:
        self.say(screens.version_screen(self.context, self.theme, self.width))

    def show_diagnostics(self) -> None:
        report, failed = diagnostics_report(self.context)
        self.say(report)
        if failed:
            self.say(self.theme.yellow("Some diagnostic checks failed; see the FAIL rows above."))

    def show_limits(self) -> None:
        """Show stored limits and offer to change one.

        The screen is the source of truth for what is stored and what the host
        enforces; the prompt is only offered when at least one account exists.
        """
        self.say(screens.limits_screen(self.context, self.theme, self.width))
        if not self.context.service().managed_accounts():
            return
        username = _ask("Account to change (blank to leave limits unchanged): ")
        if not username:
            return
        validate_username(username)
        limit = _ask("New limit (1-1000, 0 for unlimited): ")
        if not limit:
            self.say("unchanged")
            return
        self.say(f"About to set the login limit for {username} to {limit}.")
        if _ask("Apply this change? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        account = set_connection_limit(self.context, username, limit)
        self.say(f"{account.username}: maximum connections {account.connections_label}")

    def show_history(self) -> None:
        self.say(screens.logs_screen(self.context, self.theme, self.width))

    def show_account_usage(self) -> None:
        username = _ask("Username: ")
        validate_username(username)
        self.say(
            screens.account_usage_screen(self.context, username, theme=self.theme, width=self.width)
        )

    def change_quota(self) -> None:
        username = _ask("Username: ")
        validate_username(username)
        quota = _ask("New bandwidth quota (GB, or 0 for unlimited): ")
        if not quota:
            self.say("unchanged")
            return
        self.say(f"About to set the bandwidth quota for {username} to {quota}.")
        if _ask("Apply this change? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        account = set_account_quota(self.context, username, _quota_input(quota))
        self.say(f"{account.username}: quota {account.quota_label}")
        self.say(_reactivation_hint(account))

    def reset_usage(self) -> None:
        username = _ask("Username: ")
        validate_username(username)
        self.say(
            "This clears the bandwidth counted against the quota for "
            f"{username}. The daily usage history is kept."
        )
        if _ask("Reset the usage counters? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        account = reset_account_usage(self.context, username)
        self.say(f"{account.username}: quota usage cleared")
        self.say(_reactivation_hint(account))

    # -- account actions --------------------------------------------------- #

    def create_account(self) -> None:
        username = _ask("Username: ")
        # Reject a bad username before asking for a password, so the operator is
        # not typing a secret for an account that cannot exist.
        validate_username(username)
        # The account password is shown once while it is typed: the administrator
        # can see the value that will be sent, and a second confirmation would
        # only ask for the same secret again.
        password = prompt_password(username, confirm=False, visible=True)
        expiry = _ask("Expiry (days, e.g. 30, or YYYY-MM-DD): ")
        connections = _ask("Maximum simultaneous connections (blank or 0 for unlimited): ")
        quota = _ask("Bandwidth quota (GB, or 0 for unlimited): ") or "unlimited"
        self.context.refresh_time()
        self.say(
            create_ssh_account(
                self.context,
                username,
                password,
                _expiry_input(expiry),
                _quota_input(quota),
                max_connections=_connection_input(connections),
            )
        )

    def create_proxy(self, protocol: Protocol) -> None:
        username = _ask("Username (account label): ")
        validate_username(username)
        expiry = _ask("Expiry (days, e.g. 30, or YYYY-MM-DD): ")
        self.context.refresh_time()
        self.say(
            create_proxy_account(
                self.context,
                protocol,
                username=username,
                expiry=_expiry_input(expiry),
                quota="unlimited",
            )
        )

    def setup_proxy_inbound(self, protocol: Protocol) -> None:
        self.say(
            f"DEIZZEN validates the {protocol.label} inbound with the engine before it is "
            "activated. Existing clients are kept when a new listener is added."
        )
        value = _ask("Port (blank keeps the configured port): ")
        port = None
        if value:
            try:
                port = int(value)
            except ValueError:
                raise ValidationError("the port must be a number between 1 and 65535") from None
        self.context.refresh_time()
        self.say(xray_setup(self.context, protocol, port=port))
        self.refresh_config()

    def renew_proxy(self, protocol: Protocol) -> None:
        username = _ask("Username: ")
        expiry = _ask("New expiry (days, e.g. 30, or YYYY-MM-DD): ")
        self.context.refresh_time()
        account = renew_proxy_account(self.context, protocol, username, _expiry_input(expiry))
        self.say(f"{account.username}: expires {account.expires_on or 'never'}")

    def suspend_proxy(self, protocol: Protocol) -> None:
        account = suspend_proxy_account(self.context, protocol, _ask("Username: "))
        self.say(f"{account.username}: {account.status.value}")

    def activate_proxy(self, protocol: Protocol) -> None:
        account = activate_proxy_account(self.context, protocol, _ask("Username: "))
        self.say(f"{account.username}: {account.status.value}")

    def delete_proxy(self, protocol: Protocol) -> None:
        username = _ask("Username: ")
        if _ask(f"Delete {username} and its Xray identity? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        account = delete_proxy_account(self.context, protocol, username)
        self.say(f"{account.username}: {account.status.value}")

    def show_proxy_accounts(self, protocol: Protocol) -> None:
        status = _ask("Status filter (active/suspended/expired, blank for all): ")
        statuses: list[AccountStatus] | None = None
        if status:
            try:
                statuses = [AccountStatus(status.lower())]
            except ValueError:
                self.say(self.theme.yellow(f"Unknown status {status!r}."))
                return
        page = 1
        while True:
            listing = screens.account_list_page(
                self.context,
                statuses,
                page=page,
                theme=self.theme,
                width=self.width,
                protocol=protocol,
            )
            self.say(listing.text)
            if listing.pages <= 1:
                return
            choice = _ask("Page [N]ext, [P]revious, or [B]ack: ").upper()
            if choice in {"B", "BACK", ""}:
                return
            if choice in {"N", "NEXT"} and listing.has_next:
                page = listing.page + 1
            elif choice in {"P", "PREV", "PREVIOUS"} and listing.has_previous:
                page = listing.page - 1
            else:
                self.say(self.theme.yellow("No page in that direction."))

    def show_proxy_detail(self, protocol: Protocol) -> None:
        self.say(account_detail(self.context, _ask("Username: "), protocol))

    def show_proxy_bandwidth(self, protocol: Protocol) -> None:
        self.say(screens.protocol_bandwidth_screen(self.context, protocol, self.theme, self.width))
        if _ask("\nTake a usage sample and enforce exhausted quotas now? [y/N]: ").lower() in {
            "y",
            "yes",
        }:
            self.context.refresh_time()
            self.say(collect_usage(self.context).summary())

    def change_proxy_quota(self, protocol: Protocol) -> None:
        username = _ask("Username: ")
        validate_username(username)
        quota = _ask("New bandwidth quota (GB, or 0 for unlimited): ")
        if not quota:
            self.say("unchanged")
            return
        self.say(f"About to set the bandwidth quota for {username} to {quota}.")
        if _ask("Apply this change? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        account = set_account_quota(self.context, username, _quota_input(quota), protocol=protocol)
        self.say(f"{account.username}: quota {account.quota_label}")
        self.say(_reactivation_hint(account))

    def reset_proxy_usage(self, protocol: Protocol) -> None:
        username = _ask("Username: ")
        validate_username(username)
        self.say(
            "This clears the bandwidth counted against the quota for "
            f"{username}. The daily usage history is kept."
        )
        if _ask("Reset the usage counters? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        account = reset_account_usage(self.context, username, protocol=protocol)
        self.say(f"{account.username}: quota usage cleared")
        self.say(_reactivation_hint(account))

    def show_proxy_config(self, protocol: Protocol) -> None:
        self.say(proxy_connection_info(self.context, protocol, _ask("Username: ")))

    def show_proxy_sessions(self, protocol: Protocol) -> None:
        self.say(screens.sessions_screen(self.context, self.theme, self.width))

    def disconnect_proxy_sessions(self, protocol: Protocol) -> None:
        username = _ask("Username: ")
        self.say(
            "This closes the established Xray sessions of "
            f"{username}; it does not change the account record."
        )
        if _ask("Disconnect those sessions? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        outcome = disconnect_proxy_account(self.context, protocol, username)
        self.say(outcome.summary())

    def renew_account(self) -> None:
        username = _ask("Username: ")
        expiry = _ask("New expiry (days, e.g. 30, or YYYY-MM-DD): ")
        self.context.refresh_time()
        account = renew_ssh_account(self.context, username, _expiry_input(expiry))
        self.say(f"{account.username}: expires {account.expires_on or 'never'}")

    def suspend_account(self) -> None:
        account = suspend_ssh_account(self.context, _ask("Username: "))
        self.say(f"{account.username}: {account.status.value}")

    def activate_account(self) -> None:
        account = activate_ssh_account(self.context, _ask("Username: "))
        self.say(f"{account.username}: {account.status.value}")

    def delete_account(self) -> None:
        username = _ask("Username: ")
        if _ask(f"Delete {username} and its home directory? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.context.refresh_time()
        account = delete_ssh_account(self.context, username)
        self.say(f"{account.username}: {account.status.value}")

    def show_accounts(self) -> None:
        status = _ask("Status filter (active/suspended/expired, blank for all): ")
        statuses: list[AccountStatus] | None = None
        if status:
            try:
                statuses = [AccountStatus(status.lower())]
            except ValueError:
                self.say(self.theme.yellow(f"Unknown status {status!r}."))
                return
        page = 1
        while True:
            listing = screens.account_list_page(
                self.context, statuses, page=page, theme=self.theme, width=self.width
            )
            self.say(listing.text)
            if listing.pages <= 1:
                return
            choice = _ask("Page [N]ext, [P]revious, or [B]ack: ").upper()
            if choice in {"B", "BACK", ""}:
                return
            if choice in {"N", "NEXT"} and listing.has_next:
                page = listing.page + 1
            elif choice in {"P", "PREV", "PREVIOUS"} and listing.has_previous:
                page = listing.page - 1
            else:
                self.say(self.theme.yellow("No page in that direction."))

    def show_expired(self) -> None:
        self.say(
            screens.account_list_screen(
                self.context, [AccountStatus.EXPIRED], self.theme, self.width
            )
        )

    def show_detail(self) -> None:
        self.say(account_detail(self.context, _ask("Username: ")))

    def change_password(self) -> None:
        username = _ask("Username: ")
        validate_username(username)
        change_ssh_password(
            self.context,
            username,
            prompt_password(username, confirm=False, visible=True),
        )
        self.say(f"{username}: password updated")

    def change_domain(self) -> None:
        self.say(domain_show(self.context))
        new_domain = _ask("New primary domain (blank to keep the current one): ")
        if not new_domain:
            self.say("unchanged")
            return
        self.say(f"About to set the primary domain to {new_domain}.")
        if _ask("Apply this change? [y/N]: ").lower() not in {"y", "yes"}:
            self.say("cancelled")
            return
        self.say(domain_set(self.context, new_domain))
        self.refresh_config()

    def exit(self) -> bool:
        self.say("Goodbye.")
        return False


def _expiry_input(value: str) -> str:
    """Accept a bare number of days as well as the forms the CLI accepts."""
    text = value.strip()
    if text.isdigit():
        return f"{int(text)}d"
    return text


def _quota_input(value: str) -> str:
    """``0`` means unlimited, exactly as the account form promises."""
    text = value.strip()
    if text in {"", "0"}:
        return "unlimited"
    if text.replace(".", "", 1).isdigit():
        return f"{text}G"
    return text


def _connection_input(value: str) -> str:
    """Blank and ``0`` both remove the limit, as the prompt says."""
    text = value.strip()
    return "unlimited" if text in {"", "0"} else text


def _reactivation_hint(account: Account) -> str:
    """Tell the operator when a locked account still needs activating."""
    if account.status is AccountStatus.SUSPENDED:
        return "The account is still suspended; use ACTIVATE ACCOUNT to restore login."
    return ""


def run_menu(
    context: AppContext,
    theme: console.Theme | None = None,
    width: int | None = None,
    stream: TextIO | None = None,
) -> int:
    """Open the interactive menu. Returns the process exit code."""
    return InteractiveMenu(context, theme, width, stream).run()
