"""Menu definitions.

The main menu appears on the dashboard and in the interactive menu, so it is
defined once here. Every option declares the action key the menu dispatches on;
:mod:`deizzen.menu` has a handler for each key and the test suite refuses to
pass if an option has no handler, which is how a dead menu entry is prevented.

Navigation rules: numbers select a function, ``B`` returns to the previous menu.
``B`` never occupies a number, and no number is spent on "go back".
"""

from __future__ import annotations

from dataclasses import dataclass

from . import theme

BACK_KEY = "B"


@dataclass(frozen=True)
class MenuOption:
    """One selectable line in a menu."""

    key: str
    label: str
    action: str
    hint: str = ""

    @property
    def numbered(self) -> bool:
        return self.key.isdigit()

    def render(self) -> str:
        if self.numbered:
            return f"[{int(self.key):02d}] {self.label}"
        return f"[{self.key}] {self.label}"

    def labelled(self) -> str:
        """The line an operator sees: the key, the emoji label and the name."""
        icon = theme.icon_for(self.action)
        base = self.render()
        if not icon:
            return base
        prefix, _, rest = base.partition(" ")
        return f"{prefix} {icon} {rest}"


BACK = MenuOption(BACK_KEY, "BACK TO MAIN MENU", "back")


def protocol_options(label: str) -> tuple[MenuOption, ...]:
    """The account menu shared by Trojan, VLESS and VMess."""
    return (
        MenuOption("1", f"CREATE {label} ACCOUNT", "proxy.create"),
        MenuOption("2", "RENEW ACCOUNT", "proxy.renew"),
        MenuOption("3", "SUSPEND ACCOUNT", "proxy.suspend"),
        MenuOption("4", "ACTIVATE ACCOUNT", "proxy.activate"),
        MenuOption("5", "DELETE ACCOUNT", "proxy.delete"),
        MenuOption("6", "ACCOUNT LIST", "proxy.list"),
        MenuOption("7", "ACCOUNT DETAILS", "proxy.detail"),
        MenuOption("8", "BANDWIDTH USAGE", "proxy.bandwidth"),
        MenuOption("9", "CHANGE QUOTA", "proxy.quota"),
        MenuOption("10", "RESET USAGE", "proxy.reset"),
        MenuOption("11", "SHOW CLIENT CONFIGURATION", "proxy.config"),
        MenuOption("12", "PROTOCOL STATUS", "proxy.status"),
        MenuOption("13", "ONLINE SESSIONS", "proxy.sessions", "Xray session counts and addresses"),
        MenuOption("14", "DISCONNECT SESSIONS", "proxy.disconnect", "Close established sessions"),
        MenuOption(
            "15", "SET UP / REPAIR INBOUND", "proxy.setup", "Validate and activate the listener"
        ),
        BACK,
    )


MAIN_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "SSH ACCOUNT MANAGEMENT", "ssh"),
    MenuOption("2", "TROJAN MANAGEMENT", "protocol:trojan"),
    MenuOption("3", "VLESS MANAGEMENT", "protocol:vless"),
    MenuOption("4", "VMESS MANAGEMENT", "protocol:vmess"),
    MenuOption("5", "ACCOUNT ENGAGEMENT SUMMARY", "engagement"),
    MenuOption("6", "SERVER MANAGEMENT", "server"),
    MenuOption("7", "BANDWIDTH MANAGEMENT", "bandwidth"),
    MenuOption("8", "ONLINE DEVICES / CONNECTIONS", "online"),
    MenuOption("9", "SERVER DIAGNOSTICS", "diagnostics"),
    MenuOption("10", "BACKUP & RESTORE", "backup"),
    MenuOption("11", "SETTINGS", "settings"),
    MenuOption("12", "EXIT", "exit"),
)

#: Extra entry printed under the two-column main menu, exactly as the design
#: reference shows it.
MORE_ACTIONS = MenuOption("L", "MORE ACTIONS", "more")

SSH_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "CREATE SSH ACCOUNT", "ssh.create"),
    MenuOption("2", "RENEW ACCOUNT", "ssh.renew"),
    MenuOption("3", "SUSPEND ACCOUNT", "ssh.suspend"),
    MenuOption("4", "ACTIVATE ACCOUNT", "ssh.activate"),
    MenuOption("5", "DELETE ACCOUNT", "ssh.delete"),
    MenuOption("6", "ACCOUNT LIST", "ssh.list"),
    MenuOption("7", "ONLINE ACCOUNTS / DEVICES", "ssh.online"),
    MenuOption("8", "EXPIRED ACCOUNTS", "ssh.expired"),
    MenuOption("9", "BANDWIDTH USAGE", "ssh.bandwidth"),
    MenuOption("10", "CONNECTION LIMITS", "ssh.limits"),
    MenuOption("11", "ACCOUNT HISTORY", "ssh.history"),
    MenuOption("12", "ACCOUNT DETAILS", "ssh.detail"),
    MenuOption("13", "CHANGE PASSWORD", "ssh.password"),
    MenuOption("14", "ACCOUNT USAGE", "ssh.usage", "Measured traffic and daily history"),
    MenuOption("15", "CHANGE QUOTA", "ssh.quota", "Set or remove a bandwidth quota"),
    MenuOption("16", "RESET USAGE", "ssh.reset", "Clear the quota counters, keep the history"),
    BACK,
)

#: Grouped so the additional administration functions stay navigable instead of
#: growing into one long list. Each group covers the topics from the
#: specification's More Actions section.
MORE_ACTIONS_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "CHANGE SERVER DOMAIN", "more.domain", "Update the configured domain"),
    MenuOption(
        "2", "WELCOME MESSAGE MANAGEMENT", "more.welcome", "Create or edit the welcome message"
    ),
    MenuOption("3", "SERVER INFORMATION & CONFIGURATION", "more.server", "Host details and state"),
    MenuOption("4", "PROTOCOL & PORT CONFIGURATION", "more.protocols", "Engines and service ports"),
    MenuOption(
        "5",
        "SCHEDULED MAINTENANCE & AUTOMATION",
        "more.maintenance",
        "Sampling timer, expiry schedule and run history",
    ),
    MenuOption("6", "SYSTEM & AUDIT LOGS", "more.logs", "Application log and audit trail"),
    MenuOption("7", "DATABASE MANAGEMENT", "more.database", "Schema status and integrity"),
    MenuOption("8", "BACKUP & RESTORE", "backup", "Protect and restore DEIZZEN data"),
    MenuOption("9", "APPLICATION DIAGNOSTICS", "diagnostics", "Read-only health checks"),
    MenuOption("10", "VERSION INFORMATION", "version", "Version, runtime and updates"),
    MenuOption("11", "ADMINISTRATORS & PERMISSIONS", "more.admin", "Accounts, roles and sessions"),
    MenuOption(
        "12",
        "SSH-WEBSOCKET RELAY",
        "more.relay",
        "Install, inspect and remove the WebSocket relay",
    ),
    MenuOption(
        "13",
        "NGINX & TLS",
        "more.nginx",
        "Managed reverse proxy and certificate state",
    ),
    MenuOption(
        "14",
        "SSH SERVICE & PORT",
        "more.sshport",
        "Inspect or safely change the SSH listener port",
    ),
    MenuOption(
        "15",
        "PRODUCTION INTEGRATION",
        "more.integration",
        "Setup plan, Xray engine, certificates",
    ),
    BACK,
)

#: A port change is a guarded operation: validate, reload, verify and roll back.
SSH_PORT_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "SSH LISTENER STATUS", "sshport.status", "Configured port and live socket"),
    MenuOption("2", "CHANGE SSH PORT", "sshport.set", "Backup, validate, reload and verify"),
    BACK,
)

#: Nginx owns one marked site. The menu never edits an unrelated site.
NGINX_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "FRONT END STATUS", "nginx.status", "Site, include check and TLS"),
    MenuOption("2", "APPLY / UPDATE SITE", "nginx.apply", "Validate, include-check and reload"),
    MenuOption("3", "REMOVE MANAGED SITE", "nginx.remove", "Leave every other site untouched"),
    MenuOption("4", "TLS CERTIFICATE STATUS", "nginx.tls", "Dates, key match and chain"),
    BACK,
)

#: The integration submenu is deliberately separate from the working account
#: menus. It installs an engine or points at a certificate; it never creates an
#: account as a side effect.
INTEGRATION_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "INTEGRATION PLAN", "integration.plan", "Components, ports and conflicts"),
    MenuOption("2", "INSTALL / UPDATE XRAY", "integration.xray", "Verified archive and unit"),
    MenuOption("3", "CERTIFICATE DISCOVERY", "integration.certificates", "Existing pairs"),
    MenuOption("4", "APPLY CERTIFICATE PATHS", "integration.tls", "Save and validate a pair"),
    MenuOption("5", "VERIFY XRAY ENGINE", "integration.verify", "Binary, config, API and unit"),
    MenuOption("6", "REMOVE XRAY UNIT", "integration.xray_remove", "Keep binary and account data"),
    MenuOption("7", "INSTALL PINNED RELEASE", "integration.xray_download", "Verified download"),
    BACK,
)

#: The SSH banner is static and pre-authentication. These actions change only
#: the DEIZZEN-marked sshd drop-in, never /etc/motd or an unrelated site.
WELCOME_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "WELCOME STATUS", "welcome.status"),
    MenuOption("2", "SET AND APPLY MESSAGE", "welcome.set"),
    MenuOption("3", "PREVIEW MESSAGE", "welcome.preview"),
    MenuOption("4", "DISABLE BANNER", "welcome.disable", "Keeps the saved message"),
    MenuOption("5", "CLEAR SAVED MESSAGE", "welcome.clear"),
    BACK,
)

#: The relay is one long-running unit, not a timer. It is installed separately
#: from the collection and expiry timers so a failed relay cannot stop accounting.
RELAY_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "RELAY STATUS", "relay.status", "Unit, socket and target"),
    MenuOption("2", "INSTALL / UPDATE RELAY", "relay.install", "Write and start the unit"),
    MenuOption("3", "RESTART RELAY", "relay.restart", "Restart and verify the listener"),
    MenuOption("4", "CHANGE PUBLIC PORT", "relay.port", "Rewrite, restart and verify the port"),
    MenuOption("5", "REMOVE RELAY", "relay.remove", "Stop and remove the unit"),
    MenuOption("6", "SSHD RELAY LISTENER", "relay.ws", "The second sshd port the relay targets"),
    MenuOption("7", "ADD RELAY LISTENER", "relay.ws_add", "Validate and reload sshd"),
    MenuOption("8", "REMOVE RELAY LISTENER", "relay.ws_remove", "Leave direct SSH alone"),
    BACK,
)

#: Administrator administration. Every operation is authorized in the backend;
#: a viewer sees the list but is refused a change.
ADMIN_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "LIST ADMINISTRATORS", "admin.list"),
    MenuOption("2", "ADD ADMINISTRATOR", "admin.add"),
    MenuOption("3", "CHANGE PASSWORD", "admin.password"),
    MenuOption("4", "CHANGE ROLE", "admin.role"),
    MenuOption("5", "DISABLE ADMINISTRATOR", "admin.disable"),
    MenuOption("6", "ENABLE ADMINISTRATOR", "admin.enable"),
    MenuOption("7", "REMOVE ADMINISTRATOR", "admin.remove"),
    MenuOption("8", "LOGIN STATUS", "admin.status"),
    BACK,
)

#: Automation controls live below More Actions so the daily dashboard stays a
#: dashboard. Every entry calls the same command as the CLI.
MAINTENANCE_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "AUTOMATION STATUS", "automation.status", "Timers, last runs and expiry queue"),
    MenuOption("2", "ENABLE AUTOMATIC SAMPLING", "automation.enable"),
    MenuOption("3", "DISABLE AUTOMATIC SAMPLING", "automation.disable", "Stops the sampler timer"),
    MenuOption("4", "CHANGE SAMPLING INTERVAL", "automation.interval"),
    MenuOption("5", "RUN SAMPLING NOW", "automation.sample", "Measure and enforce quotas"),
    MenuOption("6", "VIEW SAMPLING HISTORY", "automation.history"),
    MenuOption("7", "INSTALL / UPDATE TIMERS", "automation.install"),
    MenuOption("8", "REMOVE TIMERS", "automation.remove", "Keeps the database and accounts"),
    MenuOption("9", "RUN EXPIRY SWEEP NOW", "automation.expire"),
    MenuOption("10", "RUN HEALTH CHECK NOW", "automation.health", "Records the result"),
    BACK,
)

#: Backup and restore live in one submenu so the main menu stays short and the
#: destructive restore is one deliberate step away.
BACKUP_MENU: tuple[MenuOption, ...] = (
    MenuOption("1", "CREATE BACKUP", "backup.create", "Database, configuration and credentials"),
    MenuOption("2", "LIST BACKUPS", "backup.list"),
    MenuOption("3", "VERIFY A BACKUP", "backup.verify", "Checksums and database integrity"),
    MenuOption("4", "RESTORE A BACKUP", "backup.restore", "Keeps a safety copy first"),
    MenuOption("5", "BACKUP STATUS", "backup.status"),
    BACK,
)

#: The main menu plus the letter shortcut printed under it.
MAIN_WITH_MORE: tuple[MenuOption, ...] = (*MAIN_MENU, MORE_ACTIONS)


def find(options: tuple[MenuOption, ...], choice: str) -> MenuOption | None:
    """Look up a menu option by what the operator typed.

    Accepts ``7`` and ``07`` for a numbered option, and is case insensitive for
    the letter shortcuts.
    """
    text = (choice or "").strip()
    if not text:
        return None
    for option in options:
        if option.key == text:
            return option
        if option.numbered and text.isdigit() and int(text) == int(option.key):
            return option
        if not option.numbered and text.upper() == option.key:
            return option
    return None


def labels(options: tuple[MenuOption, ...]) -> tuple[str, ...]:
    """One line per option, with the Cyber-Blue emoji label."""
    return tuple(option.labelled() for option in options)
