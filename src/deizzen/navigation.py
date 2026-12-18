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
    return tuple(option.render() for option in options)
