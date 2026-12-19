"""Command line interface.

The CLI is a thin layer: parse arguments, build an :class:`~deizzen.commands.
AppContext`, call one operation and print the result. Every operation lives in
:mod:`deizzen.commands` so the menu and the CLI stay identical in behaviour.

Passwords are never accepted on the command line. They are read from a prompt or
from standard input, so they cannot leak through the process table or a shell
history file.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, console
from .auth import SESSION_TTL, Role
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
    dashboard_text,
    delete_proxy_account,
    delete_ssh_account,
    diagnostics_report,
    disconnect_proxy_account,
    domain_check,
    domain_set,
    domain_show,
    dropbear_install,
    dropbear_remove,
    dropbear_restart,
    dropbear_set_port,
    dropbear_status_text,
    export_proxy_config,
    integration_plan_text,
    list_admins,
    list_backups,
    list_proxy_accounts,
    list_ssh_accounts,
    login,
    login_status,
    logout,
    migrate,
    migration_status,
    nginx_apply,
    nginx_remove,
    nginx_status_text,
    port_report,
    prompt_password,
    provision_xray_download,
    provision_xray_engine,
    read_password_from_stdin,
    recent_audit,
    recent_operations,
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
    tls_issue,
    tls_renew,
    tls_status_text,
    verify_backup,
    welcome_clear,
    welcome_disable,
    welcome_preview,
    welcome_set,
    welcome_status_text,
    xray_setup,
    xray_status_text,
    xray_uninstall,
    xray_verify,
)
from .errors import DeizzenError, ValidationError
from .logsetup import configure_logging
from .models import AccountStatus, Protocol

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAILED_CHECKS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deizzen",
        description="DEIZZEN VPS management system",
        epilog="Run 'deizzen <command> --help' for details on one command.",
    )
    parser.add_argument("--config", type=Path, help="path to deizzen.yaml")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show the host commands an operation would run without executing them",
    )
    parser.add_argument("--verbose", action="store_true", help="more log output on stderr")
    parser.add_argument("--version", action="version", version=f"deizzen {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="show the server dashboard")
    subparsers.add_parser("menu", help="open the interactive management menu")

    subparsers.add_parser("diagnose", help="run read-only health checks")
    subparsers.add_parser("sessions", help="show SSH and Xray sessions that are online now")

    disconnect = subparsers.add_parser(
        "disconnect", help="close the established sessions of one proxy account"
    )
    disconnect.add_argument("username")
    disconnect.add_argument("--protocol", choices=["trojan", "vless", "vmess"], required=True)
    disconnect.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    create = subparsers.add_parser("create", help="create an account")
    create_subparsers = create.add_subparsers(dest="protocol", required=True)
    create_ssh = create_subparsers.add_parser("ssh", help="create an SSH account")
    create_ssh.add_argument("--username", "-u", required=True)
    create_ssh.add_argument(
        "--expiry",
        "-e",
        required=True,
        help="expiry date (YYYY-MM-DD) or period (30d, 4w, 6m)",
    )
    create_ssh.add_argument("--quota", "-q", default="unlimited", help="traffic quota, e.g. 100G")
    create_ssh.add_argument("--notes", default="", help="administrative note")
    create_ssh.add_argument(
        "--max-connections",
        "-c",
        default="unlimited",
        help="simultaneous login limit enforced by PAM maxlogins (0 for unlimited)",
    )
    create_ssh.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
    )
    for name, label in (
        ("trojan", "Trojan"),
        ("vless", "VLESS"),
        ("vmess", "VMess"),
    ):
        proxy = create_subparsers.add_parser(name, help=f"create a {label} account")
        proxy.add_argument("--username", "-u", required=True, help="account label")
        proxy.add_argument(
            "--expiry",
            "-e",
            required=True,
            help="expiry date (YYYY-MM-DD) or period (30d, 4w, 6m)",
        )
        proxy.add_argument("--quota", "-q", default="unlimited", help="traffic quota, e.g. 100G")
        proxy.add_argument("--notes", default="", help="administrative note")
        if name == "trojan":
            proxy.add_argument(
                "--password-stdin",
                action="store_true",
                help="read the Trojan password from standard input instead of prompting",
            )

    listing = subparsers.add_parser("list", help="list accounts")
    listing.add_argument("protocol", choices=["ssh", "trojan", "vless", "vmess"])
    listing.add_argument(
        "--status",
        choices=[status.value for status in AccountStatus],
        help="only show accounts in this status",
    )

    show = subparsers.add_parser("show", help="show one account in detail")
    show.add_argument("username")
    show.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")

    client_config = subparsers.add_parser(
        "client-config", help="generate or save a proxy client configuration file"
    )
    client_config.add_argument("username")
    client_config.add_argument("--protocol", choices=["trojan", "vless", "vmess"], required=True)
    client_config.add_argument("--output", type=Path, help="write the JSON file to this path")
    client_config.add_argument("--force", action="store_true", help="replace an existing file")
    client_config.add_argument(
        "--socks-port",
        type=int,
        default=10808,
        help="local SOCKS port in the generated file (default: 10808)",
    )

    renew = subparsers.add_parser("renew", help="extend an account expiry")
    renew.add_argument("username")
    renew.add_argument("--expiry", "-e", required=True)
    renew.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")

    suspend = subparsers.add_parser("suspend", help="disable an account")
    suspend.add_argument("username")
    suspend.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")

    activate = subparsers.add_parser("activate", help="re-enable an account")
    activate.add_argument("username")
    activate.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")

    password = subparsers.add_parser("passwd", help="set a new password")
    password.add_argument("username")
    password.add_argument("--password-stdin", action="store_true")

    delete = subparsers.add_parser("delete", help="remove an account")
    delete.add_argument("username")
    delete.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")
    delete.add_argument(
        "--keep-home", action="store_true", help="keep the home directory on the host"
    )
    delete.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    expire = subparsers.add_parser(
        "expire", help="revoke access for expired accounts (safe to repeat)"
    )
    expire.add_argument(
        "--scheduled",
        action="store_true",
        help="record this run as timer-triggered (used by the systemd unit)",
    )

    health = subparsers.add_parser("health", help="run read-only diagnostics and record the run")
    health.add_argument(
        "--scheduled",
        action="store_true",
        help="record this run as timer-triggered (used by the systemd unit)",
    )

    limits = subparsers.add_parser(
        "limits", help="show or change per-account simultaneous login limits"
    )
    limits.add_argument("username", nargs="?", help="account to change; omit to list limits")
    limits_group = limits.add_mutually_exclusive_group()
    limits_group.add_argument(
        "--max",
        dest="max_connections",
        type=int,
        help="new limit (1-1000); 0 removes it, like --unlimited",
    )
    limits_group.add_argument(
        "--unlimited", action="store_true", help="remove the limit for this account"
    )

    domain = subparsers.add_parser("domain", help="show or set the primary domain")
    domain_subparsers = domain.add_subparsers(dest="action", required=True)
    domain_subparsers.add_parser("show", help="show the configured primary domain")
    domain_set_parser = domain_subparsers.add_parser("set", help="set the primary domain")
    domain_set_parser.add_argument("domain")
    domain_subparsers.add_parser("check", help="resolve the configured domain and compare it")

    ports = subparsers.add_parser("ports", help="report listening ports without changing them")
    ports.add_argument("action", choices=["check"], nargs="?", default="check")

    dropbear_parser = subparsers.add_parser(
        "dropbear", help="inspect or manage the second SSH daemon (Dropbear)"
    )
    dropbear_subparsers = dropbear_parser.add_subparsers(dest="action", required=True)
    dropbear_subparsers.add_parser("status", help="show the unit, listener, key and limits")
    dropbear_subparsers.add_parser(
        "install", help="create the host key, write, enable and start the managed unit"
    )
    dropbear_subparsers.add_parser("restart", help="restart and verify the Dropbear listener")
    dropbear_port_parser = dropbear_subparsers.add_parser(
        "set-port", help="change the Dropbear port with rollback"
    )
    dropbear_port_parser.add_argument("port", type=int)
    dropbear_remove_parser = dropbear_subparsers.add_parser(
        "remove", help="stop and remove the managed unit, keeping keys and accounts"
    )
    dropbear_remove_parser.add_argument("--yes", action="store_true", help="do not ask")

    relay_parser = subparsers.add_parser(
        "relay", help="inspect, install or remove the SSH-WebSocket relay"
    )
    relay_subparsers = relay_parser.add_subparsers(dest="action", required=True)
    relay_subparsers.add_parser("status", help="show the relay unit and listening socket")
    relay_subparsers.add_parser(
        "install", help="write, enable and start the DEIZZEN-owned relay unit"
    )
    relay_subparsers.add_parser("restart", help="restart the relay and verify its listener")
    relay_remove_parser = relay_subparsers.add_parser(
        "remove", help="stop and remove the relay unit, keeping accounts and usage"
    )
    relay_remove_parser.add_argument("--yes", action="store_true", help="do not ask")
    relay_port_parser = relay_subparsers.add_parser(
        "set-port", help="change the public SSH-WS port with rollback"
    )
    relay_port_parser.add_argument("port", type=int)
    relay_configure_parser = relay_subparsers.add_parser(
        "configure",
        help="set the public/listener ports, bind address and WebSocket path in one change",
    )
    relay_configure_parser.add_argument("--port", type=int, help="public SSH-WS port")
    relay_configure_parser.add_argument(
        "--listener-port", type=int, help="loopback sshd listener the relay forwards to"
    )
    relay_configure_parser.add_argument("--bind", help="relay bind address, e.g. 0.0.0.0")
    relay_configure_parser.add_argument("--path", help="WebSocket path, e.g. /orbit")

    ssh_port_parser = subparsers.add_parser(
        "ssh-port", help="inspect or change the SSH listener port safely"
    )
    ssh_port_subparsers = ssh_port_parser.add_subparsers(dest="action", required=True)
    ssh_port_subparsers.add_parser("status", help="show the configured port, service and listener")
    ssh_port_set_parser = ssh_port_subparsers.add_parser(
        "set", help="validate, apply and verify a new SSH port with rollback"
    )
    ssh_port_set_parser.add_argument("port", type=int)
    ssh_port_set_parser.add_argument(
        "--yes", action="store_true", help="confirm the change without a prompt"
    )
    ssh_port_subparsers.add_parser(
        "ws-status", help="show the dedicated SSH-WebSocket sshd listener"
    )
    ssh_port_ws_add = ssh_port_subparsers.add_parser(
        "ws-add", help="add the dedicated loopback sshd listener used by the relay"
    )
    ssh_port_ws_add.add_argument("port", type=int)
    ssh_port_ws_add.add_argument(
        "--yes", action="store_true", help="confirm the sshd reload without a prompt"
    )
    ssh_port_ws_remove = ssh_port_subparsers.add_parser(
        "ws-remove", help="remove only the DEIZZEN-managed relay listener"
    )
    ssh_port_ws_remove.add_argument(
        "--yes", action="store_true", help="confirm the sshd reload without a prompt"
    )

    welcome = subparsers.add_parser("welcome", help="manage the static SSH login banner")
    welcome_subparsers = welcome.add_subparsers(dest="action", required=True)
    welcome_subparsers.add_parser("status", help="show the configured and effective banner")
    welcome_preview_parser = welcome_subparsers.add_parser(
        "preview", help="render the saved message, or one supplied here"
    )
    _add_welcome_text_arguments(welcome_preview_parser)
    welcome_set_parser = welcome_subparsers.add_parser(
        "set", help="validate the banner, apply it to sshd and save the message"
    )
    _add_welcome_text_arguments(welcome_set_parser, required=True)
    welcome_subparsers.add_parser("disable", help="remove the managed banner, keeping the message")
    welcome_clear_parser = welcome_subparsers.add_parser(
        "clear", help="remove the managed banner and forget the saved message"
    )
    welcome_clear_parser.add_argument("--yes", action="store_true", help="do not ask")

    nginx = subparsers.add_parser("nginx", help="manage the optional Nginx TLS front end")
    nginx_subparsers = nginx.add_subparsers(dest="action", required=True)
    nginx_subparsers.add_parser("status", help="show the managed site, service and TLS state")
    nginx_subparsers.add_parser(
        "apply", help="write, validate, include-check and reload the managed site"
    )
    nginx_subparsers.add_parser("remove", help="remove the managed site and reload Nginx")

    tls = subparsers.add_parser("tls", help="inspect, issue or renew a TLS certificate")
    tls_subparsers = tls.add_subparsers(dest="action", required=True)
    tls_subparsers.add_parser("status", help="show dates, key match and chain state")
    tls_issue_parser = tls_subparsers.add_parser(
        "issue", help="request a certificate through certbot (webroot or standalone)"
    )
    tls_issue_parser.add_argument("--domain", help="defaults to the configured primary domain")
    tls_issue_parser.add_argument("--email", required=True, help="ACME account email")
    tls_issue_parser.add_argument("--webroot", type=Path, help="served webroot for HTTP-01")
    tls_issue_parser.add_argument(
        "--standalone",
        action="store_true",
        help="let certbot bind port 80 itself; requires the port to be free",
    )
    tls_issue_parser.add_argument("--services", choices=["both", "nginx", "xray"], default="both")
    tls_issue_parser.add_argument(
        "--staging", action="store_true", help="use the ACME staging directory for a test"
    )
    tls_renew_parser = tls_subparsers.add_parser(
        "renew", help="renew one certificate through certbot and redeploy it"
    )
    tls_renew_parser.add_argument("--domain", help="defaults to the configured primary domain")
    tls_renew_parser.add_argument("--services", choices=["both", "nginx", "xray"], default="both")

    traffic_usage = subparsers.add_parser(
        "usage", help="per-account bandwidth usage, sampling and quotas"
    )
    usage_subparsers = traffic_usage.add_subparsers(dest="action")
    usage_show = usage_subparsers.add_parser(
        "show", help="measured usage for every account, or for one account"
    )
    usage_show.add_argument("username", nargs="?")
    usage_show.add_argument(
        "--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh"
    )
    usage_sample = usage_subparsers.add_parser(
        "sample", help="take a usage sample and lock accounts over their quota"
    )
    usage_sample.add_argument(
        "--no-enforce",
        action="store_true",
        help="only record the measurement; do not lock accounts over quota",
    )
    usage_sample.add_argument(
        "--scheduled",
        action="store_true",
        help="record this run as timer-triggered (used by the systemd unit)",
    )
    usage_set = usage_subparsers.add_parser("set", help="change one account's bandwidth quota")
    usage_set.add_argument("username")
    usage_set.add_argument("quota", help="quota such as 50G, or 'unlimited'")
    usage_set.add_argument("--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh")
    usage_reset = usage_subparsers.add_parser(
        "reset", help="clear one account's quota counters, keeping the history"
    )
    usage_reset.add_argument("username")
    usage_reset.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    usage_reset.add_argument(
        "--protocol", choices=["ssh", "trojan", "vless", "vmess"], default="ssh"
    )

    schedule = subparsers.add_parser(
        "schedule", help="inspect, install or change automatic sampling and expiry timers"
    )
    schedule_subparsers = schedule.add_subparsers(dest="action", required=True)
    schedule_subparsers.add_parser("status", help="show timers, settings and recent runs")
    schedule_subparsers.add_parser(
        "install", help="write the DEIZZEN systemd units and enable the timers"
    )
    schedule_remove_parser = schedule_subparsers.add_parser(
        "remove", help="stop and remove the DEIZZEN timers, keeping all data"
    )
    schedule_remove_parser.add_argument("--yes", action="store_true", help="do not ask")
    schedule_disable_parser = schedule_subparsers.add_parser(
        "disable", help="stop automatic sampling"
    )
    schedule_disable_parser.add_argument("--yes", action="store_true", help="do not ask")
    schedule_subparsers.add_parser("enable", help="start automatic sampling")
    schedule_interval = schedule_subparsers.add_parser(
        "interval", help="change the sampling interval (15s, 30s, 1m, 5m, 1h)"
    )
    schedule_interval.add_argument("interval", help="for example 60, 60s, 5m or 1h")

    xray = subparsers.add_parser("xray", help="inspect or set up the Xray engine")
    xray_subparsers = xray.add_subparsers(dest="action", required=True)
    xray_subparsers.add_parser("status", help="show the engine, API and managed inbounds")
    xray_subparsers.add_parser(
        "verify", help="check the engine, service, configuration and statistics API"
    )
    xray_setup_parser = xray_subparsers.add_parser(
        "setup", help="add a managed inbound (explicit administrator action)"
    )
    xray_setup_parser.add_argument("protocol", choices=["trojan", "vless", "vmess"])
    xray_setup_parser.add_argument(
        "--port",
        type=int,
        help="listen on this port instead of xray_<protocol>_port (written to deizzen.yaml)",
    )
    xray_setup_parser.add_argument(
        "--restart",
        action="store_true",
        help="restart the configured Xray unit even when it is not running",
    )
    xray_uninstall_parser = xray_subparsers.add_parser(
        "uninstall", help="stop and remove only the DEIZZEN-managed Xray unit"
    )
    xray_uninstall_parser.add_argument("--yes", action="store_true", help="do not ask")

    provision = subparsers.add_parser(
        "provision", help="inspect and provision the production integrations"
    )
    provision_subparsers = provision.add_subparsers(dest="action", required=True)
    provision_subparsers.add_parser(
        "plan", help="read-only component, listener, port and certificate plan"
    )
    provision_xray_parser = provision_subparsers.add_parser(
        "xray", help="install a checksum-verified Xray binary and managed unit"
    )
    source = provision_xray_parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path, help="reviewed Xray release zip")
    source.add_argument(
        "--download",
        action="store_true",
        help="download the pinned release from the official GitHub release page",
    )
    provision_xray_parser.add_argument(
        "--version",
        default="",
        help="release tag for --download (default: the pinned, reviewed version)",
    )
    provision_xray_parser.add_argument("--sha256", help="SHA-256 of the release zip")
    provision_xray_parser.add_argument(
        "--no-unit", action="store_true", help="install the binary only; do not create a unit"
    )
    provision_xray_parser.add_argument(
        "--force", action="store_true", help="replace an existing binary with a different digest"
    )
    provision_tls_parser = provision_subparsers.add_parser(
        "tls", help="find or apply an existing certificate pair"
    )
    provision_tls_parser.add_argument("--cert", type=Path, help="certificate/full chain PEM")
    provision_tls_parser.add_argument("--key", type=Path, help="private key PEM")
    provision_tls_parser.add_argument(
        "--service", choices=["both", "nginx", "xray"], default="both"
    )
    provision_tls_parser.add_argument(
        "--restart", action="store_true", help="restart the managed Xray unit after applying"
    )

    setup = subparsers.add_parser(
        "setup",
        help="configure Xray, TLS, the relay, UDP gateway, Nginx, Dropbear and timers",
    )
    setup.add_argument(
        "--all", action="store_true", help="Xray, relay, UDP gateway, Nginx, Dropbear and timers"
    )
    setup.add_argument("--xray", action="store_true", help="install/verify managed Xray inbounds")
    setup.add_argument("--relay", action="store_true", help="add the relay sshd listener and unit")
    setup.add_argument(
        "--dropbear", action="store_true", help="install the managed second SSH daemon"
    )
    setup.add_argument("--schedule", action="store_true", help="install the systemd timers")
    setup.add_argument(
        "--installer",
        action="store_true",
        help="root installer authorization (set by scripts/install.sh; audited as root)",
    )
    setup.add_argument("--tls-cert", type=Path, help="existing certificate/full chain PEM")
    setup.add_argument("--tls-key", type=Path, help="private key matching --tls-cert")
    setup.add_argument("--acme-email", help="issue a certificate with certbot using this account")
    setup.add_argument("--acme-webroot", type=Path, help="served webroot for the HTTP-01 challenge")
    setup.add_argument(
        "--acme-standalone",
        action="store_true",
        help="let certbot bind port 80; requires it to be free",
    )

    database = subparsers.add_parser("db", help="database maintenance")
    database_subparsers = database.add_subparsers(dest="action", required=True)
    database_subparsers.add_parser("migrate", help="apply pending schema migrations")
    database_subparsers.add_parser("status", help="show the schema version")

    backup = subparsers.add_parser("backup", help="create, verify or restore a backup")
    backup_subparsers = backup.add_subparsers(dest="action", required=True)
    backup_create = backup_subparsers.add_parser(
        "create", help="archive the database, configuration, credentials and managed files"
    )
    backup_create.add_argument("--label", default="", help="free-text note stored in the manifest")
    backup_create.add_argument(
        "--no-secrets",
        action="store_true",
        help="leave the root-only protocol credential store out of the archive",
    )
    backup_subparsers.add_parser("list", help="list backups and their verification state")
    backup_verify = backup_subparsers.add_parser(
        "verify", help="check the checksum, manifest and every archived file"
    )
    backup_verify.add_argument("archive", nargs="?", help="archive path or ID; default is latest")
    backup_restore = backup_subparsers.add_parser(
        "restore", help="verify an archive and restore it, keeping a safety copy"
    )
    backup_restore.add_argument("archive", nargs="?", help="archive path or ID; default is latest")
    backup_restore.add_argument(
        "--database-only",
        action="store_true",
        help="restore only the database and keep the current configuration and credentials",
    )
    backup_restore.add_argument(
        "--no-safety", action="store_true", help="do not take a safety backup first"
    )
    backup_restore.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    login_parser = subparsers.add_parser("login", help="start an administrator session")
    login_parser.add_argument("--username", "-u", help="administrator name; prompted when omitted")
    login_parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
    )
    subparsers.add_parser("logout", help="end the administrator session for this actor")
    whoami_parser = subparsers.add_parser("whoami", help="show the active administrator session")
    whoami_parser.add_argument(
        "--check",
        action="store_true",
        help="exit 0 when component setup is authorized, 2 when a login is required",
    )

    admin = subparsers.add_parser("admin", help="manage DEIZZEN administrators and roles")
    admin_subparsers = admin.add_subparsers(dest="action", required=True)
    admin_subparsers.add_parser("list", help="list administrators")
    admin_add_parser = admin_subparsers.add_parser(
        "add", help="create an administrator (the first one bootstraps the model)"
    )
    admin_add_parser.add_argument("username")
    admin_add_parser.add_argument(
        "--role", choices=[role.value for role in Role], default="operator"
    )
    admin_add_parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
    )
    admin_remove_parser = admin_subparsers.add_parser("remove", help="delete an administrator")
    admin_remove_parser.add_argument("username")
    admin_remove_parser.add_argument("--yes", action="store_true", help="do not ask")
    admin_role_parser = admin_subparsers.add_parser("role", help="change an administrator's role")
    admin_role_parser.add_argument("username")
    admin_role_parser.add_argument("role", choices=[role.value for role in Role])
    admin_password_parser = admin_subparsers.add_parser(
        "passwd", help="change an administrator's password"
    )
    admin_password_parser.add_argument("username")
    admin_password_parser.add_argument("--password-stdin", action="store_true")
    for name, label in (("disable", "disable"), ("enable", "enable")):
        parser_for_state = admin_subparsers.add_parser(name, help=f"{label} an administrator")
        parser_for_state.add_argument("username")

    audit = subparsers.add_parser("audit", help="show recent administrative actions")
    audit.add_argument("--limit", type=int, default=20)
    audit.add_argument(
        "--operations",
        action="store_true",
        help="show account operations (one row per attempt) instead of audit events",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(verbose=args.verbose)
    try:
        context = AppContext.build(config_path=args.config, dry_run=args.dry_run)
        # File logging needs the resolved configuration, so it is configured
        # once the context exists; the console handler is already in place.
        configure_logging(
            application_log=context.config.paths.application_log,
            audit_log=context.config.paths.audit_log,
            verbose=args.verbose,
        )
        installer_mode = bool(getattr(args, "installer", False)) or (
            os.environ.get("DEIZZEN_INSTALLER") == "1"
        )
        if installer_mode:
            if not hasattr(os, "geteuid") or os.geteuid() != 0:
                raise DeizzenError("installer mode requires root")
            # scripts/install.sh runs as root. Its work is audited as root; a
            # normal root shell can still use the same narrow path, but the
            # administrator role model remains the gate for non-installer runs.
            context.actor = "root"
            context.service_mode = True
        if getattr(args, "scheduled", False) and os.environ.get("DEIZZEN_SERVICE") == "1":
            # Only the root-owned unit sets this marker; a manual --scheduled
            # run still has to pass the administrator check.
            context.service_mode = True
        return _dispatch(parser, args, context)
    except DeizzenError as exc:
        print(f"deizzen: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        print("\ninterrupted", file=sys.stderr)
        return EXIT_ERROR


def _print_dry_run_notice(context: AppContext) -> None:
    """Report a dry run honestly: nothing changed, and these are the commands."""
    print("DRY RUN: no change was made to the host or the database.")
    for command in context.service().last_commands:
        print(f"  would run: {command}")


def _dispatch_usage(args: argparse.Namespace, context: AppContext) -> int:
    action = args.action or "show"
    if action == "show":
        from .screens import account_usage_screen, bandwidth_screen

        username = getattr(args, "username", None)
        protocol = Protocol(getattr(args, "protocol", "ssh"))
        if username:
            print(
                account_usage_screen(
                    context, username, protocol=protocol, width=console.terminal_width()
                )
            )
        else:
            print(bandwidth_screen(context, width=console.terminal_width()))
        return EXIT_OK
    if action == "sample":
        print(
            collect_usage(
                context,
                enforce=not args.no_enforce,
                trigger="timer" if getattr(args, "scheduled", False) else "manual",
            ).summary()
        )
        if context.dry_run:
            _print_dry_run_notice(context)
        return EXIT_OK
    if action == "set":
        account = set_account_quota(
            context, args.username, args.quota, protocol=Protocol(args.protocol)
        )
        print(f"{account.username}: quota {account.quota_label}")
        if account.status is AccountStatus.SUSPENDED:
            print("The account is still suspended; run 'deizzen activate' to restore login.")
        return EXIT_OK
    if action == "reset":
        if not context.dry_run and not args.yes:
            try:
                answer = input(
                    f"Reset the bandwidth counters of {args.username}? "
                    "The daily history is kept. [y/N] "
                )
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        account = reset_account_usage(context, args.username, protocol=Protocol(args.protocol))
        print(f"{account.username}: quota usage cleared")
        if account.status is AccountStatus.SUSPENDED:
            print("The account is still suspended; run 'deizzen activate' to restore login.")
        return EXIT_OK
    raise ValidationError(f"unknown usage action {action!r}")


def _dispatch_schedule(args: argparse.Namespace, context: AppContext) -> int:
    from .screens import maintenance_screen

    action = args.action
    if action == "status":
        print(maintenance_screen(context, width=console.terminal_width()))
        return EXIT_OK
    if action == "install":
        print(schedule_install(context))
        return EXIT_OK
    if action in {"remove", "disable"} and not context.dry_run and not args.yes:
        question = (
            "Remove the DEIZZEN timers? Accounts and usage history are kept. [y/N] "
            if action == "remove"
            else "Disable automatic sampling? Stored usage is kept. [y/N] "
        )
        try:
            answer = input(question)
        except EOFError:
            print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
            return EXIT_ERROR
        if answer.strip().lower() not in {"y", "yes"}:
            print("cancelled")
            return EXIT_ERROR
    if action == "remove":
        print(schedule_remove(context))
        return EXIT_OK
    if action == "enable":
        print(schedule_set_enabled(context, True))
        return EXIT_OK
    if action == "disable":
        print(schedule_set_enabled(context, False))
        return EXIT_OK
    if action == "interval":
        print(schedule_set_interval(context, args.interval))
        return EXIT_OK
    raise ValidationError(f"unknown schedule action {action!r}")


def _prompt_secret() -> str:
    import getpass

    try:
        return getpass.getpass("Password: ")
    except EOFError:
        raise ValidationError("no password was entered") from None


def _dispatch_admin(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "list":
        print(list_admins(context))
        return EXIT_OK
    if args.action == "add":
        password = (
            read_password_from_stdin() if args.password_stdin else prompt_password(args.username)
        )
        admin = add_admin(context, args.username, args.role, password)
        print(f"{admin.username}: {admin.role.value}")
        print("Create a session with 'deizzen login' before the next privileged action.")
        return EXIT_OK
    if args.action == "passwd":
        password = (
            read_password_from_stdin() if args.password_stdin else prompt_password(args.username)
        )
        admin = change_admin_password(context, args.username, password)
        print(f"{admin.username}: password updated")
        return EXIT_OK
    if args.action == "role":
        admin = set_admin_role(context, args.username, args.role)
        print(f"{admin.username}: {admin.role.value}")
        return EXIT_OK
    if args.action in {"disable", "enable"}:
        admin = set_admin_disabled(context, args.username, args.action == "disable")
        print(f"{admin.username}: {'disabled' if admin.disabled else 'enabled'}")
        return EXIT_OK
    if args.action == "remove":
        if not context.dry_run and not args.yes:
            try:
                answer = input(f"Remove administrator {args.username}? [y/N] ")
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        remove_admin(context, args.username)
        print(f"{args.username}: removed")
        return EXIT_OK
    return EXIT_ERROR


def _dispatch_backup(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "create":
        result = create_backup(context, label=args.label, include_secrets=not args.no_secrets)
        if isinstance(result, str):
            print(result)
            return EXIT_OK
        print("Backup written.")
        print(f"  archive : {result.entry.path}")
        print(f"  checksum: {result.entry.checksum}")
        print(f"  files   : {len(result.included)}")
        print(f"  secrets : {'included' if result.entry.includes_secrets else 'not included'}")
        for note in result.notes:
            print(f"  note    : {note}")
        return EXIT_OK
    if args.action == "list":
        print(list_backups(context))
        return EXIT_OK
    if args.action == "verify":
        verification = verify_backup(context, args.archive)
        print(verification.summary())
        return EXIT_OK
    if args.action == "restore":
        if not context.dry_run and not args.yes:
            entry = backup_entry(context, args.archive)
            scope = (
                "the database only"
                if args.database_only
                else "the database, configuration, credentials and Xray configuration"
            )
            question = f"Restore {entry.path.name} over {scope}? [y/N] "
            try:
                answer = input(question)
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        restored = restore_backup(
            context,
            args.archive,
            database_only=args.database_only,
            safety=not args.no_safety,
        )
        print(restored if isinstance(restored, str) else restored.summary())
        return EXIT_OK
    return EXIT_ERROR


def _add_welcome_text_arguments(parser: argparse.ArgumentParser, *, required: bool = False) -> None:
    group = parser.add_mutually_exclusive_group(required=required)
    group.add_argument("--text", help="welcome text; use {server} and {domain} placeholders")
    group.add_argument(
        "--file",
        type=Path,
        help="read the welcome text from a file (use '-' for standard input)",
    )


def _welcome_text(args: argparse.Namespace) -> str | None:
    text = getattr(args, "text", None)
    if text is not None:
        return str(text)
    source = getattr(args, "file", None)
    if source is None:
        return None
    if str(source) == "-":
        return sys.stdin.read()
    try:
        return Path(source).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError(f"cannot read {source}: {exc}") from exc


def _dispatch_nginx(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "status":
        print(nginx_status_text(context))
        return EXIT_OK
    if args.action == "apply":
        print(nginx_apply(context))
        print(nginx_status_text(context))
        return EXIT_OK
    if args.action == "remove":
        print(nginx_remove(context))
        return EXIT_OK
    raise ValidationError(f"unknown nginx action {args.action!r}")


def _dispatch_welcome(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "status":
        print(welcome_status_text(context))
        return EXIT_OK
    if args.action == "preview":
        print(welcome_preview(context, _welcome_text(args)))
        return EXIT_OK
    if args.action == "set":
        text = _welcome_text(args)
        if text is None:  # pragma: no cover - argparse requires one
            raise ValidationError("pass --text or --file")
        print(welcome_set(context, text))
        return EXIT_OK
    if args.action == "disable":
        print(welcome_disable(context))
        return EXIT_OK
    if args.action == "clear":
        if not context.dry_run and not args.yes:
            try:
                answer = input("Remove the managed SSH banner and clear the saved message? [y/N] ")
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        print(welcome_clear(context))
        return EXIT_OK
    raise ValidationError(f"unknown welcome action {args.action!r}")


def _dispatch_dropbear(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "status":
        print(dropbear_status_text(context))
        return EXIT_OK
    if args.action == "install":
        print(dropbear_install(context))
        return EXIT_OK
    if args.action == "restart":
        print(dropbear_restart(context))
        return EXIT_OK
    if args.action == "set-port":
        print(dropbear_set_port(context, str(args.port)))
        return EXIT_OK
    if args.action == "remove":
        if not context.dry_run and not args.yes:
            try:
                answer = input(
                    "Stop and remove the DEIZZEN Dropbear unit? Host keys, accounts and "
                    "usage records are kept. [y/N] "
                )
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        print(dropbear_remove(context))
        return EXIT_OK
    raise ValidationError(f"unknown dropbear action {args.action!r}")


def _dispatch_relay(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "status":
        print(relay_status_text(context))
        return EXIT_OK
    if args.action == "install":
        print(relay_install(context))
        return EXIT_OK
    if args.action == "restart":
        print(relay_restart(context))
        return EXIT_OK
    if args.action == "set-port":
        print(relay_set_port(context, str(args.port)))
        return EXIT_OK
    if args.action == "configure":
        print(
            relay_configure(
                context,
                port=args.port,
                listener_port=args.listener_port,
                bind=args.bind,
                path=args.path,
            )
        )
        return EXIT_OK
    if args.action == "remove":
        if not context.dry_run and not args.yes:
            try:
                answer = input(
                    "Stop and remove the DEIZZEN SSH-WebSocket relay? Accounts and "
                    "usage records are kept. [y/N] "
                )
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        print(relay_remove(context))
        return EXIT_OK
    raise ValidationError(f"unknown relay action {args.action!r}")


def _dispatch_ssh_port(args: argparse.Namespace, context: AppContext) -> int:
    if args.action == "status":
        print(ssh_port_status_text(context))
        return EXIT_OK
    if args.action == "ws-status":
        print(ssh_ws_listener_status_text(context))
        return EXIT_OK
    if args.action == "ws-add":
        if not context.dry_run and not args.yes:
            print(
                "deizzen: adding a second sshd listener reloads SSH; re-run with --yes "
                "after confirming the port is free.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(ssh_ws_listener_add(context, str(args.port)))
        return EXIT_OK
    if args.action == "ws-remove":
        if not context.dry_run and not args.yes:
            print(
                "deizzen: removing the relay listener reloads SSH; re-run with --yes.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(ssh_ws_listener_remove(context))
        return EXIT_OK
    if args.action == "set":
        if not context.dry_run and not args.yes:
            print(
                "deizzen: changing the SSH port can interrupt access; re-run with --yes "
                "after confirming the new port is open in the firewall.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(ssh_set_port(context, str(args.port)))
        return EXIT_OK
    raise ValidationError(f"unknown ssh-port action {args.action!r}")


def _dispatch(
    parser: argparse.ArgumentParser, args: argparse.Namespace, context: AppContext
) -> int:
    if args.command == "menu":
        from .menu import run_menu

        return run_menu(context, console.stream_theme(), console.terminal_width())

    if args.command == "status":
        print(dashboard_text(context, console.stream_theme(), console.terminal_width()))
        return EXIT_OK

    if args.command == "diagnose":
        report, failed = diagnostics_report(context)
        print(report)
        return EXIT_FAILED_CHECKS if failed else EXIT_OK

    if args.command == "health":
        report, failed = run_health_check(
            context, "timer" if getattr(args, "scheduled", False) else "manual"
        )
        print(report)
        return EXIT_FAILED_CHECKS if failed else EXIT_OK

    if args.command == "dropbear":
        return _dispatch_dropbear(args, context)
    if args.command == "relay":
        return _dispatch_relay(args, context)
    if args.command == "ssh-port":
        return _dispatch_ssh_port(args, context)

    if args.command == "welcome":
        return _dispatch_welcome(args, context)

    if args.command == "nginx":
        return _dispatch_nginx(args, context)

    if args.command == "tls":
        if args.action == "status":
            print(tls_status_text(context))
            return EXIT_OK
        if args.action == "issue":
            print(
                tls_issue(
                    context,
                    domain=args.domain,
                    email=args.email,
                    webroot=args.webroot,
                    services=args.services,
                    staging=args.staging,
                    standalone=args.standalone,
                )
            )
            return EXIT_OK
        if args.action == "renew":
            print(tls_renew(context, domain=args.domain, services=args.services))
            return EXIT_OK
        return EXIT_ERROR

    if args.command == "sessions":
        from .screens import sessions_screen

        print(sessions_screen(context, width=console.terminal_width()))
        return EXIT_OK

    if args.command == "disconnect":
        protocol = Protocol(args.protocol)
        if not context.dry_run and not args.yes:
            try:
                answer = input(
                    f"Close the established {protocol.label} sessions of {args.username}? [y/N] "
                )
            except EOFError:
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        outcome = disconnect_proxy_account(context, protocol, args.username)
        print(outcome.summary())
        return EXIT_OK if outcome.complete else EXIT_ERROR

    if args.command == "create":
        if args.protocol == "ssh":
            password = (
                read_password_from_stdin()
                if args.password_stdin
                else prompt_password(args.username)
            )
            print(
                create_ssh_account(
                    context,
                    username=args.username,
                    password=password,
                    expiry=args.expiry,
                    quota=args.quota,
                    notes=args.notes,
                    max_connections=args.max_connections,
                )
            )
        else:
            protocol = Protocol(args.protocol)
            # Trojan uses a generated password unless the operator explicitly
            # supplied one on stdin; the menu and the default CLI never ask.
            proxy_password = (
                read_password_from_stdin()
                if protocol is Protocol.TROJAN and getattr(args, "password_stdin", False)
                else None
            )
            print(
                create_proxy_account(
                    context,
                    protocol,
                    username=args.username,
                    password=proxy_password,
                    expiry=args.expiry,
                    quota=args.quota,
                    notes=args.notes,
                )
            )
        if context.dry_run:
            if args.protocol == "ssh":
                _print_dry_run_notice(context)
            else:
                print("DRY RUN: no Xray configuration or credential was changed.")
        return EXIT_OK

    if args.command == "list":
        statuses = [AccountStatus(args.status)] if args.status else None
        protocol = Protocol(args.protocol)
        if protocol is Protocol.SSH:
            print(list_ssh_accounts(context, statuses))
        else:
            print(list_proxy_accounts(context, protocol, statuses))
        return EXIT_OK

    if args.command == "show":
        print(account_detail(context, args.username, Protocol(args.protocol)))
        return EXIT_OK

    if args.command == "client-config":
        print(
            export_proxy_config(
                context,
                Protocol(args.protocol),
                args.username,
                args.output,
                force=args.force,
                socks_port=args.socks_port,
            )
        )
        return EXIT_OK

    if args.command == "renew":
        protocol = Protocol(args.protocol)
        if protocol is Protocol.SSH:
            account = renew_ssh_account(context, args.username, args.expiry)
            if context.dry_run:
                _print_dry_run_notice(context)
        else:
            account = renew_proxy_account(context, protocol, args.username, args.expiry)
            if context.dry_run:
                print("DRY RUN: no Xray configuration or database row was changed.")
        print(
            f"{account.username}: expires {account.expires_on or 'never'} ({account.status.value})"
        )
        return EXIT_OK

    if args.command == "suspend":
        protocol = Protocol(args.protocol)
        if protocol is Protocol.SSH:
            account = suspend_ssh_account(context, args.username)
            if context.dry_run:
                _print_dry_run_notice(context)
        else:
            account = suspend_proxy_account(context, protocol, args.username)
            if context.dry_run:
                print("DRY RUN: no Xray client or database row was changed.")
        print(f"{account.username}: {account.status.value}")
        return EXIT_OK

    if args.command == "activate":
        protocol = Protocol(args.protocol)
        if protocol is Protocol.SSH:
            account = activate_ssh_account(context, args.username)
            if context.dry_run:
                _print_dry_run_notice(context)
        else:
            account = activate_proxy_account(context, protocol, args.username)
            if context.dry_run:
                print("DRY RUN: no Xray client or database row was changed.")
        print(f"{account.username}: {account.status.value}")
        return EXIT_OK

    if args.command == "passwd":
        password = (
            read_password_from_stdin() if args.password_stdin else prompt_password(args.username)
        )
        change_ssh_password(context, args.username, password)
        print(f"{args.username}: password updated")
        if context.dry_run:
            _print_dry_run_notice(context)
        return EXIT_OK

    if args.command == "delete":
        protocol = Protocol(args.protocol)
        if protocol is not Protocol.SSH and args.keep_home:
            raise ValidationError("--keep-home only applies to an SSH account")
        if not context.dry_run and not args.yes:
            target = "the account" if args.keep_home else "the account and its home directory"
            if protocol is not Protocol.SSH:
                target = "the account and its Xray identity"
            try:
                answer = input(f"Delete {args.username} - {target}? [y/N] ")
            except EOFError:
                # Non-interactive call without --yes: refuse rather than guess.
                print("deizzen: no confirmation available; re-run with --yes", file=sys.stderr)
                return EXIT_ERROR
            if answer.strip().lower() not in {"y", "yes"}:
                print("cancelled")
                return EXIT_ERROR
        if protocol is Protocol.SSH:
            account = delete_ssh_account(context, args.username, remove_home=not args.keep_home)
            if context.dry_run:
                _print_dry_run_notice(context)
        else:
            account = delete_proxy_account(context, protocol, args.username)
            if context.dry_run:
                print("DRY RUN: no Xray client or database row was changed.")
        print(f"{args.username}: {account.status.value}")
        return EXIT_OK

    if args.command == "expire":
        print(
            run_expiry_sweep(
                context, trigger="timer" if getattr(args, "scheduled", False) else "manual"
            )
        )
        if context.dry_run:
            _print_dry_run_notice(context)
        return EXIT_OK

    if args.command == "schedule":
        return _dispatch_schedule(args, context)

    if args.command == "limits":
        if args.username is None:
            from .screens import limits_screen

            print(limits_screen(context, width=console.terminal_width()))
            return EXIT_OK
        if args.max_connections is None and not args.unlimited:
            from .screens import limits_screen

            print(limits_screen(context, width=console.terminal_width()))
            return EXIT_OK
        limit: str | int | None = None if args.unlimited else args.max_connections
        account = set_connection_limit(context, args.username, limit)
        print(f"{account.username}: maximum connections {account.connections_label}")
        if context.dry_run:
            _print_dry_run_notice(context)
        return EXIT_OK

    if args.command == "domain":
        if args.action == "show":
            print(domain_show(context))
        elif args.action == "check":
            print(domain_check(context))
        else:
            print(domain_set(context, args.domain))
        return EXIT_OK

    if args.command == "ports":
        print(port_report(context))
        return EXIT_OK

    if args.command == "usage":
        return _dispatch_usage(args, context)

    if args.command == "provision":
        if args.action == "plan":
            print(integration_plan_text(context))
            return EXIT_OK
        if args.action == "xray":
            if args.download:
                print(
                    provision_xray_download(
                        context,
                        version=args.version,
                        sha256=args.sha256 or "",
                        install_unit=not args.no_unit,
                        force=args.force,
                    )
                )
                return EXIT_OK
            if args.archive is None or not args.sha256:
                raise ValidationError("--archive and --sha256 must be supplied together")
            print(
                provision_xray_engine(
                    context,
                    args.archive,
                    args.sha256,
                    install_unit=not args.no_unit,
                    force=args.force,
                )
            )
            return EXIT_OK
        if args.action == "tls":
            if (args.cert is None) != (args.key is None):
                raise ValidationError("--cert and --key must be supplied together")
            if args.cert is None:
                print(certificate_discovery_text(context))
                return EXIT_OK
            print(
                configure_certificate(
                    context,
                    args.cert,
                    args.key,
                    services=args.service,
                    restart=args.restart,
                )
            )
            return EXIT_OK
        raise ValidationError(f"unknown provision action {args.action!r}")

    if args.command == "xray":
        if args.action == "status":
            print(xray_status_text(context))
            return EXIT_OK
        if args.action == "verify":
            report, failed = xray_verify(context)
            print(report)
            return EXIT_FAILED_CHECKS if failed else EXIT_OK
        if args.action == "uninstall":
            if not context.dry_run and not args.yes:
                print(
                    "deizzen: removing the Xray unit stops proxy clients; re-run with --yes.",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            print(xray_uninstall(context))
            return EXIT_OK
        print(
            xray_setup(
                context,
                Protocol(args.protocol),
                restart=args.restart,
                port=args.port,
            )
        )
        return EXIT_OK

    if args.command == "login":
        if not args.username and not sys.stdin.isatty():
            print(
                "deizzen: --username is required when standard input is not a terminal",
                file=sys.stderr,
            )
            return EXIT_ERROR
        username = args.username or input("Administrator: ").strip()
        password = (
            read_password_from_stdin()
            if args.password_stdin or not sys.stdin.isatty()
            else _prompt_secret()
        )
        admin = login(context, username, password)
        print(f"Signed in as {admin.label()}; the session lasts {SESSION_TTL}.")
        return EXIT_OK

    if args.command == "logout":
        print(logout(context))
        return EXIT_OK

    if args.command == "whoami":
        if args.check:
            from .bootstrap import provisioning_authorization

            authorized, detail = provisioning_authorization(context)
            print(detail)
            return EXIT_OK if authorized else EXIT_FAILED_CHECKS
        print(login_status(context))
        return EXIT_OK

    if args.command == "admin":
        return _dispatch_admin(args, context)

    if args.command == "backup":
        return _dispatch_backup(args, context)

    if args.command == "setup":
        from .bootstrap import SetupOptions, run_setup

        if not any(
            (
                args.all,
                args.xray,
                args.relay,
                args.dropbear,
                args.schedule,
                args.tls_cert,
                args.acme_email,
            )
        ):
            # `deizzen setup` with no selection is the repair/re-run form of the
            # one-command install; it configures the complete stack.
            args.all = True
        # Root may provision the components it just installed without a
        # separate `deizzen login`; this is the same narrow path the shell
        # installer uses, and every action is audited as root. An unprivileged
        # caller still goes through the administrator role check.
        root_setup = hasattr(os, "geteuid") and os.geteuid() == 0
        installer_mode = (
            bool(getattr(args, "installer", False))
            or os.environ.get("DEIZZEN_INSTALLER") == "1"
            or root_setup
        )
        if root_setup:
            context.actor = "root"
            context.service_mode = True
        setup_report = run_setup(
            context,
            SetupOptions(
                full=args.all,
                xray=args.all or args.xray,
                relay=args.all or args.relay,
                dropbear=args.all or args.dropbear,
                schedule=args.all or args.schedule,
                certificate=args.tls_cert,
                key=args.tls_key,
                acme_email=args.acme_email,
                acme_webroot=args.acme_webroot,
                acme_standalone=args.acme_standalone,
            ),
            installer_mode=installer_mode,
        )
        print(setup_report.render())
        return EXIT_OK if setup_report.ok else EXIT_ERROR

    if args.command == "db":
        print(migrate(context) if args.action == "migrate" else migration_status(context))
        return EXIT_OK

    if args.command == "audit":
        if args.operations:
            print(recent_operations(context, args.limit))
        else:
            print(recent_audit(context, args.limit))
        return EXIT_OK

    parser.error(f"unknown command {args.command!r}")
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
