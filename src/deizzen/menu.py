"""Interactive terminal menu.

Only options that do real work are shown. The menu calls the same operations as
the CLI, so nothing here can behave differently from ``deizzen <verb>``.
"""

from __future__ import annotations

import sys

from .commands import (
    AppContext,
    account_detail,
    activate_ssh_account,
    change_ssh_password,
    create_ssh_account,
    dashboard_text,
    delete_ssh_account,
    diagnostics_report,
    domain_set,
    domain_show,
    list_ssh_accounts,
    prompt_password,
    renew_ssh_account,
    run_expiry_sweep,
    suspend_ssh_account,
)
from .errors import DeizzenError
from .models import AccountStatus

MAIN_MENU = """DEIZZEN VPS MANAGEMENT
  [1] Server dashboard
  [2] SSH account management
  [3] System diagnostics
  [4] Domain settings
  [0] Exit
"""

ACCOUNT_MENU = """SSH ACCOUNT MANAGEMENT
  [1] Create account
  [2] List accounts
  [3] Account details
  [4] Renew account
  [5] Suspend account
  [6] Activate account
  [7] Change password
  [8] Delete account
  [9] Run expiry sweep
  [0] Back
"""


def _ask(prompt: str) -> str:
    """Read one line, treating end of input as "leave"."""
    try:
        return input(prompt).strip()
    except EOFError:
        raise SystemExit("end of input, leaving the menu") from None


def run_menu(context: AppContext) -> int:
    """Interactive loop. Returns the process exit code."""
    print(dashboard_text(context))
    while True:
        print()
        print(MAIN_MENU)
        choice = _ask("Select: ")
        if choice == "1":
            print()
            print(dashboard_text(context))
        elif choice == "2":
            _account_menu(context)
        elif choice == "3":
            report, _ = diagnostics_report(context)
            print()
            print(report)
        elif choice == "4":
            _domain_menu(context)
        elif choice in {"0", "q", "exit"}:
            print("Goodbye.")
            return 0
        else:
            print("Unknown option.")


def _domain_menu(context: AppContext) -> None:
    print()
    print(domain_show(context))
    change = _ask("New primary domain (leave blank to keep): ")
    if change:
        try:
            print(domain_set(context, change))
        except DeizzenError as exc:
            _report_error(exc)


def _account_menu(context: AppContext) -> None:
    while True:
        print()
        print(ACCOUNT_MENU)
        choice = _ask("Select: ")
        if choice in {"0", ""}:
            return
        try:
            _account_action(context, choice)
        except DeizzenError as exc:
            _report_error(exc)


def _account_action(context: AppContext, choice: str) -> None:
    if choice == "1":
        username = _ask("Username: ")
        password = prompt_password(username)
        expiry = _ask("Expiry (YYYY-MM-DD or 30d): ")
        quota = _ask("Quota (blank for unlimited): ") or "unlimited"
        notes = _ask("Note (optional): ")
        print()
        print(create_ssh_account(context, username, password, expiry, quota, notes))
    elif choice == "2":
        status = _ask("Filter by status (blank for all): ")
        statuses = [AccountStatus(status)] if status else None
        print(list_ssh_accounts(context, statuses))
    elif choice == "3":
        print(account_detail(context, _ask("Username: ")))
    elif choice == "4":
        username = _ask("Username: ")
        print(renew_ssh_account(context, username, _ask("New expiry: ")))
    elif choice == "5":
        print(suspend_ssh_account(context, _ask("Username: ")).status.value)
    elif choice == "6":
        print(activate_ssh_account(context, _ask("Username: ")).status.value)
    elif choice == "7":
        username = _ask("Username: ")
        change_ssh_password(context, username, prompt_password(username))
        print(f"{username}: password updated")
    elif choice == "8":
        username = _ask("Username: ")
        if _ask(f"Delete {username}? [y/N]: ").lower() in {"y", "yes"}:
            print(delete_ssh_account(context, username).status.value)
        else:
            print("cancelled")
    elif choice == "9":
        print(run_expiry_sweep(context))
    else:
        print("Unknown option.")


def _report_error(exc: DeizzenError) -> None:
    print(f"error: {exc}", file=sys.stderr)
