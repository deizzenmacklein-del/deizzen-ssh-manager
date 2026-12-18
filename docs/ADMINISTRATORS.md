# Administrators, roles and sessions

DEIZZEN has no web interface. Administrators are local identities stored in the
SQLite database, and commands run from the terminal.

## Bootstrap

With no administrator row, the existing host `sudo` access remains the only gate
(this is the pre-Phase-7 behaviour). Create the first owner once:

```bash
sudo deizzen admin add owner --role owner
```

Passwords are read from a prompt or `--password-stdin`, never from argv. Stored
as `scrypt$N$r$p$salt$hash` with a per-password random salt.

Once any administrator exists, every mutating operation checks the role in the
backend. The menu is only a front end; a viewer cannot bypass it with the CLI.

## Roles

| Role | May do |
| --- | --- |
| `owner` | everything, including managing administrators |
| `admin` | SSH and proxy accounts, quotas, settings, maintenance, backup and restore, diagnostics |
| `operator` | SSH/proxy account changes, quotas, manual sampling, backup creation, diagnostics |
| `viewer` | read-only account and dashboard access, diagnostics |

Creating, demoting, disabling or removing an administrator requires `owner`. The
last enabled owner cannot be demoted, disabled or removed.

## Sessions

```bash
deizzen login                 # prompts for the name and password
deizzen whoami
deizzen logout
```

A successful login writes `/var/lib/deizzen/sessions/<hash>.json` (directory
`0700`, file `0600`) keyed by the resolved OS actor (`SUDO_USER`, then `USER`).
The file contains a random token and an eight-hour expiry, never the password.
It is checked on every authorized operation; an expired or disabled account is
refused and the file is deleted.

Limits of the session model:

* it identifies the **OS account** running the command, not a physical person;
  two people using the same sudo account share a session namespace;
* a root user can read or replace the session files, so this protects against
  accidental or role-limited use, not against a compromised root account;
* timer units run as root with `--scheduled` and `DEIZZEN_SERVICE=1` (set in the
  root-owned unit) and are treated as the trusted service identity; they do not
  need a login file. A manual `--scheduled` run without that marker still has to
  pass the role check.

## Audit

`auth.login` (success and failure), `auth.logout`, `admin.create`,
`admin.password`, `admin.role`, `admin.disable`, `admin.enable` and
`admin.remove` are written to `audit_events` and the JSON audit log. Password
values are never included. Failed logins record only the attempted name.
