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

The one-command installer runs as root and provisions its components with the
installer authorization, auditing every action as `root`; it does not stop at a
login prompt that no one is present to answer on an upgrade. A manual
`deizzen setup` outside the installer follows the normal rule and needs an
owner/admin session once an administrator exists. The setup checks run once
before any component is touched, so a refused run does not leave a partially
configured installation.

## Roles

| Role | May do |
| --- | --- |
| `owner` | everything, including managing administrators |
| `admin` | SSH and proxy accounts, quotas, settings, maintenance, backup and restore, diagnostics |
| `operator` | SSH/proxy account changes, quotas, manual sampling, backup creation, diagnostics |
| `viewer` | read-only account and dashboard access, diagnostics; cannot read a password, UUID or client configuration |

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

## Phase 8 security review

The four roles, backend permission checks, scrypt hashes and eight-hour
root-only session files were re-read in Phase 8. The review confirmed:

* no command accepts a password on argv; login and password changes use a
  prompt or `--password-stdin`;
* a session contains a random token and expiry, not a password or hash;
* a disabled administrator and an expired session are refused on the next
  command, because the session and admin row are re-read;
* the last enabled owner cannot be demoted, disabled or removed;
* all mutating commands call `require_privileges`, and that calls the backend
  permission check before the host command runs. A generated client file contains
the proxy secret, so it is a `secret:read` operation and is refused to a viewer.

Open items, not implemented in this phase:

* **MFA.** A TOTP second factor would be a new feature. It would need a
  protected provisioning key per administrator, a recovery-code policy and a
  documented reset procedure. It is not claimed here.
* **Login rate limiting.** The interactive menu allows three attempts per
  process; a new process starts a new count. There is no lockout window or
  failed-attempt counter table yet.
* **Sudoers split.** The application and its timers still run as root because
  account, socket and protocol changes need it. A narrower privileged helper is
  a separate design change (ORB-012's documented limit).
