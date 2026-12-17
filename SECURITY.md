# Security policy

DEIZZEN creates and removes Linux accounts, so a mistake here is a privilege
mistake. This document states what the code enforces today, what it does not yet
enforce, and how to report a problem.

## Reporting a vulnerability

Report privately to the repository owner before opening a public issue. Include
the command you ran, the output, and the DEIZZEN version (`deizzen --version`).
Do not include passwords, keys or host details in a public report.

## Credential handling

* Passwords are read from an interactive prompt or from standard input. There is
  no `--password` option, so a password cannot leak through the process table.
* Passwords travel to `chpasswd` on standard input, never in argv.
* Passwords are never written to the database, the application log, the audit
  log or a dry-run transcript. The command redaction in `run.py` marks the
  payload as sensitive, and `logsetup.redact` scrubs `password=...` patterns from
  every log record as a second line of defence.
* A password is shown once, in the creation receipt, with a warning that DEIZZEN
  cannot show it again.
* No private or public keys are handled in this phase.

## Command execution

* Every host command is an argv list executed without a shell (`shell=False`).
  There is no string interpolation of operator input into a command.
* Usernames are validated against a strict lowercase pattern, a reserved-name
  list and the 32 character `useradd` limit before any command runs.
* Only a fixed set of commands is used: `useradd`, `usermod`, `userdel`,
  `chage`, `chpasswd`, plus read-only `ip`, `systemctl` and `who`.
* `deizzen.run.SubprocessRunner` is the only place that starts a process.

## Privileges

* Changing accounts requires root. Without it, the operation is refused with a
  clear message, and `--dry-run` shows what would have run.
* A dry run cannot execute anything even if a privileged runner is supplied:
  `SshAccountBackend` is always wired to a recording-only runner in that mode.
* Services DEIZZEN manages in this phase are read through systemd; nothing is
  started, stopped or restarted yet.

## What the console reads

The dashboard and the report screens are read-only, and every source is named:

* `/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`,
  `/proc/net/dev`, `/proc/cpuinfo`, `/etc/os-release` for host measurements;
* `ip` for the host's own addresses - no external service is contacted, so no
  address, hostname or identifier ever leaves the machine;
* `systemctl is-active` / `is-failed` / `list-unit-files` for service state;
* `who` for authenticated logins.

The only write a dashboard render performs is a traffic sample: the interface
counters are stored in `traffic_counters` and the increase is added to
`traffic_daily`. It contains byte counts per interface and day, never traffic
content, addresses or users. Per-account traffic is not measured, so no
per-account figure can leak.

## Data protection

* The database lives in a directory created with mode 0750; the configuration
  file can be written with mode 0600. Installing with the documented permissions
  keeps both out of reach of ordinary accounts.
* No secrets are stored in the database. It holds usernames, statuses, quotas,
  expiry dates, server traffic totals and audit history.
* Audit events record the actor, action, target, outcome and environment, but
  never credentials.

## Audit trail

Every administrative action writes a row to `audit_events` and a JSON line to
`audit.log`. The log file is the secondary copy, so deleting a database row does
not erase the record of what happened.

## Known gaps

These are real and must be closed before the affected feature is advertised:

1. **Ubuntu 22.04 and 24.04 are still unverified.** The Linux account
   lifecycle has been exercised on a real host, but that host was not Ubuntu
   (see `docs/REQUIREMENTS_MAP.md`). Account creation, expiry and deletion must
   be re-verified on both target releases before the first production use.
2. **No authentication.** The interface is a local terminal command wrapped in
   `sudo`. There is no administrator login, role or permission model, so anyone
   able to run `deizzen` with `sudo` can manage accounts. Access control is
   whoever can become root.
3. **Password state is not re-read.** Lock and unlock are commanded and the
   account shell is verified, but `/etc/shadow` is not inspected, so a hash that
   failed to change would not be detected by DEIZZEN.
4. **The installer does not exist yet.** Directory permissions, the service
   account and the `sudoers` rule are documented, not enforced by tooling.
5. **No rate limiting or lockout protection** for repeated failed commands; this
   becomes relevant when the interface stops being a local CLI.
6. **Quotas are stored, not enforced.** Only server-wide traffic is measured, so
   a per-account quota is metadata today, not a limit, and the UI says so.
7. **Status screens are not operations.** Screens for features that are not
   implemented (welcome message, connection limits, backup, updates) state that
   plainly and show only facts they can verify. They never change anything, and
   none of them logs the operator in, elevates privileges or writes to disk.
8. **The audit log is not tamper-evident.** It is append-only by convention, not
   cryptographically chained.
