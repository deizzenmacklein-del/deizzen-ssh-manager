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
* The administrator chooses the password. DEIZZEN rejects only values that
  cannot be represented safely in the `user:password` record (`:`, CR, LF, NUL)
  and values over 128 characters. A short or repetitive password is accepted and
  reported as a warning on the receipt; it is never silently changed.
* No private or public keys are handled in this phase.

## Command execution

* Every host command is an argv list executed without a shell (`shell=False`).
  There is no string interpolation of operator input into a command.
* Usernames are validated against a strict lowercase pattern, a reserved-name
  list and the 32 character `useradd` limit before any command runs.
* Only a fixed set of commands is used: `useradd`, `usermod`, `userdel`,
  `chage`, `chpasswd`, plus read-only `ip`, `systemctl` and `who`.
* `deizzen.run.SubprocessRunner` is the only place that starts a process.
* Login limits are written to one marked block in
  `/etc/security/limits.d/deizzen.conf`. The file is replaced atomically with
  mode 0644, every line outside the DEIZZEN block is preserved, a malformed
  block is refused instead of overwritten, and a `maxlogins` rule for the same
  user written elsewhere is treated as a conflict rather than duplicated.

## Privileges

* Changing accounts requires root. Without it, the operation is refused with a
  clear message, and `--dry-run` shows what would have run.
* A dry run cannot execute anything even if a privileged runner is supplied:
  `SshAccountBackend` is always wired to a recording-only runner in that mode,
  and `LoginLimitStore` records its file change instead of writing it.
* Before a limit is stored, DEIZZEN checks that `pam_limits.so` is part of the
  sshd PAM session stack and that the session records it counts in
  (`/run/utmp`) exist. If either is missing, the operation fails instead of
  writing a limit no service will read.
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
  login limits, expiry dates, server traffic totals and audit history.
* Audit events record the actor, action, target, outcome and environment, but
  never credentials.

## Login limits

A simultaneous-login limit is enforced by Linux PAM's `pam_limits` module
(`maxlogins`) when a session starts. DEIZZEN does not invent a second accounting
layer. The consequences are part of the policy, not a bug:

* the limit counts authenticated login **sessions**, not physical devices, so
  two logins from one phone use two slots;
* lowering or adding a limit affects the next login; sessions already open are
  not disconnected;
* an account that is suspended or expired is still blocked by the account check,
  independently of the limit;
* `pam_limits` documents a race for simultaneous logins, so the limit is a
  strong session cap rather than a guarantee at the exact millisecond;
* the check only proves that `pam_limits.so` appears in the sshd PAM session
  chain. A login was not driven through PAM in development, so the end-to-end
  enforcement remains unverified (see `docs/REQUIREMENTS_MAP.md`);
* PAM configuration is a host prerequisite. DEIZZEN does not edit
  `/etc/pam.d`, because a mistake there can lock every administrator out. If the
  chain is missing the module, the operation is refused and the console shows
  the exact line to add after a backup.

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
   Connection limits are separate and are enforced through PAM.
7. **Live PAM enforcement is unverified.** The limits file is written and read
   back, and the PAM chain is checked, but no real SSH login was blocked by it in
   the development environment (no sshd/systemd PAM session). Verify on the
   target Ubuntu host before relying on it.
8. **No connection formats are client-tested.** The quick field and payloads are
   documented in `docs/CLIENT_COMPATIBILITY.md` as unverified. The SSH-WebSocket
   relay does not exist yet.
9. **Status screens are not operations.** Screens for features that are not
   implemented (welcome message, backup, updates) state that plainly and show
   only facts they can verify. They never change anything.
10. **The audit log is not tamper-evident.** It is append-only by convention, not
    cryptographically chained.
