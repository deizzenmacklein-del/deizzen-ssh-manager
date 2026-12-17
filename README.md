# DEIZZEN ORBIT VPS management system

DEIZZEN ORBIT is a terminal management console for a Linux VPS. It creates and
manages real Linux accounts for SSH access, enforces account expiry on the host,
enforces per-account simultaneous login limits through PAM, and reports the state
of the server from measurements rather than from database records.

The project is built in phases and this document only describes what exists.
**Phase 2 (SSH account experience) is implemented.** Proxy protocols (Trojan,
VLESS, VMess), per-account traffic accounting, quota enforcement, the
SSH-WebSocket relay, welcome messages, the installer and backups are **not
implemented**; [`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) classifies
every requirement of the master specification.

## What works today

**Console**

* `deizzen status` (or `deizzen menu`) draws the DEIZZEN ORBIT dashboard: server
  information, CPU/RAM/storage bars, network totals, a protocol and service
  status table, and the main menu. Deep-navy console identity, cyan frames,
  green values; colour is dropped automatically when the output is not a
  terminal.
* Twelve numbered main functions, `[L] MORE ACTIONS` for everything else, and
  `B` to go back. No number is spent on navigation and no option is decorative.

**SSH accounts**

* `create ssh` creates the Linux user, sets the administrator-chosen password,
  applies the expiry date, writes the optional PAM login limit and stores the
  record only after the host confirms the account exists.
* `list`, `show`, `renew`, `suspend`, `activate`, `passwd`, `delete` and `expire`
  operate on the real account and verify the result before reporting success.
  The expiry sweep is idempotent.
* The creation receipt contains the full account and connection details, a
  copy-ready HTTP Custom connection field, the Nginx `CONNECT` payload and the
  HTTP Custom WebSocket payload. Payloads are built from the configured domain
  and the actual ports; they are marked reference-only until the relay runs.
* Each account carries a traffic quota (unlimited with `0`) that is stored and
  displayed. It is **not** enforced, because no per-account traffic source
  exists yet.
* Each account can carry a simultaneous-login limit. It is enforced by PAM
  `maxlogins`, written to one marked block in
  `/etc/security/limits.d/deizzen.conf`, and verified after writing. DEIZZEN
  refuses to store a limit when `pam_limits.so` is not in the sshd PAM chain,
  because a stored-only limit would look like protection that does not exist.

**Reporting**

* Server-wide traffic is measured from interface counters and stored in a
  persistent ledger, so daily, monthly and lifetime totals survive a restart.
  The first sample is only a baseline and a counter reset (a reboot) never
  produces a nonsense total.
* Online accounts are counted from authenticated logins (`who`), never from open
  TCP connections. The screen says "sessions", not "devices".
* Protocol status distinguishes `ACTIVE`, `INACTIVE` and `UNKNOWN`, and never
  treats a configuration file as proof that a service runs.
* `deizzen diagnose` runs the read-only health checks with `ok`, `warn`, `fail`
  and `unknown` results.
* Every administrative action writes an audit row and a JSON audit log line.

## Requirements

* A Linux server. Ubuntu Server 22.04 LTS and 24.04 LTS are the supported
  targets, but see the verification status below.
* Python 3.10 or newer, in a virtual environment (Ubuntu 24.04 blocks installing
  into the system interpreter).
* Root privileges for account and login-limit changes.

## Verification status

| Check | Result |
| --- | --- |
| Tests, lint, format, strict typing | pass on Python 3.10.22 and 3.12.16 |
| Real Linux account lifecycle | create, renew, suspend, activate, password change, connection limit, expiry revocation (twice, second run a no-op), delete with home directory - verified with `getent`, `chage --list`, `getent shadow` and the limits file on the development machine |
| PAM `maxlogins` file | written, parsed, verified and removed on the real host; the PAM chain was checked structurally |
| Real SSH login stopped by `maxlogins` | **not tested**: the sandbox has no sshd/systemd PAM session to log in through |
| Real HTTP Custom client | **not tested**: the format is corroborated by published guides, not driven through the Android app |
| Development machine | Amazon Linux 2023, not Ubuntu |
| Ubuntu 22.04 LTS | **not tested** |
| Ubuntu 24.04 LTS | **not tested** |

DEIZZEN has therefore proven Linux account automation and the login-limit file
handling, but not Ubuntu compatibility, not a live PAM-enforced login and not a
client connection. Run `deizzen diagnose` and one full lifecycle on a disposable
Ubuntu machine, and test one real client, before trusting it with real accounts;
`diagnose` reports any non-Ubuntu host as `WARN` for that reason.

## Install (development)

```bash
git clone https://github.com/deizzenmacklein-del/deizzen-ssh-manager.git
cd deizzen-ssh-manager
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m deizzen --help
```

The production installer is a later phase. `scripts/deizzen-launcher.sh` is the
launcher it will install at `/usr/local/bin/deizzen`; the layout it expects is
described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Configure

Copy `deizzen.example.yaml` to `/etc/deizzen/deizzen.yaml` (mode 0600) and set at
least the primary domain, once:

```bash
sudo deizzen domain set panel.example.com
```

The domain is then reused automatically on every receipt. The SSH port is read
from `sshd_config` rather than assumed to be 22. `ssh_ws_port` only affects
receipts and the dashboard: the relay that would use it is not implemented, so
the generated payloads are marked reference-only and cannot connect yet.

`limits_file` (default `/etc/security/limits.d/deizzen.conf`) and `pam_dir`
(default `/etc/pam.d`) can be redirected for a lab machine; both are validated
config keys, and the limits file must end in `.conf` so a typo cannot point the
rewrite at an unrelated system file.

## Use

```bash
sudo deizzen status                              # dashboard
sudo deizzen menu                                # interactive console
sudo deizzen create ssh -u alice -e 30d -q 100G --max-connections 2
sudo deizzen list ssh
sudo deizzen show alice
sudo deizzen limits                              # stored and host limits
sudo deizzen limits alice --max 3                # enforce 3 simultaneous logins
sudo deizzen limits alice --unlimited
sudo deizzen renew alice -e 90d
sudo deizzen suspend alice
sudo deizzen activate alice
sudo deizzen passwd alice
sudo deizzen delete alice
sudo deizzen expire                              # safe to run from a timer
sudo deizzen diagnose
sudo deizzen db migrate
```

Add `--dry-run` to any command to see what it would do without touching the
host. Passwords are never accepted as a command-line argument; use the prompt or
`--password-stdin`.

## Account creation and connection formats

The interactive form asks for the username, password, expiry in days, bandwidth
quota and maximum simultaneous connections. Expiry is calculated from the chosen
number of days; the receipt shows both "Expiry: 30 day(s)" and the resulting
date.

The password is the administrator's choice. DEIZZEN enforces only what
`chpasswd` cannot represent (no colon, carriage return, newline or NUL, and no
more than 128 characters); weak choices are warned about on the receipt rather
than rejected. Passwords are never stored by DEIZZEN.

The receipt contains:

* account information: username, password (once), expiry, quota, maximum
  connections, status;
* connection information: detected public address, configured domain, actual
  SSH port and configured SSH-WS port;
* `host:port@username:password`, the field HTTP Custom uses for its SSH screen;
* a `CONNECT` Nginx payload and a WebSocket HTTP Custom payload with `[crlf]`
  tokens.

`docs/CLIENT_COMPATIBILITY.md` records exactly which format was verified and
which was not. No importable `.hc` profile is produced, and no client
compatibility is claimed beyond the published format description.

## Connection limits

A limit is enforced at login time by PAM `maxlogins`. Consequences stated in the
console and receipt:

* it counts authenticated login sessions, not physical devices;
* lowering a limit does not disconnect sessions that are already open;
* DEIZZEN refuses to set a limit if `pam_limits.so` is not in the sshd PAM
  session chain, so it never reports a limit it cannot enforce.

On stock Ubuntu, `pam_limits.so` is not always in the default PAM session stack.
If the limits screen says `not confirmed`, add this line to `/etc/pam.d/sshd`
after taking a backup, then re-check:

```
session required pam_limits.so
```

DEIZZEN deliberately does not edit PAM configuration itself: a mistake there can
lock every administrator out of the server.

The limits screen compares the stored limit with the entry in the DEIZZEN-managed
block and flags `stored, not enforced`, `host only` and `mismatch`.

## The dashboard

| Panel | Content |
| --- | --- |
| Server information | OS, kernel, CPU model and cores, domain, IPv4 and IPv6 address, uptime, load, virtualisation |
| System performance | CPU, RAM and storage bars with used/total and percentage, plus active sessions |
| Network performance | Daily download/upload/total, monthly and lifetime totals, interface names |
| Protocol & service status | SSH, SSH-WS, Trojan, VLESS, VMess: ACTIVE/INACTIVE/UNKNOWN, account count, port, online sessions |
| Main menu | Twelve numbered functions and `[L] MORE ACTIONS` |

Addresses come from the host's own routing table, so a NATed server shows the
address it believes it has; DEIZZEN does not call an external service. Anything
that cannot be measured is printed as `unavailable` with the reason, and a
`COLLECTION PROBLEMS` panel lists whatever that run could not read.

## Safety rules the code enforces

* The Linux account is created before the database record, and removed again if
  the record cannot be written; a limit written in between is removed too.
* Everything runs through argv lists, never a shell; passwords travel on stdin.
* Status changes follow an explicit transition table.
* Dry-run mode cannot reach the host, even if a privileged runner is supplied.
* A failed change is recorded as failed; nothing is reported as done that the
  host does not confirm.
* The login-limit file is replaced atomically, preserves every line outside the
  DEIZZEN block, refuses a malformed block, and refuses to duplicate a
  `maxlogins` rule the administrator wrote elsewhere.
* No number appears on the dashboard without a measurement behind it, and no
  menu option opens a screen that pretends an unimplemented feature works.

## Development

```bash
ruff check .
ruff format --check .
mypy
pytest
```

The suite runs without root and without touching the host: privileged commands
go to a simulated machine (`tests/conftest.py`). CI runs the same checks on
Python 3.10 and 3.12.

Documentation:

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - layers, database, privileged
  operations, failure handling, login limits.
* [`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) - every requirement of
  the master specification with its real status.
* [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) - phases and exit criteria.
* [`docs/CLIENT_COMPATIBILITY.md`](docs/CLIENT_COMPATIBILITY.md) - what was and
  was not verified about client connection formats.
* [`SECURITY.md`](SECURITY.md) - credential handling, containment and known
  gaps.

DEIZZEN is a separate project from DEIZZEN HOSTINTEL and does not manage or
modify that host.
