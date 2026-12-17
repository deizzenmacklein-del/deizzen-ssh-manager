# DEIZZEN ORBIT VPS management system

DEIZZEN ORBIT is a terminal management console for a Linux VPS. It creates and
manages real Linux accounts for SSH access, enforces account expiry on the host,
and reports the state of the server from measurements rather than from database
records.

The project is built in phases and this document only describes what exists.
**Phase 1 (foundation, dashboard and SSH accounts) is implemented.** Proxy
protocols (Trojan, VLESS, VMess), per-account traffic accounting, quotas,
welcome messages, the installer and backups are **not implemented**;
[`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) classifies every
requirement of the master specification.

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

* `create ssh` creates the Linux user, sets the password, applies the expiry
  date and stores the record only after the host confirms the account exists.
* `list`, `show`, `renew`, `suspend`, `activate`, `passwd`, `delete` and
  `expire` operate on the real account and verify the result before reporting
  success. The expiry sweep is idempotent.
* Each account carries a traffic quota (unlimited with `0`) that is stored and
  displayed. It is **not** enforced, because no per-account traffic source
  exists yet.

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
* Root privileges for account changes.

## Verification status

| Check | Result |
| --- | --- |
| Tests, lint, format, strict typing | pass on Python 3.10.22 and 3.12.16 |
| Real Linux account lifecycle | create, renew, suspend, activate, password change, expiry revocation (twice, second run a no-op), delete with home directory - all verified with `getent`, `chage --list` and `getent shadow` on the development machine |
| Development machine | Amazon Linux 2023, not Ubuntu |
| Ubuntu 22.04 LTS | **not tested** |
| Ubuntu 24.04 LTS | **not tested** |

DEIZZEN has therefore proven Linux account automation but not Ubuntu
compatibility. Run `deizzen diagnose` and one full lifecycle on a disposable
Ubuntu machine before trusting it with real accounts; `diagnose` reports any
non-Ubuntu host as `WARN` for that reason.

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
no SSH-WS payload is offered until it exists.

## Use

```bash
sudo deizzen status                              # dashboard
sudo deizzen menu                                # interactive console
sudo deizzen create ssh -u alice -e 30d -q 100G  # create an account (prompts for password)
sudo deizzen list ssh
sudo deizzen show alice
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
  the record cannot be written.
* Everything runs through argv lists, never a shell; passwords travel on stdin.
* Status changes follow an explicit transition table.
* Dry-run mode cannot reach the host, even if a privileged runner is supplied.
* A failed change is recorded as failed; nothing is reported as done that the
  host does not confirm.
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
  operations, failure handling.
* [`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md) - every requirement of
  the master specification with its real status.
* [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) - phases and exit criteria.
* [`SECURITY.md`](SECURITY.md) - credential handling, containment and known
  gaps.

DEIZZEN is a separate project from DEIZZEN HOSTINTEL and does not manage or
modify that host.
