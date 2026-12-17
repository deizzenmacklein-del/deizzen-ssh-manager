# DEIZZEN VPS Management System

DEIZZEN is a VPS management system for Ubuntu servers. It creates and manages
real Linux accounts for SSH access, enforces account expiry, and reports the
actual state of the server rather than values read from a database.

The project is built in phases. **Phase 1 is complete: the application
foundation and SSH account management.** Tunnel and proxy protocols (HTTP
Custom, VLESS, VMess, Trojan), traffic accounting and the installer are *not*
implemented yet; see [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) for the
classification of every feature.

## What works today

* `deizzen create ssh` creates a Linux user, sets its password, applies the
  expiry date and stores the record only after the account exists on the host.
* `list`, `show`, `renew`, `suspend`, `activate`, `passwd` and `delete` operate
  on the real account and verify the result before reporting success.
* `deizzen expire` revokes access for expired accounts and is safe to run
  repeatedly.
* `deizzen status` renders a dashboard of measured CPU, memory, disk, network
  and host identity, plus account counts and service state. Anything that cannot
  be measured is shown as unavailable, never invented.
* `deizzen diagnose` reports on OS support, database, SSH configuration, host
  tools and disk space with `ok` / `warn` / `fail` / `unknown`.
* `deizzen audit` lists administrative actions; each one is also appended to the
  audit log.
* `--dry-run` shows the exact host commands an operation would run, records the
  plan and changes nothing.

## Requirements

* Ubuntu Server 22.04 LTS or 24.04 LTS (the project targets both; other releases
  are reported as unsupported by `diagnose`).
* Python 3.10 or newer, in a virtual environment (Ubuntu 24.04 blocks installing
  into the system interpreter).
* Root privileges for account changes.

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
from `sshd_config` rather than assumed to be 22.

## Use

```bash
sudo deizzen status                              # dashboard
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
sudo deizzen menu                                # interactive menu
```

Add `--dry-run` to any command to see what it would do without touching the
host. Passwords are never accepted as a command-line argument; use the prompt or
`--password-stdin`.

## Safety rules the code enforces

* The Linux account is created before the database record, and removed again if
  the record cannot be written.
* Everything runs through argv lists, never a shell; passwords travel on stdin.
* Status changes follow an explicit transition table.
* Dry-run mode cannot reach the host, even if a privileged runner is supplied.
* A failed change is recorded as failed; nothing is reported as done that the
  host does not confirm.
* No number appears on the dashboard without a measurement behind it.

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
* [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) - feature classification,
  phases and exit criteria.
* [`SECURITY.md`](SECURITY.md) - credential handling, containment and known
  gaps.

DEIZZEN is a separate project from DEIZZEN HOSTINTEL and does not manage or
modify that host.
