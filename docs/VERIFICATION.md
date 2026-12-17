# Verification record and how to repeat it

This page records what was actually executed, on which machine, and how to run
the same checks again. The rule from `AGENTS.md` applies throughout: a feature is
only "verified" when the check ran and its result was seen.

## What is proven

| Claim | Proof | Where it ran |
| --- | --- | --- |
| DEIZZEN creates, renews, suspends, activates, re-passwords, expires and deletes real Linux accounts | `getent passwd`, `chage --list`, `getent shadow` before and after each step; home directory and limits entry gone after delete | Amazon Linux 2023, and a real Ubuntu 22.04.5 root filesystem |
| A stored limit is enforced by PAM at login | second `ssh` session refused with `There were too many logins for '<user>'` (exit status 254); limit 2 refused the third session; removing the limit let the next session through | Amazon Linux 2023, Ubuntu 22.04.5, Ubuntu 24.04.5 |
| The password on the receipt is the real one | the printed password authenticated a real `ssh` login | all three hosts |
| Detection follows the distribution's PAM chain | Ubuntu ships `session required pam_limits.so` in `/etc/pam.d/sshd`; the Red Hat family reaches it through `session include password-auth`; both are detected, a non-session include is not | unit tests plus the three hosts |
| Ubuntu 22.04 and 24.04 compatibility (userspace) | full test suite on Python 3.10.12 and 3.12.3, `deizzen diagnose`, account lifecycle, PAM enforcement | Ubuntu base images 22.04.5 and 24.04.5 |
| No password reaches a log, the database or a command line | `grep` over `application.log` and `audit.log` after a full lifecycle | development host |
| Per-account bandwidth is measured, not estimated | a real 4 MiB transfer attributed to the right account to the byte (`bytes_acked:5681942` stored as `5681942`), a second sample adding `0 B`, unrelated connections excluded | Ubuntu 22.04.5 with a real `sshd` and client |
| An exhausted quota really stops the account | quota 1 MiB -> `1 suspended`; `/usr/sbin/nologin`, locked password, both open sessions terminated, next login `Permission denied` (exit 5); raise quota + `activate` restored login | Ubuntu 22.04.5 |

## What is not proven

* **A booted Ubuntu server.** The Ubuntu runs were userspace only: no systemd, so
  service start/stop, timers, reboot recovery and `systemctl` reporting are
  unverified. Do this first on a disposable VPS.
* **A real client connection.** No Android client and no SSH-WebSocket relay were
  available. `docs/CLIENT_COMPATIBILITY.md` keeps every format at *documented* or
  *not tested*; nothing is upgraded on the strength of the code that formats it.
* **A rebooted host.** Usage survives a process restart (proven), but no booted
  environment was available to prove that a reboot preserves the ledger and
  that a timer resumes after it.
* **Proxy-protocol traffic.** Trojan, VLESS and VMess need the Xray statistics
  API, which does not exist yet; their usage is reported as not measured.
* **Backups, installer, welcome messages, admin authentication.**
  Not implemented, so nothing to verify.

## Recipe: prove PAM `maxlogins` on any host

Run as root on a disposable machine; it creates a real account and needs a
running `sshd`.

```bash
# 1. Create an account with a limit through DEIZZEN
printf 'QaPassword!2026\n' | sudo deizzen create ssh -u qa-limit -e 1d -c 1 --password-stdin

# 2. Confirm the host is ready to enforce it
sudo deizzen limits            # "PAM enforcement : confirmed"
grep -n pam_limits /etc/pam.d/sshd || true

# 3. Hold one interactive session open, then try a second one
ssh -tt -p <port> qa-limit@<host> 'sleep 30' &
sleep 3
ssh -tt -p <port> qa-limit@<host> 'echo second session'
# expected: "There were too many logins for 'qa-limit'." and a non-zero exit

# 4. Boundary: with -c 2, two sessions held at once work and a third is refused
sudo deizzen limits qa-limit --max 2

# 5. Removal: with the limit gone, a third concurrent session connects
sudo deizzen limits qa-limit --unlimited

# 6. Clean up
sudo deizzen delete qa-limit --yes
```

Two behaviours to watch for, both measured:

* **`-tt` matters.** `pam_limits` counts `utmp` records and OpenSSH writes one
  only for a session that gets a terminal. `ssh host command` and `ssh -N` (a
  forward without a shell) are therefore **not** counted. The limits screen says
  so, and so does `README.md`.
* **No `/run/utmp`, no enforcement.** With that file missing, `pam_limits` has
  nothing to count and a limit of 1 lets any number of sessions in. DEIZZEN
  treats a missing file as "cannot enforce" and refuses to store a limit.

If a host has no `pam_limits.so` in the sshd PAM stack, DEIZZEN refuses the limit
and prints the line to add. Do not remove or comment that line on a host that has
stored limits: they would silently stop being applied.

## Recipe: check Ubuntu 22.04 and 24.04 without a VPS

The official base images are a few tens of megabytes and run in a chroot on any
x86-64 Linux host with root, which is enough for userspace checks (the toolchain,
the PAM stack, `useradd`/`chage`, and `sshd` with real logins).

```bash
mkdir -p /tmp/ubuntu && cd /tmp/ubuntu
curl -sSLO https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-amd64.tar.gz
curl -sSLO https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz
mkdir -p r22 r24 && sudo tar -xzf ubuntu-base-22.04.5-base-amd64.tar.gz -C r22
sudo tar -xzf ubuntu-base-24.04.5-base-amd64.tar.gz -C r24

# chroot needs network, /proc, /dev and a resolver
for r in r22 r24; do
  sudo cp /etc/resolv.conf $r/etc/resolv.conf
  sudo mount --bind /proc $r/proc && sudo mount --bind /dev $r/dev
done

# dependencies the project needs on a minimal image
sudo chroot r22 /bin/bash -c 'export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq --no-install-recommends \
  python3 python3-venv ca-certificates tzdata openssh-server passwd'

# the project, its tests and the dashboard's checks
# (run from the checkout; drop .git and caches from the copy)
sudo mkdir -p r22/opt/deizzen-src
sudo tar -c --exclude=.git --exclude=__pycache__ . | sudo tar -x -C r22/opt/deizzen-src
sudo chroot r22 /bin/bash -c 'python3 -m venv /opt/venv &&
  /opt/venv/bin/pip install -q -e "/opt/deizzen-src[dev]" &&
  cd /opt/deizzen-src && /opt/venv/bin/pytest && /opt/venv/bin/deizzen diagnose'
```

Notes from the runs:

* `tzdata` is required: without it `zoneinfo` cannot resolve the configured
  timezone and the application fails at startup.
* `pam_loginuid` in Ubuntu's stack worked inside the chroot, so real logins could
  be attempted there. `/run/utmp` had to be created by hand because no systemd
  runs in a chroot to do it; on a booted host the `F! /run/utmp` tmpfs rule does.
* `systemctl` is absent in the base image, which is why `deizzen diagnose` reports
  the SSH service as `UNKNOWN` there instead of guessing.

## Recipe: prove per-account bandwidth and quota enforcement

Run as root on a disposable machine with a running `sshd`. `iproute2` and
`procps` are the only extras and both ship with Ubuntu.

```bash
# 1. An account with a quota, created through DEIZZEN
printf 'QaPassword!2026\n' | sudo deizzen create ssh -u qa-bw -e 2d -q 1G --password-stdin

# 2. Log in and push a known amount of traffic (base64 keeps the terminal safe)
sshpass -p 'QaPassword!2026' ssh -tt -o StrictHostKeyChecking=no \
  qa-bw@<host> 'dd if=/dev/zero bs=1M count=4 2>/dev/null | base64 -w 1000; sleep 60' > /tmp/out.bin &

# 3. Measure while the session is open
sleep 8
sudo deizzen usage sample
#   Usage sample at ...: 1 account connection(s) measured, 5.4 MiB attributed
#     qa-bw: down 5.4 MiB, up 5.8 KiB
sudo deizzen usage show qa-bw        # quota, day, month, lifetime, history

# 4. A second sample must add nothing while the session is idle
sudo deizzen usage sample            # "0 B attributed"

# 5. Enforcement: a 1 MiB quota on an account that already used 5.4 MiB
sudo deizzen usage set qa-bw 1M
sudo deizzen usage sample            # "1 suspended", "locked qa-bw: quota exhausted"

# 6. Check the host, not the report
getent passwd qa-bw                  # shell is /usr/sbin/nologin
getent shadow qa-bw | cut -d: -f1,2  # password starts with '!'
ps -p <client pids>                  # the open sessions are gone
ssh -p <port> qa-bw@<host> true      # "Permission denied", exit 5

# 7. Restore
sudo deizzen usage set qa-bw 5G
sudo deizzen activate qa-bw
ssh -p <port> qa-bw@<host> 'echo works'

# 8. Clean up
sudo deizzen delete qa-bw --yes
```

What to look for:

* the measured download is *slightly* larger than the bytes the client received
  (`wc -c /tmp/out.bin`), because the counters include SSH framing;
* the sample report lists how many connections were ignored as "outside managed
  accounts" - on a busy host that number is large and correct;
* a `UNKNOWN` quota state means the protocol has no counter source; it must never
  become `EXHAUSTED` on its own.

On a host without root, `ss` cannot show other users' processes, so attribution
is impossible: DEIZZEN then reports `usage unavailable ... requires root` instead
of showing zero.
