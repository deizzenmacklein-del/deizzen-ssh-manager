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

The full open-work list is [`OUTSTANDING_REQUIREMENTS.md`](OUTSTANDING_REQUIREMENTS.md).
In verification terms:

* **A booted Ubuntu server.** The Ubuntu runs were userspace only: no systemd, so
  service start/stop, timers, reboot recovery and `systemctl` reporting are
  unverified. This is ORB-005; do it first on a disposable VPS.
* **A real client connection.** No Android client and no SSH-WebSocket relay were
  available. `docs/CLIENT_COMPATIBILITY.md` keeps every format at *documented* or
  *not tested*; nothing is upgraded on the strength of the code that formats it.
  This is ORB-007.
* **A rebooted host.** Usage survives a process restart (proven), but no booted
  environment was available to prove that a reboot preserves the ledger, that
  old connection baselines do not double count, and that a timer resumes. This is
  ORB-005. A process restart is **not** reboot evidence.
* **Proxy-protocol traffic.** Trojan, VLESS and VMess need the Xray statistics
  API, which does not exist yet; their usage is reported as not measured. This is
  ORB-001.
* **Separate SSH-WS traffic.** The relay is absent and an SSH-WS login is the same
  sshd connection as a direct login, so the bytes are counted as SSH. This is
  ORB-002.
* **An exact quota cutoff.** Enforcement happens when a sample runs, not when a
  byte limit is crossed. The current guarantee is stated in
  [`BANDWIDTH_ACCOUNTING.md`](BANDWIDTH_ACCOUNTING.md) and ORB-003; it is not
  called exact.
* **Automatic sampling.** There is no timer; sampling is manual or an
  operator-installed cron entry. This is ORB-004.
* **Backups, installer, welcome messages, DNS verification, admin authentication,
  proxy sessions, Nginx, TLS, port changes, updates and the optional
  integrations.** These are ORB-008 to ORB-019; none has completed verification.

## Open verification gaps

| ID | Claim that must be proven | Planned check | Host needed | State |
| --- | --- | --- | --- | --- |
| ORB-001 | Proxy traffic is attributed to the right account | Two clients on two protocols, known transfers, per-user StatsService counters compared with an independent measurement; restart, replay and cross-account checks | Booted Ubuntu with Xray | Not implemented |
| ORB-002 | SSH-WS traffic is separate or provably inseparable | Direct and WebSocket logins with known transfers; compare listener, relay map and sshd counters; record the result either way | Booted Ubuntu with the relay | Not implemented |
| ORB-003 | The quota overshoot bound is measured | Saturate at a known rate, sample at a fixed interval, measure bytes over quota over several runs; confirm no collateral lock | Booted Ubuntu with the sampler | Sampling enforcement exists; exact bound unmeasured |
| ORB-004 | The sampler runs automatically and recovers | Timer fires, missed run catches up, duplicate run adds nothing, failure is logged, restart preserves the schedule | Booted Ubuntu 22.04 and 24.04 | Not implemented |
| ORB-005 | A reboot loses no accounting and restores state | Snapshot, reboot, verify ledger/baselines/timer/quota/expiry, sample again, confirm no duplicate and no lost history | Booted Ubuntu 22.04 and 24.04 | Application restart proven; reboot unverified |

## Recipes for the open items

These recipes are for the phase that implements each item. They are written down
now so the evidence is defined before the code exists; none of them is a claim
that the feature works today. Run them on disposable hosts only.

### ORB-001: proxy accounting and enforcement

1. Create two proxy accounts on different protocols (for example VLESS and
   Trojan) with known quotas, and connect two real clients.
2. Transfer a known file through each client; record the independent byte count.
3. Query the engine's per-user counters through the version-matched StatsService
   API over loopback, then run `deizzen usage sample`.
4. Compare each account's stored delta with its own transfer. Neither account may
   receive the other's bytes.
5. Run the same sample again: it must add zero. Restart the engine, transfer a
   little more, and confirm the collector treats the reset counters as a new
   baseline rather than a negative delta.
6. Set a small quota, transfer past it, sample, and confirm the real engine
   credential is revoked or disabled and the next connection fails. Confirm a
   second account is untouched.

### ORB-002: SSH-WS separation

1. With the relay installed, hold one direct SSH login and one SSH-WebSocket
   login at the same time. Use the same account and then two different accounts.
2. Transfer a known volume on each connection.
3. Inspect `ss -H -t -n -p -i` and the relay's connection map. Identify the
   public socket, the relay-to-sshd socket and the owning uid for each.
4. Run `deizzen usage sample` and compare. Either the two transports are
   separated by a reliable fact (for example a dedicated loopback listener), or
   the result is recorded as "counted as SSH, not separable" and no separate
   number is shown. A timing-based guess does not pass.

### ORB-003: overshoot measurement

1. Set a small quota on a test account and start a transfer at a known rate.
2. Sample on a fixed interval (the interval that ORB-004 will schedule).
3. Record the bytes stored at the moment the account is locked and subtract the
   quota. Repeat several times on an idle host.
4. Report the maximum and median overshoot and the interval. If the mechanism
   cannot do better than sampling, state that guarantee instead of calling it
   exact. Confirm only the target account was locked.

### ORB-004: automatic sampler

1. Install the sampler unit and timer on a booted Ubuntu host.
2. `systemctl list-timers` must show the next run; let it fire and check the
   application/journal log for one completed run.
3. Stop the timer, wait past a scheduled run, start it again, and confirm
   `Persistent=true` runs the missed sample once. A duplicate run must add `0 B`.
4. Force a failure (for example make the ledger read-only for one run) and
   confirm it is logged and reported by diagnostics, not silently swallowed.
5. Restart the application and confirm the timer and ledger are unaffected.

### ORB-005: reboot recovery

1. On a booted Ubuntu 22.04 or 24.04 host, record `usage_daily` totals, the
   schema version, open baselines, quota states and account states. Keep one
   account locked for quota and one expired account.
2. Reboot the host, wait for the sampler/service, and confirm they start.
3. Re-read the same rows: every total and audit event must be present, the
   schema version unchanged, the locked account still locked, the expired account
   still expired, and no account reactivated.
4. Run a sample and confirm it does not count the pre-reboot connections again.
   The boot id in the baseline key must separate the boots.
5. Repeat on the other Ubuntu LTS release and record both results here.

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
