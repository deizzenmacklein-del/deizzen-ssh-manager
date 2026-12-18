# Scheduled sampling, expiry and recovery

DEIZZEN does not keep a daemon for periodic work. It installs three systemd
oneshot services and three calendar timers, then gets out of the way:

| Unit | What it runs | When |
| --- | --- | --- |
| `deizzen-collector.timer` → `deizzen-collector.service` | `deizzen usage sample --scheduled` | Every supported interval, default 60 seconds |
| `deizzen-expiry.timer` → `deizzen-expiry.service` | `deizzen expire --scheduled` | Daily at `maintenance_time` in the host's local clock, default 00:15 |
| `deizzen-health.timer` → `deizzen-health.service` | `deizzen health --scheduled` | Daily at the same time; records `ok/warn/fail` counts and failed check names |

All timers use `Persistent=true`. If the host was off when a calendar run was
due, systemd runs it once when the timer is next started. That is safe: the
usage ledger stores per-connection byte baselines, so a replayed sample adds
nothing, and the expiry sweep only examines accounts that are still active.

The expiry sweep itself decides whether an account has expired in the timezone
configured by `timezone`; the timer only starts the process. Keep the host
timezone aligned with `timezone` so the daily run happens shortly after local
midnight. The automation screen and `deizzen diagnose` print both the configured
and the host zone. A mismatch is a `WARN` with both names, because the timer
would fire on a different local clock than the operator chose; a host whose zone
name cannot be read is never reported as a match. A copied `/etc/localtime` is
compared with `/etc/timezone`; if they disagree, or localtime is missing, the
zone name is reported as unknown, not as the stale name file says.

## Configuration

```yaml
sampling_enabled: true
sampling_interval_seconds: 60   # 15, 30, 60, 120, 300, 600, 900, 1800, 3600
maintenance_time: "00:15"       # 24-hour host local time
timezone: UTC                   # DEIZZEN's day/month and expiry boundary
```

Only intervals with an exact systemd calendar expression are accepted. A
rounded interval would silently change the quota overshoot bound, so DEIZZEN
refuses the value instead.

`DEIZZEN_SYSTEMD_DIR` can point the installer at another unit directory. The
default is `/etc/systemd/system`.

## Install, change and remove

```bash
sudo deizzen schedule status
sudo deizzen schedule install          # write units, daemon-reload, enable timers
sudo deizzen schedule enable           # start automatic sampling
sudo deizzen schedule disable --yes    # stop automatic sampling, keep the ledger
sudo deizzen schedule interval 5m      # save the interval; an active timer is restarted
sudo deizzen schedule remove --yes     # stop and remove DEIZZEN's units only
```

`schedule install` writes six files: the collector, expiry and health service and
timer pairs. The service environment pins `DEIZZEN_CONFIG`,
`DEIZZEN_STATE_DIR`, `DEIZZEN_LOG_DIR`, `DEIZZEN_SECRETS_DIR` and the effective
`DEIZZEN_DB` to the values in use, so a timer cannot silently use a different
database. The `ExecStart` path is the installed launcher (by default
`/usr/local/bin/deizzen`). Install `scripts/deizzen-launcher.sh` first; the
automation screen shows the path and whether it exists. The units run as root
because reading other users' sockets, changing Linux accounts and changing the
Xray configuration require it. They set `DEIZZEN_SERVICE=1`; the CLI only
accepts a timer run as the service identity when that marker is present. The other hardening options (`PrivateTmp`,
`NoNewPrivileges`, `ProtectKernelTunables`, `ProtectKernelModules`,
`ProtectControlGroups`, `RestrictRealtime`, `LockPersonality`) are set.

Changing the interval while sampling is disabled rewrites the timer unit but
leaves the collector stopped; it does not silently re-enable sampling. An active
collector timer is restarted so the new period takes effect.

Installation is idempotent. A failed install restores the previous unit files
and reloads systemd. Removal stops the three timers and deletes only the six
DEIZZEN units; the database, usage history, accounts, Xray configuration and
secrets are not touched. `sampling_enabled` remains whatever the administrator
chose, so a later `schedule install` respects it.

The menu exposes the same operations under
`[L] MORE ACTIONS → SCHEDULED MAINTENANCE & AUTOMATION`. The CLI and the menu
call the same `commands` functions; there is no second implementation.

## Manual runs

```bash
sudo deizzen usage sample            # measure now, record and enforce quotas
sudo deizzen expire                  # run the expiry sweep now
sudo deizzen health                  # run diagnostics and record the result
```

The timer uses the hidden `--scheduled` flag only to label the run source as
`timer` in the run history. It does not change what the command does.

## Concurrency and duplicate protection

* systemd will not start a second copy of an active oneshot service.
* A manual sample or a dashboard render can still overlap the timer. DEIZZEN
  takes a non-blocking `flock` on `<state_dir>/run/sampling.lock`. The second
  process records a `skipped` run and does not touch the byte baselines.
* The lock is released by the kernel when a process dies, so it cannot go stale.
* `usage_samples` has a unique key per run, and `usage_sockets` stores the last
  counter per connection. Recording the same snapshot twice adds zero.
* A counter that goes backwards means the connection 4-tuple was reused; the
  new connection is counted from zero. The kernel boot id is part of the
  baseline key, so a connection table from before a reboot cannot match a new
  connection.

## Run records and diagnostics

Migration 7 adds `maintenance_runs`: one row per manual or timer run with job
(`usage`, `expiry` or `health`), source, start, finish, outcome (`running`,
`success`, `failed`, `skipped`) and a short detail. Migration 8 rebuilds the
table to allow the `health` job without losing any existing row. A run that could not measure anything is recorded as `failed`; it
is never shown as zero traffic. A row left `running` for more than 15 minutes is
marked failed by the next run's recovery step. When the previous sample is older
than two intervals plus one minute, the next run records the measured gap in its
detail, because traffic from connections that closed in that gap cannot be
reconstructed. Rows older than 90 days are pruned, but the traffic ledger is
never pruned.

`deizzen schedule status` shows the configuration, unit files, service and timer
states, the next and last timer trigger, the last successful and failed run, and
the recent run table. `deizzen diagnose` adds an **Automatic sampling** check:
it warns when sampling is disabled, the timer is absent or stalled, the last run
failed, or no successful run is recorded. A systemd that cannot be queried is
reported as `unknown`, not as an inactive timer. It also reports the configured
and host timezones and warns when they differ.

## What a reboot does and does not change

The database, baselines, quota state, account state and run records live in
SQLite, so they survive a reboot. After boot:

1. systemd starts enabled timers from `/etc/systemd/system`.
2. `Persistent=true` catches up the missed calendar run.
3. The sampler reads a new kernel boot id; old `usage_sockets` rows cannot match
   the new connection table.
4. An account locked before the reboot stays locked; an expired account is
   revoked by the sweep and is not reactivated.
5. If Xray is not reachable yet, the SSH sample is still recorded and the Xray
   failure is reported separately in the run detail. A later run catches up the
   engine counters when the API is available.

## Limits and unverified points

* **Booted-host verification is complete for the timer and SSH ledger.** Two
  disposable QEMU guests were booted with systemd as PID 1: Ubuntu 22.04.5
  (systemd 249.11) and 24.04.5 (255.4). On both, the collector fired without
  manual help, a run missed while the timer was stopped was caught up once, a
  missing `ss` produced a recorded failure and the next run recovered, disable
  and re-enable worked, the interval change rewrote the calendar, and removal
  kept the database and accounts. Each guest was rebooted; the schema, SSH usage,
  quota/expiry state and timers survived, sampling resumed and no bytes were
  counted twice. The evidence is in [`VERIFICATION.md`](VERIFICATION.md); a dated
  re-run on 2026-12-17 repeated every step and recorded the run ids, timestamps,
  boot ids and byte totals there.
* **Xray under a booted systemd unit is covered by the release-gate guests.**
  Xray 26.11.9 ran under systemd, a real VLESS client transferred 4 MiB, a
  restart then a second 4 MiB was counted without replay, and a 100 B quota
  suspended the client (ORB-001/ORB-006).
* **The health timer fired on booted Ubuntu 22.04.5 and 24.04.3**, recorded a
  `health`/`timer`/`success` row, and fired again after reboot (ORB-019).
* The daily expiry timer uses the host clock because systemd 249 rejects a named
  timezone in `OnCalendar`. The app's expiry boundary still uses `timezone`;
  keep the two aligned, and check the new diagnostics warning after changing
  either value.
* A sample measures at a point in time. A session that closes between samples
  loses its final interval, and a quota can be exceeded between samples. The
  timer makes the interval bounded, but it does not make enforcement byte-exact
  (ORB-003).
* The collector does not shape traffic and does not install firewall rules. It
  measures, records and locks accounts that have reached their quota.
