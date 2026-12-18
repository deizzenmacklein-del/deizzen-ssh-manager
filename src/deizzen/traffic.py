"""Server-wide traffic accounting.

``/proc/net/dev`` counters are cumulative since boot, so they cannot answer
"how much did this server transfer today". This module keeps a small persistent
ledger instead: every sample stores the counters it saw and adds the increase
since the previous sample to the bucket of the local calendar day.

Three rules keep the numbers honest:

* the first sample of an interface only records a baseline - attributing the
  whole counter to the current day would invent days of history;
* a counter that went backwards (reboot, interface reset) contributes nothing
  for that interval instead of a negative or absurd number;
* bytes transferred while no sample was taken are attributed to the sample that
  observed them, so a day's total is never larger than what was measured.

This is server-wide traffic. Per-account traffic needs a different source per
protocol and is a later phase (see ``docs/PHASED_PLAN.md``).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from .system_monitor import InterfaceCounters
from .timeutil import format_timestamp, parse_timestamp


@dataclass(frozen=True)
class TrafficTotals:
    """Bytes transferred over a period, split by direction."""

    down_bytes: int = 0
    up_bytes: int = 0

    @property
    def total_bytes(self) -> int:
        return self.down_bytes + self.up_bytes


@dataclass(frozen=True)
class SampleReport:
    """What one sampling run did."""

    interfaces: int
    baselined: tuple[str, ...] = ()
    resets: tuple[str, ...] = ()
    recorded_at: datetime | None = None


@dataclass(frozen=True)
class TrafficSummary:
    """The three periods the dashboard shows."""

    today: TrafficTotals
    month: TrafficTotals
    lifetime: TrafficTotals
    interfaces: tuple[str, ...] = ()
    last_sample: datetime | None = None
    available: bool = False
    detail: str = ""

    @property
    def label(self) -> str:
        if not self.available:
            return "no traffic samples recorded yet"
        return ", ".join(self.interfaces) if self.interfaces else "no interface recorded"


def local_day(moment: datetime, tz: ZoneInfo) -> str:
    """Calendar day in the configured timezone, as stored in the ledger."""
    return moment.astimezone(tz).date().isoformat()


def record_sample(
    connection: sqlite3.Connection,
    interfaces: Iterable[InterfaceCounters],
    now: datetime,
    tz: ZoneInfo,
) -> SampleReport:
    """Add the increase since the previous sample to the current day's bucket."""
    day = local_day(now, tz)
    baselined: list[str] = []
    resets: list[str] = []
    counted = 0
    for entry in interfaces:
        if entry.name == "lo":
            continue
        counted += 1
        previous = connection.execute(
            "SELECT rx_bytes, tx_bytes FROM traffic_counters WHERE interface = ?",
            (entry.name,),
        ).fetchone()
        if previous is None:
            baselined.append(entry.name)
        else:
            rx_delta = entry.rx_bytes - int(previous["rx_bytes"])
            tx_delta = entry.tx_bytes - int(previous["tx_bytes"])
            if rx_delta < 0 or tx_delta < 0:
                # Counters were reset (usually a reboot): start again from zero
                # rather than recording a nonsense delta.
                resets.append(entry.name)
                rx_delta = 0
                tx_delta = 0
            if rx_delta or tx_delta:
                connection.execute(
                    """
                    INSERT INTO traffic_daily (day, interface, rx_bytes, tx_bytes)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (day, interface) DO UPDATE SET
                        rx_bytes = traffic_daily.rx_bytes + excluded.rx_bytes,
                        tx_bytes = traffic_daily.tx_bytes + excluded.tx_bytes
                    """,
                    (day, entry.name, rx_delta, tx_delta),
                )
        connection.execute(
            """
            INSERT INTO traffic_counters (interface, rx_bytes, tx_bytes, sampled_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (interface) DO UPDATE SET
                rx_bytes = excluded.rx_bytes,
                tx_bytes = excluded.tx_bytes,
                sampled_at = excluded.sampled_at
            """,
            (entry.name, entry.rx_bytes, entry.tx_bytes, format_timestamp(now)),
        )
    return SampleReport(
        interfaces=counted,
        baselined=tuple(baselined),
        resets=tuple(resets),
        recorded_at=now,
    )


def _totals(connection: sqlite3.Connection, where: str, params: tuple[str, ...]) -> TrafficTotals:
    row = connection.execute(
        "SELECT COALESCE(SUM(rx_bytes), 0) AS rx, COALESCE(SUM(tx_bytes), 0) AS tx "
        f"FROM traffic_daily WHERE {where}",
        params,
    ).fetchone()
    return TrafficTotals(down_bytes=int(row["rx"]), up_bytes=int(row["tx"]))


def summarise(connection: sqlite3.Connection, now: datetime, tz: ZoneInfo) -> TrafficSummary:
    """Read the ledger for the current day, month and all time."""
    day = local_day(now, tz)
    month = day[:7]
    rows = connection.execute(
        "SELECT DISTINCT interface FROM traffic_daily ORDER BY interface"
    ).fetchall()
    interfaces = tuple(str(row["interface"]) for row in rows)
    last_row = connection.execute("SELECT MAX(sampled_at) AS last FROM traffic_counters").fetchone()
    last_sample = parse_timestamp(last_row["last"] if last_row else None)
    return TrafficSummary(
        today=_totals(connection, "day = ?", (day,)),
        month=_totals(connection, "substr(day, 1, 7) = ?", (month,)),
        lifetime=_totals(connection, "1 = 1", ()),
        interfaces=interfaces,
        last_sample=last_sample,
        available=last_sample is not None,
        detail="" if interfaces else "counters baseline only; no interval measured yet",
    )
