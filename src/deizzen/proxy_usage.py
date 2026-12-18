"""Per-account traffic for Xray proxy protocols.

The source is the engine's own StatsService, reached through the official
``xray api statsquery`` command on loopback. Counters are cumulative since the
engine started, so the collector stores the last reading per identity and adds
only the increase. The engine start time comes from ``statssys``; a changed
engine identity means a restart reset every counter, and the next reading is
counted from zero instead of being discarded as a negative delta. Because the
start epoch is derived from a one-second uptime value and the local clock, a
one-second drift is treated as the same engine rather than as a restart.

Only identities present in ``xray_account_map`` are stored. A client that the
administrator configured by hand is not an ORBIT account and never receives an
ORBIT account's traffic. Replaying the same sample key adds nothing.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from .accounts import AccountRepository, XrayCounterRepository
from .logsetup import get_logger
from .models import AccountStatus, Protocol, Transport, XrayCounter
from .timeutil import format_timestamp
from .traffic import local_day
from .usage import SAMPLE_RETENTION, UsageDelta, new_sample_key
from .validation import format_bytes
from .xray import PROXY_PROTOCOLS, XrayBackend

log = get_logger("proxy_usage")

#: ``statssys`` reports uptime in whole seconds, and the start epoch is derived
#: by subtracting it from the local clock. The two readings can straddle a
#: second boundary without an engine restart, which would otherwise recount the
#: whole cumulative counter as new traffic. A restart normally moves the epoch
#: by more than this; if one happens inside the window, a counter reset is still
#: caught by the backwards-counter check.
ENGINE_ID_DRIFT_SECONDS = 2


def _same_engine(previous: str, current: str) -> bool:
    """Whether two derived start epochs describe the same engine process."""
    if not previous or not current or previous == current:
        # An unavailable identity is not evidence of a restart. The backwards
        # counter check still catches a reset that is visible in the counters.
        return True
    try:
        return abs(int(previous) - int(current)) <= ENGINE_ID_DRIFT_SECONDS
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class XrayUsageOutcome:
    """What one Xray statistics collection recorded."""

    sampled_at: datetime
    available: bool = False
    detail: str = ""
    engine_id: str = ""
    duplicate: bool = False
    deltas: tuple[UsageDelta, ...] = ()
    identities: int = 0
    unmapped: int = 0

    @property
    def total_down(self) -> int:
        return sum(delta.down_bytes for delta in self.deltas)

    @property
    def total_up(self) -> int:
        return sum(delta.up_bytes for delta in self.deltas)

    @property
    def total_bytes(self) -> int:
        return self.total_down + self.total_up

    def summary(self) -> str:
        if not self.available:
            return f"Xray usage unavailable: {self.detail}"
        if self.duplicate:
            return "Xray usage sample already recorded; nothing was added."
        lines = [
            f"Xray usage at {self.sampled_at.isoformat(timespec='seconds')}: "
            f"{self.identities} identity(s) measured, "
            f"{format_bytes(self.total_bytes)} attributed"
        ]
        if self.unmapped:
            lines.append(f"  {self.unmapped} engine identity(s) are not ORBIT accounts")
        for delta in self.deltas:
            lines.append(
                f"  {delta.username}: down {format_bytes(delta.down_bytes)}, "
                f"up {format_bytes(delta.up_bytes)}"
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class _MappedIdentity:
    account_id: int
    username: str
    protocol: Protocol
    email: str


def _mapped_identities(connection: sqlite3.Connection) -> dict[str, _MappedIdentity]:
    rows = connection.execute(
        """
        SELECT m.account_id, m.protocol, m.email, a.username
        FROM xray_account_map AS m
        JOIN accounts AS a ON a.id = m.account_id
        WHERE a.status != ?
        """,
        (AccountStatus.DELETED.value,),
    ).fetchall()
    return {
        str(row["email"]): _MappedIdentity(
            account_id=int(row["account_id"]),
            username=str(row["username"]),
            protocol=Protocol(row["protocol"]),
            email=str(row["email"]),
        )
        for row in rows
    }


def record_xray_sample(
    connection: sqlite3.Connection,
    engine: XrayBackend,
    *,
    sampled_at: datetime,
    tz: ZoneInfo,
    sample_key: str | None = None,
    stats: object | None = None,
) -> XrayUsageOutcome:
    """Read the engine counters and add their increase to the ledger.

    ``stats`` is a test seam: production passes nothing and the engine is asked.
    """
    reading = stats if stats is not None else engine.stats()
    available = bool(getattr(reading, "available", False))
    detail = str(getattr(reading, "detail", ""))
    if not available:
        return XrayUsageOutcome(sampled_at=sampled_at, available=False, detail=detail)
    counters = getattr(reading, "counters", {})
    if not isinstance(counters, dict):
        return XrayUsageOutcome(
            sampled_at=sampled_at, available=False, detail="Xray statistics were malformed"
        )
    engine_id = str(getattr(reading, "engine_id", "") or "")
    key = sample_key or new_sample_key()
    stamp = format_timestamp(sampled_at)
    inserted = connection.execute(
        """
        INSERT INTO usage_samples
            (sample_key, sampled_at, source, connections, down_bytes, up_bytes, detail)
        VALUES (?, ?, 'xray', 0, 0, 0, ?)
        ON CONFLICT (sample_key) DO NOTHING
        """,
        (key, stamp, engine_id),
    )
    if inserted.rowcount == 0:
        return XrayUsageOutcome(
            sampled_at=sampled_at, available=True, duplicate=True, detail="sample already recorded"
        )

    identities = _mapped_identities(connection)
    counters_repo = XrayCounterRepository(connection)
    accounts = AccountRepository(connection)
    accumulated: dict[str, list[int]] = {}
    seen = 0
    unmapped = 0
    for email, raw in counters.items():
        if not isinstance(raw, (tuple, list)) or len(raw) != 2:
            continue
        try:
            down, up = int(raw[0]), int(raw[1])
        except (TypeError, ValueError):
            continue
        if down < 0 or up < 0:
            continue
        mapped = identities.get(str(email))
        if mapped is None:
            unmapped += 1
            continue
        seen += 1
        previous = counters_repo.get(mapped.protocol, mapped.email)
        if previous is None or not _same_engine(previous.engine_id, engine_id):
            delta_down, delta_up = down, up
        else:
            delta_down = down - previous.down_bytes
            delta_up = up - previous.up_bytes
            if delta_down < 0 or delta_up < 0:
                # The engine reset without a usable uptime. The visible counter
                # is all new traffic.
                delta_down, delta_up = down, up
        counters_repo.upsert(
            XrayCounter(
                protocol=mapped.protocol,
                email=mapped.email,
                account_id=mapped.account_id,
                down_bytes=down,
                up_bytes=up,
                engine_id=engine_id,
                sampled_at=sampled_at,
            )
        )
        bucket = accumulated.setdefault(mapped.email, [0, 0])
        bucket[0] += delta_down
        bucket[1] += delta_up

    day = local_day(sampled_at, tz)
    deltas: list[UsageDelta] = []
    for email, (down, up) in accumulated.items():
        mapped = identities[email]
        if down or up:
            accounts.add_usage(mapped.account_id, down, up, sampled_at)
            connection.execute(
                """
                INSERT INTO usage_daily
                    (day, protocol, transport, account_id, username, down_bytes, up_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (day, protocol, transport, account_id) DO UPDATE SET
                    username = excluded.username,
                    down_bytes = usage_daily.down_bytes + excluded.down_bytes,
                    up_bytes = usage_daily.up_bytes + excluded.up_bytes
                """,
                (
                    day,
                    mapped.protocol.value,
                    Transport.XRAY.value,
                    mapped.account_id,
                    mapped.username,
                    down,
                    up,
                ),
            )
        deltas.append(
            UsageDelta(
                account_id=mapped.account_id,
                username=mapped.username,
                down_bytes=down,
                up_bytes=up,
                connections=1,
            )
        )
    connection.execute(
        "UPDATE usage_samples SET connections = ?, down_bytes = ?, up_bytes = ? "
        "WHERE sample_key = ?",
        (
            seen,
            sum(delta.down_bytes for delta in deltas),
            sum(delta.up_bytes for delta in deltas),
            key,
        ),
    )
    connection.execute(
        "DELETE FROM usage_samples WHERE source = 'xray' AND sampled_at < ?",
        (format_timestamp(sampled_at - SAMPLE_RETENTION),),
    )
    return XrayUsageOutcome(
        sampled_at=sampled_at,
        available=True,
        engine_id=engine_id,
        deltas=tuple(deltas),
        identities=seen,
        unmapped=unmapped,
    )


def proxy_protocols() -> tuple[Protocol, ...]:
    return PROXY_PROTOCOLS


__all__ = ["XrayUsageOutcome", "proxy_protocols", "record_xray_sample"]
