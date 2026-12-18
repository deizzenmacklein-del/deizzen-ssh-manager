"""Time helpers.

All timestamps are stored as UTC ISO-8601 strings. The configured timezone is
only used to turn a calendar date into the exact instant at which access must be
revoked, and to render dates for humans.
"""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo


def utcnow() -> datetime:
    """Current time as an aware UTC datetime."""
    return datetime.now(tz=timezone.utc)


def to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("naive datetimes are not accepted; attach a timezone")
    return value.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    """Serialise for storage: always UTC, always sortable."""
    return to_utc(value).replace(microsecond=0).isoformat()


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    return to_utc(parsed)


def format_date(value: date | None) -> str | None:
    return value.isoformat() if value is not None else None


def parse_date(value: str | None) -> date | None:
    return date.fromisoformat(value) if value else None


def expiry_moment(expires_on: date | None, tz: ZoneInfo) -> datetime | None:
    """The UTC instant at which an account stops being valid.

    An account dated to expire on 2026-01-31 stays usable for the whole of that
    day in the configured timezone; access is revoked at local midnight.
    """
    if expires_on is None:
        return None
    boundary = datetime.combine(expires_on + timedelta(days=1), time.min, tzinfo=tz)
    return boundary.astimezone(timezone.utc)


def format_local(value: datetime | None, tz: ZoneInfo) -> str:
    if value is None:
        return "-"
    return to_utc(value).astimezone(tz).strftime("%Y-%m-%d %H:%M %Z")


def human_duration(delta: timedelta) -> str:
    seconds = int(abs(delta.total_seconds()))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"
