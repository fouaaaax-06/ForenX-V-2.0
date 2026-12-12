"""Timestamp parsing and normalization helpers.

Forensic correctness rules:
* The original value is always preserved by callers.
* Naive timestamps are interpreted using the supplied timezone, and the
  assumption is reported (never silently rewritten).
* All normalized timestamps are stored as naive UTC for SQLite portability
  and serialized with a trailing ``Z``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

UTC = timezone.utc

_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
)


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (storage convention)."""
    return datetime.now(UTC).replace(tzinfo=None)


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def get_zone(name: str | None):
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def parse_timestamp(value: Any, default_tz: str = "UTC") -> tuple[datetime | None, str | None, str, bool]:
    """Parse a timestamp into (naive_utc, original_string, tz_name, tz_assumed).

    Supports ISO-8601, common Windows formats, epoch seconds/milliseconds and
    Windows FILETIME. Returns ``(None, original, tz, False)`` when unparseable.
    """
    if value is None or value == "":
        return None, None, default_tz, False

    original = str(value).strip()
    zone = get_zone(default_tz)
    tz_assumed = False

    # Numeric epoch values (seconds / milliseconds / Windows FILETIME)
    if isinstance(value, (int, float)) or (original.isdigit() and len(original) >= 9):
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = float(original)
        if number > 1e17:  # Windows FILETIME: 100ns since 1601-01-01
            dt = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=number / 10)
        elif number > 1e16:  # Chrome/WebKit: microseconds since 1601-01-01
            dt = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=number)
        elif number > 1e14:  # Unix microseconds
            dt = datetime.fromtimestamp(number / 1_000_000.0, tz=UTC)
        elif number > 1e11:  # Unix milliseconds
            dt = datetime.fromtimestamp(number / 1000.0, tz=UTC)
        else:
            dt = datetime.fromtimestamp(number, tz=UTC)
        return dt.astimezone(UTC).replace(tzinfo=None), original, "UTC", False

    text = original.replace("Z", "+00:00") if original.endswith("Z") else original

    # ISO / offset-aware
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            tz_assumed = True
            parsed = parsed.replace(tzinfo=zone)
        return parsed.astimezone(UTC).replace(tzinfo=None), original, default_tz, tz_assumed
    except ValueError:
        pass

    for fmt in _FORMATS:
        try:
            parsed = datetime.strptime(original, fmt)
        except ValueError:
            continue
        tz_assumed = True
        parsed = parsed.replace(tzinfo=zone)
        return parsed.astimezone(UTC).replace(tzinfo=None), original, default_tz, tz_assumed

    return None, original, default_tz, False


def parse_time_range(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed, _, _, _ = parse_timestamp(value)
    return parsed


def human_delta(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    seconds = abs(seconds)
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    if seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"
