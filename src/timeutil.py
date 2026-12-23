"""SentinelAI — timestamp parsing helpers shared by parser and detection rules."""

from __future__ import annotations

from datetime import datetime

_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
)


def parse_timestamp(value: object) -> datetime | None:
    """Parse a log timestamp into a naive/aware datetime, or None.

    Tries ISO 8601 first (including 'Z' suffix), then common log formats.
    Returns None for unparseable values — callers must handle that case
    explicitly rather than silently guessing.
    """
    if isinstance(value, datetime):
        return value
    s = str(value).strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in _FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def iso_or_empty(dt: datetime | None) -> str:
    return dt.isoformat() if dt is not None else ""


def comparable(dt: datetime) -> datetime:
    """Strip tzinfo so naive and aware timestamps can be compared.

    Log sources in this educational project are assumed to share one
    timezone; mixing timezones is a documented limitation.
    """
    return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt
