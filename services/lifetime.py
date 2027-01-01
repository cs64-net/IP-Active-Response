"""Lifetimes of API keys and honeypot tokens.

An expiry is UTC text in the format of SQLite's ``CURRENT_TIMESTAMP``, as the
database stores it. Pass ``clock.now()`` as *now*.
"""

from datetime import datetime, timedelta, timezone

MIN_DAYS = 1
MAX_DAYS = 365
DEFAULT_DAYS = 30
EXPIRING_SOON = timedelta(days=7)
_FORMAT = "%Y-%m-%d %H:%M:%S"


def expires_at(now: datetime, days: int) -> str:
    """Return the expiry of a secret issued or extended at *now* for *days* days."""
    if type(days) is not int or not MIN_DAYS <= days <= MAX_DAYS:
        raise ValueError(f"Lifetime must be a whole number of days from {MIN_DAYS} to {MAX_DAYS}")
    return (now.astimezone(timezone.utc) + timedelta(days=days)).strftime(_FORMAT)


def remaining(expires_at: str | None, now: datetime) -> timedelta:
    """Return the time left, which is zero once expired or when no expiry is stored."""
    if not expires_at:
        return timedelta(0)
    end = datetime.strptime(expires_at, _FORMAT).replace(tzinfo=timezone.utc)
    return max(end - now, timedelta(0))


def is_expired(expires_at: str | None, now: datetime) -> bool:
    """A secret is valid strictly before its expiry. Without one it is not valid."""
    return not remaining(expires_at, now)


def describe(left: timedelta) -> str:
    """A time left in words, for pages."""
    seconds = int(left.total_seconds())
    if seconds >= 86400:
        return f"{seconds // 86400} d {seconds % 86400 // 3600} h left"
    if seconds >= 3600:
        return f"{seconds // 3600} h left"
    return f"{-(-seconds // 60)} min left" if seconds else "Expired"


def expiring_soon(expires_at: str | None, now: datetime) -> bool:
    """Whether 7 days or less remain, which includes an expired secret."""
    return remaining(expires_at, now) <= EXPIRING_SOON
