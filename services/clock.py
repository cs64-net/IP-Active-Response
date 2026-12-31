"""The engine's source of the current time.

Call it as ``clock.now()`` (``from services import clock``), not through
``from services.clock import now``, so tests can replace it.
"""

from datetime import datetime, timezone


def now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)
