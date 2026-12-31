"""A hand-advanced clock that stands in for ``services.clock``.

Typical use::

    clock = FakeClock().install(monkeypatch)
    clock.advance(3600)
"""

from datetime import datetime, timedelta, timezone

from services import clock as engine_clock


class FakeClock:
    def __init__(self, start: datetime = datetime(2030, 1, 1, tzinfo=timezone.utc)):
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> datetime:
        """Move the clock forward and return the new time."""
        if seconds < 0:
            raise ValueError("the clock only moves forward")
        self._now += timedelta(seconds=seconds)
        return self._now

    def install(self, monkeypatch):
        """Make ``clock.now()`` return this clock's time for the current test."""
        monkeypatch.setattr(engine_clock, "now", self.now)
        return self
