"""Blocks that slow down guessing of passwords, API keys and honeypot tokens.

The state is in memory, so it belongs to one process and a restart clears it.
A source is the address of the connection (``request.remote_addr``). Forwarding
headers are not read because any client can set them.
"""
import hashlib
import math
import threading
from collections import OrderedDict
from datetime import timedelta

from services import clock

MAX_KEYS = 10_000


class FailureLimiter:
    """Block a key for *block_seconds* after *threshold* failures in *window_seconds*.

    At most *max_keys* keys are kept, each with at most *threshold* times. When
    full, the key whose last failure is oldest is forgotten.
    """

    def __init__(self, threshold: int, window_seconds: int, block_seconds: int,
                 max_keys: int = MAX_KEYS):
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.block = timedelta(seconds=block_seconds)
        self.max_keys = max_keys
        self._entries = OrderedDict()  # key -> [failure times, blocked until or None]
        self._lock = threading.Lock()

    def retry_after(self, key) -> int:
        """Seconds for which *key* is still blocked, or 0."""
        with self._lock:
            return self._remaining(key, clock.now())

    def record(self, key) -> None:
        """Count one failure. Failures during a block do not extend it."""
        with self._lock:
            now = clock.now()
            if not self._remaining(key, now):
                self._add(key, now)

    def attempt(self, key):
        """Count a failure before the secret is checked, in one step.

        Parallel requests therefore cannot all pass the check before any of them
        is counted. Returns ``(retry_after, None)`` when *key* is blocked, else
        ``(0, ticket)``. Pass the ticket to :meth:`cancel` if the secret was right.
        """
        with self._lock:
            now = clock.now()
            wait = self._remaining(key, now)
            if wait:
                return wait, None
            self._add(key, now)
            return 0, now

    def cancel(self, key, ticket) -> None:
        """Take back the failure that :meth:`attempt` counted."""
        with self._lock:
            entry = self._entries.get(key)
            if entry and ticket in entry[0]:
                entry[0].remove(ticket)
                if len(entry[0]) < self.threshold:
                    entry[1] = None

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def _remaining(self, key, now) -> int:
        entry = self._entries.get(key)
        if not entry or entry[1] is None:
            return 0
        if now >= entry[1]:
            del self._entries[key]  # the block is over; counting starts again
            return 0
        return math.ceil((entry[1] - now).total_seconds())

    def _add(self, key, now) -> None:
        entry = self._entries.setdefault(key, [[], None])
        self._entries.move_to_end(key)
        entry[0] = [t for t in entry[0] if t > now - self.window]
        entry[0].append(now)
        if len(entry[0]) >= self.threshold:
            entry[1] = now + self.block
        while len(self._entries) > self.max_keys:
            self._entries.popitem(last=False)


# Requirement 12.5: the 10th failure in 15 minutes blocks for 15 minutes
sign_in = FailureLimiter(threshold=10, window_seconds=900, block_seconds=900)
# Requirement 12.8: more than 20 invalid keys or tokens in 1 minute blocks for 1 minute
credentials = FailureLimiter(threshold=21, window_seconds=60, block_seconds=60)


def account_key(username: str, source: str) -> tuple:
    """Key for one account from one source. The name is hashed to bound its size."""
    return hashlib.sha256(username.encode("utf-8", "surrogatepass")).digest(), source
