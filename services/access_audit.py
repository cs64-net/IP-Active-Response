"""Audit entries for sign-ins, access changes and refusals (Requirements 11.1 to 11.4).

Callers pass names, IDs and reasons only, never a password, token, key, secret
or identity assertion.

Failures and refusals can be caused without limit, by anyone, so ``failure``
bounds them. Each actor and source writes ``PER_SOURCE`` entries per window,
and anonymous callers together write at most ``ANONYMOUS_TOTAL``. Further ones
are counted in one summary entry. The counts are in memory, so a restart starts
new windows.
"""

import json
import logging
import threading
from collections import OrderedDict
from datetime import timedelta

from flask import request

from config import Config
from database import get_db
from services import clock
from services.rules_engine import _write_audit_log

logger = logging.getLogger(__name__)

SIGN_IN = "auth"
CHANGE = "access_change"
REFUSED = "access_refused"

WINDOW = timedelta(minutes=15)
PER_SOURCE = 20
ANONYMOUS_TOTAL = 200
MAX_WINDOWS = 10_000
# Longest text taken from a request into an entry
MAX_TEXT = 200


class _Window:
    def __init__(self, now):
        self.start = now
        self.written = 0
        self.dropped = 0
        self.summary_id = None


_windows = OrderedDict()  # key -> _Window
_lock = threading.Lock()


def clear() -> None:
    with _lock:
        _windows.clear()


def record(event_type: str, action: str, user: str = None, source: str = None,
           **details) -> None:
    """Write one entry with the source address of the current request.

    *source* names the origin of work done outside a request, such as Slack.
    """
    _write_audit_log(Config.DATABASE_PATH, event_type, action[:MAX_TEXT], user=user,
                     details={**details, "source": source or request.remote_addr})


def failure(event_type: str, action: str, user: str = None, actor: str = None,
            source: str = None, **details) -> None:
    """``record`` a failed or refused request, within the limits above.

    *user* is the account the entry names. *actor* is the caller's proven
    identity, or None for an anonymous request; a name that the caller merely
    typed must not be passed as *actor*, or it would get its own allowance.
    """
    db_path, source = Config.DATABASE_PATH, source or request.remote_addr
    with _lock:
        now = clock.now()
        own = _window((db_path, actor, source), now, db_path)
        total = _window((db_path,), now, db_path) if actor is None else None
        if own.written >= PER_SOURCE:
            _drop(own, db_path, source)
        elif total and total.written >= ANONYMOUS_TOTAL:
            _drop(total, db_path, "several")
        else:
            own.written += 1
            if total:
                total.written += 1
            record(event_type, action, user, source=source, **details)


def _window(key, now, db_path) -> _Window:
    window = _windows.get(key)
    if window is None or not window.start <= now < window.start + WINDOW:
        if window and window.summary_id:
            _set_count(db_path, window, {"not_recorded": window.dropped})
        window = _windows[key] = _Window(now)
    _windows.move_to_end(key)
    while len(_windows) > MAX_WINDOWS:
        _windows.popitem(last=False)
    return window


def _drop(window: _Window, db_path, source) -> None:
    """Count an entry that is not written, in the window's summary entry.

    The summary is written at 1, 2, 4, 8... so that a flood costs few writes.
    The exact count replaces it when the source is next seen in a new window.
    """
    window.dropped += 1
    if window.dropped & (window.dropped - 1):
        return
    if window.summary_id is None:
        window.summary_id = _write_audit_log(
            db_path, REFUSED, "Further failed or refused requests are only counted",
            details={"not_recorded_at_least": window.dropped, "source": source})
        window.source = source
    else:
        _set_count(db_path, window, {"not_recorded_at_least": window.dropped})


def _set_count(db_path, window: _Window, count: dict) -> None:
    try:
        with get_db(db_path) as conn:
            conn.execute("UPDATE audit_log SET details = ? WHERE id = ?",
                         (json.dumps({**count, "source": window.source}), window.summary_id))
    except Exception:
        logger.exception("Failed to update an audit summary entry")
