"""Honeypot block notifications, sent from a queue so that blocking never waits.

``submit`` only takes a lock and appends. Repeats are dropped and anything above
the rate limit is counted and reported in one summary message.
"""

import logging
import queue
import threading
import time
from collections import OrderedDict

from services.slack import config as slack_config
from services.slack.safety import escape, sdk_logger

logger = logging.getLogger(__name__)

RATE_LIMIT = 10
WINDOW_SECONDS = 60
DEDUPE_SECONDS = 600
MAX_KEYS = 2000
SEND_TIMEOUT = 10


def post_message(token: str, channel: str, text: str) -> None:
    """``chat.postMessage``; raises on any failure."""
    from slack_sdk import WebClient
    WebClient(token=token, timeout=SEND_TIMEOUT, logger=sdk_logger()).chat_postMessage(
        channel=channel, text=text, unfurl_links=False, unfurl_media=False)


def error_code(error: Exception) -> str:
    """Slack's error code, or the exception type; neither holds a secret."""
    response = getattr(error, "response", None)
    try:
        return str(response["error"])
    except (TypeError, KeyError):
        return type(error).__name__


class Notifier:
    def __init__(self, post=post_message, clock=time.monotonic, autostart=True):
        self.active = False  # set from the settings by the Slack service
        self._post = post
        self._clock = clock
        self._autostart = autostart
        self._queue = queue.Queue(maxsize=RATE_LIMIT * 2)
        self._lock = threading.Lock()
        self._seen = OrderedDict()  # (ip, honeypot, service) -> time
        self._window_start = None
        self._sent = 0
        self._excess = 0
        self._db_path = None
        self._thread = None

    def submit(self, db_path, ip: str, honeypot: str, service: str) -> None:
        if not self.active:
            return
        with self._lock:
            now = self._clock()
            key = (ip, honeypot, service)
            if now - self._seen.get(key, -DEDUPE_SECONDS) < DEDUPE_SECONDS:
                return
            self._seen[key] = now
            self._seen.move_to_end(key)
            while len(self._seen) > MAX_KEYS:
                self._seen.popitem(last=False)
            self._db_path = db_path
            self._roll(now)
            text = (f":rotating_light: Honeypot blocked *{escape(ip)}* "
                    f"(honeypot: {escape(honeypot)}, service: {escape(service)})")
            if self._sent >= RATE_LIMIT or not self._put(db_path, text):
                self._excess += 1
            else:
                self._sent += 1
            if self._autostart and self._thread is None:
                self._thread = threading.Thread(target=self._run, name="slack-notify",
                                                daemon=True)
                self._thread.start()

    def _put(self, db_path, text) -> bool:
        try:
            self._queue.put_nowait((db_path, text))
            return True
        except queue.Full:
            return False

    def _roll(self, now) -> None:
        """Start a new window when the last has passed, reporting its excess."""
        if self._window_start is not None and now - self._window_start < WINDOW_SECONDS:
            return
        self._window_start, self._sent = now, 0
        if self._excess and self._put(
                self._db_path, f":rotating_light: {self._excess} more honeypot block(s) were "
                               "not listed individually. See the Honey Pot page."):
            self._excess, self._sent = 0, 1

    def drain(self, timeout: float = 0) -> None:
        """Send what is queued, waiting up to *timeout* for the first message."""
        with self._lock:
            if self._excess:
                self._roll(self._clock())
        try:
            item = self._queue.get(timeout=timeout) if timeout else self._queue.get_nowait()
            while True:
                self._send(*item)
                item = self._queue.get_nowait()
        except queue.Empty:
            pass

    def _send(self, db_path, text) -> None:
        try:
            config = slack_config.load(db_path)
            if config.enabled and config.notify and config.notify_channel and config.bot_token:
                self._post(config.bot_token, config.notify_channel, text)
        except Exception as error:
            logger.warning("Slack notification failed: %s", error_code(error))

    def _run(self) -> None:
        while True:
            self.drain(timeout=1)


default = Notifier()


def honeypot_block(db_path, ip: str, honeypot: str, service: str) -> None:
    """Queue a notification. Never raises, so a block is not affected."""
    try:
        default.submit(db_path, ip, honeypot, service)
    except Exception:
        logger.exception("Could not queue a Slack notification")
