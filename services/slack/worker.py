"""The Socket Mode connection and the thread that runs commands.

The application connects out to Slack, so it needs no public address. It runs in
one gunicorn worker, which means one connection. slack_sdk's own reconnect is
off: this module reconnects with backoff and stops on a refused token.
"""

import logging
import queue
import threading
from collections import OrderedDict
from urllib.parse import urlsplit

import requests

from services.slack import commands, notifier
from services.slack import config as slack_config
from services.slack.safety import sdk_logger

logger = logging.getLogger(__name__)

RESPONSE_HOSTS = {"hooks.slack.com", "hooks.slack-gov.com"}
# apps.connections.open errors that another attempt cannot fix
FATAL_ERRORS = {"invalid_auth", "not_authed", "account_inactive", "token_revoked",
                "token_expired", "not_allowed_token_type", "no_permission", "missing_scope"}
MAX_BACKOFF = 300
MAX_PENDING = 50
MAX_SEEN = 1000
MAX_REPLY = 3500


def _socket_client(app_token: str):
    from slack_sdk import WebClient
    from slack_sdk.socket_mode import SocketModeClient
    log = sdk_logger()
    return SocketModeClient(app_token=app_token, logger=log,
                            web_client=WebClient(timeout=10, logger=log),
                            auto_reconnect_enabled=False, concurrency=2)


class SlackService:
    def __init__(self, db_path, client_factory=_socket_client, post=requests.post):
        self.db_path = db_path
        self._factory = client_factory
        self._post = post
        self._lock = threading.Lock()
        self._stop = None
        self._thread = None
        self._commands = queue.Queue(maxsize=MAX_PENDING)
        self._command_thread = None
        self._seen = OrderedDict()
        self.status = ("disabled", "")

    def reload(self) -> None:
        """Apply the stored settings: end any connection and start one if enabled."""
        config = slack_config.load(self.db_path)
        with self._lock:
            self._end()
            notifier.default.active = bool(
                config.enabled and config.notify and config.notify_channel and config.bot_token)
            if not config.enabled:
                self.status = ("disabled", "")
                return
            if not config.app_token:
                self.status = ("error", "The app-level token is missing or unreadable. "
                                        "Enter it again.")
                return
            self.status = ("connecting", "")
            self._stop = threading.Event()
            if self._command_thread is None:
                self._command_thread = threading.Thread(
                    target=self._run_commands, name="slack-commands", daemon=True)
                self._command_thread.start()
            self._thread = threading.Thread(target=self._run, args=(config.app_token, self._stop),
                                            name="slack-socket", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            thread = self._thread
            self._end()
            notifier.default.active = False
        if thread is not None:
            thread.join(timeout=5)

    def _end(self) -> None:
        """Tell the connection thread to close; it does so itself."""
        if self._stop is not None:
            self._stop.set()
        self._stop = self._thread = None

    def _set_status(self, stop, state, detail="") -> None:
        if not stop.is_set():  # a replaced connection no longer reports
            self.status = (state, detail)

    def _run(self, app_token: str, stop: threading.Event) -> None:
        backoff = 1
        while not stop.is_set():
            client = None
            try:
                client = self._factory(app_token)
                client.socket_mode_request_listeners.append(self.on_request)
                client.wss_uri = client.web_client.apps_connections_open(
                    app_token=app_token)["url"]
                client.connect()
                if not client.is_connected():
                    raise ConnectionError()
                self._set_status(stop, "connected")
                logger.info("Slack connected")
                backoff = 1
                while not stop.wait(1) and client.is_connected():
                    pass
                self._set_status(stop, "connecting", "Reconnecting")
            except Exception as error:
                # The message of a connection error can hold the socket URL
                code = notifier.error_code(error)
                if code in FATAL_ERRORS:
                    logger.error("Slack refused the app-level token: %s", code)
                    self._set_status(stop, "error", f"Slack refused the app-level token ({code}). "
                                                    "Save new settings to try again.")
                    return
                logger.warning("Slack connection failed: %s; retrying in %ss", code, backoff)
                self._set_status(stop, "error", f"Connection failed ({code}). Retrying.")
            finally:
                if client is not None:
                    try:
                        client.close()
                    except Exception as error:
                        logger.warning("Closing the Slack connection failed: %s",
                                       type(error).__name__)
            stop.wait(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF)

    def on_request(self, client, request) -> None:
        """Acknowledge at once (Slack allows 3 seconds), then queue the command."""
        from slack_sdk.socket_mode.response import SocketModeResponse
        client.send_socket_mode_response(SocketModeResponse(envelope_id=request.envelope_id))
        if request.type != "slash_commands" or not isinstance(request.payload, dict):
            return
        if self._duplicate(request.envelope_id, request.payload.get("trigger_id")):
            return
        try:
            self._commands.put_nowait(request.payload)
        except queue.Full:
            self.reply(request.payload.get("response_url"), "Busy. Nothing was done; try again.")

    def _duplicate(self, *ids) -> bool:
        with self._lock:
            ids = [i for i in ids if i]
            if any(i in self._seen for i in ids):
                return True
            self._seen.update(dict.fromkeys(ids))
            while len(self._seen) > MAX_SEEN:
                self._seen.popitem(last=False)
            return False

    def run_command(self, payload: dict) -> None:
        try:
            text = commands.handle(payload, self.db_path)
        except Exception:
            logger.exception("Slack command failed")
            text = "The command failed. See the application log."
        self.reply(payload.get("response_url"), text)

    def _run_commands(self) -> None:
        while True:
            payload = self._commands.get()
            try:
                self.run_command(payload)
            except Exception as error:  # the thread must outlive any one command
                logger.error("Slack command handling failed: %s", type(error).__name__)

    def reply(self, url, text: str) -> None:
        """Send *text* to the sender only, through the command's response URL."""
        parts = urlsplit(url if isinstance(url, str) else "")
        if parts.scheme != "https" or parts.netloc not in RESPONSE_HOSTS:
            logger.warning("Slack reply not sent: the response address is not a Slack address")
            return
        if len(text) > MAX_REPLY:
            text = text[:MAX_REPLY].rsplit("\n", 1)[0] + "\n(shortened)"
        try:
            response = self._post(url, json={"response_type": "ephemeral", "text": text},
                                  timeout=10, allow_redirects=False)
            if response.status_code != 200:
                logger.warning("Slack reply refused: HTTP %s", response.status_code)
        except requests.RequestException as error:
            logger.warning("Slack reply failed: %s", type(error).__name__)


_service = None


def init(db_path) -> SlackService:
    global _service
    if _service is not None:
        _service.stop()
    _service = SlackService(db_path)
    return _service


def current():
    return _service


def shutdown() -> None:
    if _service is not None:
        _service.stop()
