"""Keeping text safe for Slack messages and secrets out of the log."""

import logging
import re

# Socket URLs carry a ticket, and response URLs let anyone holding them post
_SECRETS = re.compile(
    r"wss?://[^\s'\")]+|ticket=[^\s&'\")]+|x(?:ox[a-z]|app)-[\w-]+"
    r"|https://hooks\.slack(?:-gov)?\.com[^\s'\")]*")


def escape(value, limit: int = 200) -> str:
    """*value* as inert text in a Slack message.

    Slack reads mentions and links only inside ``<...>``, so escaping the three
    control characters stops ``<!channel>`` and ``<@U...>``. Line breaks are
    removed so that a name cannot forge further lines.
    """
    text = " ".join(str(value if value is not None else "").split())[:limit]
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def scrub(text: str) -> str:
    return _SECRETS.sub("***", str(text))


class _Scrubber(logging.Filter):
    def filter(self, record):
        message = record.getMessage()
        if record.exc_info:
            # A traceback cannot be scrubbed reliably, so keep only the type
            message = f"{message} ({record.exc_info[0].__name__})"
            record.exc_info = record.exc_text = None
        record.msg, record.args = scrub(message), None
        return True


def sdk_logger() -> logging.Logger:
    """The logger handed to slack_sdk, which would otherwise log URLs it connects to."""
    logger = logging.getLogger("services.slack.sdk")
    if not any(isinstance(f, _Scrubber) for f in logger.filters):
        logger.addFilter(_Scrubber())
        logger.setLevel(logging.INFO)  # DEBUG would log payloads
    return logger
