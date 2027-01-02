"""The single row of Slack settings. Tokens are stored encrypted by the vault."""

import logging
import re
from dataclasses import dataclass

from database import get_db
from services import vault

logger = logging.getLogger(__name__)

TOKEN_PREFIXES = {"bot_token": "xoxb-", "app_token": "xapp-"}
TOKEN_NAMES = {"bot_token": "Bot token", "app_token": "App-level token"}
_TOKEN_RE = re.compile(r"x(?:oxb|app)-[A-Za-z0-9-]{10,250}")
CHANNEL_RE = re.compile(r"[CGD][A-Z0-9]{6,20}")
MEMBER_RE = re.compile(r"[UW][A-Z0-9]{6,20}")
MAX_MEMBERS = 200


@dataclass(frozen=True)
class SlackConfig:
    enabled: bool = False
    bot_token: str = ""
    app_token: str = ""
    notify_channel: str = ""
    allowed_members: frozenset = frozenset()
    command_channel: str = ""
    notify: bool = True
    unreadable: bool = False  # a stored token can no longer be decrypted

    def __repr__(self):  # never the tokens
        return f"SlackConfig(enabled={self.enabled})"


def _row(db_path):
    with get_db(db_path) as conn:
        row = conn.execute("SELECT * FROM slack_settings WHERE id = 1").fetchone()
    return dict(row) if row else {}


def load(db_path) -> SlackConfig:
    row = _row(db_path)
    if not row:
        return SlackConfig()
    tokens, unreadable = {}, False
    for column in TOKEN_PREFIXES:
        tokens[column] = ""
        if row[column]:
            try:
                tokens[column] = vault.decrypt(row[column], "slack_settings", column, 1, db_path)
            except vault.DecryptError as error:
                logger.error("%s", error)
                unreadable = True
    return SlackConfig(
        enabled=bool(row["enabled"]),
        notify_channel=row["notify_channel"] or "",
        allowed_members=frozenset((row["allowed_members"] or "").split()),
        command_channel=row["command_channel"] or "",
        notify=bool(row["notify"]),
        unreadable=unreadable,
        **tokens,
    )


def save(db_path, form) -> list:
    """Validate the settings form and store it. Returns the errors; none means saved.

    A blank token field keeps the stored token. Errors never repeat a token.
    """
    errors = []
    row = _row(db_path)
    clear = bool(form.get("clear_tokens"))
    stored = {}
    for column, prefix in TOKEN_PREFIXES.items():
        value = (form.get(column) or "").strip()
        stored[column] = "" if clear else row.get(column) or ""
        if not value:
            continue
        if not value.startswith(prefix) or not _TOKEN_RE.fullmatch(value):
            errors.append(f"{TOKEN_NAMES[column]} must start with {prefix}")
        else:
            stored[column] = vault.encrypt(value, "slack_settings", column, 1, db_path)

    channels = {}
    for column, label in (("notify_channel", "Notification channel"),
                          ("command_channel", "Command channel")):
        channels[column] = (form.get(column) or "").strip()
        if channels[column] and not CHANNEL_RE.fullmatch(channels[column]):
            errors.append(f"{label} must be a channel ID such as C0123456789")

    members = list(dict.fromkeys(re.split(r"[\s,;]+", (form.get("allowed_members") or "").strip())))
    members = [m for m in members if m]
    if len(members) > MAX_MEMBERS or not all(MEMBER_RE.fullmatch(m) for m in members):
        errors.append(f"Allowed member IDs must be at most {MAX_MEMBERS} IDs such as U0123456789")

    enabled = bool(form.get("enabled"))
    if enabled and not all(stored.values()):
        errors.append("Both tokens are needed to enable Slack")
    if errors:
        return errors

    values = {"enabled": int(enabled), "notify": int(bool(form.get("notify"))),
              "allowed_members": " ".join(members), **channels, **stored}
    with get_db(db_path) as conn:
        conn.execute("INSERT OR IGNORE INTO slack_settings (id) VALUES (1)")
        conn.execute(
            f"UPDATE slack_settings SET {', '.join(f'{n} = ?' for n in values)} WHERE id = 1",
            tuple(values.values()))
    return []
