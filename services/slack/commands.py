"""The ``/ipblock`` command: authorise the sender, run it and describe the result."""

import html
import logging
import re

from database import get_db
from services import access_audit
from services.blocklist_service import BlocklistService
from services.device_manager import DeviceManager
from services.ip_validation import ip_variants, parse_network
from services.rules_engine import RulesEngine, _write_audit_log
from services.slack import config as slack_config
from services.slack.safety import escape

logger = logging.getLogger(__name__)

MAX_ADDRESSES = 100
MAX_LINES = 20
MAX_NOTE = 200
_TOKEN = re.compile(r"[^\s,]+")
# Written like an address, so that a mistyped one is refused, not taken as the note
_ADDRESS_LIKE = re.compile(r"[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*(%\S*)?(/\d+)?")

HELP = (
    "*IP Active Response commands*\n"
    "`/ipblock add <ip or CIDR> [more...] [note]` block addresses\n"
    "`/ipblock remove <ip or CIDR> [more...]` unblock addresses\n"
    "`/ipblock resync [device|all]` send the blocklist to devices again\n"
    "`/ipblock status [ip]` show the blocklist and device state\n"
    "`/ipblock help` show this text"
)


def refusal(config, user_id: str, channel_id: str):
    """Why this sender may not run commands, or None. Nobody is listed by default."""
    if not config.enabled:
        return "Slack integration is disabled"
    if not user_id or user_id not in config.allowed_members:
        return "member is not listed"
    if config.command_channel and channel_id != config.command_channel:
        return "channel is not allowed"
    return None


def handle(payload: dict, db_path) -> str:
    """Run one slash command payload and return the reply for its sender."""
    user_id = str(payload.get("user_id") or "")[:32]
    channel_id = str(payload.get("channel_id") or "")[:32]
    # Slack sends &, < and > as entities
    words = html.unescape(str(payload.get("text") or "")).split(None, 1)
    action = words[0].lower() if words else "help"
    rest = words[1].strip() if len(words) > 1 else ""
    user = f"slack:{user_id}"

    reason = refusal(slack_config.load(db_path), user_id, channel_id)
    if reason:
        access_audit.failure(access_audit.REFUSED, "Slack command refused", user=user,
                             actor=user, source="slack", reason=reason,
                             channel=channel_id, command=action[:20])
        if reason == "member is not listed":
            return (f"Not allowed. Ask an Admin to add your member ID `{escape(user_id)}` "
                    "in Settings, Slack.")
        return f"Not allowed: {reason}."

    handlers = {"add": _add, "remove": _remove, "resync": _resync, "status": _status}
    if action not in handlers:
        return HELP
    return handlers[action](rest, user, db_path)


def _split_addresses(text: str):
    """The leading addresses of *text* and whatever follows them."""
    tokens = []
    for match in _TOKEN.finditer(text):
        token = match[0].strip("<>")
        try:
            parse_network(token)
        except ValueError:
            if not _ADDRESS_LIKE.fullmatch(token):
                return tokens, text[match.start():].strip()
        tokens.append(token)
    return tokens, ""


def _parse(tokens, refused: list) -> list:
    """Canonical forms of the valid *tokens*, without duplicates."""
    valid = {}
    for token in tokens:
        try:
            valid[str(parse_network(token))] = True
        except ValueError as error:
            refused.append((token, f"invalid address: {error}"))
    return list(valid)


def _lines(title: str, items: list) -> list:
    if not items:
        return []
    shown = [f"• {item}" for item in items[:MAX_LINES]]
    if len(items) > MAX_LINES:
        shown.append(f"• and {len(items) - MAX_LINES} more")
    return [f"*{title} ({len(items)})*", *shown]


def _refused_lines(refused: list) -> list:
    return _lines("Refused", [f"{escape(token)}: {escape(why)}" for token, why in refused])


def _add(text, user, db_path):
    tokens, note = _split_addresses(text)
    if not tokens:
        return "Usage: `/ipblock add <ip or CIDR> [more...] [note]`"
    if len(tokens) > MAX_ADDRESSES:
        return f"Refused: at most {MAX_ADDRESSES} addresses per command."
    note = " ".join(note.split())[:MAX_NOTE]
    refused, allowed = [], []
    service = BlocklistService(db_path)
    for address in _parse(tokens, refused):
        try:
            service._check_protected_ranges(address)
            allowed.append(address)
        except ValueError as error:
            refused.append((address, str(error)))
    added, held = [], []
    if allowed:
        result = RulesEngine(db_path=db_path).process_block(allowed, user, note, skip_invalid=True)
        added, held = result["ips_added"], result["ips_held"]
        refused += [(a, "already in the blocklist") for a in allowed
                    if a not in added and a not in held]
    reply = _lines("Blocked, queued for devices", [escape(a) for a in added])
    reply += _lines("Already listed by a source, now stays blocked", [escape(a) for a in held])
    reply += _refused_lines(refused)
    if note and (added or held):
        reply.append(f"Note: {escape(note)}")
    return "\n".join(reply)


def _remove(text, user, db_path):
    tokens, extra = _split_addresses(text)
    if not tokens or extra:
        return "Usage: `/ipblock remove <ip or CIDR> [more...]`"
    if len(tokens) > MAX_ADDRESSES:
        return f"Refused: at most {MAX_ADDRESSES} addresses per command."
    refused, removed = [], []
    addresses = _parse(tokens, refused)
    if addresses:
        result = RulesEngine(db_path=db_path).process_unblock(addresses, user)
        removed = result["ips_removed"]
        refused += [("request", error) for error in result["errors"]]
        refused += [(a, "not in the blocklist") for a in addresses if a not in removed]
    reply = _lines("Unblocked, queued for devices", [escape(a) for a in removed])
    return "\n".join(reply + _refused_lines(refused))


def _device_name(device) -> str:
    return device.get("friendly_name") or device["hostname"]


def _resync(text, user, db_path):
    devices = [d for d in DeviceManager(db_path=db_path).get_all_devices()
               if not d.get("decommissioning")]
    target = text.strip()
    if target and target.lower() != "all":
        wanted = target.lower()
        devices = [d for d in devices if wanted in
                   (str(d["id"]), str(d["hostname"]).lower(), _device_name(d).lower())]
        if not devices:
            return f"No device matches `{escape(target)}`. Use `/ipblock status` to list them."
    if not devices:
        return "No devices are registered."
    engine = RulesEngine(db_path=db_path)
    for device in devices:
        engine.onboard_device(device["id"])
    names = [_device_name(d) for d in devices]
    _write_audit_log(db_path, "push", "Resync requested from Slack", user=user,
                     details={"devices": names})
    return "\n".join(_lines("ReSync queued", [escape(n) for n in names]))


def _status(text, user, db_path):
    if text:
        return _address_status(text.split()[0].strip("<>,"), db_path)
    devices = DeviceManager(db_path=db_path).get_all_devices()
    with get_db(db_path) as conn:
        blocked = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
    online = sum(d.get("status") == "online" for d in devices)
    reply = [f"{blocked} blocked address(es). {online} of {len(devices)} device(s) online."]
    reply += _lines("Devices", [f"{escape(_device_name(d))}: {escape(d.get('status'))}"
                                for d in devices])
    return "\n".join(reply)


def _address_status(token, db_path):
    try:
        address = str(parse_network(token))
    except ValueError as error:
        return f"Invalid address `{escape(token)}`: {escape(error)}"
    variants = ip_variants(address)
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT id, added_by, added_at, note FROM block_entries WHERE ip_address IN "
            f"({','.join('?' * len(variants))})", variants).fetchone()
        if not row:
            return f"{escape(address)} is not in the blocklist."
        counts = conn.execute(
            "SELECT status, COUNT(*) AS n FROM push_statuses WHERE block_entry_id = ? "
            "GROUP BY status ORDER BY status", (row["id"],)).fetchall()
    reply = [f"{escape(address)} is blocked.",
             f"Added by {escape(row['added_by'])} at {escape(row['added_at'])} UTC."]
    if row["note"]:
        reply.append(f"Note: {escape(row['note'])}")
    pushed = ", ".join(f"{escape(c['status'])}: {c['n']}" for c in counts)
    reply.append(f"Devices: {pushed or 'no push recorded yet'}")
    return "\n".join(reply)
