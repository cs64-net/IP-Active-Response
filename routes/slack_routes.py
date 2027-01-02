"""Settings, Slack: Admin only by the default of the access policy."""

import json
import logging

from flask import Blueprint, flash, redirect, request, session, url_for

from auth import login_required
from config import Config
from services import access_audit
from services.slack import config as slack_config
from services.slack import notifier, worker

logger = logging.getLogger(__name__)
slack_bp = Blueprint("slack", __name__)

# https://docs.slack.dev/reference/app-manifest/
MANIFEST = {
    "display_information": {
        "name": "IP Active Response",
        "description": "Block and unblock IP addresses from Slack",
    },
    "features": {
        "bot_user": {"display_name": "IP Active Response", "always_online": False},
        "slash_commands": [{
            "command": "/ipblock",
            "description": "Manage the IP blocklist",
            "usage_hint": "add | remove | resync | status | help",
            "should_escape": False,
        }],
    },
    "oauth_config": {"scopes": {"bot": ["commands", "chat:write"]}},
    "settings": {
        "org_deploy_enabled": False,
        "socket_mode_enabled": True,
        "token_rotation_enabled": False,
    },
}


def page_context() -> dict:
    config = slack_config.load(Config.DATABASE_PATH)
    service = worker.current()
    state, detail = service.status if service else ("disabled", "")
    return {
        # Only whether a token is stored reaches the template
        "slack": {
            "enabled": config.enabled,
            "bot_token_set": bool(config.bot_token),
            "app_token_set": bool(config.app_token),
            "unreadable": config.unreadable,
            "notify_channel": config.notify_channel,
            "command_channel": config.command_channel,
            "allowed_members": "\n".join(sorted(config.allowed_members)),
            "notify": config.notify,
        },
        "slack_state": state,
        "slack_detail": detail,
        "slack_manifest": json.dumps(MANIFEST, indent=2),
    }


def _back():
    return redirect(url_for("settings.section", section="slack"))


@slack_bp.route("/settings/slack/save", methods=["POST"])
@login_required
def save():
    db_path = Config.DATABASE_PATH
    errors = slack_config.save(db_path, request.form)
    if errors:
        flash(f"Slack settings not saved: {'; '.join(errors)}.", "error")
        return _back()
    config = slack_config.load(db_path)
    access_audit.record(
        access_audit.CHANGE, "Slack settings saved", user=session.get("user"),
        enabled=config.enabled, notify=config.notify, notify_channel=config.notify_channel,
        command_channel=config.command_channel,
        allowed_members=sorted(config.allowed_members),
        tokens_replaced=[name for name in slack_config.TOKEN_PREFIXES
                         if (request.form.get(name) or "").strip()],
        tokens_removed=bool(request.form.get("clear_tokens")))
    service = worker.current()
    if service:
        service.reload()
    flash("Slack settings saved.")
    return _back()


@slack_bp.route("/settings/slack/test", methods=["POST"])
@login_required
def test_message():
    config = slack_config.load(Config.DATABASE_PATH)
    if not config.bot_token or not config.notify_channel:
        flash("Save a bot token and a notification channel first.", "error")
        return _back()
    try:
        notifier.post_message(config.bot_token, config.notify_channel,
                              "Test message from IP Active Response.")
    except Exception as error:
        code = notifier.error_code(error)
        logger.warning("Slack test message failed: %s", code)
        hint = " Invite the app to the channel with /invite." if code == "not_in_channel" else ""
        flash(f"The test message was not sent ({code}).{hint}", "error")
    else:
        access_audit.record(access_audit.CHANGE, "Slack test message sent",
                            user=session.get("user"), channel=config.notify_channel)
        flash("Test message sent.")
    return _back()
