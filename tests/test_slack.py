"""Slack integration with a fake Slack client and socket; nothing leaves the machine."""

import json
import logging
from types import SimpleNamespace

import pytest
from slack_sdk.errors import SlackApiError

from config import Config
from database import get_db, init_db
from routes import slack_routes
from services.honeypot_manager import HoneypotManager
from services.slack import commands, notifier, safety, worker
from services.slack import config as slack_config
from conftest import login

BOT = "xoxb-1111111111-abcdefghij"
APP = "xapp-1-A111-2222222222-abcdef"
MEMBER = "U0LISTED01"
CHANNEL = "C0CHANNEL1"


def settings_form(**over):
    return {"enabled": "1", "bot_token": BOT, "app_token": APP, "notify": "1",
            "notify_channel": CHANNEL, "allowed_members": MEMBER, **over}


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "slack.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    assert slack_config.save(path, settings_form()) == []
    return path


def run(db, text, user=MEMBER, channel=CHANNEL):
    return commands.handle({"user_id": user, "channel_id": channel, "text": text}, db)


def rows(db, sql, *args):
    with get_db(db) as conn:
        return [dict(r) for r in conn.execute(sql, args)]


def add_device(db, name="edge"):
    with get_db(db) as conn:
        return conn.execute("INSERT INTO managed_devices (hostname, device_type, friendly_name) "
                            "VALUES ('192.0.2.10', 'linux', ?)", (name,)).lastrowid


# ── settings ──

def test_disabled_by_default(tmp_path):
    path = str(tmp_path / "new.db")
    init_db(path)
    config = slack_config.load(path)
    assert not config.enabled and not config.allowed_members


def test_tokens_are_encrypted_and_blank_keeps_them(db):
    stored = rows(db, "SELECT bot_token, app_token FROM slack_settings")[0]
    assert all(v.startswith("v1:") for v in stored.values())
    assert slack_config.save(db, settings_form(bot_token="", app_token="")) == []
    config = slack_config.load(db)
    assert (config.bot_token, config.app_token) == (BOT, APP)
    assert BOT not in repr(config)


@pytest.mark.parametrize("over", [
    {"bot_token": "xoxp-not-a-bot-token"}, {"notify_channel": "#alerts"},
    {"allowed_members": "@alice"}, {"clear_tokens": "1", "bot_token": "", "app_token": ""},
])
def test_invalid_settings_are_not_saved(db, over):
    errors = slack_config.save(db, settings_form(**over))
    assert errors and BOT not in " ".join(errors)
    assert slack_config.load(db).bot_token == BOT


# ── commands ──

def test_add_and_remove_report_accepted_and_refused(db):
    add_device(db)
    reply = run(db, "add 203.0.113.5, 127.0.0.1 10.0.0.300 scanner &lt;!channel&gt;")
    assert "203.0.113.5/32" in reply and "protected range" in reply
    assert "10.0.0.300: invalid address" in reply
    assert "<!channel>" not in reply and "&lt;!channel&gt;" in reply
    entry = rows(db, "SELECT * FROM block_entries")
    assert [(e["ip_address"], e["added_by"]) for e in entry] == [
        ("203.0.113.5/32", f"slack:{MEMBER}")]
    assert rows(db, "SELECT 1 FROM audit_log WHERE event_type = 'block' AND user = ?",
                f"slack:{MEMBER}")
    assert "already in the blocklist" in run(db, "add 203.0.113.5")
    assert "blocked." in run(db, "status 203.0.113.5")

    reply = run(db, "remove 203.0.113.5 198.51.100.1")
    assert "Unblocked" in reply and "not in the blocklist" in reply
    assert not rows(db, "SELECT 1 FROM block_entries")


def test_resync_queues_the_blocklist(db):
    run(db, "add 203.0.113.9")
    device = add_device(db)
    assert "edge" in run(db, "resync EDGE")
    assert rows(db, "SELECT 1 FROM operation_queue WHERE device_id = ?", device)
    assert "No device matches" in run(db, "resync nothere")
    assert "1 blocked address(es)" in run(db, "status")


@pytest.mark.parametrize("user, channel, restriction", [
    ("U0STRANGER", CHANNEL, ""), (MEMBER, "C0ELSEWHERE", CHANNEL),
])
def test_refused_commands_change_nothing_and_are_audited(db, user, channel, restriction):
    slack_config.save(db, settings_form(command_channel=restriction))
    assert run(db, "add 203.0.113.5", user, channel).startswith("Not allowed")
    assert not rows(db, "SELECT 1 FROM block_entries")
    audit = rows(db, "SELECT user, details FROM audit_log WHERE event_type = 'access_refused'")
    assert audit[0]["user"] == f"slack:{user}"
    assert json.loads(audit[0]["details"])["source"] == "slack"


def test_help_for_unknown_commands(db):
    assert run(db, "") == commands.HELP == run(db, "frobnicate")


# ── notifications ──

def test_escape_stops_mentions():
    assert safety.escape("<!here> <@U1>\n& x") == "&lt;!here&gt; &lt;@U1&gt; &amp; x"


def test_repeats_are_dropped_and_excess_is_summarised(db):
    now, sent = [0.0], []
    notes = notifier.Notifier(post=lambda token, channel, text: sent.append(text),
                              clock=lambda: now[0], autostart=False)
    notes.submit(db, "1.1.1.1/32", "hp", "ssh")
    assert notes._queue.empty()  # inactive until Slack is enabled
    notes.active = True
    for i in range(notifier.RATE_LIMIT + 5):
        notes.submit(db, f"198.51.100.{i}/32", "<!channel>", "ssh")
        notes.submit(db, f"198.51.100.{i}/32", "<!channel>", "ssh")
    notes.drain()
    assert len(sent) == notifier.RATE_LIMIT
    assert "<!channel>" not in sent[0]
    now[0] += notifier.WINDOW_SECONDS
    notes.drain()
    assert len(sent) == notifier.RATE_LIMIT + 1 and "5 more" in sent[-1]


def test_unreachable_slack_is_logged_without_the_token(db, caplog):
    def post(*args):
        raise OSError(f"cannot reach with {BOT}")

    notes = notifier.Notifier(post=post, autostart=False)
    notes.active = True
    notes.submit(db, "198.51.100.7/32", "hp", "ssh")
    notes.drain()
    assert "notification failed: OSError" in caplog.text and BOT not in caplog.text


def test_honeypot_block_queues_one_notification_for_a_new_address(db, monkeypatch):
    sent = []
    notes = notifier.Notifier(post=lambda token, channel, text: sent.append((channel, text)),
                              autostart=False)
    notes.active = True
    monkeypatch.setattr(notifier, "default", notes)
    manager = HoneypotManager(db_path=db)
    instance = manager.register_instance("trap", "192.0.2.50", ["ssh"])
    for _ in range(2):
        manager.process_alert(instance["id"], "203.0.113.77", "ssh", "2024-01-01T00:00:00Z")
    notes.drain()
    assert len(sent) == 1 and sent[0][0] == CHANNEL
    assert all(part in sent[0][1] for part in ("203.0.113.77/32", "trap", "ssh"))


# ── socket worker ──

class FakeSocket:
    def __init__(self):
        self.sent = []

    def send_socket_mode_response(self, response):
        self.sent.append(response.envelope_id)


def request(envelope, trigger, text="help"):
    return SimpleNamespace(envelope_id=envelope, type="slash_commands", payload={
        "trigger_id": trigger, "user_id": MEMBER, "channel_id": CHANNEL, "text": text,
        "response_url": "https://hooks.slack.com/commands/T/1/x"})


def test_requests_are_acknowledged_and_duplicates_ignored(db):
    service, socket = worker.SlackService(db), FakeSocket()
    for envelope, trigger in (("e1", "t1"), ("e1", "t1"), ("e2", "t1"), ("e3", "t3")):
        service.on_request(socket, request(envelope, trigger))
    assert socket.sent == ["e1", "e1", "e2", "e3"]
    assert service._commands.qsize() == 2


def test_replies_go_only_to_slack_and_only_to_the_sender(db):
    posted = []

    def post(url, **kwargs):
        posted.append((url, kwargs))
        return SimpleNamespace(status_code=200)

    service = worker.SlackService(db, post=post)
    service.run_command(request("e", "t").payload)
    url, kwargs = posted[0]
    assert kwargs["json"] == {"response_type": "ephemeral", "text": commands.HELP}
    assert kwargs["allow_redirects"] is False
    for bad in ("http://hooks.slack.com/x", "https://hooks.slack.com.evil.test/x",
                "https://user@evil.test/x", None):
        service.reply(bad, "text")
    assert len(posted) == 1


def test_refused_app_token_stops_retrying(db):
    clients = []

    def refuse(**kwargs):
        raise SlackApiError("refused", {"ok": False, "error": "invalid_auth"})

    def factory(token):
        clients.append(token)
        return SimpleNamespace(socket_mode_request_listeners=[], close=lambda: None,
                               web_client=SimpleNamespace(apps_connections_open=refuse))

    service = worker.SlackService(db, client_factory=factory)
    service.reload()
    service._thread.join(timeout=10)
    assert clients == [APP] and service.status[0] == "error"
    assert "invalid_auth" in service.status[1]
    service.stop()
    assert not notifier.default.active


def test_sdk_log_lines_carry_no_ticket_or_token(caplog):
    with caplog.at_level(logging.INFO):
        safety.sdk_logger().error("failed wss://wss-primary.slack.com/link/?ticket=abc %s", APP)
    assert "ticket" not in caplog.text and APP not in caplog.text


# ── settings page ──

def test_settings_page_saves_and_never_returns_tokens(client, monkeypatch):
    monkeypatch.setattr(slack_routes.worker, "current", lambda: None)
    csrf = login(client)
    try:
        response = client.post("/settings/slack/save", data=settings_form(
            csrf_token=csrf, enabled=""), follow_redirects=True)
        page = response.get_data(as_text=True)
        assert "Slack settings saved." in page and "socket_mode_enabled" in page
        assert BOT not in page and APP not in page
        audit = rows(Config.DATABASE_PATH, "SELECT details FROM audit_log "
                     "WHERE action = 'Slack settings saved'")
        assert audit and BOT not in audit[-1]["details"]
    finally:
        with get_db(Config.DATABASE_PATH) as conn:
            conn.execute("DELETE FROM slack_settings")
