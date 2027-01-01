"""Settings page, engine-config, feed warning and reconciliation scheduling.

Requirements 17.1 to 17.4, 17.6 and 25.1 to 25.4.
"""

import html
import json

import pytest

import app as app_module
from clock_fake import FakeClock
from conftest import login
from database import get_db
from services.feed_manager import FeedManager
from services.settings import SETTINGS


@pytest.fixture
def web(client):
    """A logged-in client; the settings row is restored afterwards."""
    before = stored()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    yield client
    with get_db() as conn:
        conn.execute(
            f"UPDATE app_settings SET {', '.join(f'{n} = ?' for n in before)} WHERE id = 1",
            list(before.values()))


def stored():
    with get_db() as conn:
        row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
    return {name: row[name] for name in SETTINGS}


def set_stored(name, value):
    with get_db() as conn:
        conn.execute(f"UPDATE app_settings SET {name} = ? WHERE id = 1", (value,))


def test_page_shows_every_setting_with_its_explanation_and_range(web):
    page = html.unescape(web.get("/settings/engine").get_data(as_text=True))
    for name, s in SETTINGS.items():
        assert page.count(f'name="{name}"') == 1
        assert s.explanation in page
        assert f"Unit: {s.unit}. Default: {s.default}. Range: {s.minimum} to {s.maximum}." in page


def test_out_of_range_stored_values_are_displayed_clamped(web):
    set_stored("retry_backoff_base", 1)
    assert web.get("/settings/engine-config").get_json()["config"]["retry_backoff_base"] == 5
    assert 'value="5" min="5" max="3600"' in web.get("/settings/engine").get_data(as_text=True)


def test_form_saves_every_setting(web):
    values = {name: s.minimum for name, s in SETTINGS.items()}
    web.post("/settings/update", data=values)
    assert stored() == values


@pytest.mark.parametrize("as_json", [False, True])
def test_one_invalid_value_rejects_the_whole_submission(web, as_json):
    before = stored()
    data = {"full_resync_interval_hours": 48, "max_retry_attempts": 21}
    message = "max_retry_attempts must be a whole number from 1 to 20"
    if as_json:
        response = web.post("/settings/engine-config", json=data)
        assert response.status_code == 400
        assert response.get_json()["errors"] == [message]
    else:
        response = web.post("/settings/update", data=data, follow_redirects=True)
        assert message in response.get_data(as_text=True)
    assert stored() == before


@pytest.mark.parametrize("body", [[1], "concurrency_limit", 5])
def test_engine_config_rejects_json_that_is_not_an_object(web, body):
    response = web.post("/settings/engine-config", data=json.dumps(body),
                        content_type="application/json")
    assert response.status_code == 400


def test_settings_need_a_login(client):
    before = stored()
    assert client.get("/settings/engine-config").status_code == 302
    client.post("/settings/engine-config", json={"concurrency_limit": 1})
    assert stored() == before


@pytest.mark.parametrize("threshold, warned", [(2, True), (3, False)])
def test_feed_warning_uses_the_configured_threshold(web, monkeypatch, threshold, warned):
    set_stored("feed_warning_threshold", threshold)
    manager = FeedManager()
    name = f"threshold-{threshold}"
    with get_db() as conn:
        feed_id = conn.execute(
            "INSERT INTO feeds (name, url) VALUES (?, ?)",
            (name, f"https://{name}.invalid/list")).lastrowid
    # Only the download is replaced; parsing is the real one
    parsed = manager.feed_parser.parse_content("8.8.4.1\n8.8.4.2\n8.8.4.3\n")
    monkeypatch.setattr(manager.feed_parser, "fetch_and_parse", lambda url: parsed)
    try:
        result = manager.refresh_feed(feed_id)
        assert result["ip_count_warning"] is warned
        with get_db() as conn:
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log WHERE event_type = 'feed_ip_count_warning'"
                " AND action LIKE ?", (f"%{name}%",))]
        expected = f"Feed '{name}' contains 3 IPs (exceeds {threshold} threshold)"
        assert actions == ([expected] if warned else [])
    finally:
        manager.delete_feed(feed_id)


def test_saved_reconciliation_interval_moves_the_next_run(web, monkeypatch):
    clock = FakeClock().install(monkeypatch)
    runs = []

    class Engine:
        def run_reconciliation(self):
            runs.append(clock.now())

    def tick_after(seconds):
        clock.advance(seconds)
        tick()
        return len(runs)

    set_stored("reconciliation_interval", 900)
    tick = app_module._reconciliation_tick(Engine(), None)
    assert tick_after(899) == 0
    assert tick_after(1) == 1

    assert tick_after(100) == 1
    set_stored("reconciliation_interval", 60)  # previous run + 60 s has passed
    assert tick_after(0) == 2

    set_stored("reconciliation_interval", 300)
    assert tick_after(299) == 2
    assert tick_after(1) == 3
