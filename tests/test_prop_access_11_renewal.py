"""Property 11: extend and regenerate (Requirements 8.5, 8.6).

Each example renews honeypot tokens in any order and at any times on a
controlled clock, before and after expiry. After every step each token ever
issued is sent to the real alert endpoint.
"""
from datetime import timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from conftest import sign_in_session
from database import get_db
from services import guess_limits

DAY = 86400
FORMAT = "%Y-%m-%d %H:%M:%S"

steps = st.lists(st.tuples(
    st.one_of(st.sampled_from([0, 1, DAY - 1, DAY, 30 * DAY]), st.integers(0, 400 * DAY)),
    st.sampled_from([0, 1]),  # which honeypot
    st.sampled_from(["extend", "regenerate"]),
    st.integers(1, 365),
), min_size=1, max_size=6)


def clear_instances():
    with get_db() as conn:
        conn.execute("DELETE FROM honeypot_instances")


def expiry_of(instance_id):
    with get_db() as conn:
        return conn.execute("SELECT token_expires_at FROM honeypot_instances WHERE id = ?",
                            (instance_id,)).fetchone()[0]


@settings(max_examples=100, deadline=None)
@given(steps)
# Extending an expired token revives it; regenerating twice ends both earlier ones
@example([(30 * DAY, 0, "extend", 1), (0, 0, "regenerate", 365),
          (DAY, 0, "regenerate", 1), (DAY, 0, "extend", 2)])
def test_property_11_extend_and_regenerate(app, sequence):
    """**Validates: Requirements 8.5, 8.6**"""
    clear_instances()
    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            clock = FakeClock().install(monkeypatch)
            admin = app.test_client()
            with admin.session_transaction() as sess:
                sign_in_session(sess)
                sess["_csrf"] = "t"

            def post(url, body):
                response = admin.post(url, json=body, headers={"X-CSRF-Token": "t"})
                assert response.status_code == 200, response.get_data(as_text=True)
                return response.get_json()

            ids, current, expiry, ended = [], [], [], []
            for number in (0, 1):
                body = post("/honeypot/instances/add", {
                    "name": f"p11-{number}", "ip_address": f"192.0.2.{70 + number}",
                    "services": {"ssh": 2222}})
                ids.append(body["id"])
                current.append(body["token"])
                expiry.append(clock.now() + timedelta(days=30))

            client = app.test_client()

            def status(token):
                # Ended tokens count as guesses, which would soon block the source
                guess_limits.credentials.clear()
                return client.post("/api/v1/honeypot/alert", headers={"X-Honeypot-Token": token},
                                   json={"logtype": 1001, "src_host": ""}).status_code

            for gap, which, action, days in sequence:
                clock.advance(gap)
                body = post(f"/honeypot/instances/{ids[which]}/{action}", {"lifetime_days": days})
                expiry[which] = clock.now() + timedelta(days=days)
                assert body["token_expires_at"] == expiry[which].strftime(FORMAT)
                if action == "regenerate":
                    assert body["token"] not in current + ended
                    ended.append(current[which])
                    current[which] = body["token"]
                else:
                    assert "token" not in body

                for number in (0, 1):
                    assert expiry_of(ids[number]) == expiry[number].strftime(FORMAT)
                    valid = clock.now() < expiry[number]
                    assert status(current[number]) == (200 if valid else 401), (action, number)
                for token in ended:
                    assert status(token) == 401
    finally:
        clear_instances()
