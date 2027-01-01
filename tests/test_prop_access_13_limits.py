"""Property 13: guessing is limited (Requirements 12.5, 12.8).

Random sequences of sign-ins and of API key and honeypot token requests, spread
over sources and clock times, go through the real routes. Every response is
compared with a reference model that keeps each source on its own.
"""
import hashlib
import math
from datetime import timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from werkzeug.security import generate_password_hash

from clock_fake import FakeClock
from config import Config
from database import get_db, init_db
from routes import auth_routes, honeypot_routes
from services import guess_limits
from services.honeypot_manager import HoneypotManager

ACCOUNTS = ("alice", "bob")
SOURCES = ("198.51.100.7", "198.51.100.8")
PASSWORD = "correct-horse-battery"
API_KEY = "property-13-api-key"


class Model:
    """The requirement: *limit* failures within *seconds* block a key for *seconds*."""

    def __init__(self, limit: int, seconds: int):
        self.limit = limit
        self.period = timedelta(seconds=seconds)
        self.failures = {}  # key -> times of the failures that still count
        self.blocked = {}   # key -> end of the block

    def wait(self, key, now) -> int:
        """Whole seconds for which *key* is still refused, or 0."""
        end = self.blocked.get(key)
        return math.ceil((end - now).total_seconds()) if end and now < end else 0

    def fail(self, key, now) -> None:
        recent = [t for t in self.failures.get(key, []) if now - t < self.period]
        recent.append(now)
        if len(recent) >= self.limit:
            self.blocked[key] = now + self.period
            recent = []
        self.failures[key] = recent


@pytest.fixture(scope="module")
def secrets_db(tmp_path_factory):
    """A temporary database with two accounts, one API key and one honeypot."""
    path = str(tmp_path_factory.mktemp("limits") / "limits.db")
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(Config, "DATABASE_PATH", path)
        monkeypatch.setattr(honeypot_routes, "_honeypot_manager", None)
        init_db(path)
        # A real but cheap hash, so that thousands of sign-ins stay fast
        password_hash = generate_password_hash(PASSWORD, method="pbkdf2:sha256:1")
        with get_db(path) as conn:
            for name in ACCOUNTS:
                conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                             (name, password_hash))
            conn.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, permissions, expires_at) "
                "VALUES ('p13', ?, 'property', 'alice', 'view', '9999-12-31 00:00:00')",
                (hashlib.sha256(API_KEY.encode()).hexdigest(),))
        token = HoneypotManager(db_path=path).register_instance(
            "p13-trap", "10.13.0.1", ["ssh"], {"ssh": 2222})["token"]
        with get_db(path) as conn:  # must outlast the controlled clock, as the key does
            conn.execute("UPDATE honeypot_instances SET token_expires_at = '9999-12-31 00:00:00'")
        yield token


def steps(limit: int, seconds: int, *choices):
    """Lists of (seconds to wait, *choices, how often to repeat the request)."""
    gaps = st.sampled_from([0, 0, 0, 1, seconds / 2, seconds - 1, seconds - 0.5,
                            seconds, seconds + 1])
    repeats = st.one_of(st.integers(1, 3), st.integers(limit - 2, limit + 1))
    return st.lists(st.tuples(gaps, *choices, repeats), min_size=1, max_size=7)


sign_ins = steps(10, 900, st.sampled_from(ACCOUNTS), st.sampled_from(SOURCES),
                 st.sampled_from([False, False, False, True]))  # password is right?


@settings(max_examples=100, deadline=None)
@given(sign_ins)
# Reaches the block, checks it until its last half second, then after it
@example([(0, "alice", SOURCES[0], False, 10), (0, "alice", SOURCES[0], True, 1),
          (0, "alice", SOURCES[1], True, 1), (0, "bob", SOURCES[0], True, 1),
          (899.5, "alice", SOURCES[0], False, 1), (0.5, "alice", SOURCES[0], True, 1)])
def test_property_13_failed_sign_ins_block_account_and_source(app, secrets_db, sequence):
    """**Validates: Requirements 12.5**"""
    guess_limits.sign_in.clear()
    model = Model(limit=10, seconds=900)
    with pytest.MonkeyPatch.context() as monkeypatch:
        clock = FakeClock().install(monkeypatch)
        for gap, name, source, right, repeat in sequence:
            clock.advance(gap)
            for _ in range(repeat):
                # The separate 5 per minute throttle would hide the block
                auth_routes._login_limiter._attempts.clear()
                client = app.test_client()
                with client.session_transaction() as sess:
                    sess["_csrf"] = "t"
                response = client.post(
                    "/login", environ_base={"REMOTE_ADDR": source},
                    headers={"X-Requested-With": "XMLHttpRequest"},
                    data={"username": name, "csrf_token": "t",
                          "password": PASSWORD if right else "wrong"})

                wait = model.wait((name, source), clock.now())
                if wait:
                    assert response.status_code == 429
                    assert response.get_json()["retry_after"] == wait
                elif right:
                    assert response.status_code == 200
                else:
                    assert response.status_code == 401
                    model.fail((name, source), clock.now())


KEY_URL = "/api/v1/honeypot/stats"
TOKEN_URL = "/api/v1/honeypot/offline/config"
# kind -> (address, header, value or None for the real secret, is it a guess?)
REQUESTS = {
    "wrong key": (KEY_URL, "X-API-Key", "wrong", True),
    "wrong token": (TOKEN_URL, "X-Honeypot-Token", "wrong", True),
    "right key": (KEY_URL, "X-API-Key", API_KEY, False),
    "right token": (TOKEN_URL, "X-Honeypot-Token", None, False),
    "no key": (KEY_URL, "X-API-Key", "", False),
}
credentials = steps(21, 60, st.sampled_from(SOURCES), st.sampled_from(
    ["wrong key"] * 3 + ["wrong token"] * 3 + ["right key", "right token", "no key"]))


@settings(max_examples=100, deadline=None)
@given(credentials)
# Keys and tokens count together: the 21st invalid request blocks the source
@example([(0, SOURCES[0], "wrong key", 11), (0, SOURCES[0], "wrong token", 10),
          (0, SOURCES[0], "right key", 1), (0, SOURCES[1], "right token", 1),
          (59.5, SOURCES[0], "wrong key", 1), (0.5, SOURCES[0], "right token", 1)])
def test_property_13_invalid_keys_and_tokens_block_the_source(app, secrets_db, sequence):
    """**Validates: Requirements 12.8**"""
    guess_limits.credentials.clear()
    # More than 20 invalid requests, so the 21st starts the block
    model = Model(limit=21, seconds=60)
    client = app.test_client()
    with pytest.MonkeyPatch.context() as monkeypatch:
        clock = FakeClock().install(monkeypatch)
        for gap, source, kind, repeat in sequence:
            clock.advance(gap)
            url, header, value, guess = REQUESTS[kind]
            value = secrets_db if value is None else value
            for _ in range(repeat):
                response = client.get(url, headers={header: value},
                                      environ_base={"REMOTE_ADDR": source})

                wait = model.wait(source, clock.now())
                if wait:
                    assert response.status_code == 429
                    assert response.headers["Retry-After"] == str(wait)
                elif guess or not value:
                    assert response.status_code == 401
                    if guess:
                        model.fail(source, clock.now())
                else:
                    assert response.status_code == 200
