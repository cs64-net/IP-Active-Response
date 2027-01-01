"""Sign-in block and invalid key and token limit (access-control Requirements 12.5, 12.8)."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from clock_fake import FakeClock
from conftest import PASSWORD, login, token
from routes import auth_routes
from services import guess_limits
from services.guess_limits import FailureLimiter

HERE = "198.51.100.7"
ELSEWHERE = "198.51.100.8"


@pytest.fixture
def clock(monkeypatch):
    return FakeClock().install(monkeypatch)


def sign_in(client, password, source=HERE, username="analyst", **headers):
    auth_routes._login_limiter._attempts.clear()  # the separate per-address throttle
    return client.post("/login", environ_base={"REMOTE_ADDR": source},
                       headers={"X-Requested-With": "XMLHttpRequest", **headers},
                       data={"username": username, "password": password,
                             "csrf_token": token(client)})


def test_tenth_failure_blocks_that_account_and_source_for_15_minutes(client, clock):
    for n in range(10):
        # A forged forwarding header must not give each guess a new source
        response = sign_in(client, "wrong", **{"X-Forwarded-For": f"10.0.0.{n}"})
        assert response.status_code == 401
    assert sign_in(client, PASSWORD).status_code == 429
    assert sign_in(client, PASSWORD, source=ELSEWHERE).status_code == 200
    assert sign_in(client, "wrong", username="someone-else").status_code == 401
    clock.advance(899)
    assert sign_in(client, PASSWORD).status_code == 429
    clock.advance(1)
    assert sign_in(client, PASSWORD).status_code == 200


def test_failures_older_than_15_minutes_and_successes_do_not_count(client, clock):
    for _ in range(9):
        sign_in(client, "wrong")
    for _ in range(3):
        assert sign_in(client, PASSWORD).status_code == 200
    clock.advance(900)
    assert sign_in(client, "wrong").status_code == 401
    assert sign_in(client, PASSWORD).status_code == 200


def test_per_address_throttle_still_applies(client):
    for _ in range(5):
        sign_in_data = {"username": "x", "password": "y", "csrf_token": token(client)}
        client.post("/login", data=sign_in_data)
    response = client.post("/login", headers={"X-Requested-With": "XMLHttpRequest"},
                           data={"username": "analyst", "password": PASSWORD,
                                 "csrf_token": token(client)})
    assert response.status_code == 429


def test_current_password_check_is_limited(client, clock):
    headers = {"X-CSRF-Token": login(client)}

    def change(current):
        return client.post("/users/change-password", headers=headers,
                           json={"current_password": current, "new_password": "x" * 12})

    for _ in range(10):
        assert change("wrong").status_code == 400
    assert change(PASSWORD).status_code == 429


@pytest.mark.parametrize("path,header", [
    ("/api/v1/honeypot/stats", "X-API-Key"),
    ("/api/v1/honeypot/offline/config", "X-Honeypot-Token"),
])
def test_invalid_keys_and_tokens_are_limited_per_source(client, clock, path, header):
    def get(source=HERE):
        return client.get(path, headers={header: "wrong"},
                          environ_base={"REMOTE_ADDR": source})

    for _ in range(21):
        assert get().status_code == 401
    refused = get()
    assert refused.status_code == 429 and refused.headers["Retry-After"] == "60"
    assert get(ELSEWHERE).status_code == 401
    clock.advance(60)
    assert get().status_code == 401


def test_blocked_source_does_not_affect_another_honeypot(client, clock):
    csrf = login(client)
    data = client.post("/honeypot/instances/add", headers={"X-CSRF-Token": csrf},
                       json={"name": "limit-trap", "ip_address": "10.9.0.1",
                             "services": {"ssh": 2222}}).get_json()

    def heartbeat(value, source):
        return client.post("/api/v1/honeypot/alert", json={"logtype": 1001, "src_host": ""},
                           headers={"X-Honeypot-Token": value},
                           environ_base={"REMOTE_ADDR": source})

    for _ in range(21):
        heartbeat("wrong", HERE)
    assert heartbeat(data["token"], HERE).status_code == 429
    assert heartbeat(data["token"], ELSEWHERE).status_code == 200


def test_memory_is_bounded(clock):
    limiter = FailureLimiter(threshold=3, window_seconds=60, block_seconds=60, max_keys=5)
    for n in range(50):
        limiter.record(n)
    assert len(limiter._entries) == 5


def test_parallel_guesses_cannot_exceed_the_threshold():
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: guess_limits.sign_in.attempt("k")[0], range(100)))
    assert results.count(0) == 10
