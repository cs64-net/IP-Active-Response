"""Property 5: a sign-in response is used once (Requirements 4.3, 4.4).

Each example starts sign-ins in several browsers for two connections, lets time
pass and delivers responses to any browser and connection, including again.

The provider issues a fresh, valid code and ID token for every delivery, so only
the Application's own request check can refuse a replayed response.
"""
from datetime import timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from oidc_fake import Provider
from routes import sso_routes
from services import clock
from test_sso_signin import connect, wipe

BROWSERS = 2


@pytest.fixture(scope="module")
def provider():
    server = Provider()
    yield server
    server.close()


start = st.tuples(st.just("start"), st.integers(0, BROWSERS - 1), st.integers(0, 1))
# None: the browser or connection that started the request
answer = st.tuples(st.just("answer"), st.integers(0, 5),
                   st.sampled_from([None, None, None, 0, 1, 2]),
                   st.sampled_from([None, None, None, 0, 1]))
wait = st.tuples(st.just("wait"), st.sampled_from([1, 599, 600, 601]) | st.integers(0, 900))


@settings(max_examples=100, deadline=None)
@given(st.lists(st.one_of(start, answer, wait), max_size=9).map(
    lambda steps: [("start", 0, 0)] + steps))
@example([("start", 0, 0), ("answer", 0, None, None), ("answer", 0, None, None)])
@example([("start", 0, 0), ("answer", 0, 1, None), ("answer", 0, None, None)])
@example([("start", 0, 0), ("answer", 0, 2, None)])
@example([("start", 0, 0), ("answer", 0, None, 1), ("answer", 0, None, None)])
@example([("start", 0, 0), ("wait", 600), ("answer", 0, None, None)])
@example([("start", 0, 0), ("wait", 599), ("answer", 0, None, None)])
def test_property_5_a_response_is_used_once(app, provider, steps):
    """**Validates: Requirements 4.3, 4.4**"""
    wipe()
    provider.claims.clear()
    provider.forge = None
    ids = [connect(provider, name="One"), connect(provider, name="Two")]
    # The last browser never starts a sign-in, so it has no binding cookie
    browsers = [app.test_client() for _ in range(BROWSERS + 1)]
    epoch = [0] * len(browsers)  # a sign-in replaces the browser's binding
    requests, now = [], clock.now()

    def session_of(browser):
        with browsers[browser].session_transaction() as sess:
            return {k: v for k, v in sess.items() if k != "_flashes"}

    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(clock, "now", lambda: now)
            for step in steps:
                sso_routes._flow_limiter._attempts.clear()
                if step[0] == "wait":
                    now += timedelta(seconds=step[1])
                elif step[0] == "start":
                    _, browser, connection = step
                    url = browsers[browser].get(f"/sso/{ids[connection]}/start").location
                    requests.append({"url": url, "browser": browser, "used": False,
                                     "connection": connection, "at": now,
                                     "epoch": epoch[browser]})
                else:
                    _, index, browser, connection = step
                    request = requests[index % len(requests)]
                    browser = request["browser"] if browser is None else browser
                    connection = request["connection"] if connection is None else connection
                    matches = (not request["used"]
                               and now - request["at"] < timedelta(minutes=10)
                               and browser == request["browser"]
                               and request["epoch"] == epoch[browser]
                               and connection == request["connection"])
                    stamp = int(now.timestamp())
                    provider.claims.update(iat=stamp, exp=stamp + 300)
                    code, state = provider.authorize(request["url"])
                    before = session_of(browser)
                    response = browsers[browser].get(
                        f"/sso/{ids[connection]}/callback?code={code}&state={state}")
                    request["used"] = True  # whatever the outcome
                    after = session_of(browser)
                    if matches:
                        assert response.location == "/dashboard", steps
                        assert (after["auth"], after["signed_in_at"],
                                after["sso_connection"]) == (
                            "sso", now.isoformat(), ids[connection])
                        epoch[browser] += 1
                    else:
                        assert response.location == "/login", steps
                        assert after == before
    finally:
        wipe()
