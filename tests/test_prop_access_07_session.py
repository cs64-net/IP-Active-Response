"""Property 7: SSO session age (Requirement 4.7).

Each example signs in through SSO and then uses the session at arbitrary later
times. Activity must not extend the 8 hours.
"""
from datetime import timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from oidc_fake import Provider
from services import clock
from test_sso_signin import connect, signed_in, sso_login, wipe

LIMIT = 8 * 3600  # seconds, as the requirement states it


@pytest.fixture(scope="module")
def provider():
    server = Provider()
    yield server
    server.close()


offsets = (st.sampled_from([0, LIMIT - 1, LIMIT, LIMIT + 1, 12 * 3600, 30 * 86400])
           | st.integers(0, LIMIT) | st.integers(0, 2 * LIMIT))


@settings(max_examples=100, deadline=None)
@given(st.lists(offsets, min_size=1, max_size=8).map(sorted))
@example([LIMIT - 1, LIMIT])
@example([3600, 7200, 14400, 21600, 28799, 28801])
def test_property_7_sso_session_age(app, provider, times):
    """**Validates: Requirements 4.7**"""
    wipe()
    provider.claims.clear()
    provider.forge = None
    client = app.test_client()
    start = now = clock.now()
    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(clock, "now", lambda: now)
            sso_login(client, provider, connect(provider))
            with client.session_transaction() as sess:
                kept = dict(sess)
            for seconds in times:
                now = start + timedelta(seconds=seconds)
                assert signed_in(client) is (seconds < LIMIT), seconds
            # Presenting the cookie from the sign-in again does not help either
            with client.session_transaction() as sess:
                sess.clear()
                sess.update(kept)
            assert signed_in(client) is (times[-1] < LIMIT)
    finally:
        wipe()
