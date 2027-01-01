"""Property 1: role enforcement (Requirements 1.4, 1.5, 1.7, 2.5, 2.7, 14.1 to 14.3).

Each example signs a User in, then changes the User's Role, removes the User or
drops the session, and sends every route and method in ``app.url_map`` with that
session. Session views are replaced by a recorder, so reaching one is visible and
no device or network is touched. API-key and token views stay as they are, since
they authenticate themselves, and are sent without a key or token.
"""
import contextlib
import os
import re
import sqlite3

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from auth import hash_password
from database import get_db
from security import password_fingerprint
from services import access_audit, access_policy

# Requirements 1.4 and 1.5, stated here so that a wrong policy entry is caught
USER_MANAGEMENT = {"auth.list_users", "auth.add_user", "auth.change_role",
                   "auth.remove_user"}
SELF_AUTHENTICATED = set(access_policy.API_PERMISSION) | access_policy.TOKEN
# Requirements 14.1 and 14.2, stated here for the same reason: what each honeypot
# Role may do beyond the Role below it
PRIVILEGED_EXTRA = {
    "honeypot.index", "honeypot.add_instance", "honeypot.instance_status",
    "honeypot.extend_token", "honeypot.regenerate_token",
    "honeypot.offline_bundle_browser_download"}
HONEYPOT_ADMIN_EXTRA = {
    "honeypot.delete_instance", "honeypot.update_settings", "honeypot.test_elasticsearch",
    "honeypot.test_syslog", "honeypot.unblock_ip", "honeypot.offline_bundle_build",
    "settings.honeypot_section", "settings.update_honeypot_server"}
MAY = {"soc_operator": access_policy.OPERATOR,
       "privileged_soc_operator": access_policy.OPERATOR | PRIVILEGED_EXTRA,
       "honeypot_admin": access_policy.OPERATOR | PRIVILEGED_EXTRA | HONEYPOT_ADMIN_EXTRA}
NAME = "property-01-user"
CSRF = "property-01-csrf"
PASSWORD_HASH = hash_password("property-01-password")


def url_of(rule, number: int, address: str) -> str:
    """*rule* with its arguments filled in."""
    def fill(match):
        kind = match.group(1)
        return {"int": str(number), "path": address}.get(kind, f"item{number}")
    return re.sub(r"<(?:(\w+):)?\w+>", fill, rule.rule)


@contextlib.contextmanager
def recorded_views(app):
    """Replace the session views with one that records the endpoint reached."""
    reached = []

    def recorder(endpoint):
        def view(**kwargs):
            reached.append(endpoint)
            return ""
        return view

    with pytest.MonkeyPatch.context() as monkeypatch:
        for endpoint in set(app.view_functions) - SELF_AUTHENTICATED:
            monkeypatch.setitem(app.view_functions, endpoint, recorder(endpoint))
        yield reached


@settings(max_examples=100, deadline=None)
@given(
    signed_in_as=st.sampled_from(access_policy.ROLES),
    now=st.sampled_from(access_policy.ROLES + ("removed", "signed out")),
    ajax=st.booleans(),
    number=st.integers(0, 10**6),
    address=st.sampled_from(["192.0.2.1", "2001:db8::1", "192.0.2.0/24"]),
)
# A demoted Admin, a promoted operator, a removed Admin and no session at all
@example("admin", "soc_operator", True, 1, "192.0.2.1")
@example("soc_operator", "admin", False, 1, "192.0.2.1")
@example("admin", "removed", False, 1, "192.0.2.1")
@example("soc_operator", "signed out", False, 1, "192.0.2.1")
@example("admin", "honeypot_admin", True, 1, "192.0.2.1")
@example("honeypot_admin", "privileged_soc_operator", False, 1, "192.0.2.1")
@example("privileged_soc_operator", "soc_operator", True, 1, "192.0.2.1")
@example("soc_operator", "privileged_soc_operator", False, 1, "192.0.2.1")
@example("soc_operator", "honeypot_admin", False, 1, "192.0.2.1")
def test_property_1_role_enforcement(app, signed_in_as, now, ajax, number, address):
    """**Validates: Requirements 1.4, 1.5, 1.7, 2.5, 2.7, 14.1, 14.2, 14.3**"""
    assert set(access_policy.ROLES) == set(MAY) | {"admin"}
    assert not any(USER_MANAGEMENT & allowed for allowed in MAY.values())
    path = os.environ["DATABASE_PATH"]
    with get_db(path) as conn:
        conn.execute("DELETE FROM users WHERE username = ?", (NAME,))
        uid = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (NAME, PASSWORD_HASH, signed_in_as)).lastrowid
    session = {"_csrf": CSRF}
    if now != "signed out":
        session.update(auth="local", uid=uid, user=NAME,
                       pwf=password_fingerprint(PASSWORD_HASH))
    cookie = app.session_interface.get_signing_serializer(app).dumps(session)
    # The same cookie for every request: only the database changes (Requirement 1.7)
    with get_db(path) as conn:
        if now == "removed":
            conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        elif now != "signed out":
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (now, uid))

    headers = {"Cookie": f"{app.config['SESSION_COOKIE_NAME']}={cookie}",
               "X-CSRF-Token": CSRF}
    if ajax:
        headers["X-Requested-With"] = "XMLHttpRequest"
    client = app.test_client(use_cookies=False)
    # A refusal writes an audit entry (Requirement 11.3). It is captured here, so
    # that "no data changes" below covers everything else.
    refusals = []
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(access_audit, "failure",
                        lambda *args, **details: refusals.append(details.get("endpoint")))
    watcher = sqlite3.connect(path)

    def data_version():
        """Changes whenever another connection commits a write."""
        return watcher.execute("PRAGMA data_version").fetchone()[0]

    try:
        # Requirement 1.5 is checked inside the route, so send it to the real one
        if now in MAY:
            before = data_version()
            response = client.post(
                "/users/change-password", headers=headers,
                json={"username": "analyst", "new_password": f"intruder-{number:06}"})
            assert response.status_code == 403
            assert data_version() == before
            assert refusals == ["auth.change_password"]

        with recorded_views(app) as reached:
            for rule in app.url_map.iter_rules():
                endpoint = rule.endpoint
                for method in sorted(rule.methods):
                    reached.clear()
                    refusals.clear()
                    before = data_version()
                    response = client.open(url_of(rule, number, address),
                                           method=method, headers=headers)
                    sent = (now, method, rule.rule, response.status_code)

                    if endpoint in SELF_AUTHENTICATED:
                        # No key or token: a signed-in Role does not stand in for one
                        assert response.status_code == (
                            200 if method == "OPTIONS" else 401), sent
                        assert data_version() == before, sent
                        continue

                    allowed = (
                        endpoint in access_policy.PUBLIC
                        or now == "admin"
                        or endpoint in MAY.get(now, ()))
                    # A removed User's session is cleared, and its CSRF token with it
                    if now == "removed" and method == "POST":
                        allowed = False
                    # Flask answers OPTIONS itself, without calling the view
                    expected = [endpoint] if allowed and method != "OPTIONS" else []
                    assert reached == expected, sent
                    if not allowed:
                        refusal = {"signed out": (302,),
                                   "removed": (302, 400)}.get(now, (403,))
                        assert response.status_code in refusal, sent
                        if response.status_code == 403:
                            assert len(refusals) == 1, sent
                        assert data_version() == before, sent
    finally:
        monkeypatch.undo()
        watcher.close()
        with get_db(path) as conn:
            conn.execute("DELETE FROM users WHERE username = ?", (NAME,))
