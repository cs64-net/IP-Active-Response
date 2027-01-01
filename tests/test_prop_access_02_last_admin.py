"""Property 2: a local Admin always remains (Requirement 1.6).

Each example starts with at least one Admin and sends a sequence of user
creations, removals and Role changes to the real routes, each signed in as one of
the accounts that exist at that point. After every step the ``users`` table must
hold an Admin and match a model of the accepted changes.
"""

import contextlib
import os

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from auth import hash_password
from config import Config
from database import get_db
from routes.auth_routes import LAST_ADMIN_MESSAGE
from security import password_fingerprint
from services import access_policy

ADMIN, OPERATOR = access_policy.ADMIN, access_policy.SOC_OPERATOR
NAMES = ("ann", "bob", "cat", "dan")
CSRF = "property-02-csrf"
PASSWORD = "property-02-password"
PASSWORD_HASH = hash_password(PASSWORD)

roles = st.sampled_from(access_policy.ROLES)
names = st.sampled_from(NAMES)
# (action, index of the signed-in account, target name, new Role)
steps = st.lists(
    st.tuples(st.sampled_from(["add", "role", "remove"]),
              st.integers(0, len(NAMES) - 1), names, roles),
    min_size=1, max_size=8)
initial_users = st.dictionaries(names, roles, min_size=1).filter(
    lambda users: ADMIN in users.values())


@contextlib.contextmanager
def only_users(path, users):
    """Make *users* the only accounts, and put the earlier ones back afterwards."""
    with get_db(path) as conn:
        saved = [tuple(row) for row in conn.execute("SELECT * FROM users")]
        conn.execute("DELETE FROM users")
        conn.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            [(name, PASSWORD_HASH, role) for name, role in users.items()])
    try:
        yield
    finally:
        with get_db(path) as conn:
            conn.execute("DELETE FROM users")
            for row in saved:
                conn.execute(f"INSERT INTO users VALUES ({','.join('?' * len(row))})", row)


def send(app, client, path, actor, action, target, role):
    """Send one change, signed in as *actor*."""
    with get_db(path) as conn:
        row = conn.execute("SELECT id, password_hash FROM users WHERE username = ?",
                           (actor,)).fetchone()
    cookie = app.session_interface.get_signing_serializer(app).dumps(
        {"_csrf": CSRF, "auth": "local", "uid": row["id"], "user": actor,
         "pwf": password_fingerprint(row["password_hash"])})
    url, body = {
        "add": ("/users/add",
                {"username": target, "password": PASSWORD, "role": role}),
        "role": ("/users/role", {"username": target, "role": role}),
        "remove": ("/users/remove", {"username": target}),
    }[action]
    return client.post(url, json=body, headers={
        "Cookie": f"{app.config['SESSION_COOKIE_NAME']}={cookie}",
        "X-CSRF-Token": CSRF, "X-Requested-With": "XMLHttpRequest"})


@settings(max_examples=100, deadline=None)
@given(initial=initial_users, changes=steps)
# The only Admin demotes or removes itself; one of two Admins demotes the other
@example({"ann": ADMIN, "bob": OPERATOR},
         [("role", 0, "ann", OPERATOR), ("remove", 0, "ann", ADMIN)])
@example({"ann": ADMIN, "bob": ADMIN},
         [("role", 0, "bob", OPERATOR), ("role", 0, "ann", OPERATOR),
          ("remove", 1, "ann", ADMIN)])
# The only Admin tries each lower Role, beside a Honeypot_Admin who is none
@example({"ann": ADMIN, "bob": "honeypot_admin"},
         [("role", 0, "ann", "honeypot_admin"),
          ("role", 0, "ann", "privileged_soc_operator"), ("remove", 1, "ann", ADMIN)])
def test_property_2_a_local_admin_always_remains(app, initial, changes):
    """**Validates: Requirements 1.6**"""
    # The app's own database, which the session check always reads
    path = os.environ["DATABASE_PATH"]
    model = dict(initial)
    client = app.test_client(use_cookies=False)

    with only_users(path, initial), pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(Config, "DATABASE_PATH", path)
        for action, index, target, role in changes:
            actor = sorted(model)[index % len(model)]
            response = send(app, client, path, actor, action, target, role)
            sent = (actor, model, action, target, role, response.status_code)

            only_admin = (model.get(target) == ADMIN
                          and list(model.values()).count(ADMIN) == 1)
            if model[actor] != ADMIN:
                assert response.status_code == 403, sent
            elif action == "add":
                assert response.status_code == (400 if target in model else 200), sent
                model.setdefault(target, role)
            elif action == "remove" and target == actor:
                assert response.status_code == 400, sent
            elif target not in model:
                assert response.status_code == 404, sent
            elif only_admin and (action == "remove" or role != ADMIN):
                assert response.status_code == 400, sent
                assert response.get_json()["message"] == LAST_ADMIN_MESSAGE, sent
            else:
                assert response.status_code == 200, sent
                if action == "remove":
                    del model[target]
                else:
                    model[target] = role

            with get_db(path) as conn:
                stored = dict(conn.execute("SELECT username, role FROM users").fetchall())
            assert ADMIN in stored.values(), sent
            assert stored == model, sent
