"""User management: role on creation, role changes and the last local Admin."""
import os
import sqlite3
import threading
import time

import pytest

from conftest import PASSWORD, login
from database import get_db

NEW_PASSWORD = "another-long-password"


@pytest.fixture
def users(app):
    """Run with only the Admins a test creates, then restore the accounts."""
    with get_db() as conn:
        before = conn.execute("SELECT id, role FROM users").fetchall()
        conn.execute("UPDATE users SET role = 'soc_operator'")

    def add(name, role):
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) SELECT ?, "
                "password_hash, ? FROM users WHERE username = 'analyst'", (name, role))

    yield add
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username LIKE 'um-%'")
        conn.executemany("UPDATE users SET role = ? WHERE id = ?",
                         [(row["role"], row["id"]) for row in before])


def roles():
    with get_db() as conn:
        return dict(conn.execute(
            "SELECT username, role FROM users WHERE username LIKE 'um-%'").fetchall())


def signed_in(app, name):
    client = app.test_client()
    return client, {"X-CSRF-Token": login(client, name, PASSWORD)}


def test_creation_requires_a_valid_role(app, client, users):
    users("um-admin", "admin")
    client, headers = signed_in(app, "um-admin")
    body = {"username": "um-new", "password": NEW_PASSWORD}
    for extra in ({}, {"role": ""}, {"role": "root"}):
        response = client.post("/users/add", json={**body, **extra}, headers=headers)
        assert response.status_code == 400
    assert "um-new" not in roles()
    assert client.post("/users/add", json={**body, "role": "soc_operator"},
                       headers=headers).get_json()["success"]
    listed = {u["username"]: u["role"] for u in client.get("/users").get_json()["users"]}
    assert listed["um-new"] == "soc_operator"


def test_role_select_preselects_soc_operator(app, client, users):
    users("um-admin", "admin")
    client, _ = signed_in(app, "um-admin")
    page = client.get("/settings/users").get_data(as_text=True)
    assert '<option value="soc_operator" selected>SOC Operator</option>' in page


def test_the_last_admin_cannot_be_demoted(app, client, users):
    users("um-admin", "admin")
    client, headers = signed_in(app, "um-admin")
    response = client.post("/users/role", headers=headers,
                           json={"username": "um-admin", "role": "soc_operator"})
    assert response.status_code == 400
    assert "Admin role" in response.get_json()["message"]
    assert roles() == {"um-admin": "admin"}


def test_admin_changes_and_removes_other_admins(app, client, users):
    users("um-admin", "admin")
    users("um-other", "soc_operator")
    client, headers = signed_in(app, "um-admin")
    for role in ("admin", "soc_operator", "admin"):
        assert client.post("/users/role", headers=headers,
                           json={"username": "um-other", "role": role}).status_code == 200
        assert roles()["um-other"] == role
    assert client.post("/users/remove", headers=headers,
                       json={"username": "um-other"}).status_code == 200
    assert roles() == {"um-admin": "admin"}


def test_operator_changes_its_own_password(app, client, users):
    users("um-operator", "soc_operator")
    client, headers = signed_in(app, "um-operator")
    response = client.post("/users/change-password", headers=headers,
                           json={"current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert response.status_code == 200


@pytest.mark.parametrize("url,extra", [("/users/role", {"role": "soc_operator"}),
                                       ("/users/remove", {})])
def test_admins_acting_on_each_other_at_once_leave_one(app, client, users, url, extra):
    users("um-a", "admin")
    users("um-b", "admin")
    requests = [(*signed_in(app, me), other)
                for me, other in (("um-a", "um-b"), ("um-b", "um-a"))]
    statuses = []

    def send(client, headers, other):
        response = client.post(url, json={"username": other, **extra}, headers=headers)
        statuses.append(response.status_code)

    # Hold the write lock so that both requests are in flight before either writes
    lock = sqlite3.connect(os.environ["DATABASE_PATH"])
    lock.execute("BEGIN IMMEDIATE")
    threads = [threading.Thread(target=send, args=args) for args in requests]
    try:
        for thread in threads:
            thread.start()
        time.sleep(1)
    finally:
        lock.rollback()
        lock.close()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(statuses) == [200, 400]
    assert list(roles().values()).count("admin") == 1
