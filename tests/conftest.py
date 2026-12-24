import os
import sys
import tempfile

# Must be set before the application modules read Config
_TMP = tempfile.mkdtemp(prefix="ipar_test_")
os.environ["DATABASE_PATH"] = os.path.join(_TMP, "test.db")
os.environ.pop("SECRET_KEY", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from app import create_app  # noqa: E402
from database import get_db  # noqa: E402
from auth import hash_password  # noqa: E402
from routes import auth_routes  # noqa: E402

PASSWORD = "correct-horse-battery"


@pytest.fixture(scope="session")
def app():
    application = create_app()
    application.config["TESTING"] = True
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                     ("analyst", hash_password(PASSWORD)))
    return application


@pytest.fixture
def client(app):
    auth_routes._login_limiter._attempts.clear()
    return app.test_client()


def token(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["_csrf"]


def login(client, username="analyst", password=PASSWORD):
    """Log in and return the CSRF token of the new session."""
    client.post("/login", data={"username": username, "password": password,
                                "csrf_token": token(client)})
    client.get("/devices")
    with client.session_transaction() as sess:
        return sess["_csrf"]
