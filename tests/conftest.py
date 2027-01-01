import os
import socket
import sys
import tempfile

# Must be set before the application modules read Config
_TMP = tempfile.mkdtemp(prefix="ipar_test_")
os.environ["DATABASE_PATH"] = os.path.join(_TMP, "test.db")
os.environ.pop("SECRET_KEY", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402
from apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402

import app as app_module  # noqa: E402
from app import create_app  # noqa: E402
from database import get_db  # noqa: E402
from auth import hash_password  # noqa: E402
from security import password_fingerprint  # noqa: E402
from config import Config  # noqa: E402
from routes import auth_routes  # noqa: E402
from services import access_audit, guess_limits  # noqa: E402

PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def resolve_fake_hosts(monkeypatch):
    """Resolve ``.invalid`` hosts to themselves, so no test queries DNS for them."""
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        if isinstance(host, str) and host.endswith(".invalid"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture(autouse=True)
def reset_guess_limits():
    """Every test starts with no blocked account or source."""
    guess_limits.sign_in.clear()
    guess_limits.credentials.clear()
    access_audit.clear()


@pytest.fixture(scope="session")
def app():
    # Jobs are registered but never run: a session-long scheduler thread would
    # reach into later tests, which patch sqlite3 and the device clients
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(BackgroundScheduler, "start", lambda self, *a, **k: None)
        # The first test to ask for the app may already have pointed Config at its
        # own temporary database. The app and its user belong to the session's one.
        monkeypatch.setattr(Config, "DATABASE_PATH", os.environ["DATABASE_PATH"])
        application = create_app()
        with get_db() as conn:
            conn.execute("INSERT INTO users (username, password_hash, role) "
                         "VALUES (?, ?, 'admin')", ("analyst", hash_password(PASSWORD)))
    # Never started, so the atexit shutdown must not try to stop them
    app_module._status_monitor.scheduler = None
    app_module._queue_processor.scheduler = None
    application.config["TESTING"] = True
    return application


@pytest.fixture
def client(app):
    auth_routes._login_limiter._attempts.clear()
    return app.test_client()


def sign_in_session(session):
    """Fill a test session as a sign-in by ``analyst`` would."""
    # The app's own database, which the session check always reads
    with get_db(os.environ["DATABASE_PATH"]) as conn:
        row = conn.execute("SELECT id, password_hash FROM users WHERE username = 'analyst'"
                           ).fetchone()
    session.update(auth="local", uid=row["id"], user="analyst",
                   pwf=password_fingerprint(row["password_hash"]))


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
