"""Pending sign-in requests, SSO_Accounts and their sessions (Requirements 4.3 to 4.8).

SSO_Accounts live in ``sso_users``; nothing here reads or writes ``users``.
"""

import hashlib
import secrets
from datetime import datetime, timedelta

from database import get_db
from services import clock
from services.access_policy import ROLES
from services.sso.oidc import SignInRefused

REQUEST_LIFETIME = timedelta(minutes=10)
MAX_PENDING = 1000
SESSION_LIFETIME = timedelta(hours=8)


def _digest(browser: str) -> str:
    return hashlib.sha256(browser.encode("utf-8", "surrogatepass")).hexdigest()


def add_request(connection_id: int, browser: str, db_path, test: bool = False) -> dict:
    """Store a new pending request and return its state, nonce and PKCE verifier.

    A *test* request shows an Admin the response and signs nobody in.
    """
    pending = {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
               "code_verifier": secrets.token_urlsafe(48)}
    now = clock.now()
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM sso_requests WHERE expires_at <= ?", (now.isoformat(),))
        conn.execute("DELETE FROM sso_requests WHERE state IN (SELECT state FROM sso_requests "
                     "ORDER BY expires_at DESC LIMIT -1 OFFSET ?)", (MAX_PENDING - 1,))
        conn.execute(
            "INSERT INTO sso_requests (state, connection_id, nonce, code_verifier, browser, "
            "test, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (pending["state"], connection_id, pending["nonce"], pending["code_verifier"],
             _digest(browser), int(test), (now + REQUEST_LIFETIME).isoformat()))
    return pending


def take_request(state: str, connection_id: int, browser: str, db_path) -> dict:
    """Delete the pending request for *state* and return it.

    The caller must not create a session or account for one marked ``test``.

    Raises:
        SignInRefused: If there is none, or it is expired, or it belongs to
            another connection or another browser.
    """
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")  # two responses cannot both take it
        row = conn.execute("SELECT * FROM sso_requests WHERE state = ?", (state,)).fetchone()
        conn.execute("DELETE FROM sso_requests WHERE state = ?", (state,))
    if row is None:
        raise SignInRefused("unknown or already used request")
    if clock.now() >= datetime.fromisoformat(row["expires_at"]):
        raise SignInRefused("the request expired")
    if row["connection_id"] != connection_id:
        raise SignInRefused("the request belongs to another connection")
    if not browser or not secrets.compare_digest(row["browser"], _digest(browser)):
        raise SignInRefused("the request belongs to another browser")
    return dict(row)


def resolve_role(mappings: dict, default_access: str, groups: list):
    """The Role of a sign-in, or None for no access (Requirements 5.2 to 5.5).

    *mappings* is group value -> Role. Where there are any, they alone decide, and
    the highest matching Role wins (Requirement 14.5).
    """
    if mappings:
        matched = {mappings.get(group) for group in groups}
        return next((role for role in ROLES if role in matched), None)
    return None if default_access == "none" else default_access


def remove_user(connection_id: int, subject: str, db_path) -> None:
    """Delete an SSO_Account that has lost its access, which ends its sessions."""
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM sso_users WHERE connection_id = ? AND subject = ?",
                     (connection_id, subject))


def save_user(connection_id: int, generation: int, identity, role: str, db_path) -> int:
    """Create or update the SSO_Account for (connection, subject) and return its ID."""
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        # The provider was called since the connection was read
        if not conn.execute(
                "SELECT 1 FROM sso_connections WHERE id = ? AND enabled = 1 AND generation = ?",
                (connection_id, generation)).fetchone():
            raise SignInRefused("the connection was disabled or removed during sign-in")
        conn.execute(
            "INSERT INTO sso_users (connection_id, subject, name, email, role, last_login_at) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (connection_id, subject) DO UPDATE SET "
            "name = excluded.name, email = excluded.email, role = excluded.role, "
            "last_login_at = excluded.last_login_at",
            (connection_id, identity.subject, identity.name, identity.email, role,
             clock.now().isoformat()))
        return conn.execute(
            "SELECT id FROM sso_users WHERE connection_id = ? AND subject = ?",
            (connection_id, identity.subject)).fetchone()["id"]


def session_role(session, db_path):
    """The current Role of an SSO session, or None if the session has ended."""
    try:
        age = clock.now() - datetime.fromisoformat(session["signed_in_at"])
    except (KeyError, TypeError, ValueError):
        return None
    if age >= SESSION_LIFETIME:
        return None
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT u.role FROM sso_users u JOIN sso_connections c ON c.id = u.connection_id "
            "WHERE u.id = ? AND c.id = ? AND c.enabled = 1 AND c.generation = ?",
            (session.get("uid"), session.get("sso_connection"),
             session.get("sso_generation"))).fetchone()
    return row["role"] if row else None
