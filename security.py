"""Application-wide web security: secret key, CSRF, sessions and headers."""

import hashlib
import hmac
import logging
import os
import re
import secrets
from datetime import timedelta

from flask import jsonify, redirect, request, session, url_for

from database import get_db
from services import object_names

logger = logging.getLogger(__name__)

WEAK_SECRETS = {"", "dev-secret-key-change-in-production", "change-me-in-production"}

# Endpoints authenticated by a request header, so cookies cannot be abused.
CSRF_EXEMPT = {
    "external_api.block_ip",
    "external_api.block_bulk",
    "external_api.unblock_ip",
    "honeypot.receive_alert",
}

# Reachable while the default password is still in place.
PASSWORD_CHANGE_ALLOWED = CSRF_EXEMPT | {
    "static", "auth.login", "auth.logout", "auth.change_password",
    "dashboard.root", "dashboard.index", "devices.devices_page",
}

NAME_FIELDS = ("group_name", "acl_name", "ipv4_group_name", "ipv6_group_name",
               "ipv4_ip_set_name", "ipv6_ip_set_name")
NAME_RE = re.compile(r"[A-Za-z0-9_.\-]{0,128}")
HOSTNAME_RE = re.compile(r"(https?://)?[A-Za-z0-9_.\-:\[\]]{1,255}/?")
CLOUD_TYPES = {"aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg"}


def load_secret_key(configured: str, db_path: str) -> str:
    """Return the configured key, or a random one persisted next to the DB."""
    if configured not in WEAK_SECRETS and configured is not None:
        return configured
    path = os.path.join(os.path.dirname(os.path.abspath(db_path)), ".secret_key")
    if not os.path.isfile(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
        logger.warning("SECRET_KEY not set; generated a random key in %s", path)
    with open(path) as fh:
        return fh.read().strip()


def password_fingerprint(password_hash: str) -> str:
    """Short digest used to end sessions when a password changes."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def csrf_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def _wants_json() -> bool:
    return (request.is_json or request.path.startswith("/api/")
            or request.headers.get("X-Requested-With") == "XMLHttpRequest")


def _deny(message: str, status: int):
    return jsonify({"success": False, "message": message}), status


def init_security(app):
    """Register request hooks and cookie settings on *app*."""
    db_path = app.config["DATABASE_PATH"]
    app.config["SECRET_KEY"] = load_secret_key(app.config.get("SECRET_KEY"), db_path)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    )
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_session():
        """Drop sessions of deleted users or users whose password changed."""
        if "user" not in session:
            return None
        with get_db(db_path) as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?", (session["user"],)
            ).fetchone()
        if row is None or session.get("pwf") != password_fingerprint(row["password_hash"]):
            session.clear()
        return None

    @app.before_request
    def check_csrf():
        if request.method in ("GET", "HEAD", "OPTIONS") or request.endpoint in CSRF_EXEMPT:
            return None
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
            return _deny("Your session expired. Reload the page and try again.", 400)
        return None

    @app.before_request
    def force_password_change():
        if not session.get("must_change_password"):
            return None
        if request.endpoint in PASSWORD_CHANGE_ALLOWED:
            return None
        if request.method == "GET" and not _wants_json():
            return redirect(url_for("dashboard.index"))
        return _deny("Change the default password first.", 403)

    def _name_error(data, bad):
        """The device type's naming rule message for a refused name, if it has one."""
        fields = [f for f in bad if f in NAME_FIELDS]
        if not fields:
            return None
        kind = data.get("device_type")
        device_id = (request.view_args or {}).get("device_id")
        if device_id is not None:
            with get_db(db_path) as conn:
                row = conn.execute("SELECT device_type FROM managed_devices WHERE id = ?",
                                   (device_id,)).fetchone()
            kind = row["device_type"] if row else None
        return object_names.validate(str(kind or ""), str(data.get(fields[0])).strip())

    @app.before_request
    def check_device_fields():
        """Refuse names that could inject extra device CLI commands."""
        if request.method != "POST" or request.blueprint != "devices":
            return None
        data = request.get_json(silent=True) if request.is_json else request.form
        if not hasattr(data, "get"):
            return None
        bad = [f for f in NAME_FIELDS
               if not NAME_RE.fullmatch(str(data.get(f) or "").strip())]
        host = str(data.get("hostname") or "").strip()
        is_cloud = data.get("device_type") in CLOUD_TYPES or data.get("cloud_resource_id")
        if host and not is_cloud and not HOSTNAME_RE.fullmatch(host):
            bad.append("hostname")
        if bad:
            return _deny(_name_error(data, bad)
                         or f"Invalid characters in: {', '.join(bad)}", 400)
        return None

    @app.after_request
    def harden_response(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
        )
        if "user" in session and request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        # Never return exception text to the client.
        if response.status_code >= 500 and response.is_json:
            logger.error("Server error on %s: %s", request.path, response.get_data(as_text=True))
            response.set_data('{"success": false, "message": "An unexpected error occurred."}')
        return response
