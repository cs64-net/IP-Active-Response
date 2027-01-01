"""Application-wide web security: secret key, CSRF, sessions and headers."""

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
from datetime import timedelta

from flask import flash, g, jsonify, redirect, render_template, request, session, url_for
from flask.sessions import SecureCookieSessionInterface

from database import get_db
from services import access_audit, access_policy, object_names, server_address
from services.sso import accounts

logger = logging.getLogger(__name__)

WEAK_SECRETS = {"", "dev-secret-key-change-in-production", "change-me-in-production"}

# Endpoints authenticated by a request header, so cookies cannot be abused.
CSRF_EXEMPT = {
    "external_api.block_ip",
    "external_api.block_bulk",
    "external_api.unblock_ip",
    "external_api.create_feed",
    "external_api.create_dns_block",
    "honeypot.api_register_instance",
    "honeypot.receive_alert",
}

# Reachable while the password still has to be changed.
PASSWORD_CHANGE_ALLOWED = CSRF_EXEMPT | {
    "static", "auth.login", "auth.logout", "auth.change_password",
    "dashboard.root", "dashboard.index", "devices.devices_page",
    "sso.start", "sso.callback",  # an SSO sign-in replaces the local session
}

NAME_FIELDS = ("group_name", "acl_name", "ipv4_group_name", "ipv6_group_name",
               "ipv4_ip_set_name", "ipv6_ip_set_name")
NAME_RE = re.compile(r"[A-Za-z0-9_.\-]{0,128}")
HOSTNAME_RE = re.compile(r"(https?://)?[A-Za-z0-9_.\-:\[\]]{1,255}/?")
CLOUD_TYPES = {"aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg"}


def key_file_path(configured: str, db_path: str):
    """The fallback key file in use, or None when a real key is configured."""
    if configured is not None and configured not in WEAK_SECRETS:
        return None
    return os.path.join(os.path.dirname(os.path.abspath(db_path)), ".secret_key")


def load_secret_key(configured: str, db_path: str) -> str:
    """Return the configured key, or a random one persisted next to the DB."""
    path = key_file_path(configured, db_path)
    if path is None:
        return configured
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


def csp_nonce() -> str:
    """The nonce that this response's own script and style blocks carry."""
    if "csp_nonce" not in g:
        g.csp_nonce = secrets.token_urlsafe(16)
    return g.csp_nonce


def can(endpoint: str) -> bool:
    """For templates: whether the signed-in user may call *endpoint*.

    Hides what a Role cannot use. ``check_access`` enforces it.
    """
    return access_policy.role_allows(g.get("role"), endpoint)


def content_security_policy(nonce: str) -> str:
    """Only the application's own scripts and styles run.

    Pages use ``style`` attributes, which cannot carry a nonce, so attributes
    are allowed; style blocks still need the nonce. Bootstrap's stylesheet
    draws its icons with ``data:`` images.
    """
    return "; ".join((
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        f"style-src 'self' 'nonce-{nonce}'",
        "style-src-attr 'unsafe-inline'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))


class SessionCookies(SecureCookieSessionInterface):
    """Marks the session cookie Secure whenever the request arrived over HTTPS."""

    def get_cookie_secure(self, app):
        return uses_https(app)


def uses_https(app) -> bool:
    return (app.config["SESSION_COOKIE_SECURE"] or request.is_secure
            or _at_https_public_url(app.config["DATABASE_PATH"]))


def _at_https_public_url(db_path: str) -> bool:
    """Whether this request is addressed to an HTTPS Public_URL (Requirement 12.7).

    That covers a proxy that ends TLS and passes on the Host header. Other
    addresses, such as the server's IP over plain HTTP, keep working cookies, so
    a wrong Public_URL cannot lock every Admin out.
    """
    try:
        url = server_address.public_url(db_path)
    except sqlite3.Error:
        logger.exception("Could not read the Public URL")
        return False
    return url.startswith("https:") and server_address.same_address(url, request.host)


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
    app.jinja_env.globals["csp_nonce"] = csp_nonce
    app.jinja_env.globals["can"] = can
    # (value, name) of every Role, lowest first, for the selects and group lists
    app.jinja_env.globals["role_choices"] = [
        [role, access_policy.ROLE_NAMES[role]] for role in reversed(access_policy.ROLES)]
    app.context_processor(lambda: {"current_role": g.get("role")})
    app.session_interface = SessionCookies()

    @app.before_request
    def check_session():
        """Reload the signed-in account, so that changes to it apply at once.

        Ends the session of a removed user or a changed password, and reads the
        current role and whether the password still has to be changed. An SSO
        session also ends after 8 hours and with its connection.
        """
        if "user" not in session:
            return None
        if session.get("auth") == "sso":
            role = accounts.session_role(session, db_path)
            if role is None:
                session.clear()
            else:
                g.role = role
                g.must_change_password = False
            return None
        row = None
        if session.get("auth") == "local":
            with get_db(db_path) as conn:
                row = conn.execute(
                    "SELECT password_hash, must_change_password, role "
                    "FROM users WHERE id = ?",
                    (session.get("uid"),),
                ).fetchone()
        if row is None or session.get("pwf") != password_fingerprint(row["password_hash"]):
            session.clear()
        else:
            g.role = row["role"]
            g.must_change_password = bool(row["must_change_password"])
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
        if not g.get("must_change_password"):
            return None
        if request.endpoint in PASSWORD_CHANGE_ALLOWED:
            return None
        if request.method == "GET" and not _wants_json():
            return redirect(url_for("dashboard.index"))
        return _deny("Change your password first.", 403)

    @app.before_request
    def check_access():
        """Deny by default: see ``services.access_policy``."""
        endpoint = request.endpoint
        if endpoint is None or endpoint in access_policy.NO_SESSION_NEEDED:
            return None  # no such route, or one that authenticates itself
        if "user" not in session:
            return redirect(url_for("auth.login"))
        if access_policy.role_allows(g.role, endpoint):
            return None
        access_audit.failure(access_audit.REFUSED, "Request refused by role",
                             user=session.get("user"), actor=session.get("user"),
                             endpoint=endpoint, method=request.method, role=g.role)
        message = "Your role does not allow this."
        if _wants_json():
            return _deny(message, 403)
        flash(message, "error")
        return render_template("base.html"), 403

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
        response.headers.setdefault("Content-Security-Policy",
                                    content_security_policy(csp_nonce()))
        if uses_https(app):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if "user" in session and request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        # Never return exception text to the client.
        if response.status_code >= 500 and response.is_json:
            logger.error("Server error on %s: %s", request.path, response.get_data(as_text=True))
            response.set_data('{"success": false, "message": "An unexpected error occurred."}')
        return response
