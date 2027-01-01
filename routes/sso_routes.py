"""Single sign-on: the sign-in flow, and its settings (Admin only)."""

import logging
import secrets
from urllib.parse import urlsplit

from flask import (Blueprint, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)

from auth import login_required
from config import Config
from rate_limiter import RateLimiter
from services import access_audit, access_policy, clock, server_address, vault
from services.sso import accounts, connections, oidc, presets

logger = logging.getLogger(__name__)

sso_bp = Blueprint("sso", __name__)

# Both sign-in addresses are public and make the server call the provider
_flow_limiter = RateLimiter(max_attempts=30, window_seconds=60)

# Lowest first, as the default access list shows them
ACCESS_LABELS = {"none": "No access",
                 **{role: access_policy.ROLE_NAMES[role]
                    for role in reversed(access_policy.ROLES)}}
SIGN_IN_FAILED = "Single sign-on failed. Try again or ask your administrator."
NO_ACCESS = "Your account has no access to this application. Ask your administrator for access."


def _too_many():
    source = request.remote_addr or "unknown"
    if _flow_limiter.is_rate_limited(source):
        access_audit.failure(access_audit.SIGN_IN, "SSO sign-in refused", method="sso",
                             reason="too many attempts")
        flash("Too many sign-in attempts. Please wait a moment.", "danger")
        return redirect(url_for("auth.login"))
    _flow_limiter.record_attempt(source)
    return None


def _refused(connection_id: int, error: Exception, test: bool = False,
             account: str = None):
    """Audit the reason and show the User one generic message (Requirement 4.4).

    An Admin who is testing the connection is shown the reason instead.
    """
    if isinstance(error, oidc.SignInRefused):
        reason = str(error)
    else:
        # Exception texts can carry response content, so only the type is kept
        reason = type(error).__name__
    logger.warning("SSO sign-in refused for connection %s: %s", connection_id, reason)
    access_audit.failure(access_audit.SIGN_IN, "SSO sign-in refused", user=account,
                         actor=session.get("user") if test else None, method="sso",
                         connection_id=connection_id, reason=reason, test=test)
    if test and g.get("role") == access_policy.ADMIN:
        flash(f"The test sign-in failed: {reason}", "error")
        return _back()
    flash(getattr(error, "user_message", None) or SIGN_IN_FAILED, "danger")
    return redirect(url_for("auth.login"))


def _usable_connection(connection_id: int, test: bool = False):
    """The connection, its client secret and the Public_URL.

    A disabled connection is usable only for an Admin *test* sign-in.
    """
    connection = connections.find_connection(connection_id, Config.DATABASE_PATH)
    if connection is None or not (test or connection["enabled"]):
        raise oidc.SignInRefused("the connection does not exist or is disabled")
    try:
        secret = connections.client_secret(connection_id, Config.DATABASE_PATH)
    except vault.DecryptError:
        raise oidc.SignInRefused("the client secret cannot be decrypted") from None
    base = server_address.public_url(Config.DATABASE_PATH)
    if not connections.public_url_allows_sso(base):
        raise oidc.SignInRefused("no usable Public URL is set")
    return connection, secret, base


@sso_bp.route("/sso/<int:connection_id>/start")
def start(connection_id):
    limited = _too_many()
    if limited:
        return limited
    try:
        connection, _, base = _usable_connection(connection_id)
        # The provider returns to the Public URL, so the cookie that binds the
        # request must be set there. Once only: a proxy may rewrite Host.
        if not request.args.get("via") and not server_address.same_address(base, request.host):
            return redirect(f"{base}{url_for('sso.start', connection_id=connection_id)}?via=public")
        url = _authorization_url(connection, base)
    except Exception as e:
        return _refused(connection_id, e)
    return redirect(url)


def _authorization_url(connection, base: str, test: bool = False) -> str:
    """Store a pending request for this browser and return where to send it."""
    metadata = oidc.discover(connection["issuer"])
    if "sso_browser" not in session:
        session["sso_browser"] = secrets.token_urlsafe(32)
    pending = accounts.add_request(connection["id"], session["sso_browser"],
                                   Config.DATABASE_PATH, test=test)
    mapped = bool(connections.mappings(connection["id"], Config.DATABASE_PATH))
    connection = {**dict(connection), "scopes": oidc.request_scopes(
        connection["scopes"], connection["preset"], mapped)}
    return oidc.authorization_url(
        metadata, connection, connections.redirect_address(base, connection["id"]), pending)


@sso_bp.route("/sso/<int:connection_id>/test", methods=["POST"])
@login_required
def test_sign_in(connection_id):
    """Start an Admin test sign-in (Requirement 3.9).

    Answers with the provider's address for the page to open, because the
    Content Security Policy does not let a form post be redirected there.
    """
    try:
        connection, _, base = _usable_connection(connection_id, test=True)
        # The provider returns to the Public URL, where this session must exist.
        # Origin is what the browser used, also behind a proxy that rewrites Host.
        used = urlsplit(request.headers.get("Origin", "")).netloc or request.host
        if not server_address.same_address(base, used):
            return jsonify({"success": False, "message":
                            f"Open this page at {base} to run a test sign-in."}), 400
        url = _authorization_url(connection, base, test=True)
    except Exception as e:
        reason = str(e) if isinstance(e, oidc.SignInRefused) else type(e).__name__
        logger.warning("SSO test sign-in not started for connection %s: %s",
                       connection_id, reason)
        access_audit.failure(access_audit.SIGN_IN, "SSO sign-in refused",
                             actor=session.get("user"), method="sso",
                             connection_id=connection_id, reason=reason, test=True)
        return jsonify({"success": False,
                        "message": f"The test sign-in could not start: {reason}"}), 400
    return jsonify({"success": True, "url": url})


def _identity(connection, secret: str, base: str, pending: dict) -> oidc.Identity:
    """The identity in the provider's response to *pending*."""
    if request.args.get("error"):
        raise oidc.SignInRefused("the provider returned an error: " + oidc.provider_error(
            request.args["error"], request.args.get("error_description"), (secret,)))
    code = request.args.get("code")
    if not code:
        raise oidc.SignInRefused("the response has no authorization code")
    return oidc.sign_in(connection, secret, code, pending,
                        connections.redirect_address(base, connection["id"]))


def _role(connection, identity):
    return accounts.resolve_role(
        connections.mappings(connection["id"], Config.DATABASE_PATH),
        connection["default_access"], identity.groups)


def _test_result(connection_id: int, pending: dict):
    """Show what the provider sent. Signs nobody in and stores no account."""
    if g.get("role") != access_policy.ADMIN or g.get("must_change_password"):
        raise oidc.SignInRefused("a test sign-in needs an Admin session")
    connection, secret, base = _usable_connection(connection_id, test=True)
    identity = _identity(connection, secret, base, pending)
    mapped = bool(connections.mappings(connection_id, Config.DATABASE_PATH))
    role = _role(connection, identity)
    return render_template(
        "settings/sso_test.html", section="sso", connection=connection, identity=identity,
        access=ACCESS_LABELS[role or "none"], mapped=mapped,
        everyone_admin_warning=EVERYONE_ADMIN if not mapped and role == access_policy.ADMIN else "")


@sso_bp.route("/sso/<int:connection_id>/callback")
def callback(connection_id):
    limited = _too_many()
    if limited:
        return limited
    test, identity = False, None
    try:
        # Used up before anything else, whatever the outcome (Requirement 4.4)
        pending = accounts.take_request(
            request.args.get("state", ""), connection_id, session.get("sso_browser", ""),
            Config.DATABASE_PATH)
        test = bool(pending["test"])
        if test:
            return _test_result(connection_id, pending)
        connection, secret, base = _usable_connection(connection_id)
        identity = _identity(connection, secret, base, pending)
        # The current response and rules decide the Role (Requirement 5.7)
        role = _role(connection, identity)
        if role is None:
            accounts.remove_user(connection_id, identity.subject, Config.DATABASE_PATH)
            raise oidc.SignInRefused("the account has no access", NO_ACCESS)
        uid = accounts.save_user(connection_id, connection["generation"], identity, role,
                                 Config.DATABASE_PATH)
    except Exception as e:
        return _refused(connection_id, e, test, identity and identity.display_name)

    session.clear()  # prevent session fixation
    session.permanent = True
    session.update(auth="sso", uid=uid, user=identity.display_name,
                   sso_connection=connection_id, sso_generation=connection["generation"],
                   signed_in_at=clock.now().isoformat())
    access_audit.record(access_audit.SIGN_IN, "Sign-in succeeded", user=identity.display_name,
                        method="sso", connection_id=connection_id, sso_user_id=uid, role=role)
    return redirect(url_for("dashboard.index"))


_GROUP_LISTS = ("admin_groups", "honeypot_admin_groups", "privileged_groups", "operator_groups")

# What an audit entry records of a connection. The secret is not among them.
_AUDITED = ("name", "preset", "enabled", "issuer", "client_id", "scopes", "group_claim",
            "default_access", *_GROUP_LISTS)


def _settings_of(connection_id: int) -> dict:
    row = next((r for r in connections.list_connections(Config.DATABASE_PATH)
                if r["id"] == connection_id), None)
    return {name: row[name] for name in _AUDITED} if row else {}


def _audit(action: str, **details) -> None:
    """Record an access change by the signed-in Admin (Requirement 11.2)."""
    access_audit.record(access_audit.CHANGE, action, user=session.get("user"), **details)


def _back():
    return redirect(url_for("settings.section", section="sso"))


def page_context(form=None) -> dict:
    """What the Single sign-on section shows.

    *form* holds a refused submission, so that it is not typed again. It never
    carries the secret back to the page. Without it, ``?add=<preset>`` or
    ``?edit=<id>`` opens a form.
    """
    db_path = Config.DATABASE_PATH
    base = server_address.public_url()
    rows = connections.list_connections(db_path)
    for row in rows:
        row["redirect_address"] = connections.redirect_address(base, row["id"])
        row["everyone_admin"] = _everyone_admin(row)

    if form is None:
        edit = next((r for r in rows if str(r["id"]) == request.args.get("edit")), None)
        preset = request.args.get("add")
        if edit:
            name = presets.PRESETS[edit["preset"]]["field"][0]
            form = {**edit, name: presets.field_value(edit["preset"], edit["issuer"])}
        elif preset in presets.PRESETS:
            form = {"preset": preset, "scopes": presets.PRESETS[preset]["scopes"],
                    "group_claim": presets.PRESETS[preset]["group_claim"]}
    return {"public_url": base, "connections": rows, "presets": presets.PRESETS, "form": form,
            "access_labels": ACCESS_LABELS, "everyone_admin_warning": EVERYONE_ADMIN,
            "sso_primary": connections.sso_primary(db_path),
            "public_url_ok": connections.public_url_allows_sso(base)}


def _refused_form(form):
    error = form.pop("error")
    flash(f"Not saved. {error}", "error")
    # The secret is never sent back, so say when a typed one has to be typed again
    secret_dropped = bool(request.form.get("client_secret", "").strip())
    return render_template("settings/sso.html", section="sso", form_error=error,
                           secret_dropped=secret_dropped, **page_context(form))


def _set_primary(on: bool) -> None:
    if connections.set_sso_primary(on, Config.DATABASE_PATH):
        _audit(f"Turned SSO as the primary sign-in {'on' if on else 'off'}", sso_primary=on)


def _primary_from_connection_form() -> None:
    """The same setting, offered while a connection is set up.

    A submission without the marker field leaves it unchanged, because an
    unticked checkbox sends nothing.
    """
    if "sso_primary_offered" in request.form:
        _set_primary("sso_primary" in request.form)


@sso_bp.route("/settings/sso/primary", methods=["POST"])
@login_required
def save_primary():
    _set_primary("sso_primary" in request.form)
    flash("Login page setting saved.")
    return _back()


@sso_bp.route("/settings/sso/public-url", methods=["POST"])
@login_required
def save_public_url():
    try:
        url = server_address.normalize_public_url(request.form.get("public_url", ""))
        # Secure cookies would end sign-in for a browser that uses this address
        # over plain HTTP. Its Origin header shows that, also behind a proxy.
        origin = urlsplit(request.headers.get("Origin", ""))
        if (url.startswith("https:") and origin.scheme == "http"
                and server_address.same_address(url, origin.netloc)):
            raise ValueError("You are using this address over plain HTTP, and saving it as "
                             "HTTPS would stop sign-in. Open it over HTTPS first.")
        old = server_address.public_url()
        connections.save_public_url(url, Config.DATABASE_PATH)
    except ValueError as e:
        flash(str(e), "error")
        return _back()
    if url != old:
        _audit("Changed the Public URL", old=old, new=url)
    flash(f"Public URL saved: {url}" if url else "Public URL cleared.")
    return _back()


@sso_bp.route("/settings/sso/connections", methods=["POST"])
@login_required
def add():
    preset = request.form.get("preset", "")
    try:
        connection_id = connections.add_connection(preset, request.form, Config.DATABASE_PATH)
    except ValueError as e:
        if preset not in presets.PRESETS:
            abort(400)
        return _refused_form({**_submitted(), "preset": preset, "error": str(e)})
    _primary_from_connection_form()
    added = _settings_of(connection_id)
    _audit(f"Added SSO connection '{added['name']}'", connection_id=connection_id, **added)
    flash("Connection added. It is disabled until you enable it.")
    _warn_everyone_admin(added)
    return _back()


@sso_bp.route("/settings/sso/connections/<int:connection_id>", methods=["POST"])
@login_required
def edit(connection_id):
    before = _settings_of(connection_id)
    try:
        ended = connections.update_connection(connection_id, request.form, Config.DATABASE_PATH)
    except LookupError:
        abort(404)
    except ValueError as e:
        row = next(r for r in connections.list_connections(Config.DATABASE_PATH)
                   if r["id"] == connection_id)
        return _refused_form({**_submitted(), "id": connection_id, "preset": row["preset"],
                              "error": str(e)})
    _primary_from_connection_form()
    after = _settings_of(connection_id)
    changes = {k: {"old": before[k], "new": v} for k, v in after.items() if v != before[k]}
    secret_replaced = bool(request.form.get("client_secret", "").strip())
    if changes or secret_replaced:
        _audit(f"Changed SSO connection '{after['name']}'", connection_id=connection_id,
               changes=changes, secret_replaced=secret_replaced, sessions_ended=ended)
    flash("Connection saved. The access rules changed, so its users must sign in again."
          if ended else "Connection saved.")
    _warn_everyone_admin(after)
    return _back()


EVERYONE_ADMIN = ("No groups are mapped and the default access is Admin, so everyone the "
                  "provider allows to sign in becomes Admin.")


def _everyone_admin(row) -> bool:
    return (row["default_access"] == access_policy.ADMIN
            and not any(row[field] for field in _GROUP_LISTS))


def _warn_everyone_admin(row) -> None:
    if _everyone_admin(row):
        flash(f"{row['name']}: {EVERYONE_ADMIN}", "warning")


def _submitted() -> dict:
    return {k: v for k, v in request.form.items() if k not in ("client_secret", "csrf_token")}


@sso_bp.route("/settings/sso/connections/<int:connection_id>/enable", methods=["POST"],
              defaults={"action": "enable"})
@sso_bp.route("/settings/sso/connections/<int:connection_id>/disable", methods=["POST"],
              defaults={"action": "disable"})
@login_required
def toggle(connection_id, action):
    try:
        connections.set_enabled(connection_id, action == "enable", Config.DATABASE_PATH)
    except LookupError:
        abort(404)
    except ValueError as e:
        flash(str(e), "error")
        return _back()
    _audit(f"{action.title()}d SSO connection '{_settings_of(connection_id)['name']}'",
           connection_id=connection_id)
    flash(f"Connection {action}d.")
    if action == "enable":
        _warn_everyone_admin(_settings_of(connection_id))
    return _back()


@sso_bp.route("/settings/sso/connections/<int:connection_id>/remove", methods=["POST"])
@login_required
def remove(connection_id):
    removed = _settings_of(connection_id)
    try:
        connections.remove_connection(connection_id, Config.DATABASE_PATH)
    except LookupError:
        abort(404)
    _audit(f"Removed SSO connection '{removed['name']}'", connection_id=connection_id, **removed)
    flash("Connection removed.")
    return _back()
