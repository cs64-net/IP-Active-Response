"""Authentication routes for SOC IP Blocker."""

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from auth import login_required, verify_password
from config import Config
from database import get_db
from rate_limiter import RateLimiter
from security import password_fingerprint
from services import access_audit, access_policy, clock, guess_limits
from services.sso import connections

auth_bp = Blueprint("auth", __name__)

# 5 login attempts per 60-second window per IP — no lockout, just throttle
_login_limiter = RateLimiter(max_attempts=5, window_seconds=60)


def _blocked_message(wait: int) -> str:
    return (f"Too many failed attempts for this account. "
            f"Try again in {-(-wait // 60)} min.")


LAST_ADMIN_MESSAGE = ("At least one local account must have the Admin role. "
                      "Give another account the Admin role first.")


def _is_last_admin(conn, role: str) -> bool:
    """Whether an account holding *role* is the only Admin left.

    Call inside a ``BEGIN IMMEDIATE`` transaction that also makes the change,
    so that two requests cannot each remove the other's Admin role.
    """
    return role == access_policy.ADMIN and conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = ?", (access_policy.ADMIN,)
    ).fetchone()[0] <= 1


def _sign_in_failed(username: str, reason: str) -> None:
    """Audit a refused local sign-in (Requirement 11.1).

    Only the name of an existing account is kept, because a password is easily
    typed into the username field.
    """
    with get_db() as conn:
        row = conn.execute("SELECT username FROM users WHERE username = ?",
                           (username,)).fetchone()
    access_audit.failure(access_audit.SIGN_IN, "Sign-in failed",
                         user=row["username"] if row else None, method="local",
                         reason=reason if row else "unknown account")


def _account_blocked(wait: int):
    return jsonify({"success": False, "message": _blocked_message(wait),
                    "retry_after": wait}), 429


def _back_to_login():
    """The login page after a refusal, with the local form open where it is folded."""
    local = 1 if connections.primary_sign_in(Config.DATABASE_PATH) else None
    return redirect(url_for("auth.login", local=local))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Handle login page display (GET) and credential validation (POST)."""
    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"

        # Rate limit check — no lockout, just slow down
        if _login_limiter.is_rate_limited(client_ip):
            retry = _login_limiter.retry_after(client_ip)
            _sign_in_failed(request.form.get("username", ""), "too many attempts")
            if is_ajax:
                return jsonify({
                    "success": False,
                    "message": f"Too many login attempts. Try again in {retry}s.",
                    "retry_after": retry,
                }), 429
            flash("Too many login attempts. Please wait a moment.")
            return _back_to_login()

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        account = guess_limits.account_key(username, client_ip)
        wait, ticket = guess_limits.sign_in.attempt(account)
        if wait:
            _sign_in_failed(username, "account blocked for this source")
            if is_ajax:
                return _account_blocked(wait)
            flash(_blocked_message(wait))
            return _back_to_login()

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and verify_password(user["password_hash"], password):
            guess_limits.sign_in.cancel(account, ticket)
            session.clear()  # prevent session fixation
            session.permanent = True
            session["auth"] = "local"
            session["uid"] = user["id"]
            session["user"] = user["username"]
            session["signed_in_at"] = clock.now().isoformat()
            session["pwf"] = password_fingerprint(user["password_hash"])
            access_audit.record(access_audit.SIGN_IN, "Sign-in succeeded",
                                user=user["username"], method="local")
            if is_ajax:
                return jsonify({"success": True, "redirect": url_for("dashboard.index")})
            return redirect(url_for("dashboard.index"))
        else:
            _login_limiter.record_attempt(client_ip)
            _sign_in_failed(username, "wrong password")
            if is_ajax:
                remaining = _login_limiter.remaining(client_ip)
                return jsonify({
                    "success": False,
                    "message": "Invalid username or password.",
                    "remaining_attempts": remaining,
                }), 401
            flash("Invalid username or password.")
            return _back_to_login()

    return render_template("login.html",
                           sso_connections=connections.sign_in_buttons(Config.DATABASE_PATH),
                           sso_primary=connections.primary_sign_in(Config.DATABASE_PATH),
                           local_open=request.args.get("local") == "1")


@auth_bp.route("/logout")
def logout():
    """Clear session and redirect to login page."""
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/welcome-seen", methods=["POST"])
@login_required
def welcome_seen():
    """Clear the welcome banner flag from the session."""
    session.pop("show_welcome", None)
    return jsonify({"success": True})


@auth_bp.route("/users", methods=["GET"])
@login_required
def list_users():
    """Return JSON list of all users (without password hashes)."""
    with get_db() as conn:
        rows = conn.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@auth_bp.route("/users/add", methods=["POST"])
@login_required
def add_user():
    """Add a new user. Expects JSON {username, password, role}."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid request."}), 400

    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password are required."}), 400

    if len(username) < 3:
        return jsonify({"success": False, "message": "Username must be at least 3 characters."}), 400

    if len(password) < 10:
        return jsonify({"success": False, "message": "Password must be at least 10 characters."}), 400

    role = data.get("role")
    if role not in access_policy.ROLES:
        return jsonify({"success": False, "message": "Choose a role for the user."}), 400

    from auth import hash_password
    try:
        with get_db() as conn:
            existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                return jsonify({"success": False, "message": f"User '{username}' already exists."}), 400
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hash_password(password), role),
            )
        access_audit.record(access_audit.CHANGE, f"Created user '{username}'",
                            user=session.get("user"), account=username, role=role)
        return jsonify({"success": True, "message": f"User '{username}' created."})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error creating user: {e}"}), 500


@auth_bp.route("/users/role", methods=["POST"])
@login_required
def change_role():
    """Change the role of a user. Expects JSON {username, role}."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid request."}), 400

    username = (data.get("username") or "").strip()
    role = data.get("role")
    if not username or role not in access_policy.ROLES:
        return jsonify({"success": False, "message": "Username and a valid role are required."}), 400

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute("SELECT id, role FROM users WHERE username = ?",
                            (username,)).fetchone()
        if not user:
            return jsonify({"success": False, "message": f"User '{username}' not found."}), 404
        if role != access_policy.ADMIN and _is_last_admin(conn, user["role"]):
            return jsonify({"success": False, "message": LAST_ADMIN_MESSAGE}), 400
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user["id"]))
    access_audit.record(access_audit.CHANGE, f"Changed the role of user '{username}'",
                        user=session.get("user"), account=username,
                        old_role=user["role"], role=role)
    return jsonify({"success": True, "message": f"Role of '{username}' changed."})


@auth_bp.route("/users/change-password", methods=["POST"])
@login_required
def change_password():
    """Change password for current user or specified user. Expects JSON {current_password, new_password} or {username, new_password} for admin."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid request."}), 400

    target_username = (data.get("username") or "").strip()
    current_password = (data.get("current_password") or "").strip()
    new_password = (data.get("new_password") or "").strip()

    if not new_password or len(new_password) < 10:
        return jsonify({"success": False, "message": "New password must be at least 10 characters."}), 400

    # An SSO session has no password here, and its display name may equal a
    # local username, which is then another account (Requirement 4.6)
    local = session.get("auth") == "local"
    current_user = session.get("user", "") if local else ""

    from auth import hash_password, verify_password as verify_pw

    if not local and not target_username:
        return jsonify({"success": False,
                        "message": "Your password is managed by your identity service."}), 400

    # If changing own password, require current password
    if not target_username or target_username == current_user:
        if not current_password:
            return jsonify({"success": False, "message": "Current password is required."}), 400
        # A signed-in session must not allow unlimited guesses at the password
        account = guess_limits.account_key(current_user, request.remote_addr or "unknown")
        wait, ticket = guess_limits.sign_in.attempt(account)
        if wait:
            return _account_blocked(wait)
        new_hash = hash_password(new_password)
        with get_db() as conn:
            user = conn.execute(
                "SELECT password_hash, must_change_password FROM users WHERE username = ?",
                (current_user,),
            ).fetchone()
            if not user or not verify_pw(user["password_hash"], current_password):
                return jsonify({"success": False, "message": "Current password is incorrect."}), 400
            guess_limits.sign_in.cancel(account, ticket)
            if user["must_change_password"] and new_password == current_password:
                return jsonify({"success": False, "message": "Choose a different password."}), 400
            conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE username = ?",
                (new_hash, current_user),
            )
        session["pwf"] = password_fingerprint(new_hash)
        session["show_welcome"] = True
        access_audit.record(access_audit.CHANGE, "Changed their own password",
                            user=current_user, account=current_user)
        return jsonify({"success": True, "message": "Password changed successfully."})
    else:
        # Admin changing another user's password - no current password needed
        if g.get("role") != access_policy.ADMIN:
            access_audit.failure(access_audit.REFUSED, "Request refused by role",
                                 user=session.get("user"), actor=session.get("user"),
                                 endpoint=request.endpoint, role=g.get("role"))
            return jsonify({"success": False,
                            "message": "Your role does not allow this."}), 403
        with get_db() as conn:
            user = conn.execute("SELECT id FROM users WHERE username = ?", (target_username,)).fetchone()
            if not user:
                return jsonify({"success": False, "message": f"User '{target_username}' not found."}), 404
            conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE username = ?",
                (hash_password(new_password), target_username),
            )
        access_audit.record(access_audit.CHANGE,
                            f"Set the password of user '{target_username}'",
                            user=session.get("user"), account=target_username)
        return jsonify({"success": True, "message": f"Password for '{target_username}' changed."})


@auth_bp.route("/users/remove", methods=["POST"])
@login_required
def remove_user():
    """Remove a user. Expects JSON {username}. Cannot remove yourself."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid request."}), 400

    username = (data.get("username") or "").strip()
    # An SSO session is never one of the local accounts
    current_user = session.get("user", "") if session.get("auth") == "local" else None

    if not username:
        return jsonify({"success": False, "message": "Username is required."}), 400

    if username == current_user:
        return jsonify({"success": False, "message": "You cannot remove your own account."}), 400

    try:
        with get_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user = conn.execute("SELECT id, role FROM users WHERE username = ?",
                                (username,)).fetchone()
            if not user:
                return jsonify({"success": False, "message": f"User '{username}' not found."}), 404
            if _is_last_admin(conn, user["role"]):
                return jsonify({"success": False, "message": LAST_ADMIN_MESSAGE}), 400
            conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        access_audit.record(access_audit.CHANGE, f"Removed user '{username}'",
                            user=session.get("user"), account=username, role=user["role"])
        return jsonify({"success": True, "message": f"User '{username}' removed."})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error removing user: {e}"}), 500
