"""External API routes authenticated via API key (X-API-Key header).

Provides programmatic access to block/unblock/bulk-add operations
for integration with SIEM, SOAR, and automation tools.
"""

import functools
import hashlib
import logging
import secrets

from flask import Blueprint, jsonify, request, session

from config import Config
from database import get_db
from routes.dashboard_routes import DASHBOARD_VIEW
from routes.dns_block_routes import create_and_schedule_entry
from routes.feed_routes import create_and_sync_feed
from services import access_audit, access_policy, clock, guess_limits, lifetime, paging
from services import redaction
from services.feed_types import FeedFetchError
from services.rules_engine import RulesEngine

logger = logging.getLogger(__name__)

api_bp = Blueprint("external_api", __name__, url_prefix="/api/v1")


def _hash_key(raw_key: str) -> str:
    """SHA-256 hash of the raw API key for storage."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


def _source() -> str:
    return request.remote_addr or "unknown"


def refuse_blocked_source():
    """A 429 response if this source sent too many invalid keys or tokens, else None."""
    wait = guess_limits.credentials.retry_after(_source())
    if not wait:
        return None
    credential_refused("too many invalid keys or tokens")
    response = jsonify({"success": False,
                        "message": f"Too many invalid keys or tokens. Try again in {wait}s."})
    response.headers["Retry-After"] = str(wait)
    return response, 429


def credential_refused(reason: str, user: str = None) -> None:
    """Audit a refused API key or honeypot token, which is never itself recorded."""
    access_audit.failure(access_audit.REFUSED, "API key or honeypot token refused",
                         user=user, actor=user, reason=reason, endpoint=request.endpoint)


def record_invalid_credential() -> None:
    guess_limits.credentials.record(_source())
    credential_refused("invalid or revoked")


def _refuse_missing_permission(held: str | None):
    """A 403 response unless *held* covers the requested endpoint, else None."""
    needed = access_policy.API_PERMISSION.get(request.endpoint)
    if needed is None:
        return jsonify({"success": False,
                        "message": "No API permission grants access to this endpoint."}), 403
    if needed in (held or "").split(","):
        return None
    name = access_policy.PERMISSIONS[needed]
    return jsonify({"success": False, "required_permission": name,
                    "message": f"This API key needs the {name} permission."}), 403


def api_key_required(f):
    """Require an unexpired X-API-Key that holds the endpoint's API_Permission.

    An endpoint without an ``access_policy.API_PERMISSION`` entry is refused.
    """
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        refused = refuse_blocked_source()
        if refused:
            return refused
        raw_key = request.headers.get("X-API-Key", "").strip()
        if not raw_key:
            return jsonify({"success": False, "message": "Missing X-API-Key header."}), 401

        key_hash = _hash_key(raw_key)
        db_path = Config.DATABASE_PATH
        refused = expired = None
        try:
            with get_db(db_path) as conn:
                row = conn.execute(
                    "SELECT id, name, created_by, permissions, expires_at FROM api_keys"
                    " WHERE key_hash = ? AND is_active = 1",
                    (key_hash,),
                ).fetchone()
                if row:
                    user = f"api:{row['created_by']}:{row['name']}"
                    expired = lifetime.is_expired(row["expires_at"], clock.now())
                    if not expired:
                        refused = _refuse_missing_permission(row["permissions"])
                        if not refused:
                            # Update last_used_at
                            conn.execute(
                                "UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP"
                                " WHERE id = ?", (row["id"],))
            # The audit entries are written outside the transaction above
            if not row:
                record_invalid_credential()
                return jsonify({"success": False, "message": "Invalid or revoked API key."}), 401
            # Not counted as a guess: a stale integration must not get its
            # address blocked for the other keys used from it
            if expired:
                credential_refused("expired", user)
                return jsonify({"success": False, "message": "This API key has expired."}), 401
            if refused:
                access_audit.failure(
                    access_audit.REFUSED, "API request refused: missing permission",
                    user=user, actor=user, endpoint=request.endpoint,
                    required=access_policy.PERMISSIONS.get(
                        access_policy.API_PERMISSION.get(request.endpoint)))
                return refused
            # Attach identity to request for audit trail
            request.api_key_user = user
        except Exception as e:
            logger.error("API key validation error: %s", e)
            return jsonify({"success": False, "message": "Authentication error."}), 500

        return f(*args, **kwargs)
    return decorated


# ── Key management (session-authenticated, used by Settings UI) ──────────

from auth import login_required


@api_bp.route("/keys", methods=["GET"])
@login_required
def list_keys():
    """List all API keys (without revealing the full key) with their time left."""
    db_path = Config.DATABASE_PATH
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT id, name, key_prefix, created_by, created_at, last_used_at, is_active,"
            " permissions, expires_at FROM api_keys ORDER BY created_at DESC"
        ).fetchall()
    now = clock.now()
    keys = []
    for row in rows:
        held = (row["permissions"] or "").split(",")
        keys.append({
            **dict(row),
            "permissions": [name for value, name in access_policy.PERMISSIONS.items()
                            if value in held],
            "remaining_seconds": int(lifetime.remaining(row["expires_at"], now).total_seconds()),
            "expired": lifetime.is_expired(row["expires_at"], now),
            "expiring_soon": lifetime.expiring_soon(row["expires_at"], now),
        })
    return jsonify({"success": True, "keys": keys})


@api_bp.route("/keys", methods=["POST"])
@login_required
def create_key():
    """Generate a new API key. Returns the raw key once — it cannot be retrieved again."""
    data = request.get_json() or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"success": False, "message": "Key name is required."}), 400
    chosen = data.get("permissions")
    if (not isinstance(chosen, list) or not chosen
            or not all(isinstance(p, str) and p in access_policy.PERMISSIONS for p in chosen)):
        return jsonify({"success": False, "message": "Select at least one permission from: "
                        + ", ".join(access_policy.PERMISSIONS) + "."}), 400
    permissions = ",".join(p for p in access_policy.PERMISSIONS if p in chosen)
    try:
        expires_at = lifetime.expires_at(clock.now(),
                                         data.get("lifetime_days", lifetime.DEFAULT_DAYS))
    except ValueError as e:
        return jsonify({"success": False, "message": f"{e}."}), 400

    raw_key = "soc_" + secrets.token_urlsafe(32)
    key_hash = _hash_key(raw_key)
    key_prefix = raw_key[:8] + "..."
    created_by = session.get("user", "unknown")
    db_path = Config.DATABASE_PATH

    with get_db(db_path) as conn:
        key_id = conn.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, permissions,"
            " expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (name, key_hash, key_prefix, created_by, permissions, expires_at),
        ).lastrowid
    access_audit.record(access_audit.CHANGE, f"Created API key '{name}'", user=created_by,
                        key_id=key_id, permissions=permissions.split(","),
                        expires_at=expires_at)
    return jsonify({"success": True, "key": raw_key, "prefix": key_prefix,
                    "expires_at": expires_at, "message": "API key created. Copy it now — it won't be shown again."})


@api_bp.route("/keys/<int:key_id>", methods=["DELETE"])
@login_required
def delete_key(key_id):
    """Revoke (delete) an API key."""
    db_path = Config.DATABASE_PATH
    with get_db(db_path) as conn:
        row = conn.execute("SELECT name FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        result = conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        if result.rowcount == 0:
            return jsonify({"success": False, "message": "Key not found."}), 404
    access_audit.record(access_audit.CHANGE, f"Revoked API key '{row['name']}'",
                        user=session.get("user"), key_id=key_id)
    return jsonify({"success": True, "message": "API key deleted."})


# ── External API endpoints (API-key authenticated) ──────────────────────

@api_bp.route("/block", methods=["POST"])
@api_key_required
def block_ip():
    """Block a single IP address.

    JSON body: {"ip": "1.2.3.4", "note": "optional reason"}
    """
    data = request.get_json() or {}
    ip = (data.get("ip") or "").strip()
    note = (data.get("note") or "").strip()
    if not ip:
        return jsonify({"success": False, "message": "ip is required."}), 400

    engine = RulesEngine(db_path=Config.DATABASE_PATH)
    try:
        result = engine.process_block([ip], request.api_key_user, note)
        if result["errors"]:
            return jsonify({"success": False, "message": "; ".join(result["errors"])}), 400
        return jsonify({
            "success": True,
            "message": f"IP {ip} blocked.",
            "operation_id": result["operation_id"],
        })
    except Exception as e:
        logger.error("API block error: %s", e)
        return jsonify({"success": False, "message": "Internal error."}), 500


@api_bp.route("/block/bulk", methods=["POST"])
@api_key_required
def block_bulk():
    """Block multiple IPs in one request.

    JSON body: {"ips": ["1.2.3.4", "5.6.7.8"], "note": "optional"}
    """
    data = request.get_json() or {}
    ips = data.get("ips", [])
    note = (data.get("note") or "").strip()
    if not isinstance(ips, list) or not ips:
        return jsonify({"success": False, "message": "ips must be a non-empty list."}), 400

    engine = RulesEngine(db_path=Config.DATABASE_PATH)
    try:
        result = engine.process_block(ips, request.api_key_user, note)
        if result["errors"]:
            return jsonify({
                "success": False,
                "message": "; ".join(result["errors"]),
                "ips_added": result["ips_added"],
                "operation_id": result["operation_id"],
            }), 400
        return jsonify({
            "success": True,
            "message": f"{len(result['ips_added']) + len(result['ips_held'])} IP(s) blocked.",
            "ips_added": result["ips_added"],
            "operation_id": result["operation_id"],
        })
    except Exception as e:
        logger.error("API bulk block error: %s", e)
        return jsonify({"success": False, "message": "Internal error."}), 500


@api_bp.route("/unblock", methods=["POST"])
@api_key_required
def unblock_ip():
    """Remove an IP from the blocklist.

    JSON body: {"ip": "1.2.3.4"}
    """
    data = request.get_json() or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"success": False, "message": "ip is required."}), 400

    engine = RulesEngine(db_path=Config.DATABASE_PATH)
    try:
        result = engine.process_unblock([ip], request.api_key_user)
        if result["errors"]:
            return jsonify({"success": False, "message": "; ".join(result["errors"])}), 400
        return jsonify({
            "success": True,
            "message": (f"IP {ip} removed from blocklist." if result["ips_removed"]
                        else f"IP {ip} is not in the blocklist. Nothing was removed."),
            "operation_id": result["operation_id"],
        })
    except Exception as e:
        logger.error("API unblock error: %s", e)
        return jsonify({"success": False, "message": "Internal error."}), 500


# ── Reading (View) ───────────────────────────────────────────────────────

@api_bp.route("/blocklist", methods=["GET"])
@api_key_required
def get_blocklist():
    """One page of the blocked IPs. Arguments: page, page_size, search, sort."""
    query = paging.parse(request.args, DASHBOARD_VIEW)
    with get_db(Config.DATABASE_PATH) as conn:
        page = paging.fetch(conn, query, "b.ip_address, b.added_by, b.added_at, b.note",
                            "block_entries b")
    return jsonify({"success": True, **page})


# Feeds (without the geo-blocking ones) and DNS block entries as one list
_LISTS_SOURCE = """(
    SELECT 'feed' AS type, id, name, url, NULL AS dns_server, refresh_interval, enabled,
           last_fetch_status AS status, last_fetch_time AS last_refresh,
           last_fetch_ip_count AS ip_count, created_at
    FROM feeds WHERE substr(name, 1, 5) != 'Geo: '
    UNION ALL
    SELECT 'dns_block', id, domain, NULL, dns_server, refresh_interval, enabled,
           last_refresh_status, last_refresh_time, last_refresh_ip_count, created_at
    FROM dns_block_entries
) t"""

# Feed URLs are neither searched nor sorted: either would reveal what they hold
_LISTS_VIEW = paging.View(
    sorts={"name": "t.name", "created": "t.created_at"},
    default_sort="-created",
    search=("t.name",),
    filters={"type": ("t.type", ("feed", "dns_block"))},
    key="t.type || t.id",
)


def _list_item(row) -> dict:
    item = dict(row)
    url, server = item.pop("url"), item.pop("dns_server")
    if item["type"] == "feed":
        item["source"] = redaction.url_origin(url)
    else:
        item["dns_server"] = server
    item["enabled"] = bool(item["enabled"])
    return item


def _read_list(kind: str, list_id: int) -> dict:
    with get_db(Config.DATABASE_PATH) as conn:
        return _list_item(conn.execute(
            f"SELECT * FROM {_LISTS_SOURCE} WHERE t.type = ? AND t.id = ?",
            (kind, list_id)).fetchone())


@api_bp.route("/lists", methods=["GET"])
@api_key_required
def get_lists():
    """One page of Lists. Arguments: page, page_size, search, sort, type."""
    query = paging.parse(request.args, _LISTS_VIEW)
    with get_db(Config.DATABASE_PATH) as conn:
        page = paging.fetch(conn, query, "*", _LISTS_SOURCE)
    page["items"] = [_list_item(item) for item in page["items"]]
    return jsonify({"success": True, **page})


@api_bp.route("/operations/<operation_id>", methods=["GET"])
@api_key_required
def get_operation(operation_id):
    """Status of an operation and its per-device results."""
    result = RulesEngine(db_path=Config.DATABASE_PATH).get_operation_status(operation_id)
    if result is None:
        return jsonify({"success": False, "message": "Operation not found."}), 404
    return jsonify({"success": True, **result})


# ── Creating Lists (Add_Lists) ───────────────────────────────────────────

def _list_fields(text_fields: tuple, flags: dict, default_interval: int) -> dict:
    """The fields of a new List from the JSON body. Raises ValueError."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("Send a JSON object.")
    fields = {}
    for name in text_fields:
        value = data.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} is required.")
        fields[name] = value.strip()
    interval = data.get("refresh_interval", default_interval)
    if type(interval) is not int:
        raise ValueError("refresh_interval must be a whole number of seconds.")
    fields["refresh_interval"] = interval
    for name, default in flags.items():
        value = data.get(name, default)
        if type(value) is not bool:
            raise ValueError(f"{name} must be true or false.")
        fields[name] = value
    return fields


def _bad_request(message: str):
    return jsonify({"success": False, "message": message}), 400


@api_bp.route("/feeds", methods=["POST"])
@api_key_required
def create_feed():
    """Subscribe to an external blocklist feed.

    JSON body: {"name", "url", "refresh_interval": 3600, "enabled": true}
    """
    url = ""
    try:
        fields = _list_fields(("name", "url"), {"enabled": True}, 3600)
        url = fields["url"]
        feed, warning, _ = create_and_sync_feed(**fields, user=request.api_key_user)
        item = _read_list("feed", feed["id"])
    except ValueError as e:
        # A fetch error quotes the URL or a redirect target, which can hold a credential
        cause = e.__cause__
        if isinstance(cause, FeedFetchError):
            return _bad_request(
                f"Test fetch failed with HTTP {cause.status_code}." if cause.status_code
                else "Test fetch failed: the URL was refused or could not be read.")
        return _bad_request(str(e).replace(url, "(the URL sent)") if url else str(e))
    except Exception as e:
        logger.error("API feed creation failed: %s", type(e).__name__)
        return jsonify({"success": False, "message": "Internal error."}), 500
    return jsonify({"success": True, "list": item,
                    **({"warning": warning} if warning else {})})


@api_bp.route("/dns-blocks", methods=["POST"])
@api_key_required
def create_dns_block():
    """Block the addresses that a domain resolves to.

    JSON body: {"domain", "dns_server", "refresh_interval": 300,
                "stale_cleanup": false, "enabled": true}
    """
    try:
        fields = _list_fields(("domain", "dns_server"),
                              {"stale_cleanup": False, "enabled": True}, 300)
        entry = create_and_schedule_entry(**fields, user=request.api_key_user)
        item = _read_list("dns_block", entry["id"])
    except ValueError as e:
        return _bad_request(str(e))
    except Exception as e:
        logger.error("API DNS block creation failed: %s", e)
        return jsonify({"success": False, "message": "Internal error."}), 500
    return jsonify({"success": True, "list": item})
