"""Dashboard routes for SOC IP Blocker."""

import logging

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, url_for

from auth import login_required
from config import Config
from database import get_db
from routes.operation_routes import CATEGORIES, category_case, operation_summary
from services import access_policy, device_records, lockout, op_queue, paging, pending_work, settings
from services.device_manager import DeviceManager
from services.honeypot_manager import ALERT_VIEW, BLOCKED_VIEW, HoneypotManager
from services.status_monitor import StatusMonitor
from services.vendor_devices import STAGED_PREFIX

logger = logging.getLogger(__name__)

dashboard_bp = Blueprint("dashboard", __name__)


DASHBOARD_VIEW = paging.View(
    sorts={"ip": "b.ip_address", "added_by": "b.added_by",
           "added_at": "b.added_at", "note": "b.note"},
    default_sort="-added_at",
    search=("b.ip_address", "b.added_by", "b.added_at", "b.note"),
    key="b.id",
)
PUSH_FILTERS = ("pending", "in_progress", "failed")


def _feed_sources(conn, ips):
    """Map each of *ips* that a feed lists to the names of those feeds."""
    sources = {}
    for row in conn.execute(
            f"""SELECT DISTINCT fe.ip_address, f.name FROM feed_entries fe
                JOIN feeds f ON f.id = fe.feed_id
                WHERE fe.ip_address IN ({",".join("?" * len(ips))})""", ips):
        sources.setdefault(row["ip_address"], []).append(row["name"].strip())
    return sources


def _badges(conn, ids):
    """Push status of each entry as one badge per device."""
    result = {i: {"push_status": {"badges": []}} for i in ids}
    for row in conn.execute(
            f"""SELECT ps.block_entry_id, {device_records.push_columns("ps")},
                       ps.note, md.hostname, md.friendly_name, md.device_type
                FROM push_statuses ps
                JOIN managed_devices md ON md.id = ps.device_id
                WHERE ps.block_entry_id IN ({",".join("?" * len(ids))})
                ORDER BY ps.block_entry_id, ps.device_id""", ids):
        badge = dict(row)
        entry = badge.pop("block_entry_id")
        badge["friendly_name"] = badge["friendly_name"] or ""
        badge["skip_reason"] = lockout.skip_reason(badge["note"])
        badge["note"] = "" if badge["skip_reason"] else badge["note"] or ""
        result[entry]["push_status"]["badges"].append(badge)
    return result


def _counts(conn, ids):
    """Push status of each entry as device counts per category (Requirement 16.1)."""
    result = {i: {"push_status": {"counts": dict.fromkeys(CATEGORIES, 0)},
                  "route_notes": 0} for i in ids}
    for entry, category, number, noted in conn.execute(
            f"""SELECT ps.block_entry_id, {category_case()} AS category,
                  COUNT(*),
                  SUM(ps.status = 'success' AND IFNULL(ps.note, '') <> ''
                      AND ps.note NOT LIKE '{lockout.NOTE_PREFIX}%'
                      AND ps.note NOT LIKE '{STAGED_PREFIX}%')
                FROM push_statuses ps
                JOIN block_entries b ON b.id = ps.block_entry_id
                JOIN managed_devices md ON md.id = ps.device_id
                WHERE ps.block_entry_id IN ({",".join("?" * len(ids))})
                GROUP BY ps.block_entry_id, category""", ids):
        result[entry]["push_status"]["counts"][category] = number
        result[entry]["route_notes"] += noted
    skips = {i: [] for i in ids}
    for entry, note in conn.execute(
            f"""SELECT block_entry_id, note FROM push_statuses
                WHERE status = 'success' AND note LIKE '{lockout.NOTE_PREFIX}%'
                  AND block_entry_id IN ({",".join("?" * len(ids))})""", ids):
        skips[entry].append(lockout.skip_reason(note))
    for entry, reasons in skips.items():
        result[entry]["protected_skips"] = lockout.summarize(reasons)
    return result


def _push_status(conn, ids, device_count):
    """``push_status`` (and, with counts, ``route_notes`` and ``protected_skips``) per entry id: badges at or below the
    Summary_Threshold, counts above it (Requirements 27.1 to 27.3, 27.8)."""
    threshold = settings.read_setting(conn, "status_summary_threshold")
    return (_counts if device_count > threshold else _badges)(conn, ids)


def _dashboard_data(db_path, query, push_filter=""):
    """One page of the blocklist with the device and operation summaries.

    The number of queries does not depend on the number of blocked IPs.
    Device credentials are not included.
    """
    devices = DeviceManager(db_path=db_path).get_all_devices()
    where, params = [], []
    if push_filter:
        where.append(
            "EXISTS (SELECT 1 FROM push_statuses ps WHERE ps.block_entry_id = b.id"
            f" AND {device_records.shown_status('ps')} = ?)")
        params.append(push_filter)

    with get_db(db_path) as conn:
        page = paging.fetch(
            conn, query, "b.id, b.ip_address, b.added_by, b.added_at, b.note",
            "block_entries b", where, params)
        ids = [item["id"] for item in page["items"]]
        push = _push_status(conn, ids, len(devices))
        sources = _feed_sources(conn, [item["ip_address"] for item in page["items"]])
        total_blocked = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
        synced = dict(conn.execute(
            "SELECT device_id, COUNT(*) FROM push_statuses"
            " WHERE status = 'success' AND IFNULL(note, '') NOT LIKE ?"
            " GROUP BY device_id", (f"{STAGED_PREFIX}%",)).fetchall())
        pending = pending_work.pending_counts(conn)
        operations = operation_summary(conn)
        threshold = settings.read_setting(conn, "status_summary_threshold")
    for item in page["items"]:
        item.update(push[item.pop("id")])
        item["note"] = item["note"] or ""
        item["feed_sources"] = sources.get(item["ip_address"], [])

    safe_devices = []
    for d in devices:
        offline = d.get("status") == "offline"
        safe_devices.append({
            "id": d["id"],
            "hostname": d["hostname"],
            "device_type": d["device_type"],
            "block_method": d.get("block_method") or "",
            "status": d.get("status") or "unknown",
            "friendly_name": d.get("friendly_name") or "",
            "synced_count": synced.get(d["id"], 0),
            "total_blocked": total_blocked,
            "pending_count": pending.get(d["id"], 0),
            "offline_since": d.get("offline_since") if offline else None,
            "next_check_at": d.get("next_check_at") if offline else None,
        })

    return {
        **page,
        "total_blocked": total_blocked,
        "total_devices": len(devices),
        "online_count": sum(d["status"] == "online" for d in safe_devices),
        "offline_count": sum(d["status"] == "offline" for d in safe_devices),
        "devices": safe_devices,
        "summary_threshold": threshold,
        "operations": operations,
    }


@dashboard_bp.route("/")
def root():
    """Redirect root to dashboard."""
    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/dashboard")
@login_required
def index():
    """Render the dashboard with the first page of its data embedded."""
    db_path = Config.DATABASE_PATH
    token_warnings = []
    if access_policy.role_allows(g.get("role"), "honeypot.extend_token"):
        try:
            token_warnings = HoneypotManager(db_path=db_path).get_expiring_tokens()
        except Exception as e:
            logger.error("Error reading honeypot token expiry: %s", e)
    # Redirect to Devices page when no devices are registered (first-startup),
    # unless a token warning has to be seen here (Requirement 8.4).
    # On DB error, fall through to normal rendering (fail-open).
    try:
        # Only for a Role that can open the Devices page
        if (access_policy.role_allows(g.get("role"), "devices.devices_page") and not token_warnings
                and not DeviceManager(db_path=db_path).get_all_devices()):
            return redirect(url_for("devices.devices_page"))
        data = _dashboard_data(db_path, paging.parse({"page_size": "25"}, DASHBOARD_VIEW))
    except Exception as e:
        logger.error("Error loading the dashboard: %s", e)
        data = None  # the page then loads it from the API
    return render_template("dashboard.html", data=data, token_warnings=token_warnings)


@dashboard_bp.route("/api/dashboard")
@login_required
def api_dashboard():
    """Return one page of dashboard data for live polling updates."""
    query = paging.parse(request.args, DASHBOARD_VIEW)
    push_filter = request.args.get("status") or ""
    if push_filter and push_filter not in PUSH_FILTERS:
        raise paging.PagingError("status", push_filter)
    return jsonify(_dashboard_data(Config.DATABASE_PATH, query, push_filter))


@dashboard_bp.route("/api/dashboard/honeypot")
@login_required
def api_honeypot_blocked():
    """One page of IPs blocked by honeypot detections."""
    query = paging.parse(request.args, BLOCKED_VIEW)
    manager = HoneypotManager(db_path=Config.DATABASE_PATH)

    def push_status(conn, ids):
        device_count = conn.execute("SELECT COUNT(*) FROM managed_devices").fetchone()[0]
        return _push_status(conn, ids, device_count)

    return jsonify(manager.get_blocked_summary(query, push_status))


@dashboard_bp.route("/api/dashboard/honeypot-alerts")
@login_required
def api_honeypot_alerts():
    """One page of the honeypot alert history."""
    query = paging.parse(request.args, ALERT_VIEW)
    manager = HoneypotManager(db_path=Config.DATABASE_PATH)
    return jsonify(manager.get_alerts_page(query))


@dashboard_bp.route("/api/dashboard/clear-stats", methods=["POST"])
@login_required
def clear_stats():
    """Delete pending, in_progress and failed push statuses.

    Success statuses stay, as do those an unfinished operation still covers.
    Device records and failed items are not touched.
    """
    db_path = Config.DATABASE_PATH
    try:
        with get_db(db_path) as conn:
            conn.execute(
                f"""DELETE FROM push_statuses
                    WHERE status IN ('pending', 'in_progress', 'failed')
                      AND (block_entry_id, device_id) NOT IN (
                          SELECT b.id, q.device_id
                          FROM (SELECT device_id,
                                       COALESCE(pending_ips, ip_addresses) AS ips
                                FROM operation_queue
                                WHERE {op_queue.UNFINISHED}) q,
                               json_each(q.ips) j, block_entries b
                          WHERE b.ip_address = j.value)""")
        return jsonify({"success": True})
    except Exception as e:
        logger.error("Error clearing push stats: %s", e)
        return jsonify({"success": False, "message": str(e)}), 500



@dashboard_bp.route("/dashboard/refresh", methods=["POST"])
@login_required
def refresh():
    """Trigger manual status check of all devices and redirect to dashboard."""
    db_path = Config.DATABASE_PATH
    monitor = StatusMonitor(db_path=db_path)

    try:
        results = monitor.check_all_devices()
        online = sum(1 for s in results.values() if s == "online")
        offline = sum(1 for s in results.values() if s == "offline")
        flash(f"Status refresh complete: {online} online, {offline} offline.")
    except Exception as e:
        logger.error("Error during status refresh: %s", e)
        flash("Error refreshing device statuses.", "error")

    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/dashboard/refresh-all", methods=["POST"])
@login_required
def refresh_all():
    """Run health checks on all devices and queue blocklist sync via operation_queue."""
    db_path = Config.DATABASE_PATH
    monitor = StatusMonitor(db_path=db_path)
    device_manager = DeviceManager(db_path=db_path)

    try:
        # Health checks
        results = monitor.check_all_devices()
        online = sum(1 for s in results.values() if s == "online")
        offline = sum(1 for s in results.values() if s == "offline")

        # Queue sync for online devices via operation_queue
        devices = device_manager.get_all_devices()
        online_devices = [d for d in devices if results.get(d["id"]) == "online"]

        from services.rules_engine import RulesEngine
        engine = RulesEngine(db_path=db_path)
        for device in online_devices:
            engine.onboard_device(device["id"])

        sync_msg = f" Sync queued for {len(online_devices)} device(s)." if online_devices else ""
        return jsonify({
            "success": True,
            "message": f"Health check: {online} online, {offline} offline.{sync_msg}",
            "online": online,
            "offline": offline,
        })
    except Exception as e:
        logger.error("Error during dashboard refresh-all: %s", e)
        return jsonify({"success": False, "message": f"Refresh failed: {e}"}), 500
