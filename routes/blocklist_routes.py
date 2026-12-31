"""Blocklist routes for adding and removing IPs."""

import logging

from flask import Blueprint, flash, jsonify, redirect, request, session, url_for
from markupsafe import Markup

from auth import login_required
from config import Config
from database import get_db
from services import settings
from services.rules_engine import RulesEngine

logger = logging.getLogger(__name__)

blocklist_bp = Blueprint("blocklist", __name__)


def request_summary(operation_id, message, block):
    """The one summary of a block or unblock above the Summary_Threshold (27.7).

    Returns None at or below it. Offline and recovering devices get no queue
    row, so ``url`` (the operation entry) is None when no device got one.
    """
    with get_db(Config.DATABASE_PATH) as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM managed_devices"
            + (" WHERE IFNULL(decommissioning, 0) = 0" if block else "")).fetchone()[0]
        if total <= settings.read_setting(conn, "status_summary_threshold"):
            return None
        queued = conn.execute(
            "SELECT COUNT(DISTINCT device_id) FROM operation_queue WHERE operation_id = ?",
            (operation_id,)).fetchone()[0]
    message = f"{message} Queued for {queued} of {total} devices."
    if queued < total:
        message += (f" {total - queued} offline or recovering device(s)"
                    " get the change when they reconnect.")
    return {
        "operation_id": operation_id, "message": message,
        "device_count": total, "queued_devices": queued,
        "url": url_for("operations.operations_log", operation_id=operation_id)
        if queued else None,
    }


def with_summary(body, operation_id, block):
    """Turn a success *body* into the summary response when one applies."""
    summary = request_summary(operation_id, body["message"], block)
    if summary:
        body.update(message=summary["message"], summary=summary)
    return body


def flash_result(message, operation_id, block):
    """Flash *message*, or one summary linking to the operation entry."""
    summary = request_summary(operation_id, message, block)
    if summary and summary["url"]:
        flash(Markup('{} <a class="alert-link" href="{}">View progress</a>').format(
            summary["message"], summary["url"]))
    else:
        flash(summary["message"] if summary else message)


@blocklist_bp.route("/blocklist/add", methods=["POST"])
@login_required
def add_ip():
    """Add an IP to the blocklist. Operations are enqueued asynchronously."""
    # Support both form and JSON
    if request.is_json:
        data = request.get_json()
        ip_address = (data.get("ip_address") or "").strip()
        note = (data.get("note") or "").strip()
    else:
        ip_address = request.form.get("ip_address", "").strip()
        note = request.form.get("note", "").strip()

    user = session.get("user", "unknown")
    db_path = Config.DATABASE_PATH
    engine = RulesEngine(db_path=db_path)

    try:
        result = engine.process_block([ip_address], user, note)

        if result["errors"]:
            error_msg = "; ".join(result["errors"])
            if request.is_json:
                return jsonify({"success": False, "message": error_msg}), 400
            flash(error_msg, "error")
            return redirect(url_for("dashboard.index"))

        added = result["ips_added"]
        operation_id = result["operation_id"]
        held = result["ips_held"]
        if held:
            message = (f"IP {held[0]} was already listed by a feed, DNS or honeypot "
                       "source. It now stays blocked until you unblock it.")
        else:
            message = f"IP {added[0] if added else ip_address} added to blocklist."

        if request.is_json:
            body = {"success": True, "message": message, "operation_id": operation_id}
            return jsonify(body if held else with_summary(body, operation_id, True))
        if held:
            flash(message)
        else:
            flash_result(message, operation_id, True)
    except ValueError as e:
        if request.is_json:
            return jsonify({"success": False, "message": str(e)}), 400
        flash(str(e), "error")
    except Exception as e:
        logger.error("Unexpected error adding IP %s: %s", ip_address, e)
        if request.is_json:
            return jsonify({"success": False, "message": "An unexpected error occurred."}), 500
        flash("An unexpected error occurred while adding the IP.", "error")

    return redirect(url_for("dashboard.index"))


@blocklist_bp.route("/blocklist/add-bulk", methods=["POST"])
@login_required
def add_bulk():
    """Add multiple IPs to the blocklist in a single request."""
    if not request.is_json:
        return jsonify({"success": False, "message": "JSON request body required."}), 400

    data = request.get_json()
    ip_addresses = data.get("ip_addresses", [])
    note = (data.get("note") or "").strip()

    if not isinstance(ip_addresses, list) or not ip_addresses:
        return jsonify({"success": False, "message": "ip_addresses must be a non-empty list."}), 400

    user = session.get("user", "unknown")
    db_path = Config.DATABASE_PATH
    engine = RulesEngine(db_path=db_path)

    try:
        result = engine.process_block(ip_addresses, user, note)

        if result["errors"]:
            return jsonify({
                "success": False,
                "message": "; ".join(result["errors"]),
                "errors": result["errors"],
                "operation_id": result["operation_id"],
            }), 400

        body = {
            "success": True,
            "message": f"{len(result['ips_added'])} IP(s) added to blocklist.",
            "ips_added": result["ips_added"],
            "ips_held": result["ips_held"],
            "operation_id": result["operation_id"],
        }
        if result["ips_added"]:
            with_summary(body, result["operation_id"], True)
        if result["ips_held"]:
            body["message"] += (f" {len(result['ips_held'])} already listed by a source now "
                                "stay blocked until you unblock them.")
        return jsonify(body)
    except Exception as e:
        logger.error("Unexpected error in bulk add: %s", e)
        return jsonify({"success": False, "message": "An unexpected error occurred."}), 500


@blocklist_bp.route("/blocklist/remove/<path:ip>", methods=["POST"])
@login_required
def remove_ip(ip):
    """Remove an IP from the blocklist. Removal operations are enqueued asynchronously."""
    user = session.get("user", "unknown")
    db_path = Config.DATABASE_PATH
    engine = RulesEngine(db_path=db_path)

    try:
        result = engine.process_unblock([ip], user)

        if result["errors"]:
            error_msg = "; ".join(result["errors"])
            if request.is_json:
                return jsonify({"success": False, "message": error_msg}), 400
            flash(error_msg, "error")
            return redirect(url_for("dashboard.index"))

        operation_id = result["operation_id"]
        message = (f"IP {ip} removed from blocklist." if result["ips_removed"]
                   else f"IP {ip} is not in the blocklist. Nothing was removed.")

        if request.is_json:
            body = {"success": True, "message": message, "operation_id": operation_id}
            if result["ips_removed"]:
                with_summary(body, operation_id, False)
            return jsonify(body)
        if result["ips_removed"]:
            flash_result(message, operation_id, False)
        else:
            flash(message)
    except ValueError as e:
        if request.is_json:
            return jsonify({"success": False, "message": str(e)}), 400
        flash(str(e), "error")
    except Exception as e:
        logger.error("Unexpected error removing IP %s: %s", ip, e)
        if request.is_json:
            return jsonify({"success": False, "message": "An unexpected error occurred."}), 500
        flash("An unexpected error occurred while removing the IP.", "error")

    return redirect(url_for("dashboard.index"))

@blocklist_bp.route("/blocklist/remove-bulk", methods=["POST"])
@login_required
def remove_bulk():
    """Remove multiple IPs from the blocklist in a single request."""
    if not request.is_json:
        return jsonify({"success": False, "message": "JSON request body required."}), 400

    data = request.get_json()
    ip_addresses = data.get("ip_addresses", [])

    if not isinstance(ip_addresses, list) or not ip_addresses:
        return jsonify({"success": False, "message": "ip_addresses must be a non-empty list."}), 400

    user = session.get("user", "unknown")
    db_path = Config.DATABASE_PATH
    engine = RulesEngine(db_path=db_path)

    try:
        result = engine.process_unblock(ip_addresses, user)

        if result["errors"]:
            return jsonify({
                "success": False,
                "message": "; ".join(result["errors"]),
                "errors": result["errors"],
                "operation_id": result["operation_id"],
            }), 400

        body = {
            "success": True,
            "message": f"{len(result['ips_removed'])} IP(s) removed from blocklist.",
            "ips_removed": result["ips_removed"],
            "operation_id": result["operation_id"],
        }
        if result["ips_removed"]:
            with_summary(body, result["operation_id"], False)
        return jsonify(body)
    except Exception as e:
        logger.error("Unexpected error in bulk remove: %s", e)
        return jsonify({"success": False, "message": "An unexpected error occurred."}), 500

