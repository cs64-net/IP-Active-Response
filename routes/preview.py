"""The answer shared by the Subscription preview routes (Requirement 23).

A preview only reads: it never writes to the database, the schedules, the
Operation_Queue or a device.
"""

from flask import jsonify

from config import Config
from database import get_db
from services import settings
from services.device_limits import configured_limits, devices_over


def preview_result(count: int, replaced: int = 0, **extra):
    """Describe a preview of *count* entries.

    *replaced* is the number of current entries of the Subscription being
    edited, which the new value would take the place of (23.10).
    """
    with get_db(Config.DATABASE_PATH) as conn:
        threshold = settings.read_setting(conn, "feed_warning_threshold")
        listed = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
        devices = conn.execute(
            "SELECT id, hostname, friendly_name, device_type, block_method "
            "FROM managed_devices WHERE COALESCE(decommissioning, 0) = 0 ORDER BY id"
        ).fetchall()
    return jsonify({
        "success": True,
        "count": count,
        "warn": count > threshold,
        "limits": configured_limits(devices),
        "devices_over": devices_over(devices, listed - replaced + count),
        **extra,
    })


def preview_failure(message: str, status: int = 400):
    return jsonify({"success": False, "message": message}), status
