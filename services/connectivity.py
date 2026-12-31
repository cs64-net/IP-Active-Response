"""Offline state of the managed devices.

Reachability checks and device calls report their result here, and
``services.recovery`` ends a recovery here. This module is the only writer of a
device's ``offline_since``, release delay and ``recovery_pending``. The check
schedule is written by it and by ``reschedule_checks``.

``release_not_before`` is NULL until the device recovers, and again once a call
reaches it. Until that time passes, no work is queued for the device. While it
is set on an online device, no call has reached the device since it recovered,
so a failed call is a failed recovery.
"""

from datetime import datetime, timedelta

from database import get_db
from services import clock, op_queue, settings

_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def record_unreachable(device_id, by_call=True, scheduled_check=False, db_path=None):
    """Record a Connectivity_Failure and cancel the device's unfinished work.

    A failed check of a device that is not offline is only counted until
    ``offline_failure_threshold`` checks in a row have failed: the status and
    the work stay, and the next check is due after ``monitor_interval``. A
    failed device call needs no count.

    In one transaction, every unfinished row becomes ``cancelled`` with
    ``failure_kind`` ``offline``, and the device goes offline. No attempt is
    counted and no failed item is written: the work is recomputed on recovery.
    A device call that sent part of a row must checkpoint it before calling this.

    Args:
        device_id: ID of the managed device. An unknown ID is ignored.
        by_call: True for a device call, False for a reachability check. Only a
            failed call can lengthen the release delay.
        scheduled_check: True for the status monitor's own check, which alone
            doubles the check delay of a device that is already offline.
        db_path: Database file. Defaults to the configured one.
    """
    by_call = by_call and not scheduled_check
    with get_db(db_path) as conn:
        device, now = _begin(conn, device_id)
        if device is None:
            return
        was_offline = device["status"] == "offline"
        monitor = settings.read_setting(conn, "monitor_interval")
        failed_checks = (device["failed_checks"] or 0) + (0 if by_call else 1)

        if (not by_call and not was_offline
                and failed_checks < settings.read_setting(conn, "offline_failure_threshold")):
            _update(conn, device_id, {
                "failed_checks": failed_checks,
                "last_checked": _stamp(now),
                "check_delay": monitor,
                "next_check_at": _stamp(now, monitor),
            })
            return

        conn.execute(
            f"""UPDATE operation_queue
                SET status = 'cancelled', failure_kind = 'offline',
                    error_message = 'device offline', next_retry_at = NULL,
                    completed_at = ?
                WHERE device_id = ? AND {op_queue.UNFINISHED}""",
            (_stamp(now), device_id),
        )

        changes = {
            "status": "offline",
            "offline_since": device["offline_since"] or _stamp(now),
            "recovery_pending": 0,
            "last_checked": _stamp(now),
            "failed_checks": failed_checks,
        }
        delay = None
        if not was_offline or not device["check_delay"]:
            delay = monitor
        elif scheduled_check:
            cap = max(monitor, settings.read_setting(conn, "offline_max_check_interval"))
            delay = min(device["check_delay"] * 2, cap)
        if delay:
            changes["check_delay"] = delay
            changes["next_check_at"] = _stamp(now, delay)
        if scheduled_check:
            changes["last_scheduled_check_at"] = _stamp(now)

        if by_call:
            changes["last_attempt_at"] = _stamp(now)
            if not was_offline and device["release_not_before"]:
                base = settings.read_setting(conn, "retry_backoff_base")
                release = min(
                    (device["release_delay"] or 0) * 2 or base,
                    settings.read_setting(conn, "offline_max_check_interval"),
                )
                changes["release_delay"] = release
                changes["release_not_before"] = _stamp(now, release)

        _update(conn, device_id, changes)


def record_reached(device_id, by_call, scheduled_check=False, db_path=None):
    """Record that a check or a device call reached the device.

    An offline device becomes online with ``recovery_pending`` set and returns
    to the ``monitor_interval`` schedule. No work is queued until the release
    delay has passed, and ``offline_since`` stays until recovery has
    used it.

    Args:
        device_id: ID of the managed device. An unknown ID is ignored.
        by_call: True for a device call, including a rejected login or command,
            which resets the release delay. False for a reachability check.
        scheduled_check: True for the status monitor's own check.
        db_path: Database file. Defaults to the configured one.
    """
    with get_db(db_path) as conn:
        device, now = _begin(conn, device_id)
        if device is None:
            return
        was_offline = device["status"] == "offline"

        changes = {"status": "online", "last_checked": _stamp(now), "failed_checks": 0}
        if was_offline:
            changes["recovery_pending"] = 1
            changes["release_not_before"] = device["release_not_before"] or _stamp(now)
        if was_offline or scheduled_check:
            monitor = settings.read_setting(conn, "monitor_interval")
            changes["check_delay"] = monitor
            changes["next_check_at"] = _stamp(now, monitor)
        if scheduled_check:
            changes["last_scheduled_check_at"] = _stamp(now)
        if by_call:
            changes.update(
                last_attempt_at=_stamp(now), release_delay=0, release_not_before=None)

        _update(conn, device_id, changes)


def finish_recovery(conn, device_id):
    """End the recovery of a device in the transaction that queues its work."""
    _update(conn, device_id, {"recovery_pending": 0, "offline_since": None})


def clear_release(conn, device_id):
    """Forget the release time of a recovery that had nothing to queue."""
    _update(conn, device_id, {"release_not_before": None})


def reschedule_checks(db_path=None):
    """Apply the current interval settings to checks already scheduled.

    Each next check becomes the time it was scheduled from plus the new delay:
    ``monitor_interval`` for a reachable device, and for an offline one its own
    delay, kept from ``monitor_interval`` up to the cap.

    Args:
        db_path: Database file. Defaults to the configured one.
    """
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        monitor = settings.read_setting(conn, "monitor_interval")
        cap = max(monitor, settings.read_setting(conn, "offline_max_check_interval"))
        devices = conn.execute(
            """SELECT id, status, check_delay, next_check_at FROM managed_devices
               WHERE check_delay > 0 AND next_check_at IS NOT NULL"""
        ).fetchall()
        for device in devices:
            old = device["check_delay"]
            delay = monitor
            if device["status"] == "offline":
                delay = min(max(old, monitor), cap)
            if delay != old:
                due = datetime.strptime(device["next_check_at"], _TIME_FORMAT)
                _update(conn, device["id"], {
                    "check_delay": delay,
                    "next_check_at": _stamp(due, delay - old),
                })


def _begin(conn, device_id):
    """Take the write lock and return ``(device row or None, current time)``."""
    conn.execute("BEGIN IMMEDIATE")
    device = conn.execute(
        "SELECT * FROM managed_devices WHERE id = ?", (device_id,)
    ).fetchone()
    return device, clock.now()


def _stamp(now, seconds=0) -> str:
    return (now + timedelta(seconds=seconds)).strftime(_TIME_FORMAT)


def _update(conn, device_id, changes):
    """Write *changes*, whose keys are column names fixed in this module."""
    assignments = ", ".join(f"{column} = ?" for column in changes)
    conn.execute(
        f"UPDATE managed_devices SET {assignments} WHERE id = ?",
        (*changes.values(), device_id),
    )
