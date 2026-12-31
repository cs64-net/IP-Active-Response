"""Queue the work of devices that are back or due, and try offline devices.

``run`` is called on every queue poll. Each device is handled in its own
transaction, which checks again that the step is still due.

A readable device is read before removals are queued for it, so IPs it no longer
holds are settled without a removal. If the read fails, only adds are queued and
the sweep tries the removals again.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from functools import partial

from database import get_db
from services import (clock, connectivity, device_records, op_queue,
                      pending_work, seed_cleanup, settings)
from services.push_orchestrator import read_before_removals

logger = logging.getLogger(__name__)

_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Online devices whose release delay has passed; takes the current timestamp
_RELEASABLE = """status = 'online' AND recovery_pending = 1
    AND (release_not_before IS NULL OR release_not_before <= ?)"""

# Online devices whose full re-push is due or not yet timed; takes the latest
# push time that is due
_REPUSH_DUE = """status = 'online' AND IFNULL(recovery_pending, 0) = 0
    AND IFNULL(decommissioning, 0) = 0
    AND (last_full_push_at IS NULL OR last_full_push_at <= ?)"""

# Offline devices with no unfinished row and no call since the given timestamp.
# A device never called counts from when it went offline.
_UNTRIED = f"""status = 'offline'
    AND IFNULL(COALESCE(last_attempt_at, offline_since), '') <= ?
    AND NOT EXISTS (SELECT 1 FROM operation_queue
        WHERE device_id = managed_devices.id AND {op_queue.UNFINISHED})"""


def run(db_path=None, orchestrator=None) -> None:
    """Process the due recoveries, full re-pushes and forced attempts.

    A step that must read its device first runs on a worker of *orchestrator*,
    so a slow device does not hold up the poll. Without one it runs here.
    """
    now = clock.now()
    stamp = now.strftime(_TIME_FORMAT)
    with get_db(db_path) as conn:
        interval = settings.read_setting(conn, "offline_max_check_interval")
        resync = settings.read_setting(conn, "full_resync_interval_hours")
    untried_since = (now - timedelta(seconds=interval)).strftime(_TIME_FORMAT)

    steps = [(_RELEASABLE, stamp, _recover)]
    if resync:  # 0 disables the re-push
        due = (now - timedelta(hours=resync)).strftime(_TIME_FORMAT)
        steps.append((_REPUSH_DUE, due, _repush))
    steps.append((_UNTRIED, untried_since, _force_attempt))

    for condition, limit, step in steps:
        sql = f"SELECT * FROM managed_devices WHERE {condition}"
        with get_db(db_path) as conn:
            ids = [row["id"] for row in conn.execute(sql, (limit,))]
        for device_id in ids:
            with get_db(db_path) as conn:
                device = conn.execute(
                    f"{sql} AND id = ?", (limit, device_id)).fetchone()
                if not device:
                    continue
                # A first re-push time is only stamped, so nothing is read for it
                read = ((step is not _repush or device["last_full_push_at"] is not None)
                        and seed_cleanup.needs_read(conn, device))
            work = partial(_handle, db_path, dict(device), sql, limit, step, now, read,
                           orchestrator is not None)
            if read and orchestrator is not None:
                orchestrator.start_worker(device_id, work)
            else:
                work()


def _handle(db_path, device, sql, limit, step, now, read, wait):
    """Read the device if *read* is set, then take the step if it is still due.

    Returns:
        False if the device should not be called again now.
    """
    device_id = device["id"]
    offline = device["status"] == "offline"
    failure = None
    if read:
        failure = read_before_removals(db_path, device, wait=wait)
        if failure == "unreachable":
            connectivity.record_unreachable(device_id, db_path=db_path)
            return False
        if failure is None and offline:
            # It answered after all: Recovery queues its work
            connectivity.record_reached(device_id, by_call=False, db_path=db_path)
            return False
    # Without a read, a readable device gets no removal, also one made just now
    removals = (device["device_type"] not in seed_cleanup.READABLE
                or (read and failure is None))
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        due = conn.execute(f"{sql} AND id = ?", (limit, device_id)).fetchone()
        if not due:
            return False
        step(conn, due, now, removals)
        if failure and offline:  # the read was the attempt
            _stamp_attempt(conn, device_id, now)
    return failure is None


def _source(device) -> str:
    # A cleanup row also removes IPs that are still listed
    return "decommission" if device["decommissioning"] else "recovery"


def _recover(conn, device, now, removals):
    """Queue the Pending_Work of a recovered device.

    After a long outage every record is first marked unconfirmed, so the whole
    blocklist is applied again.
    """
    hours = settings.read_setting(conn, "full_resync_after_offline_hours")
    since = device["offline_since"]
    if hours and since and not device["decommissioning"]:
        started = datetime.strptime(since, _TIME_FORMAT).replace(tzinfo=timezone.utc)
        if now - started >= timedelta(hours=hours):
            _start_full_push(conn, device["id"], now)
            logger.info("Full resync of device %d after a long outage", device["id"])

    # First, because enqueue creates no row for a recovering device
    connectivity.finish_recovery(conn, device["id"])
    if not pending_work.queue_pending(conn, device["id"], _source(device),
                                      removals=removals):
        connectivity.clear_release(conn, device["id"])


def _stamp_full_push(conn, device_id, now):
    conn.execute(
        "UPDATE managed_devices SET last_full_push_at = ? WHERE id = ?",
        (now.strftime(_TIME_FORMAT), device_id))


def _start_full_push(conn, device_id, now):
    """Mark every record unconfirmed, so the whole blocklist is pending again."""
    device_records.unconfirm(conn, device_id)
    _stamp_full_push(conn, device_id, now)


def _repush(conn, device, now, removals):
    """Apply the whole blocklist again, for a device that may have lost rules.

    A device never timed only starts its interval.
    """
    if device["last_full_push_at"] is None:
        _stamp_full_push(conn, device["id"], now)
        return
    _start_full_push(conn, device["id"], now)
    pending_work.queue_pending(conn, device["id"], "repush", removals=removals)


def _stamp_attempt(conn, device_id, now):
    conn.execute(
        "UPDATE managed_devices SET last_attempt_at = ? WHERE id = ?",
        (now.strftime(_TIME_FORMAT), device_id))


def _force_attempt(conn, device, now, removals):
    """Queue one chunk for an offline device, in case it is reachable after all."""
    for action, pending in (("remove", pending_work.pending_removes),
                            ("add", pending_work.pending_adds)):
        ips = pending(conn, device["id"]) if removals or action == "add" else []
        if not ips:
            continue
        size = op_queue.DEVICE_CHUNK_SIZES.get(device["device_type"], op_queue.CHUNK_SIZE)
        op_queue.enqueue(conn, device["id"], action, ips[:size], _source(device),
                         str(uuid.uuid4()), force=True)
        # Counts as the attempt even if the call never reports a result
        _stamp_attempt(conn, device["id"], now)
        return
