"""Rules engine service for deterministic operation computation.

Central coordinator that computes the desired state of block rules for each
device, determines what operations are needed, and orchestrates their execution.
"""

import json
import logging
import threading
import uuid
from contextlib import contextmanager
from datetime import timedelta
from typing import Dict, List, Optional

from database import get_db
from services import clock, device_records, lockout, op_queue, pending_work, settings
from services.blocklist_service import BlocklistService
from services.device_manager import DeviceManager
from services.op_queue import UNFINISHED as _UNFINISHED
from services.source_ownership import held_elsewhere

logger = logging.getLogger(__name__)

# Rows deleted per cleanup transaction
CLEANUP_BATCH = 5000
# Queue rows behind an active failure that excludes work (Requirements 10.1, 13.4)
_EXCLUDING_ROWS = """(IFNULL(operation_id, ''), device_id, action) NOT IN (
    SELECT IFNULL(operation_id, ''), device_id, action FROM failed_items
    WHERE resolved_at IS NULL AND dismissed_at IS NULL
      AND (kind IN ('auth', 'config', 'capacity')
           OR (kind = 'cancelled' AND action = 'add')))"""

def _write_audit_log(db_path, event_type, action, user=None, target_ips=None,
                     device_id=None, operation_id=None, details=None):
    """Write an entry to the audit_log table.

    Args:
        db_path: Path to the SQLite database file.
        event_type: Type of event (e.g. 'block', 'unblock', 'push', 'reconciliation',
                    'device_add', 'device_remove').
        action: Human-readable description of the action.
        user: Requesting user (None for system events).
        target_ips: List of affected IP addresses (will be JSON-serialized).
        device_id: ID of the managed device involved (optional). Stored as NULL
            if the device no longer exists, so put it in details too when the
            entry must keep it.
        operation_id: UUID string of the related operation (optional).
        details: Dict of extra context (will be JSON-serialized).

    Returns:
        The ID of the entry, or None if it could not be written.
    """
    target_ips_json = json.dumps(target_ips) if target_ips is not None else None
    details_json = json.dumps(details) if details is not None else None

    try:
        with get_db(db_path) as conn:
            return conn.execute(
                """INSERT INTO audit_log
                   (event_type, user, action, target_ips, device_id, operation_id, details)
                   VALUES (?, ?, ?, ?,
                           (SELECT id FROM managed_devices WHERE id = ?), ?, ?)""",
                (event_type, user, action, target_ips_json, device_id,
                 operation_id, details_json),
            ).lastrowid
    except Exception:
        logger.exception("Failed to write audit log entry: event_type=%s action=%s",
                         event_type, action)


def _delete_in_batches(db_path, table, condition, cutoff) -> int:
    """Delete the rows of *table* that match, one transaction per batch.

    *table* and *condition* are constants of this module. *condition* takes the
    cutoff time.

    Returns:
        Number of rows deleted.
    """
    deleted = 0
    while True:
        with get_db(db_path) as conn:
            count = conn.execute(
                f"""DELETE FROM {table} WHERE rowid IN
                        (SELECT rowid FROM {table} WHERE {condition} LIMIT ?)""",
                (cutoff, CLEANUP_BATCH),
            ).rowcount
        deleted += count
        if count < CLEANUP_BATCH:
            return deleted


def cleanup_audit_log(db_path):
    """Delete finished work and audit entries older than the retention period.

    Reads ``audit_retention_days`` from ``app_settings`` (default 90) and
    removes, in batches:

    - ``completed``, ``cancelled`` and terminal ``failed`` queue rows
    - resolved failed items
    - audit_log rows

    Unfinished rows, queue rows with an active failure that excludes work,
    unresolved failed items and device records are kept.

    Args:
        db_path: Path to the SQLite database file.

    Returns:
        int: Number of deleted audit_log entries.
    """
    with get_db(db_path) as conn:
        retention_days = settings.read_setting(conn, "audit_retention_days")

    cutoff = clock.now() - timedelta(days=retention_days)
    cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")

    rows = _delete_in_batches(
        db_path, "operation_queue",
        f"NOT {_UNFINISHED} AND COALESCE(completed_at, started_at, created_at) < ?"
        f" AND {_EXCLUDING_ROWS}",
        cutoff_str)
    items = _delete_in_batches(db_path, "failed_items", "resolved_at < ?", cutoff_str)
    deleted = _delete_in_batches(db_path, "audit_log", "timestamp < ?", cutoff_str)

    logger.info("Cleanup: deleted %d audit entries, %d queue rows and %d failed items "
                "older than %s (retention=%d days)",
                deleted, rows, items, cutoff_str, retention_days)
    return deleted


class RulesEngine:
    """Compute and orchestrate block-rule operations across managed devices."""

    def __init__(self, db_path=None):
        self.db_path = db_path
        self.blocklist_service = BlocklistService(db_path)
        self.device_manager = DeviceManager(db_path)
        self._compute_lock = threading.Lock()

    def compute_device_operations(self, device_id: int) -> List[Dict]:
        """Compare desired state vs push_statuses for a device.

        Computes the difference between the central blocklist (desired state)
        and the successfully pushed entries for the given device, then returns
        a list of operations needed to bring the device into sync.

        Uses a threading lock to serialize state computation and prevent race
        conditions when multiple callers request operations concurrently.

        Args:
            device_id: ID of the managed device to compute operations for.

        Returns:
            List of dicts with 'action' and 'ip_addresses' keys, e.g.
            [{"action": "add", "ip_addresses": ["1.2.3.4"]},
             {"action": "remove", "ip_addresses": ["5.6.7.8"]}].
            Only non-empty operations are included. Returns an empty list
            when the device is fully in sync.
        """
        with self._compute_lock:
            with get_db(self.db_path) as conn:
                # Desired state: all IPs in the central blocklist
                desired_rows = conn.execute(
                    "SELECT id, ip_address FROM block_entries"
                ).fetchall()
                desired_map = {row["ip_address"]: row["id"] for row in desired_rows}
                desired_ips = set(desired_map.keys())

                # Actual state: IPs successfully pushed to this device
                success_rows = conn.execute(
                    """SELECT be.ip_address
                       FROM push_statuses ps
                       JOIN block_entries be ON ps.block_entry_id = be.id
                       WHERE ps.device_id = ? AND ps.status = 'success'""",
                    (device_id,),
                ).fetchall()
                pushed_ips = {row["ip_address"] for row in success_rows}

            # Compute differences
            to_add = sorted(desired_ips - pushed_ips)
            to_remove = sorted(pushed_ips - desired_ips)

            operations = []
            if to_add:
                operations.append({"action": "add", "ip_addresses": to_add})
            if to_remove:
                operations.append({"action": "remove", "ip_addresses": to_remove})

            return operations

    @contextmanager
    def _transaction(self):
        """One write transaction for a blocklist or device change and its queue rows.

        The write lock is taken before the first read, so what is queued matches
        what was read.
        """
        with get_db(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn

    @staticmethod
    def _device_ids(conn, include_decommissioning=True) -> List[int]:
        sql = "SELECT id FROM managed_devices"
        if not include_decommissioning:
            sql += " WHERE IFNULL(decommissioning, 0) = 0"
        return [row["id"] for row in conn.execute(sql + " ORDER BY id")]

    def process_block(self, ip_addresses: List[str], user: str, note: str = "",
                      skip_invalid: bool = False, record=None) -> Dict:
        """Validate IPs, add to blocklist, enqueue operations for all devices.

        The blocklist entries, failed items and queue rows are written in one
        transaction,
        with a shared UUID operation_id. Devices being decommissioned get no
        work. Returns immediately without device communication.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses or CIDR notations to block.
            user: Username of the person requesting the block.
            note: Optional note for the blocklist entries.
            skip_invalid: If True, skip bad/protected/duplicate IPs instead of
                rejecting the entire batch. Used by feed syncs.
            record: Called with the connection before the commit, unless the
                batch is rejected. A source writes its reference rows here, so
                no removal by another source can fall between the two.

        Returns:
            Dict with "operation_id" (str), "ips_added" (list of IP strings),
            "ips_held" (listed IPs that now also carry a manual hold) and
            "errors" (list of error strings).
        """
        operation_id = str(uuid.uuid4())

        with self._transaction() as conn:
            result = self.blocklist_service.add_ips_bulk(
                ip_addresses, user, note, skip_invalid=skip_invalid, conn=conn
            )
            # A rejected batch adds nothing, so there is nothing to queue
            added_ips = [entry["ip_address"] for entry in result["added"]]
            held_ips = result["held"]
            if record is not None and (skip_invalid or not result["errors"]):
                record(conn)
            if added_ips:
                device_records.ip_blocked(conn, added_ips)
                for device_id in self._device_ids(conn, include_decommissioning=False):
                    op_queue.enqueue(conn, device_id, "add", added_ips, "api",
                                     operation_id)

        if added_ips or held_ips:
            _write_audit_log(
                self.db_path,
                event_type="block",
                action="block requested",
                user=user,
                target_ips=added_ips + held_ips,
                operation_id=operation_id,
            )

        return {
            "operation_id": operation_id,
            "ips_added": added_ips,
            "ips_held": held_ips,
            "errors": result["errors"],
        }

    def process_unblock(self, ip_addresses: List[str], user: str,
                        releasing=None) -> Dict:
        """Remove IPs from blocklist, enqueue removal operations for all devices.

        The blocklist removal (which cascades to push_statuses) and the queue
        rows are written in one transaction. Returns immediately without device
        communication.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses or CIDR notations to unblock.
            user: Username of the person requesting the unblock.
            releasing: ``(kind, id)`` of the source that is dropping the IPs
                (see ``held_elsewhere``). IPs something else holds are then
                left blocked, checked in the same transaction as the removal.

        Returns:
            Dict with "operation_id" (str), "ips_removed" (list of IP strings),
            "ips_held" (IPs left blocked for another source) and "errors" (list
            of error strings).
        """
        operation_id = str(uuid.uuid4())

        with self._transaction() as conn:
            held = set()
            if releasing:
                held = held_elsewhere(conn, ip_addresses, excluding=releasing)
            result = self.blocklist_service.remove_ips_bulk(
                [ip for ip in ip_addresses if ip not in held], conn=conn)
            removed_ips = result["removed"]
            if removed_ips:
                device_records.ip_unblocked(conn, removed_ips)
                for device_id in self._device_ids(conn):
                    op_queue.enqueue(conn, device_id, "remove", removed_ips, "api",
                                     operation_id)

        if removed_ips:
            _write_audit_log(
                self.db_path,
                event_type="unblock",
                action="unblock requested",
                user=user,
                target_ips=removed_ips,
                operation_id=operation_id,
            )

        return {
            "operation_id": operation_id,
            "ips_removed": removed_ips,
            "ips_held": sorted(held),
            "errors": result["errors"],
        }

    def onboard_device(self, device_id: int) -> str:
        """Enqueue the blocklist for a new device, or for a Sync of an existing one.

        Queues the device's Pending_Work that no unfinished row covers, so IPs
        with a confirmed record and excluded IPs are not sent. A device being
        decommissioned gets nothing.

        Args:
            device_id: ID of the managed device.

        Returns:
            A UUID operation_id string identifying the onboarding operation.
        """
        operation_id = str(uuid.uuid4())

        with self._transaction() as conn:
            device = conn.execute(
                "SELECT decommissioning FROM managed_devices WHERE id = ?",
                (device_id,),
            ).fetchone()
            if device and device["decommissioning"]:
                return operation_id

            if not pending_work.queue_pending(conn, device_id, "onboarding", operation_id):
                return operation_id

        _write_audit_log(
            self.db_path,
            event_type="device_add",
            action="device onboarded",
            device_id=device_id,
            operation_id=operation_id,
        )

        return operation_id

    def decommission_device(self, device_id: int, cleanup: bool = True) -> str:
        """Decommission a managed device, optionally cleaning up block rules first.

        If cleanup=True, marks the device as decommissioning, cancels its
        unfinished adds and enqueues a removal for every device record, in one
        transaction. The device is kept while a record remains or a row is in
        progress; otherwise it is deleted at once.
        If cleanup=False, immediately deletes the device record and all
        associated push_status records via DeviceManager.

        Args:
            device_id: ID of the managed device to decommission.
            cleanup: If True, enqueue rule removal before deleting the device.
                     If False, delete the device and push_statuses immediately.

        Returns:
            A UUID operation_id string identifying the decommission operation.
        """
        operation_id = str(uuid.uuid4())

        if cleanup:
            with self._transaction() as conn:
                conn.execute(
                    "UPDATE managed_devices SET decommissioning = 1 WHERE id = ?",
                    (device_id,),
                )
                # No failed items: these adds were not cancelled by the user
                conn.execute(
                    f"""UPDATE operation_queue
                        SET status = 'cancelled', completed_at = CURRENT_TIMESTAMP
                        WHERE device_id = ? AND action = 'add' AND {_UNFINISHED}""",
                    (device_id,),
                )
                # The cleanup takes over the other removals, which would drop an
                # IP that is listed again and still cover it
                conn.execute(
                    f"""UPDATE operation_queue
                        SET status = 'cancelled', completed_at = CURRENT_TIMESTAMP
                        WHERE device_id = ? AND action = 'remove'
                          AND IFNULL(source, '') != 'decommission' AND {_UNFINISHED}""",
                    (device_id,),
                )
                pending_work.queue_pending(conn, device_id, "decommission", operation_id)

                if not conn.execute(
                    """SELECT 1 FROM device_records WHERE device_id = ?
                       UNION ALL
                       SELECT 1 FROM operation_queue
                       WHERE device_id = ? AND status = 'in_progress'""",
                    (device_id, device_id),
                ).fetchone():
                    # Nothing to remove: delete device immediately
                    conn.execute("DELETE FROM operation_queue WHERE device_id = ?", (device_id,))
                    conn.execute("DELETE FROM push_statuses WHERE device_id = ?", (device_id,))
                    conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
        else:
            # Immediate deletion — delegate to DeviceManager
            self.device_manager.remove_device(device_id, cleanup=False)

        _write_audit_log(
            self.db_path,
            event_type="device_remove",
            action="device decommissioned" if cleanup else "device removed immediately",
            device_id=device_id,
            operation_id=operation_id,
            details={"cleanup": cleanup, "device_id": device_id},
        )

        return operation_id

    def get_operation_status(self, operation_id: str) -> Optional[Dict]:
        """Return current status of an operation and its per-device results.

        Queries the operation_queue for all records matching the given
        operation_id, then enriches each with per-device push_status
        information. Derives an overall status from the individual
        operation statuses.

        Args:
            operation_id: UUID string identifying the operation group.

        Returns:
            Dict with "operation_id", "status" (overall), and "devices"
            (list of per-device result dicts), or None if no records found.
        """
        with get_db(self.db_path) as conn:
            op_rows = conn.execute(
                """SELECT id, device_id, action, ip_addresses, status,
                          attempt_count, max_attempts, error_message,
                          created_at, started_at, completed_at, source, ip_notes,
                          dismissed_at, next_retry_at, failure_kind
                   FROM operation_queue
                   WHERE operation_id = ?""",
                (operation_id,),
            ).fetchall()

            if not op_rows:
                return None

            # (device, action) -> {ip: reason}, and those with resolved or dismissed IPs
            active, hidden = {}, set()
            for item in conn.execute(
                """SELECT device_id, action, ip, message,
                          resolved_at IS NULL AND dismissed_at IS NULL AS active
                   FROM failed_items WHERE operation_id = ? AND kind <> 'cancelled'""",
                (operation_id,),
            ):
                key = (item["device_id"], item["action"])
                if item["active"]:
                    active.setdefault(key, {})[item["ip"]] = item["message"]
                else:
                    hidden.add(key)

            devices, statuses = [], set()
            for op in op_rows:
                ip_list = json.loads(op["ip_addresses"])

                # Query push_statuses for this device and the IPs in this operation
                push_rows = []
                for chunk in op_queue.chunked(ip_list):
                    push_rows += conn.execute(
                        f"""SELECT {device_records.push_columns('ps')}, ps.note
                           FROM block_entries be
                           CROSS JOIN push_statuses ps ON ps.block_entry_id = be.id
                           WHERE ps.device_id = ?
                             AND be.ip_address IN ({','.join('?' for _ in chunk)})""",
                        (op["device_id"], *chunk),
                    ).fetchall()

                key = (op["device_id"], op["action"])
                failed = active.get(key, {})
                failed = [failed[ip] for ip in ip_list if ip in failed]
                status, error = op["status"], op["error_message"]
                ignored = bool(op["dismissed_at"])  # left out of the overall status
                if op["dismissed_at"]:
                    status, error = "cancelled", None
                elif not failed and not (status == "cancelled"
                                         and op["failure_kind"] == "offline"):
                    error = None
                    if status == "failed":  # nothing about it is a current problem
                        retried = (op["next_retry_at"] is not None
                                   and op["attempt_count"] < op["max_attempts"])
                        status = "pending" if retried else "cancelled"
                        ignored = not retried
                elif failed:
                    error = device_records.current_error(error, failed, key in hidden)
                if not ignored:
                    statuses.add(status)

                devices.append({
                    "device_id": op["device_id"],
                    "action": op["action"],
                    "status": status,
                    "ip_addresses": ip_list,
                    "error_message": error,
                    "ip_notes": json.loads(op["ip_notes"] or "{}"),
                    "push_statuses": [
                        {
                            "status": pr["status"],
                            "error_message": pr["error_message"],
                            "note": None if lockout.skip_reason(pr["note"]) else pr["note"],
                            "skip_reason": lockout.skip_reason(pr["note"]),
                        }
                        for pr in push_rows
                    ],
                })

            # Derive overall status from individual operation statuses
            if statuses <= {"completed"}:
                overall = "completed"
            elif "in_progress" in statuses:
                overall = "in_progress"
            elif "failed" in statuses and "pending" not in statuses and "in_progress" not in statuses:
                overall = "failed"
            elif "pending" in statuses:
                overall = "pending"
            else:
                overall = "in_progress"

            return {
                "operation_id": operation_id,
                "status": overall,
                "devices": devices,
            }




