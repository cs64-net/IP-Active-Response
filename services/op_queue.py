"""The inserter for ``operation_queue``.

All queued device work goes through ``enqueue``, so chunk sizes, the retry limit
and the push statuses of adds are decided in one place.
"""

import json

from clients import vendors
from services import settings

CHUNK_SIZE = 500

# Queue rows that may still be sent to their device
UNFINISHED = """(status IN ('pending', 'in_progress')
                 OR (status = 'failed' AND next_retry_at IS NOT NULL
                     AND attempt_count < max_attempts))"""

# Device types whose capacity limits call for smaller rows
DEVICE_CHUNK_SIZES = {"azure_nsg": 200, "gcp_firewall": 200, "oci_nsg": 50}

def chunk_size(device_type) -> int:
    """Addresses per queue row and client call for a device type."""
    spec = vendors.get(device_type)
    return ((spec.batch_size if spec else DEVICE_CHUNK_SIZES.get(device_type))
            or CHUNK_SIZE)


def chunked(seq, n=CHUNK_SIZE):
    """Yield consecutive slices of the sequence *seq*, each at most *n* long."""
    for start in range(0, len(seq), n):
        yield seq[start:start + n]


def enqueue(conn, device_id, action, ips, source, operation_id, force=False):
    """Queue an ``add`` or ``remove`` of *ips* for one device.

    Writes through *conn* without committing, so the rows belong to the
    caller's transaction. For an add, each IP listed in ``block_entries`` gets
    a push status. A ``success`` or ``in_progress`` status is kept, any other
    becomes ``pending``.

    An offline or recovering device gets no row unless *force* is set: its work
    is recomputed on recovery. The push statuses of an add are still written.

    Args:
        conn: Open database connection.
        device_id: ID of the managed device.
        action: ``"add"`` or ``"remove"``.
        ips: IP strings as stored in ``block_entries``. Repeats are dropped.
        source: Origin of the work, such as ``"api"`` or ``"onboarding"``.
        operation_id: ID shared by the rows of one operation.
        force: Queue the rows even if the device is offline or recovering.

    Returns:
        List of the new row ids, in dispatch order.
    """
    ips = list(dict.fromkeys(ips))
    if not ips:
        return []

    device = conn.execute(
        """SELECT device_type, status, recovery_pending
           FROM managed_devices WHERE id = ?""", (device_id,)
    ).fetchone()
    waiting = bool(not force and device and (device[1] == "offline" or device[2]))
    size = chunk_size(device and device[0])
    max_attempts = settings.read_setting(conn, "max_retry_attempts")

    row_ids = []
    for chunk in chunked(ips, size):
        if not waiting:
            cursor = conn.execute(
                """INSERT INTO operation_queue
                   (operation_id, device_id, action, ip_addresses, source,
                    max_attempts, ip_count, remaining_count)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (operation_id, device_id, action, json.dumps(chunk), source,
                 max_attempts, len(chunk), len(chunk)),
            )
            row_ids.append(cursor.lastrowid)

        if action == "add":
            placeholders = ",".join("?" for _ in chunk)
            conn.execute(
                f"""INSERT INTO push_statuses (block_entry_id, device_id, status)
                    SELECT id, ?, 'pending' FROM block_entries
                    WHERE ip_address IN ({placeholders})
                    ON CONFLICT (block_entry_id, device_id) DO UPDATE SET
                        status = CASE WHEN status IN ('success', 'in_progress')
                                      THEN status ELSE 'pending' END,
                        error_message = CASE WHEN status IN ('success', 'in_progress')
                                             THEN error_message END""",
                (device_id, *chunk),
            )
    return row_ids
