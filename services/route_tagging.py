"""One-time tagging of the Linux routes added by the previous version.

``init_db`` records those routes in ``linux_tag_backlog``. Until they carry the
application's tag they look manual, so a removal would skip them and count as
done. The orchestrator therefore tags a device before any other route change.
"""

from database import get_db


def backlog(db_path, device_id) -> list:
    """IPs of *device_id* whose routes still have to be tagged."""
    with get_db(db_path) as conn:
        return [r["ip_address"] for r in conn.execute(
            "SELECT ip_address FROM linux_tag_backlog WHERE device_id = ?", (device_id,)
        ).fetchall()]


def idle_devices(db_path) -> list:
    """Ids of reachable devices with a backlog and no queued work."""
    with get_db(db_path) as conn:
        return [r["id"] for r in conn.execute(
            """SELECT d.id FROM managed_devices d
               WHERE d.status = 'online'
                 AND EXISTS (SELECT 1 FROM linux_tag_backlog b WHERE b.device_id = d.id)
                 AND NOT EXISTS (
                     SELECT 1 FROM operation_queue q
                     WHERE q.device_id = d.id
                       AND (q.status IN ('pending', 'in_progress')
                            OR (q.status = 'failed' AND q.next_retry_at IS NOT NULL
                                AND q.attempt_count < q.max_attempts)))"""
        ).fetchall()]


def tag_device(db_path, device: dict, factory) -> None:
    """Tag the backlog routes of one device, then delete its backlog rows.

    Does nothing for a device without a backlog.

    Args:
        db_path: Path to the database.
        device: ``managed_devices`` row.
        factory: Builds the device client from *device*.

    Returns:
        True if the device was contacted and tagged.

    Raises:
        Exception: ``DeviceError`` from the client if any route could not be
            confirmed. The backlog rows are then all kept.
    """
    if device["device_type"] != "linux":
        return False
    ips = backlog(db_path, device["id"])
    if not ips:
        return False
    # Returns only after a read of the device confirms every IP
    factory(device).tag_routes(ips)
    with get_db(db_path) as conn:
        conn.executemany(
            "DELETE FROM linux_tag_backlog WHERE device_id = ? AND ip_address = ?",
            [(device["id"], ip) for ip in ips],
        )
    return True
