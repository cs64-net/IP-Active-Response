"""Pending_Work: the difference between the blocklist and a device.

It is computed from ``block_entries``, ``device_records`` and ``failed_items``
when needed and is not stored. Each query is one statement per action and
device, so the statement count does not depend on the number of IPs.

IPs are matched by equality: ``block_entries`` and ``device_records`` both hold
the ``canonical_ip`` form.
"""

import uuid

from services import op_queue

# Listed IPs with no confirmed record, unless excluded or skipped to prevent a lockout. None while decommissioning
_PENDING_ADDS = """
    SELECT b.ip_address FROM block_entries b
    WHERE NOT EXISTS (SELECT 1 FROM managed_devices m
            WHERE m.id = :d AND m.decommissioning = 1)
      AND NOT EXISTS (SELECT 1 FROM device_records r
            WHERE r.device_id = :d AND r.ip = b.ip_address AND r.confirmed = 1)
      AND NOT EXISTS (SELECT 1 FROM failed_items f
            WHERE f.device_id = :d AND f.ip = b.ip_address AND f.action = 'add'
              AND f.resolved_at IS NULL
              AND (f.kind IN ('auth', 'config', 'capacity', 'cancelled')
                   OR f.dismissed_at IS NOT NULL))
      AND NOT EXISTS (SELECT 1 FROM lockout_skips s
            WHERE s.device_id = :d AND s.ip = b.ip_address)
"""

# Device types whose state can be read
READABLE = ("linux", "pfsense")

# Recorded IPs that are no longer listed, or all of them while decommissioning.
# A seeded removal of a readable device waits for services.seed_cleanup
_PENDING_REMOVES = f"""
    SELECT r.ip FROM device_records r
    WHERE r.device_id = :d
      AND (EXISTS (SELECT 1 FROM managed_devices m
                WHERE m.id = :d AND m.decommissioning = 1)
           OR NOT EXISTS (SELECT 1 FROM block_entries b WHERE b.ip_address = r.ip))
      AND NOT (IFNULL(r.seeded, 0) = 1 AND EXISTS (SELECT 1 FROM managed_devices m
                WHERE m.id = :d AND m.device_type IN {READABLE}))
      AND NOT EXISTS (SELECT 1 FROM failed_items f
            WHERE f.device_id = :d AND f.ip = r.ip AND f.action = 'remove'
              AND f.resolved_at IS NULL
              AND f.kind IN ('auth', 'config', 'capacity'))
"""

# The remaining IPs of the device's unfinished rows of one action
_COVERED = f"""
    SELECT j.value FROM operation_queue q,
           json_each(COALESCE(q.pending_ips, q.ip_addresses)) j
    WHERE q.device_id = :d AND q.action = :action AND {op_queue.UNFINISHED}
"""


def _ips(conn, sql, device_id, **params):
    return [row[0] for row in conn.execute(sql, {"d": device_id, **params})]


def pending_adds(conn, device_id):
    """Return the listed IPs still to be applied to a device."""
    return _ips(conn, f"{_PENDING_ADDS} ORDER BY b.id", device_id)


def pending_removes(conn, device_id):
    """Return the recorded IPs still to be removed from a device."""
    return _ips(conn, f"{_PENDING_REMOVES} ORDER BY r.ip", device_id)


def pending_counts(conn):
    """Return ``{device_id: number of IPs with Pending_Work}`` for all devices."""
    return device_counts(conn)[0]


# Keeps one compound SELECT within SQLite's limit of 500 terms
_DEVICES_PER_STATEMENT = 400

# Records of one device whose IP is not listed. EXCEPT with ORDER BY merges the
# two indexes, so records are not looked up in the blocklist one at a time
_UNLISTED = """
    SELECT ?, IFNULL(SUM(r.confirmed = 1), 0),
           IFNULL(SUM(NOT (IFNULL(r.seeded, 0) = 1 AND ?)
               AND NOT EXISTS (SELECT 1 FROM failed_items f
                   WHERE f.device_id = r.device_id AND f.ip = r.ip
                     AND f.action = 'remove' AND f.resolved_at IS NULL
                     AND f.kind IN ('auth', 'config', 'capacity'))), 0)
    FROM (SELECT ip FROM device_records WHERE device_id = ?
          EXCEPT SELECT ip_address FROM block_entries ORDER BY 1) u
    CROSS JOIN device_records r ON r.device_id = ? AND r.ip = u.ip
"""


def device_counts(conn):
    """Return the Pending_Work and applied counts of all devices.

    The same definition as ``pending_adds`` and ``pending_removes``, in a number
    of queries that does not grow with the number of IPs.

    Returns:
        ``({device_id: IPs with Pending_Work}, {device_id: listed IPs with a
        confirmed record})``. The second is only filled for devices that have
        records and are not being decommissioned.
    """
    listed = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
    devices = {row[0]: (row[1] == 1, row[2]) for row in conn.execute(
        "SELECT id, decommissioning, device_type FROM managed_devices")}
    confirmed = dict(conn.execute(
        "SELECT device_id, IFNULL(SUM(confirmed = 1), 0) FROM device_records GROUP BY device_id"
    ).fetchall())
    counts = {d: 0 if leaving else listed for d, (leaving, _) in devices.items()}
    applied = {d: n for d, n in confirmed.items() if d in devices and not devices[d][0]}

    recorded = list(applied)
    for start in range(0, len(recorded), _DEVICES_PER_STATEMENT):
        chunk = recorded[start:start + _DEVICES_PER_STATEMENT]
        params = [value for d in chunk for value in (d, devices[d][1] in READABLE, d, d)]
        for device_id, unlisted, removes in conn.execute(
                " UNION ALL ".join([_UNLISTED] * len(chunk)), params):
            applied[device_id] -= unlisted
            counts[device_id] += removes
    for device_id, number in applied.items():
        counts[device_id] -= number

    # Listed IPs that are excluded or skipped are not waiting to be added.
    # UNION counts an IP that is both once
    for device_id, number in conn.execute(
        """SELECT x.device_id, COUNT(*) FROM (
               SELECT device_id, ip FROM failed_items
               WHERE action = 'add' AND resolved_at IS NULL
                 AND (kind IN ('auth', 'config', 'capacity', 'cancelled')
                      OR dismissed_at IS NOT NULL)
               UNION SELECT device_id, ip FROM lockout_skips) x
           JOIN block_entries b ON b.ip_address = x.ip
           JOIN managed_devices m ON m.id = x.device_id
           WHERE m.decommissioning IS NOT 1
             AND NOT EXISTS (SELECT 1 FROM device_records r
                 WHERE r.device_id = x.device_id AND r.ip = x.ip AND r.confirmed = 1)
           GROUP BY x.device_id"""
    ):
        counts[device_id] -= number
    # A device being removed waits for every record, listed or not. Checked
    # first: without one, the query would still scan every record
    if any(leaving for leaving, _ in devices.values()):
        for device_id, number in conn.execute(
            f"""SELECT r.device_id, COUNT(*) FROM managed_devices m
                CROSS JOIN device_records r ON r.device_id = m.id
                WHERE m.decommissioning = 1
                  AND NOT (IFNULL(r.seeded, 0) = 1 AND m.device_type IN {READABLE})
                  AND NOT EXISTS (SELECT 1 FROM failed_items f
                        WHERE f.device_id = r.device_id AND f.ip = r.ip
                          AND f.action = 'remove' AND f.resolved_at IS NULL
                          AND f.kind IN ('auth', 'config', 'capacity'))
                GROUP BY r.device_id"""
        ):
            counts[device_id] += number
    return counts, applied


def queue_pending(conn, device_id, source, operation_id=None, removals=True):
    """Queue the Pending_Work of a device that no unfinished row covers.

    Removes are queued before adds. An unfinished row covers only IPs of its own
    action. Writes through *conn* without committing.

    Args:
        conn: Open database connection.
        device_id: ID of the managed device.
        source: Origin of the work, such as ``"onboarding"``.
        operation_id: ID for the new rows. A new one is made if omitted.
        removals: False to queue adds only, for a readable device whose state
            could not be read first.

    Returns:
        List of the new row ids, in dispatch order.
    """
    operation_id = operation_id or str(uuid.uuid4())
    row_ids = []
    for action, sql, column, order in (
        ("remove", _PENDING_REMOVES, "r.ip", "r.ip"),
        ("add", _PENDING_ADDS, "b.ip_address", "b.id"),
    ):
        if action == "remove" and not removals:
            continue
        ips = _ips(
            conn, f"{sql} AND {column} NOT IN ({_COVERED}) ORDER BY {order}",
            device_id, action=action)
        row_ids += op_queue.enqueue(conn, device_id, action, ips, source, operation_id)
    return row_ids


def sync_status(conn, device_id):
    """Return how much of the blocklist has been applied to a device.

    An IP skipped to prevent a lockout is settled and not counted unless it has
    a confirmed record. Every other listed IP is counted once: ``applied`` if it has a confirmed record,
    else ``remaining`` if an unfinished add covers it, else ``failed``. While
    the device is offline or awaiting recovery, a pending add that is not
    excluded also counts as ``remaining``, because it waits for the device.

    Args:
        conn: Open database connection.
        device_id: ID of the managed device.

    Returns:
        dict with keys ``applied``, ``remaining``, ``failed`` and ``state``.
        ``state`` is None when every listed IP is applied. Otherwise it is
        ``"offline"`` if the device is offline, else ``"running"`` if work is
        queued or awaits recovery, else ``"failed"``.
    """
    status, recovering = conn.execute(
        "SELECT status, recovery_pending FROM managed_devices WHERE id = ?",
        (device_id,),
    ).fetchone() or (None, 0)
    params = {"d": device_id, "action": "add"}
    covered = _COVERED
    if status == "offline" or recovering:
        covered += f" UNION ALL SELECT ip_address FROM ({_PENDING_ADDS})"
    # Counted in SQL, so a large blocklist is not loaded for each status poll
    applied, remaining, failed = conn.execute(
        f"""WITH covered(ip) AS ({covered})
        SELECT IFNULL(SUM(r.confirmed = 1), 0),
               IFNULL(SUM(IFNULL(r.confirmed, 0) <> 1
                   AND b.ip_address IN (SELECT ip FROM covered)), 0),
               IFNULL(SUM(IFNULL(r.confirmed, 0) <> 1
                   AND b.ip_address NOT IN (SELECT ip FROM covered)
                   AND b.ip_address NOT IN (SELECT ip FROM failed_items
                       WHERE device_id = :d AND action = 'add'
                         AND (kind = 'cancelled' OR dismissed_at IS NOT NULL)
                         AND resolved_at IS NULL)
                   AND b.ip_address NOT IN (SELECT ip FROM lockout_skips
                       WHERE device_id = :d)), 0)
        FROM block_entries b
        LEFT JOIN device_records r ON r.device_id = :d AND r.ip = b.ip_address""",
        params,
    ).fetchone()
    running = bool(remaining) and conn.execute(
        f"SELECT EXISTS ({_COVERED})", params).fetchone()[0]
    if not remaining and not failed:
        state = None
    elif status == "offline":
        state = "offline"
    elif running or (recovering and remaining):
        state = "running"
    else:
        state = "failed"
    return {"applied": applied, "remaining": remaining, "failed": failed, "state": state}
