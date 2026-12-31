"""Queue failed items again on request (Requirements 16.10 to 16.13).

An active failed item is retried if it is still Pending_Work and no unfinished
row covers it. It is deleted, which ends its exclusion, and its IP is queued
with a new attempt count. An offline or recovering device gets no row: Recovery
queues the work.

A readable device is read before removals are queued for it. If that read is not
possible, its failed removals stay as they are and count as skipped.

A cancelled ``add`` is not a failure and is never selected.
"""

import uuid
from concurrent.futures import ThreadPoolExecutor

from database import get_db
from services import connectivity, device_records, op_queue, pending_work
from services.ip_validation import canonical_ip
from services.push_orchestrator import read_before_removals
from services.rules_engine import _write_audit_log

SCOPES = ("item", "operation", "device", "all")

# Devices read at the same time
_READERS = 10

_ACTIVE = """SELECT device_id, action, ip FROM failed_items
    WHERE resolved_at IS NULL AND dismissed_at IS NULL AND kind <> 'cancelled'"""


def retry(db_path, user, scope, device_id=None, ip=None, action=None,
          operation_id=None, kinds=None) -> dict:
    """Retry the active failed items of one scope.

    Args:
        db_path: Path to the database.
        user: Requesting user, for the audit log.
        scope: ``"item"`` (*device_id*, *ip* and optionally *action*),
            ``"operation"`` (*operation_id*), ``"device"`` (*device_id*) or
            ``"all"``.
        kinds: Only retry failures of these kinds.

    Returns:
        ``{"queued": n, "skipped": m}``, counting failed items. An item of an
        offline or recovering device counts as queued.
    """
    sql, params = _ACTIVE, []
    if scope in ("item", "device"):
        sql, params = sql + " AND device_id = ?", [device_id]
    if scope == "item":
        sql, params = sql + " AND ip = ?", params + [canonical_ip(ip)]
        if action:
            sql, params = sql + " AND action = ?", params + [action]
    elif scope == "operation":
        sql, params = sql + " AND operation_id = ?", [operation_id]
    elif scope not in SCOPES:
        raise ValueError(f"Unknown retry scope: {scope}")
    if kinds:
        sql += f" AND kind IN ({','.join('?' for _ in kinds)})"
        params += list(kinds)

    with get_db(db_path) as conn:
        selected = _group(conn.execute(sql, params))
        # Removals that would be queued need their device read first
        to_read = []
        for (dev_id, act), ips in selected.items():
            if act != "remove" or not _eligible(conn, dev_id, act, ips):
                continue
            device = _device(conn, dev_id)
            if _needs_read(device):
                to_read.append(dict(device))

    read = _read(db_path, to_read)
    queued = 0
    new_id = str(uuid.uuid4())
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        # Selected again: the read may have settled or changed items
        active = _group(conn.execute(sql, params))
        # Removes are queued before adds
        for dev_id, act in sorted(selected, key=lambda k: (k[0], k[1] != "remove")):
            device = _device(conn, dev_id)
            if device is None:
                continue
            if act == "remove" and _needs_read(device) and dev_id not in read:
                continue
            ips = _eligible(conn, dev_id, act,
                            selected[dev_id, act] & active.get((dev_id, act), set()))
            if not ips:
                continue
            ips = sorted(ips)
            device_records.delete_failures(conn, dev_id, act, ips)
            source = "decommission" if device["decommissioning"] else "manual_retry"
            op_queue.enqueue(conn, dev_id, act, ips, source, new_id)
            queued += len(ips)

    skipped = sum(len(ips) for ips in selected.values()) - queued
    _write_audit_log(
        db_path, "retry", "manual retry", user=user,
        device_id=device_id if scope in ("item", "device") else None,
        details={"scope": scope, "device_id": device_id,
                 "ip_count": queued, "skipped": skipped})
    return {"queued": queued, "skipped": skipped}


def has_failures(db_path, device_id, kinds) -> bool:
    """True if the device has active failed items of one of *kinds*."""
    with get_db(db_path) as conn:
        return conn.execute(
            f"{_ACTIVE} AND device_id = ? AND kind IN ({','.join('?' for _ in kinds)})",
            (device_id, *kinds)).fetchone() is not None


def _group(rows) -> dict:
    groups = {}
    for row in rows:
        groups.setdefault((row["device_id"], row["action"]), set()).add(row["ip"])
    return groups


def _device(conn, device_id):
    return conn.execute(
        "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone()


def _needs_read(device) -> bool:
    """True if removals may only be queued for this device after a read."""
    return (device is not None
            and device["device_type"] in pending_work.READABLE
            and device["status"] != "offline"
            and not device["recovery_pending"])


def _eligible(conn, device_id, action, ips) -> set:
    """The IPs of *ips* that are Pending_Work and have no unfinished cover."""
    device = _device(conn, device_id)
    if device is None or not ips:
        return set()
    decommissioning = bool(device["decommissioning"])
    listed = {r[0] for r in conn.execute("SELECT ip_address FROM block_entries")}
    records = dict(conn.execute(
        "SELECT ip, confirmed FROM device_records WHERE device_id = ?",
        (device_id,)).fetchall())
    if action == "add":
        pending = set() if decommissioning else {
            ip for ip in ips if ip in listed and records.get(ip) != 1}
    else:
        pending = {ip for ip in ips
                   if ip in records and (decommissioning or ip not in listed)}
    covered = {canonical_ip(row[0]) for row in conn.execute(
        f"""SELECT j.value FROM operation_queue q,
                   json_each(COALESCE(q.pending_ips, q.ip_addresses)) j
            WHERE q.device_id = ? AND q.action = ? AND {op_queue.UNFINISHED}""",
        (device_id, action))}
    return pending - covered


def _read(db_path, devices) -> set:
    """Settle the removals of *devices* against their state.

    A device in use is not waited for, as that would hold up the request.

    Returns:
        Ids of the devices that were read.
    """
    if not devices:
        return set()

    def read(device):
        failure = read_before_removals(db_path, device, wait=False)
        if failure == "unreachable":
            connectivity.record_unreachable(device["id"], db_path=db_path)
        elif failure is None:
            connectivity.record_reached(device["id"], by_call=True, db_path=db_path)
        return device["id"] if failure is None else None

    with ThreadPoolExecutor(max_workers=_READERS) as pool:
        return set(pool.map(read, devices)) - {None}
