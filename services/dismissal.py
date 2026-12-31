"""Dismiss failed items on request (Requirements 21.4, 21.5 and 21.7).

A dismissed ``add`` is excluded from automatic queueing. A dismissed ``remove``
is only hidden and stays retried. Devices, device records and the blocklist are
not changed. ``operation_queue.dismissed_at`` hides finished rows from the
operations view.
"""

import json

from database import get_db
from services import device_records, op_queue
from services.ip_validation import canonical_ip
from services.rules_engine import _write_audit_log

SCOPES = ("item", "operation", "all")

_ACTIVE = """SELECT operation_id, device_id, action, ip FROM failed_items
    WHERE resolved_at IS NULL AND dismissed_at IS NULL AND kind <> 'cancelled'"""


def dismiss(db_path, user, scope, device_id=None, ip=None, action=None,
            operation_id=None) -> dict:
    """Dismiss the active failed items of one scope.

    Args:
        db_path: Path to the database.
        user: Requesting user, for the audit log.
        scope: ``"item"`` (*device_id*, *ip* and optionally *action*),
            ``"operation"`` (*operation_id*) or ``"all"``. The last two also
            hide finished queue rows: all of the operation's, or every failed
            one.

    Returns:
        ``{"dismissed": n}``, counting failed items.
    """
    sql, params = _ACTIVE, []
    if scope == "item":
        sql, params = sql + " AND device_id = ? AND ip = ?", [device_id, canonical_ip(ip)]
        if action:
            sql, params = sql + " AND action = ?", params + [action]
    elif scope == "operation":
        sql, params = sql + " AND operation_id = ?", [operation_id]
    elif scope != "all":
        raise ValueError(f"Unknown dismiss scope: {scope}")

    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        items = conn.execute(sql, params).fetchall()
        by_device, by_audit = {}, {}
        for op_id, dev_id, act, item_ip in items:
            by_device.setdefault((dev_id, act), []).append(item_ip)
            by_audit.setdefault((op_id, dev_id), {}).setdefault(act, []).append(item_ip)
        for (dev_id, act), ips in by_device.items():
            device_records.dismiss_failures(conn, dev_id, act, ips)
            if act == "add":
                _end_retries(conn, dev_id)
        if scope != "item":
            where = f"dismissed_at IS NULL AND NOT {op_queue.UNFINISHED}"
            args = []
            if scope == "operation":
                where, args = where + " AND operation_id = ?", [operation_id]
            else:
                where += " AND status = 'failed'"
            conn.execute(
                f"UPDATE operation_queue SET dismissed_at = CURRENT_TIMESTAMP WHERE {where}",
                args)

    for (op_id, dev_id), actions in by_audit.items():
        _write_audit_log(
            db_path, "dismiss", "failures dismissed", user=user,
            target_ips=sorted({i for ips in actions.values() for i in ips}),
            device_id=dev_id, operation_id=op_id,
            details={"scope": scope, "device_id": dev_id, "actions": actions})
    return {"dismissed": len(items)}


def _end_retries(conn, device_id):
    """End and hide the retrying ``add`` rows that have only dismissed IPs left."""
    dismissed = device_records.dismissed_adds(conn, device_id)
    rows = conn.execute(
        f"""SELECT id, COALESCE(pending_ips, ip_addresses) AS ips FROM operation_queue
            WHERE device_id = ? AND action = 'add' AND status = 'failed'
              AND {op_queue.UNFINISHED}""", (device_id,)).fetchall()
    for row in rows:
        if all(canonical_ip(ip) in dismissed for ip in json.loads(row["ips"])):
            conn.execute(
                """UPDATE operation_queue
                   SET next_retry_at = NULL, dismissed_at = CURRENT_TIMESTAMP
                   WHERE id = ?""", (row["id"],))
