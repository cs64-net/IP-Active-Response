"""The only writer of ``device_records`` and ``failed_items``.

A device record says an IP may be on a device. A failed item holds the last
failure per device, IP and action. Every write to a record sets its
``updated_at``.

Every function writes through the caller's connection without committing, so the
writes share the caller's transaction. IPs are stored and matched in
``canonical_ip`` form, with one set of statements per chunk of IPs.
"""

import json
import re

from services import clock
from services.ip_validation import canonical_ip
from services.op_queue import chunked


def _keys(ips):
    return list(dict.fromkeys(canonical_ip(ip) for ip in ips))


def _marks(values):
    return ",".join("?" for _ in values)


def _now():
    return clock.now().strftime("%Y-%m-%d %H:%M:%S")


# Device records

def stamp():
    # Microseconds, to order a write against the start of a state read
    return clock.now().strftime("%Y-%m-%d %H:%M:%S.%f")


def add_unconfirmed(conn, device_id, ips, method=None):
    """Insert the missing records of *ips* as unconfirmed, before an ``add``.

    An existing record keeps its ``confirmed`` value and loses its ``seeded``
    mark. *method* is the pfSense block method the add uses; it is added to the
    record's ``methods``.
    """
    encoded = None if method is None else f'["{method}"]'
    updated_at = stamp()
    for chunk in chunked(_keys(ips)):
        rows = ",".join("(?, ?, 0, ?, ?)" for _ in chunk)
        params = [value for ip in chunk for value in (device_id, ip, encoded, updated_at)]
        conn.execute(
            f"""INSERT INTO device_records (device_id, ip, confirmed, methods, updated_at)
                VALUES {rows}
                ON CONFLICT (device_id, ip) DO UPDATE SET
                    seeded = 0, updated_at = excluded.updated_at, methods = CASE
                    WHEN excluded.methods IS NULL THEN methods
                    WHEN methods IS NULL THEN excluded.methods
                    WHEN EXISTS (SELECT 1 FROM json_each(device_records.methods)
                                 WHERE value = ?) THEN methods
                    ELSE json_insert(methods, '$[#]', ?)
                END""",
            (*params, method, method),
        )


def clear_seeded(conn, device_id, ips):
    """Turn the removals of *ips* into normal Pending_Work."""
    updated_at = stamp()
    for chunk in chunked(_keys(ips)):
        conn.execute(
            f"""UPDATE device_records SET seeded = 0, updated_at = ?
                WHERE device_id = ? AND ip IN ({_marks(chunk)})""",
            (updated_at, device_id, *chunk),
        )


def methods_of(conn, device_id, ips):
    """Map each recorded IP of *ips* to the pfSense block methods it names."""
    found = {}
    for chunk in chunked(_keys(ips)):
        for row in conn.execute(
            f"""SELECT ip, methods FROM device_records
                WHERE device_id = ? AND ip IN ({_marks(chunk)})""",
            (device_id, *chunk),
        ):
            found[row["ip"]] = json.loads(row["methods"] or "[]")
    return found


def _set_confirmed(conn, device_id, ips, confirmed):
    updated_at = stamp()
    for chunk in chunked(_keys(ips)):
        conn.execute(
            f"""UPDATE device_records SET confirmed = ?, updated_at = ?
                WHERE device_id = ? AND ip IN ({_marks(chunk)})""",
            (confirmed, updated_at, device_id, *chunk),
        )


def confirm(conn, device_id, ips):
    """Mark the records of *ips* as confirmed by the device."""
    _set_confirmed(conn, device_id, ips, 1)


def unconfirm(conn, device_id, ips=None):
    """Mark the records of *ips* as unconfirmed; all of the device's if None."""
    if ips is None:
        conn.execute(
            "UPDATE device_records SET confirmed = 0, updated_at = ? WHERE device_id = ?",
            (stamp(), device_id))
    else:
        _set_confirmed(conn, device_id, ips, 0)


def delete_records(conn, device_id, ips, method=None):
    """Apply a confirmed removal of *ips* from a device.

    Without *method* the records are deleted. With a pfSense block method, that
    method leaves each record's ``methods``, and a record is deleted once no
    method is left.
    """
    for chunk in chunked(_keys(ips)):
        where = f"device_id = ? AND ip IN ({_marks(chunk)})"
        if method is not None:
            conn.execute(
                f"""UPDATE device_records SET methods =
                        (SELECT json_group_array(value)
                         FROM json_each(device_records.methods) WHERE value <> ?),
                        updated_at = ?
                    WHERE {where} AND methods IS NOT NULL""",
                (method, stamp(), device_id, *chunk),
            )
            where += " AND (methods IS NULL OR methods = '[]')"
        conn.execute(f"DELETE FROM device_records WHERE {where}", (device_id, *chunk))


# Failed items

def record_failures(conn, device_id, action, ips, kind, message=None, operation_id=None):
    """Store the latest failure of *action* for each IP on a device.

    A resolved item becomes active again. A dismissal is kept.

    Args:
        message: One message for every IP, or a ``{ip: message}`` dict.
    """
    if isinstance(message, dict):
        messages = {canonical_ip(ip): text for ip, text in message.items()}
    else:
        messages = None
    failed_at = _now()
    for chunk in chunked(_keys(ips)):
        rows = ",".join("(?, ?, ?, ?, ?, ?, ?)" for _ in chunk)
        params = [
            value for ip in chunk for value in (
                device_id, ip, action, kind,
                message if messages is None else messages.get(ip),
                operation_id, failed_at)
        ]
        conn.execute(
            f"""INSERT INTO failed_items
                    (device_id, ip, action, kind, message, operation_id, failed_at)
                VALUES {rows}
                ON CONFLICT (device_id, ip, action) DO UPDATE SET
                    kind = excluded.kind, message = excluded.message,
                    operation_id = excluded.operation_id,
                    failed_at = excluded.failed_at, resolved_at = NULL""",
            params,
        )


def record_cancelled_adds(conn, device_id, ips, operation_id=None):
    """Exclude the remaining IPs of an ``add`` that a user cancelled."""
    record_failures(conn, device_id, "add", ips, "cancelled", operation_id=operation_id)


def _resolve(conn, where, params, resolved_at) -> list:
    """Resolve the unresolved items matching *where*.

    Returns:
        ``(operation_id, device_id, action, ip)`` of each error that ended. A
        cancelled ``add`` was never one.
    """
    where += " AND resolved_at IS NULL"
    ended = [tuple(row) for row in conn.execute(
        f"""SELECT operation_id, device_id, action, ip FROM failed_items
            WHERE {where} AND kind <> 'cancelled'""", params)]
    conn.execute(
        f"UPDATE failed_items SET resolved_at = ? WHERE {where}", (resolved_at, *params))
    return ended


def audit_resolved(conn, resolved):
    """Write one audit row per operation, device and action for *resolved* items."""
    grouped = {}
    for operation_id, device_id, action, ip in resolved:
        grouped.setdefault((operation_id, device_id, action), []).append(ip)
    conn.executemany(
        """INSERT INTO audit_log
               (event_type, action, target_ips, device_id, operation_id, details)
           VALUES ('push', 'failures resolved', ?, ?, ?, ?)""",
        [(json.dumps(ips), device_id, operation_id,
          json.dumps({"action": action, "device_id": device_id}))
         for (operation_id, device_id, action), ips in grouped.items()],
    )


def resolve_failures(conn, device_id, action, ips):
    """Resolve the items of IPs for which *action* succeeded or was skipped.

    Returns:
        The errors that ended, for the caller to audit (see ``audit_resolved``).
    """
    resolved_at, resolved = _now(), []
    for chunk in chunked(_keys(ips)):
        resolved += _resolve(
            conn, f"device_id = ? AND action = ? AND ip IN ({_marks(chunk)})",
            (device_id, action, *chunk), resolved_at)
    return resolved


def resolve_present_adds(conn, device_id, ips):
    """End the active ``add`` errors of IPs a state read found on the device.

    Cancelled and dismissed adds keep their items: they still exclude a re-add.
    Their push statuses become ``success``. Audits what it resolves.
    """
    resolved_at, ended = _now(), []
    for chunk in chunked(_keys(ips)):
        where = (f"device_id = ? AND action = 'add' AND dismissed_at IS NULL "
                 f"AND kind <> 'cancelled' AND ip IN ({_marks(chunk)})")
        found = _resolve(conn, where, (device_id, *chunk), resolved_at)
        ended += found
        if found:
            names = [item[3] for item in found]
            conn.execute(
                f"""UPDATE push_statuses
                    SET status = 'success', pushed_at = ?, error_message = NULL
                    WHERE device_id = ? AND block_entry_id IN (
                        SELECT id FROM block_entries WHERE ip_address IN ({_marks(names)}))""",
                (resolved_at, device_id, *names))
    audit_resolved(conn, ended)


def _supersede(conn, ips, device_id, deleted_action, resolved_action):
    resolved_at, resolved = _now(), []
    # Naming the devices lets SQLite use the (device_id, ip, action) key
    if device_id is None:
        devices, args = "device_id IN (SELECT id FROM managed_devices)", ()
    else:
        devices, args = "device_id = ?", (device_id,)
    # A decommission still removes an IP that is blocked again
    keep = "" if resolved_action != "remove" else (
        " AND device_id NOT IN (SELECT id FROM managed_devices WHERE decommissioning = 1)")
    for chunk in chunked(_keys(ips)):
        where = f"{devices} AND ip IN ({_marks(chunk)}) AND action = ?"
        conn.execute(
            f"DELETE FROM failed_items WHERE {where}", (*args, *chunk, deleted_action))
        resolved += _resolve(conn, where + keep, (*args, *chunk, resolved_action),
                             resolved_at)
    audit_resolved(conn, resolved)


def ip_blocked(conn, ips, device_id=None):
    """Delete the ``add`` items of blocked IPs and resolve their ``remove`` items.

    The ``remove`` items of a decommissioning device stay. Covers every device unless *device_id* is given.
    """
    _supersede(conn, ips, device_id, "add", "remove")


def ip_unblocked(conn, ips, device_id=None):
    """Delete the ``remove`` items of unblocked IPs and resolve their ``add`` items.

    Covers every device unless *device_id* is given.
    """
    _supersede(conn, ips, device_id, "remove", "add")
    # A lockout skip ends with the block it belongs to
    where, args = ("", ()) if device_id is None else (" AND device_id = ?", (device_id,))
    for chunk in chunked(_keys(ips)):
        conn.execute(f"DELETE FROM lockout_skips WHERE ip IN ({_marks(chunk)}){where}",
                     (*chunk, *args))


def dismiss_failures(conn, device_id, action, ips):
    """Dismiss the unresolved items of *ips*.

    This excludes a failed ``add``. It only hides a failed ``remove``.
    """
    dismissed_at = _now()
    for chunk in chunked(_keys(ips)):
        conn.execute(
            f"""UPDATE failed_items SET dismissed_at = ?
                WHERE device_id = ? AND action = ? AND ip IN ({_marks(chunk)})
                  AND resolved_at IS NULL AND dismissed_at IS NULL""",
            (dismissed_at, device_id, action, *chunk),
        )


def dismissed_adds(conn, device_id) -> set:
    """The IPs whose failed ``add`` on a device is dismissed and unresolved."""
    return {row[0] for row in conn.execute(
        """SELECT ip FROM failed_items WHERE device_id = ? AND action = 'add'
             AND dismissed_at IS NOT NULL AND resolved_at IS NULL""", (device_id,))}


def _hidden(alias) -> str:
    return f"""({alias}.status = 'failed' AND EXISTS (
        SELECT 1 FROM failed_items f JOIN block_entries e ON e.ip_address = f.ip
        WHERE e.id = {alias}.block_entry_id AND f.device_id = {alias}.device_id
          AND f.action = 'add'
          AND (f.kind = 'cancelled'
               OR f.dismissed_at IS NOT NULL OR f.resolved_at IS NOT NULL)))"""


def shown_status(alias) -> str:
    """The ``status`` of a ``push_statuses`` row as it is displayed."""
    return f"CASE WHEN {_hidden(alias)} THEN 'cancelled' ELSE {alias}.status END"


def push_columns(alias) -> str:
    """``status`` and ``error_message`` columns of ``push_statuses`` for display.

    A failure whose ``add`` item is cancelled, dismissed or resolved is not an error
    and reads as ``cancelled``.
    """
    return (f"{shown_status(alias)} AS status, CASE WHEN {_hidden(alias)} "
            f"THEN NULL ELSE {alias}.error_message END AS error_message")


def current_error(stored, reasons, hidden=False):
    """The error of a queue row or operation, true to its active failed items.

    *reasons* are the messages of the active items. A stored "N IPs failed"
    summary is rebuilt when it counts or quotes an IP that is no longer failing,
    for example one whose item a later block or unblock deleted. Any other stored
    text is rebuilt only when *hidden* says some items are resolved or dismissed.
    """
    if not reasons:
        return None
    # search, not match: a partial result starts "Partial: ..."
    counted = re.search(r"(\d+) IPs failed", stored or "")
    if not hidden and (not counted or (int(counted[1]) == len(reasons)
                                       and any(r and stored.endswith(r) for r in reasons))):
        return stored
    return f"{len(reasons)} IPs failed" + (f": {reasons[0]}" if reasons[0] else "")


def delete_failures(conn, device_id, action=None, ips=None, kinds=None):
    """Delete a device's items, for a manual retry or a connection settings change.

    Each of *action*, *ips* and *kinds* narrows the selection; None means any.
    """
    where, params = "device_id = ?", [device_id]
    if action is not None:
        where += " AND action = ?"
        params.append(action)
    if kinds is not None:
        kinds = list(kinds)
        where += f" AND kind IN ({_marks(kinds)})"
        params.extend(kinds)
    if ips is None:
        conn.execute(f"DELETE FROM failed_items WHERE {where}", params)
        return
    for chunk in chunked(_keys(ips)):
        conn.execute(
            f"DELETE FROM failed_items WHERE {where} AND ip IN ({_marks(chunk)})",
            (*params, *chunk),
        )
