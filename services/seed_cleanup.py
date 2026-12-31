"""Settle removals against the device state, so absent IPs need no Operation.

The upgrade records every IP that may be on a device and marks those records
``seeded``. Most of their removals are for IPs that are long gone. For a device
whose state can be read, the orchestrator runs ``run`` before anything else: no
seeded removal is queued or sent until the device has been read.

A record is deleted only when a complete read shows the IP nowhere on the
device. Anything that leaves that in doubt keeps the record.
"""

import json
import uuid

from clients.errors import DeviceError
from clients.null_routes import parse_destination
from database import get_db
from services import device_records, op_queue, pending_work, route_tagging
from services.ip_validation import canonical_ip

# Device types whose state can be read
READABLE = pending_work.READABLE

# Records that are pending removals; {} narrows the selection
_REMOVALS = """
    SELECT r.ip, r.seeded, r.updated_at FROM device_records r
    JOIN managed_devices m ON m.id = r.device_id
    WHERE r.device_id = ? {}
      AND (m.decommissioning = 1
           OR NOT EXISTS (SELECT 1 FROM block_entries b WHERE b.ip_address = r.ip))
"""


def due_devices(db_path) -> list:
    """Ids of reachable devices with seeded removals."""
    with get_db(db_path) as conn:
        return [r["id"] for r in conn.execute(
            """SELECT m.id FROM managed_devices m
               WHERE m.status = 'online' AND IFNULL(m.recovery_pending, 0) = 0
                 AND EXISTS (
                     SELECT 1 FROM device_records r
                     WHERE r.device_id = m.id AND r.seeded = 1
                       AND (m.decommissioning = 1 OR NOT EXISTS (
                           SELECT 1 FROM block_entries b WHERE b.ip_address = r.ip)))""")]


def seeded_removals(conn, device_id) -> set:
    """IPs of the device's seeded removals."""
    return {r["ip"] for r in conn.execute(
        _REMOVALS.format("AND r.seeded = 1"), (device_id,))}


def needs_read(conn, device) -> bool:
    """True if a readable device has removals to check before they are queued."""
    return device["device_type"] in READABLE and conn.execute(
        _REMOVALS.format(""), (device["id"],)).fetchone() is not None


def held_rows(conn, device: dict, row_ids: list) -> set:
    """The rows of *row_ids* that must wait for the device to be read.

    These are removals naming a seeded removal of a readable device.
    """
    if device["device_type"] not in READABLE or not row_ids:
        return set()
    seeded = seeded_removals(conn, device["id"])
    if not seeded:
        return set()
    wanted = set(row_ids)
    return {row["id"] for row in conn.execute(
        """SELECT id, COALESCE(pending_ips, ip_addresses) AS ips FROM operation_queue
           WHERE device_id = ? AND action = 'remove'
             AND status IN ('pending', 'failed')""", (device["id"],))
        if row["id"] in wanted
        and any(canonical_ip(ip) in seeded for ip in json.loads(row["ips"]))}


def run(db_path, device: dict, factory) -> list:
    """Settle the seeded removals of a device.

    A present IP is normal Pending_Work, which the sweep queues. A device being
    decommissioned waits for it, so its removals are queued here.

    Returns:
        Ids of the new queue rows.

    Raises:
        Exception: As for ``settle``.
    """
    present = set(settle(db_path, device, factory))
    if not present:
        return []
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT decommissioning FROM managed_devices WHERE id = ?",
            (device["id"],)).fetchone()
        if row is None or not row["decommissioning"]:
            return []
        covered = _row_ips(conn, device["id"],
                           f"action = 'remove' AND {op_queue.UNFINISHED}")
        return op_queue.enqueue(
            conn, device["id"], "remove",
            [ip for ip in pending_work.pending_removes(conn, device["id"])
             if ip in present and ip not in covered],
            "decommission", str(uuid.uuid4()))


def settle(db_path, device: dict, factory, seeded_only: bool = True) -> list:
    """Read a device and settle its pending removals against what it holds.

    An absent IP loses its record, leaves the older ``remove`` rows and has its
    failed removal resolved, with no Operation and no removal call. A present IP
    loses its ``seeded`` mark and stays Pending_Work. A record covered by an
    ``in_progress`` row, or written since the read started, is kept.

    For a device whose state cannot be read, the seeded marks are only cleared.

    The caller must keep other device calls away while this runs.

    Args:
        db_path: Path to the database.
        device: ``managed_devices`` row.
        factory: Builds the device client from *device*.
        seeded_only: False to settle every pending removal.

    Returns:
        The IPs found present. Empty for a device that cannot be read.

    Raises:
        Exception: From the client if the device cannot be read completely.
            Nothing has then changed.
    """
    device_id = device["id"]
    narrow = "AND r.seeded = 1" if seeded_only else ""
    with get_db(db_path) as conn:
        ips = [r["ip"] for r in conn.execute(_REMOVALS.format(narrow), (device_id,))]
        newest_row = conn.execute("SELECT MAX(id) FROM operation_queue").fetchone()[0] or 0
    if not ips:
        return []

    if device["device_type"] not in READABLE:
        with get_db(db_path) as conn:
            device_records.clear_seeded(conn, device_id, ips)
        return []

    # Untagged routes look manual, which would count as removed
    if device["device_type"] == "linux" and route_tagging.backlog(db_path, device_id):
        raise DeviceError("rejected", "Existing routes are not tagged yet")

    started = device_records.stamp()
    find = _read_state(device, factory)

    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        # Selected again: an IP may have been blocked during the read
        records = conn.execute(_REMOVALS.format(narrow), (device_id,)).fetchall()
        busy = _row_ips(conn, device_id, "status = 'in_progress'")
        absent, present, methods = [], [], {}
        for record in records:
            ip = record["ip"]
            found = find(ip)
            if found is not None:
                present.append(ip)
                for method in found:
                    methods.setdefault(method, []).append(ip)
            elif ip not in busy and (record["updated_at"] is None
                                     or record["updated_at"] < started):
                absent.append(ip)

        device_records.clear_seeded(conn, device_id, present)
        # A removal must reach every place the IP was found
        for method, found_ips in methods.items():
            device_records.add_unconfirmed(conn, device_id, found_ips, method)
        if absent:
            device_records.delete_records(conn, device_id, absent)
            device_records.audit_resolved(
                conn, device_records.resolve_failures(conn, device_id, "remove", absent))
            _drop_from_rows(conn, device_id, set(absent), newest_row)
            conn.execute(
                """INSERT INTO audit_log (event_type, action, device_id, details)
                   VALUES ('reconciliation', 'absent removals settled', ?, ?)""",
                (device_id, json.dumps({"ip_count": len(absent), "device_id": device_id})))
    return present


def _read_state(device: dict, factory):
    """Read a device and return a lookup of what it holds.

    The lookup takes an IP and returns None if the IP is absent everywhere,
    else the pfSense block methods it was found under (empty for Linux).
    """
    client = factory(device)
    if device["device_type"] == "linux":
        table = client.get_route_table()
        # A limited `ip` cannot say who added a route, so any blackhole counts
        limited = getattr(client, "limited", None) is True

        def find(ip):
            routes = table.at(parse_destination(ip))
            return [] if any(r.owned or (limited and r.null) for r in routes) else None
    else:
        table, entries, unapplied = client.read_block_state()
        if unapplied:  # what the pages no longer list may still be in force
            raise DeviceError("rejected", "pfSense has changes waiting for Apply Changes")
        aliased = set()
        for entry in entries:
            try:
                aliased.add(parse_destination(entry))
            except ValueError:
                pass  # a host name or nested alias is never one of ours

        def find(ip):
            network = parse_destination(ip)
            methods = []
            if any(r.owned for r in table.at(network)):
                methods.append("null_route")
            if network in aliased:
                methods.append("floating_rule")
            return methods or None

    def lookup(ip):
        try:
            return find(ip)
        except ValueError:
            return []  # cannot be compared, so never call it absent

    return lookup


def _row_ips(conn, device_id, condition) -> set:
    """Remaining IPs of the device's rows matching the fixed SQL *condition*."""
    return {canonical_ip(ip) for row in conn.execute(
        f"""SELECT COALESCE(pending_ips, ip_addresses) AS ips FROM operation_queue
            WHERE device_id = ? AND {condition}""", (device_id,))
        for ip in json.loads(row["ips"])}


def _drop_from_rows(conn, device_id, absent: set, newest_row: int):
    """Settle *absent* IPs in the removals queued before the read.

    A row with nothing left is completed.
    """
    rows = conn.execute(
        """SELECT id, COALESCE(pending_ips, ip_addresses) AS ips, ip_errors
           FROM operation_queue
           WHERE device_id = ? AND action = 'remove' AND id <= ?
             AND status IN ('pending', 'failed')""", (device_id, newest_row)).fetchall()
    for row in rows:
        ips = json.loads(row["ips"])
        left = [ip for ip in ips if canonical_ip(ip) not in absent]
        if len(left) == len(ips):
            continue
        errors = {ip: text for ip, text in json.loads(row["ip_errors"] or "{}").items()
                  if canonical_ip(ip) not in absent}
        conn.execute(
            """UPDATE operation_queue
               SET pending_ips = ?, remaining_count = ?, ip_errors = ?
               WHERE id = ?""",
            (json.dumps(left), len(left), json.dumps(errors) if errors else None, row["id"]))
        if not left:
            conn.execute(
                """UPDATE operation_queue
                   SET status = 'completed', completed_at = CURRENT_TIMESTAMP,
                       next_retry_at = NULL, failure_kind = NULL, error_message = NULL
                   WHERE id = ?""", (row["id"],))
