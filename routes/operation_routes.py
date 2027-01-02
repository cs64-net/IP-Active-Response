"""Operation status routes for polling async operation results and Operations Log."""

import json
import logging
import re

from flask import Blueprint, jsonify, render_template, request, session

from auth import login_required
from config import Config
from database import get_db
from services import device_records, dismissal, lockout, manual_retry, op_queue, paging, settings
from services.ip_validation import canonical_ip, parse_network
from services.push_orchestrator import PushOrchestrator, _entry_ids
from services.rules_engine import RulesEngine
from services.vendor_devices import STAGED_PREFIX

logger = logging.getLogger(__name__)

operations_bp = Blueprint("operations", __name__)


@operations_bp.route("/api/operations/<operation_id>")
@login_required
def get_operation_status(operation_id):
    """Return current status of an operation and its per-device results."""
    db_path = Config.DATABASE_PATH
    engine = RulesEngine(db_path=db_path)

    result = engine.get_operation_status(operation_id)
    if result is None:
        return jsonify({"success": False, "message": "Operation not found."}), 404

    return jsonify({"success": True, **result})


# Status priority for ordering: lower number = higher priority
_STATUS_PRIORITY = {
    "in_progress": 0,
    "pending": 1,
    "failed": 2,
    "completed": 3,
}


@operations_bp.route("/operations")
@login_required
def operations_log():
    """Render the Operations Log page."""
    with get_db(Config.DATABASE_PATH) as conn:
        event_types = [row[0] for row in conn.execute(
            "SELECT DISTINCT event_type FROM audit_log ORDER BY event_type")]
    return render_template("operations.html", event_types=event_types)


_DEVICE_NAME = "COALESCE(NULLIF(md.friendly_name, ''), md.hostname)"
# Longest action, address list or details text sent per audit entry
_AUDIT_TEXT = 500

_AUDIT_VIEW = paging.View(
    sorts={"time": "a.timestamp", "event_type": "a.event_type", "user": "a.user",
           "action": "a.action", "device": _DEVICE_NAME},
    default_sort="-time",
    search=("a.event_type", "a.user", "a.action", _DEVICE_NAME, "a.target_ips", "a.details"),
    filters={"event_type": ("a.event_type", None)},
    key="a.id",
)


@operations_bp.route("/api/audit")
@login_required
def list_audit():
    """Return one page of the audit log. Long texts are cut to bound the response."""
    query = paging.parse(request.args, _AUDIT_VIEW)
    with get_db(Config.DATABASE_PATH) as conn:
        return jsonify(paging.fetch(
            conn, query,
            columns=f"""a.id, a.timestamp AS time, a.event_type, a.user,
                substr(a.action, 1, {_AUDIT_TEXT}) AS action, {_DEVICE_NAME} AS device,
                substr(a.details, 1, {_AUDIT_TEXT}) AS details,
                substr(a.target_ips, 1, {_AUDIT_TEXT}) AS target_ips,
                CASE WHEN json_valid(a.target_ips)
                     THEN json_array_length(a.target_ips) END AS ip_count""",
            source="audit_log a LEFT JOIN managed_devices md ON md.id = a.device_id",
        ))


@operations_bp.route("/api/operations")
@login_required
def list_operations():
    """Return operations with optional status filter, ordered by status priority.

    With ``page`` or ``page_size`` the result is one page of grouped operations.
    """
    if "page" in request.args or "page_size" in request.args:
        return _operations_page()
    status_filter = request.args.get("status")

    try:
        with get_db(Config.DATABASE_PATH) as conn:
            operations, summary = load_operations(conn, status_filter)
        return jsonify({"operations": operations, "summary": summary})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# Grouped status: the first of these held by any row (Requirement 16.5)
_STATUSES = ("in_progress", "pending", "failed", "completed", "cancelled")

CATEGORIES = ("succeeded", "failed", "pending", "waiting", "cancelled")

# One row per visible queue row with the status load_operations shows for it.
# A failed row with no active failed item is pending while retried, else hidden.
_SHOWN_ROWS = f"""
    SELECT id, operation_id, device_id, action, created_at, completed_at,
           ip_count, error_message, attempt_count,
           CASE
             WHEN status <> 'failed' THEN status
             WHEN EXISTS (SELECT 1 FROM json_each(q.ip_addresses) j
                    CROSS JOIN failed_items f
                    WHERE f.device_id = q.device_id AND f.ip = j.value
                      AND f.action = q.action AND f.operation_id = q.operation_id
                      AND f.kind <> 'cancelled' AND f.resolved_at IS NULL
                      AND f.dismissed_at IS NULL) THEN 'failed'
             WHEN {op_queue.UNFINISHED} THEN 'pending'
           END AS shown
    FROM operation_queue q
    WHERE dismissed_at IS NULL
"""

_RANK = "CASE shown " + " ".join(
    f"WHEN '{status}' THEN {rank}" for rank, status in enumerate(_STATUSES)) + " END"

# One row per operation, with the number of its devices in each status
_GROUPS = f"""(
    SELECT operation_id, MIN(rank) AS rank,
           CASE MIN(rank) {" ".join(f"WHEN {r} THEN '{s}'" for r, s in enumerate(_STATUSES))}
           END AS status,
           group_concat(DISTINCT action) AS action, MIN(created_at) AS created_at,
           CASE WHEN MIN(rank) > 1 THEN MAX(completed_at) END AS completed_at,
           COUNT(*) AS device_count, SUM(ip_count) AS ip_count,
           MAX(attempts) AS attempt_count,
           substr(MAX(error), 1, {_AUDIT_TEXT}) AS error_message,
           {", ".join(f"SUM(rank = {r}) AS devices_{s}" for r, s in enumerate(_STATUSES))}
    FROM (SELECT operation_id, device_id, MIN({_RANK}) AS rank,
                 group_concat(DISTINCT action) AS action,
                 MIN(created_at) AS created_at, MAX(completed_at) AS completed_at,
                 SUM(ip_count) AS ip_count, MAX(attempt_count) AS attempts,
                 MAX(CASE WHEN shown = 'failed' THEN error_message END) AS error
          FROM ({_SHOWN_ROWS}) WHERE shown IS NOT NULL
          GROUP BY operation_id, device_id)
    GROUP BY operation_id) o"""

_GROUP_VIEW = paging.View(
    # One expression, so "-priority" reverses all of it. A Julian day is below 1e7
    sorts={"priority": "o.rank * 10000000 - julianday(o.created_at)", "created": "o.created_at"},
    default_sort="priority",
    filters={"status": ("o.status", _STATUSES)},
    key="o.operation_id",
)

# The queue rows of one operation, in the order of load_operations
_ROW_VIEW = paging.View(sorts={"priority": "id"}, default_sort="priority", key="id")

_ITEM_VIEW = paging.View(
    sorts={"device": "t.device", "ip": "t.ip"},
    default_sort="device",
    search=("t.device", "t.ip", "t.error_message"),
    filters={"category": ("t.category", CATEGORIES)},
    key="t.id",
)


def operation_summary(conn):
    """Return the number of queue rows per shown status, without loading them."""
    summary = dict.fromkeys(_STATUSES, 0)
    for status, number in conn.execute(
            f"SELECT shown, COUNT(*) FROM ({_SHOWN_ROWS}) GROUP BY shown"):
        if status in summary:
            summary[status] = number
    return summary


def category_case():
    """SQL category of a push status (Requirement 16.1).

    The query must name ``push_statuses ps``, ``block_entries b`` and
    ``managed_devices md``.
    """
    return f"""CASE
        WHEN ps.status = 'success' THEN 'succeeded'
        WHEN ({device_records.shown_status("ps")}) = 'cancelled' THEN 'cancelled'
        WHEN ps.status = 'failed' THEN 'failed'
        WHEN EXISTS (SELECT 1 FROM failed_items f
            WHERE f.device_id = ps.device_id AND f.ip = b.ip_address
              AND f.action = 'add' AND f.resolved_at IS NULL
              AND (f.kind = 'cancelled' OR f.dismissed_at IS NOT NULL))
          THEN 'cancelled'
        WHEN md.status = 'offline' THEN 'waiting'
        ELSE 'pending'
    END"""


def _operation_data(conn, operation_ids):
    """The failed items, route notes, skips and queue rows of the operations."""
    marks = ",".join("?" * len(operation_ids))
    devices = f"SELECT device_id FROM operation_queue WHERE operation_id IN ({marks})"
    failed = {(f["device_id"], f["ip"], f["action"]): f for f in conn.execute(
        f"""SELECT f.*, (SELECT MAX(r.confirmed) FROM device_records r
                   WHERE r.device_id = f.device_id AND r.ip = f.ip) AS recorded
            FROM failed_items f WHERE f.device_id IN ({devices})""", operation_ids)}
    route_notes = {(r[0], r[1]): r[2] for r in conn.execute(
        f"""SELECT ps.device_id, b.ip_address, ps.note FROM push_statuses ps
            JOIN block_entries b ON b.id = ps.block_entry_id
            WHERE ps.note <> '' AND ps.note NOT LIKE '{lockout.NOTE_PREFIX}%'
              AND ps.device_id IN ({devices})""", operation_ids)}
    skips = lockout.skip_reasons(conn, devices, operation_ids)
    rows = conn.execute(
        f"""SELECT q.operation_id, q.device_id, q.action, q.status,
                   q.ip_addresses, q.pending_ips, q.ip_errors, q.ip_notes,
                   q.id IN (SELECT id FROM operation_queue
                            WHERE {op_queue.UNFINISHED}) AS unfinished,
                   md.hostname, md.friendly_name, md.status AS device_status
            FROM operation_queue q
            LEFT JOIN managed_devices md ON md.id = q.device_id
            WHERE q.operation_id IN ({marks}) ORDER BY q.id""", operation_ids)
    return failed, route_notes, skips, rows


def _remaining(row, ips):
    """The IPs of a queue row that it has still to apply or remove."""
    if row["status"] == "completed":
        return set()
    return set(ips if row["pending_ips"] is None else json.loads(row["pending_ips"]))


def _device_name(row):
    return row["friendly_name"] or row["hostname"] or "Unknown"


def _live(row):
    """The category of an IP that the row is still to send."""
    return "waiting" if row["device_status"] == "offline" else "pending"


def _row_items(row, ips, failed, route_notes, skips):
    """Yield ``(key, item)`` for each IP of one queue row."""
    remaining = _remaining(row, ips)
    notes = json.loads(row["ip_notes"] or "{}")
    live = _live(row)
    add = row["action"] == "add"
    for ip in ips:
        item = failed.get((row["device_id"], canonical_ip(ip), row["action"]))
        if item and (item["operation_id"] == row["operation_id"]
                     or (ip in remaining and not row["unfinished"])):
            if item["resolved_at"]:
                achieved = item["recorded"] == 1 if add else item["recorded"] is None
                category = "succeeded" if achieved else "cancelled"
            elif item["dismissed_at"] or item["kind"] == "cancelled":
                category = "cancelled"
            else:
                category = live if row["unfinished"] else "failed"
        elif ip not in remaining:
            category = "succeeded"
        else:
            category = live if row["unfinished"] else "cancelled"
        # Only an active failed item is an error
        error = None
        if (category not in ("succeeded", "cancelled") and item
                and item["kind"] != "cancelled"
                and not item["resolved_at"] and not item["dismissed_at"]):
            error = item["message"]
        note = route_notes.get((row["device_id"], ip)) if add else notes.get(ip)
        yield (row["operation_id"], row["device_id"], row["action"], ip), {
            "ip": ip, "device_id": row["device_id"], "action": row["action"],
            "category": category, "error_message": error,
            "note": (note or "") if category == "succeeded" else "",
            "skip_reason": (skips.get((row["device_id"], canonical_ip(ip)), "")
                            if add and category == "succeeded" else ""),
            "hostname": row["hostname"] or "Unknown",
            "friendly_name": row["friendly_name"] or "",
            "device": _device_name(row),
        }


def _operation_items(conn, operation_ids):
    """Each IP on each device of the operations, in exactly one category.

    Returns ``{(operation_id, device_id, action, ip): item}``, using a fixed
    number of queries. A later row of the same device and action wins.
    """
    failed, route_notes, skips, rows = _operation_data(conn, operation_ids)
    items = {}
    for row in rows:
        ips = json.loads(row["ip_addresses"] or "[]")
        items.update(_row_items(row, ips, failed, route_notes, skips))
    return items


def _operation_totals(conn, operation_ids, ip_limit):
    """What the operations page shows about the items of each operation.

    Gives the same totals as ``_operation_items``, but counts the IPs of a
    device with no failed item, route note or skip as sets, without building one
    object per IP.

    Returns:
        ``{operation_id: {"counts", "ips", "noted", "skipped", "names"}}``.
        ``ips`` stops growing once it holds more than *ip_limit* IPs.
    """
    failed, route_notes, skips, rows = _operation_data(conn, operation_ids)
    totals = {op: {"counts": dict.fromkeys(CATEGORIES, 0), "ips": set(), "noted": 0,
                   "skipped": [], "names": set()} for op in operation_ids}
    detailed_keys = {(device_id, action) for device_id, _, action in failed}
    detailed_keys.update((device_id, "add") for device_id, _ in [*route_notes, *skips])
    detailed = {}  # key -> item, for the devices that need one object per IP
    plain = {}  # (operation, device, action) -> ({category: IPs}, noted IPs)
    for row in rows:
        ips = json.loads(row["ip_addresses"] or "[]")
        if not ips:
            continue
        total = totals[row["operation_id"]]
        total["names"].add(_device_name(row))
        if len(total["ips"]) <= ip_limit:
            total["ips"].update(ips)
        if (row["device_id"], row["action"]) in detailed_keys:
            detailed.update(_row_items(row, ips, failed, route_notes, skips))
            continue
        found = set(ips)
        sets, noted = plain.setdefault(
            (row["operation_id"], row["device_id"], row["action"]),
            ({c: set() for c in CATEGORIES}, set()))
        for members in (*sets.values(), noted):  # a later row wins
            if members:
                members -= found
        remaining = found & _remaining(row, ips)
        done = found - remaining
        sets["succeeded"] |= done
        sets[_live(row) if row["unfinished"] else "cancelled"] |= remaining
        if row["action"] == "remove" and row["ip_notes"]:
            noted.update(ip for ip, note in json.loads(row["ip_notes"]).items()
                         if note and ip in done and not note.startswith(STAGED_PREFIX))
    for (operation_id, _, _), (sets, noted) in plain.items():
        for category, members in sets.items():
            totals[operation_id]["counts"][category] += len(members)
        totals[operation_id]["noted"] += len(noted)
    for key, item in detailed.items():
        total = totals[key[0]]
        total["counts"][item["category"]] += 1
        total["noted"] += bool(item["note"]) and not item["note"].startswith(STAGED_PREFIX)
        if item["skip_reason"]:
            total["skipped"].append(item["skip_reason"])
    return totals


def _operations_page():
    """One page of operations grouped by ``operation_id``.

    ``ips`` is listed only for operations of at most Summary_Threshold IPs.
    """
    query = paging.parse(request.args, _GROUP_VIEW)
    where, params = [], []
    operation_id = request.args.get("operation_id")  # the link of a summary message
    search = request.args.get("search")
    if search:
        columns = ("q.operation_id", "q.id", "q.action", "q.ip_addresses", "q.status",
                   "q.created_at", "q.error_message", "md.hostname", "md.friendly_name")
        match = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in columns)
        where.append(f"""o.operation_id IN (SELECT q.operation_id FROM operation_queue q
            LEFT JOIN managed_devices md ON md.id = q.device_id WHERE {match})""")
        params = [f"%{paging.escape_like(search)}%"] * len(columns)
    if operation_id:
        where.append("o.operation_id = ?")
        params.append(operation_id)
    with get_db(Config.DATABASE_PATH) as conn:
        page = paging.fetch(conn, query, "o.*", _GROUPS, where, params)
        ids = [o["operation_id"] for o in page["items"]]
        cancellable = set()
        threshold = settings.read_setting(conn, "status_summary_threshold")
        found = {}
        if ids:
            cancellable = {r[0] for r in conn.execute(
                f"""SELECT DISTINCT operation_id FROM operation_queue
                    WHERE {op_queue.UNFINISHED}
                      AND operation_id IN ({",".join("?" * len(ids))})""", ids)}
            found = _operation_totals(conn, ids, threshold)
        hidden = {r[0] for r in conn.execute(
            f"""SELECT DISTINCT operation_id FROM failed_items
                WHERE kind <> 'cancelled'
                  AND (resolved_at IS NOT NULL OR dismissed_at IS NOT NULL)
                  AND operation_id IN ({",".join("?" * len(ids))})""", ids)}
        errors = {}  # operation -> device -> reasons of the items still failing
        failing = [o["operation_id"] for o in page["items"] if o["error_message"]]
        if failing:
            for f in conn.execute(
                f"""SELECT operation_id, device_id, message FROM failed_items
                    WHERE kind <> 'cancelled' AND resolved_at IS NULL
                      AND dismissed_at IS NULL
                      AND operation_id IN ({",".join("?" * len(failing))})
                    ORDER BY device_id, ip""", failing):
                errors.setdefault(f[0], {}).setdefault(f[1], []).append(f[2])
    for operation in page["items"]:
        if operation["error_message"]:
            worst = max(errors.get(operation["operation_id"], {}).values(),
                        key=len, default=[])
            error = device_records.current_error(
                operation["error_message"], worst, operation["operation_id"] in hidden)
            operation["error_message"] = error and error[:_AUDIT_TEXT]
        total = found[operation["operation_id"]]
        ips, names = total["ips"], total["names"]
        operation["device"] = min(names) if operation["device_count"] == 1 and names else None
        operation["cancellable"] = operation["operation_id"] in cancellable
        del operation["rank"]
        operation["devices"] = {s: operation.pop(f"devices_{s}") for s in _STATUSES}
        operation["counts"] = total["counts"]
        operation["route_notes"] = total["noted"]
        operation["protected_skips"] = lockout.summarize(total["skipped"])
        if len(ips) <= threshold:
            operation["ips"] = sorted(ips)
    return jsonify(page)


@operations_bp.route("/api/operations/<operation_id>/rows")
@login_required
def list_operation_rows(operation_id):
    """One page of the queue rows of an operation, with bounded IP lists."""
    query = paging.parse(request.args, _ROW_VIEW)
    start = (query.page - 1) * query.page_size
    with get_db(Config.DATABASE_PATH) as conn:
        rows = load_operations(conn, operation_id=operation_id)[0]
        page = rows[start:start + query.page_size]
        unfinished = {r["id"] for r in _unfinished_rows(conn, operation_id=operation_id)}
    for row in page:
        row["ip_count"], row["failed_count"] = len(row["ip_addresses"]), len(row["failed_ips"])
        row["note_count"] = len(row["ip_notes"])
        row["ip_addresses"] = row["ip_addresses"][:3]
        row["failed_ips"] = row["failed_ips"][:3]
        row["ip_notes"] = dict(list(row["ip_notes"].items())[:3])
        row["skip_count"] = len(row["skipped_ips"])
        row["skipped_ips"] = dict(list(row["skipped_ips"].items())[:3])
        row["cancellable"] = row["id"] in unfinished
    return jsonify({
        "items": page,
        "total": len(rows),
        "page": query.page,
        "page_size": query.page_size,
        "pages": max(1, -(-len(rows) // query.page_size)),
    })


@operations_bp.route("/api/operations/summary")
@login_required
def get_operation_summary():
    """Return the operation counts per status, for the dashboard poll."""
    with get_db(Config.DATABASE_PATH) as conn:
        return jsonify(operation_summary(conn))


@operations_bp.route("/api/push-status/items")
@login_required
def list_push_items():
    """One page of the devices or IPs behind a count, with errors and route notes.

    With ``operation_id`` the items are those of the operation, otherwise the
    push statuses of the blocklist. ``ip``, ``device_id`` and ``category``
    narrow either.
    """
    query = paging.parse(request.args, _ITEM_VIEW)
    operation_id = request.args.get("operation_id")
    ip = request.args.get("ip")
    if ip:
        try:
            parse_network(ip)
        except ValueError:
            raise paging.PagingError("ip", ip) from None
    device_id = request.args.get("device_id")
    if device_id and not re.fullmatch(r"[1-9][0-9]{0,17}", device_id):
        raise paging.PagingError("device_id", device_id)
    with get_db(Config.DATABASE_PATH) as conn:
        if operation_id:
            return jsonify(_page_operation_items(
                conn, query, operation_id, ip and canonical_ip(ip), device_id))
        where, params = [], []
        if ip:
            where.append("t.ip IN (?, ?)")
            params += [ip, canonical_ip(ip)]
        if device_id:
            where.append("t.device_id = ?")
            params.append(int(device_id))
        source = f"""(SELECT ps.id, b.ip_address AS ip, ps.device_id, 'add' AS action,
                md.hostname, COALESCE(md.friendly_name, '') AS friendly_name,
                {_DEVICE_NAME} AS device, {category_case()} AS category,
                {device_records.push_columns("ps")},
                CASE WHEN ps.status = 'success'
                          AND IFNULL(ps.note, '') NOT LIKE '{lockout.NOTE_PREFIX}%'
                     THEN COALESCE(ps.note, '') ELSE '' END AS note,
                CASE WHEN ps.status = 'success'
                          AND ps.note LIKE '{lockout.NOTE_PREFIX}%'
                     THEN SUBSTR(ps.note, {len("skipped: ") + 1}) ELSE '' END AS skip_reason
            FROM push_statuses ps
            JOIN block_entries b ON b.id = ps.block_entry_id
            JOIN managed_devices md ON md.id = ps.device_id) t"""
        columns = ("t.ip, t.device_id, t.action, t.category, t.error_message, t.note,"
                   " t.skip_reason, t.hostname, t.friendly_name, t.device")
        return jsonify(paging.fetch(conn, query, columns, source, where, params))


def _page_operation_items(conn, query, operation_id, ip, device_id):
    """Filter, sort and page the items of one operation."""
    category = request.args.get("category")
    search = (request.args.get("search") or "").lower()
    items = [
        item for item in _operation_items(conn, [operation_id]).values()
        if (not category or item["category"] == category)
        and (not ip or canonical_ip(item["ip"]) == ip)
        and (not device_id or item["device_id"] == int(device_id))
        and (not search or any(search in (item[k] or "").lower()
                               for k in ("device", "ip", "error_message")))
    ]
    sort = request.args.get("sort") or _ITEM_VIEW.default_sort
    name = sort.removeprefix("-")
    items.sort(key=lambda i: (i[name], i["device_id"], i["ip"], i["action"]),
               reverse=sort.startswith("-"))
    start = (query.page - 1) * query.page_size
    return {
        "items": items[start:start + query.page_size],
        "total": len(items),
        "page": query.page,
        "page_size": query.page_size,
        "pages": max(1, -(-len(items) // query.page_size)),
    }


def load_operations(conn, status_filter=None, operation_id=None):
    """Return the operations, and the counts per status of all of them.

    With *operation_id* only the rows of that operation are read.
    """
    one = () if operation_id is None else (operation_id,)
    rows = conn.execute(
        f"""SELECT oq.id, oq.operation_id, oq.device_id, oq.action,
                   oq.ip_addresses, oq.status, oq.attempt_count,
                   oq.error_message, oq.created_at, oq.started_at,
                   oq.completed_at, oq.ip_notes, oq.failure_kind,
                   oq.id IN (SELECT id FROM operation_queue
                             WHERE {op_queue.UNFINISHED}) AS unfinished,
                   COALESCE(NULLIF(md.friendly_name, ''), md.hostname) AS device_hostname
            FROM operation_queue oq
            LEFT JOIN managed_devices md ON oq.device_id = md.id
            WHERE oq.dismissed_at IS NULL {"AND oq.operation_id = ?" if one else ""}
            ORDER BY
                CASE oq.status
                    WHEN 'in_progress' THEN 0
                    WHEN 'pending' THEN 1
                    WHEN 'failed' THEN 2
                    WHEN 'completed' THEN 3
                    WHEN 'cancelled' THEN 4
                    ELSE 5
                END,
                oq.created_at DESC""", one
    ).fetchall()

    # (operation, device, action) -> {ip: reason} and resolved or dismissed IPs
    failed, hidden = {}, {}
    for f in conn.execute(
        f"""SELECT operation_id, device_id, action, ip, message,
                  resolved_at IS NULL AND dismissed_at IS NULL AS active
           FROM failed_items
           WHERE kind <> 'cancelled' {"AND operation_id = ?" if one else ""}""", one
    ):
        key = tuple(f)[:3]
        if f["active"]:
            failed.setdefault(key, {})[f["ip"]] = f["message"]
        else:
            hidden.setdefault(key, set()).add(f["ip"])

    skips = lockout.skip_reasons(
        conn, "SELECT device_id FROM operation_queue"
        + (" WHERE operation_id = ?" if one else ""), one)
    summary = {"pending": 0, "in_progress": 0, "completed": 0, "failed": 0, "cancelled": 0}
    operations = []
    for row in rows:
        try:
            ips = json.loads(row["ip_addresses"]) if row["ip_addresses"] else []
        except (json.JSONDecodeError, TypeError):
            ips = []

        key = (row["operation_id"], row["device_id"], row["action"])
        failed_ips = _failed_of(failed, row, ips)
        status, error = row["status"], row["error_message"]
        # A row cancelled for being offline keeps that reason; no other old error does
        offline = status == "cancelled" and row["failure_kind"] == "offline"
        if not failed_ips and not offline:
            if status == "failed":
                if not row["unfinished"]:
                    continue  # nothing about this row is a current problem
                status = "pending"  # it is still retried
            error = None
        elif failed_ips:
            error = device_records.current_error(
                error, [failed[key][canonical_ip(ip)] for ip in failed_ips],
                bool(_failed_of(hidden, row, ips)))

        if status in summary:
            summary[status] += 1
        if status_filter and status != status_filter:
            continue

        operations.append({
            "id": row["id"],
            "operation_id": row["operation_id"],
            "device_hostname": row["device_hostname"] or "Unknown",
            "device_id": row["device_id"],
            "action": row["action"],
            "ip_addresses": ips,
            "status": status,
            "attempt_count": row["attempt_count"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "error_message": error,
            "ip_notes": json.loads(row["ip_notes"] or "{}"),
            "failed_ips": failed_ips,
            "skipped_ips": {
                ip: skips[row["device_id"], canonical_ip(ip)] for ip in ips
                if row["action"] == "add" and (row["device_id"], canonical_ip(ip)) in skips},
        })
    return operations, summary


def _failed_of(failed, row, ips):
    """The IPs of *row* that *failed* lists for its operation, device and action."""
    found = failed.get((row["operation_id"], row["device_id"], row["action"]))
    return [ip for ip in ips if canonical_ip(ip) in found] if found else []


_ROW_COLUMNS = """id, operation_id, device_id, action, source,
                  COALESCE(pending_ips, ip_addresses) AS ips"""


def _unfinished_rows(conn, op_id=None, operation_id=None):
    """Return the unfinished queue rows: all, one row's or one operation's."""
    sql = f"SELECT {_ROW_COLUMNS} FROM operation_queue WHERE {op_queue.UNFINISHED}"
    if operation_id is not None:
        return conn.execute(f"{sql} AND operation_id = ?", (operation_id,)).fetchall()
    if op_id is None:
        return conn.execute(sql).fetchall()
    return conn.execute(f"{sql} AND id = ?", (op_id,)).fetchall()


def _cancel(conn, rows):
    """Cancel queue rows for a user, in the caller's transaction.

    The listed IPs left in an ``add`` are excluded from automatic queueing. A
    ``remove`` writes no exclusion. Cancelling part of a decommission cleanup
    cancels all of it, because its other rows would remove listed IPs from a
    device that is in service again.

    Returns:
        The number of rows cancelled, and the ids of the devices that had a
        ``remove`` cancelled.
    """
    rows = {row["id"]: row for row in rows}
    cleanups = {row["device_id"] for row in rows.values()
                if row["action"] == "remove" and row["source"] == "decommission"}
    for device_id in cleanups:
        for row in conn.execute(
            f"""SELECT {_ROW_COLUMNS} FROM operation_queue
                WHERE device_id = ? AND action = 'remove'
                  AND source = 'decommission' AND {op_queue.UNFINISHED}""",
            (device_id,),
        ):
            rows[row["id"]] = row
        conn.execute(
            "UPDATE managed_devices SET decommissioning = 0 WHERE id = ?", (device_id,))
        # Back in service, the device no longer has to remove the listed IPs
        listed = [r[0] for r in conn.execute(
            """SELECT f.ip FROM failed_items f JOIN block_entries b ON b.ip_address = f.ip
               WHERE f.device_id = ? AND f.action = 'remove'""", (device_id,))]
        device_records.audit_resolved(
            conn, device_records.resolve_failures(conn, device_id, "remove", listed))

    for row in rows.values():
        if row["action"] == "add":
            for chunk in op_queue.chunked(json.loads(row["ips"])):
                device_records.record_cancelled_adds(
                    conn, row["device_id"], list(_entry_ids(conn, chunk)),
                    row["operation_id"])
        conn.execute(
            """UPDATE operation_queue
               SET status = 'cancelled', completed_at = CURRENT_TIMESTAMP,
                   next_retry_at = NULL,
                   error_message = CASE WHEN action <> 'add' THEN error_message END
               WHERE id = ?""",
            (row["id"],),
        )
    return len(rows), {r["device_id"] for r in rows.values() if r["action"] == "remove"}


def _delete_cleaned_up(db_path, device_ids):
    """Re-run the decommission deletion check after removals were cancelled."""
    orchestrator = PushOrchestrator(db_path=db_path)
    for device_id in device_ids:
        with get_db(db_path) as conn:
            device = conn.execute(
                "SELECT * FROM managed_devices WHERE id = ?", (device_id,)
            ).fetchone()
        if device:
            orchestrator._maybe_delete_device_after_cleanup(device_id, dict(device))


@operations_bp.route("/api/operations/<int:op_id>/cancel", methods=["POST"])
@login_required
def cancel_operation(op_id):
    """Cancel a pending, in_progress or retryable failed operation."""
    db_path = Config.DATABASE_PATH
    try:
        with get_db(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")  # the row cannot change underneath
            row = conn.execute(
                "SELECT status FROM operation_queue WHERE id = ?", (op_id,)
            ).fetchone()
            if not row:
                return jsonify({"success": False, "message": "Operation not found."}), 404
            rows = _unfinished_rows(conn, op_id)
            if not rows:
                return jsonify({"success": False, "message": f"Cannot cancel operation with status '{row['status']}'."}), 400
            _, removed_from = _cancel(conn, rows)
        _delete_cleaned_up(db_path, removed_from)
        return jsonify({"success": True, "message": "Operation cancelled."})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@operations_bp.route("/api/operations/group/<operation_id>/cancel", methods=["POST"])
@login_required
def cancel_operation_group(operation_id):
    """Cancel every unfinished row of one operation."""
    db_path = Config.DATABASE_PATH
    try:
        with get_db(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not conn.execute("SELECT 1 FROM operation_queue WHERE operation_id = ?",
                                (operation_id,)).fetchone():
                return jsonify({"success": False, "message": "Operation not found."}), 404
            rows = _unfinished_rows(conn, operation_id=operation_id)
            if not rows:
                return jsonify({"success": False, "message": "Nothing left to cancel."}), 400
            count, removed_from = _cancel(conn, rows)
        _delete_cleaned_up(db_path, removed_from)
        return jsonify({"success": True, "message": f"{count} row(s) cancelled."})
    except Exception:
        logger.exception("Cancelling an operation failed")
        return jsonify({"success": False, "message": "Cancel failed."}), 500


def _scope_args(data, scopes):
    """Validate a retry or dismiss request; return ``(args, None)`` or ``(None, message)``."""
    if not isinstance(data, dict):
        return None, "The request body must be a JSON object."
    scope = data.get("scope")
    if scope not in scopes:
        return None, f"scope must be {', '.join(scopes[:-1])} or {scopes[-1]}."
    args = {"scope": scope}
    if scope in ("item", "device"):
        device_id = data.get("device_id")
        if type(device_id) is not int or not 0 < device_id < 2**63:
            return None, "device_id must be a positive whole number."
        args["device_id"] = device_id
    if scope == "item":
        ip, action = data.get("ip"), data.get("action")
        try:
            if not isinstance(ip, str):
                raise ValueError
            parse_network(ip)
        except ValueError:
            return None, "ip must be an IP address or network."
        if action not in (None, "add", "remove"):
            return None, "action must be add or remove."
        args.update(ip=ip, action=action)
    if scope == "operation":
        operation_id = data.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            return None, "operation_id is required."
        args["operation_id"] = operation_id
    return args, None


@operations_bp.route("/api/retry", methods=["POST"])
@login_required
def retry_failures():
    """Retry the failed items of one item, operation or device, or all of them."""
    args, message = _scope_args(request.get_json(silent=True), manual_retry.SCOPES)
    if message:
        return jsonify({"success": False, "message": message}), 400
    try:
        result = manual_retry.retry(Config.DATABASE_PATH, session["user"], **args)
    except Exception:
        logger.exception("Manual retry failed")
        return jsonify({"success": False, "message": "Retry failed."}), 500
    return jsonify({
        "success": True,
        "message": f"{result['queued']} item(s) queued, {result['skipped']} skipped.",
        **result,
    })


@operations_bp.route("/api/failures/dismiss", methods=["POST"])
@login_required
def dismiss_failures():
    """Dismiss one failed item or operation, or all failed and resolved entries."""
    args, message = _scope_args(request.get_json(silent=True), dismissal.SCOPES)
    if message:
        return jsonify({"success": False, "message": message}), 400
    try:
        result = dismissal.dismiss(Config.DATABASE_PATH, session["user"], **args)
    except Exception:
        logger.exception("Dismissing failures failed")
        return jsonify({"success": False, "message": "Dismiss failed."}), 500
    return jsonify({
        "success": True,
        "message": f"{result['dismissed']} failure(s) dismissed.",
        **result,
    })


@operations_bp.route("/api/operations/cancel-all", methods=["POST"])
@login_required
def cancel_all_operations():
    """Cancel all pending, in_progress and retryable failed operations."""
    db_path = Config.DATABASE_PATH
    try:
        with get_db(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            count, removed_from = _cancel(conn, _unfinished_rows(conn))
        _delete_cleaned_up(db_path, removed_from)
        return jsonify({"success": True, "message": f"{count} operation(s) cancelled."})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500
