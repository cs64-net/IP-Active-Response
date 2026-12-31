"""The faster query and connection paths give the same results as the plain ones.

**Validates: Requirements 2.4, 6.1, 6.10, 24.4**

Speed itself is measured by ``scripts/benchmark_engine.py``. No network access.
"""

import json
import random
import sqlite3

import pytest

from database import get_db, reuse_connections
from engine_fakes import FakeFleet, add_device, make_db, query
from routes import operation_routes
from services import device_records, lockout, op_queue, pending_work
from services.ip_validation import canonical_ip, ip_variants, parse_network
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

IPS = [f"203.0.113.{n}/32" for n in range(1, 25)]


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def list_ips(db, ips):
    with get_db(db) as conn:
        conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                         [(ip,) for ip in ips])


def some(rng, values, most=None):
    return rng.sample(values, rng.randint(0, most or len(values)))


@pytest.mark.parametrize("seed", range(12))
def test_operation_totals_match_the_items(db, seed):
    rng = random.Random(seed)
    list_ips(db, IPS)
    devices = [add_device(db, hostname=f"d{n}.invalid", status=rng.choice(["online", "offline"]))
               for n in range(5)]
    operations = ["op-a", "op-b"]
    with get_db(db) as conn:
        for _ in range(16):
            action = rng.choice(["add", "remove"])
            ips = some(rng, IPS, 8)  # rows of one device repeat IPs
            status = rng.choice(["pending", "in_progress", "completed", "failed", "cancelled"])
            notes = {ip: "manual route" for ip in some(rng, ips)} if rng.random() < 0.4 else None
            conn.execute(
                """INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,
                       status, pending_ips, ip_notes) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (rng.choice(operations), rng.choice(devices), action, json.dumps(ips), status,
                 rng.choice([None, json.dumps(some(rng, ips))]), json.dumps(notes) if notes else None))
        # The first two devices stay free of exceptions, so both paths are used
        for device_id in devices[2:]:
            for action in ("add", "remove"):
                ips = some(rng, IPS, 5)
                device_records.record_failures(
                    conn, device_id, action, ips,
                    rng.choice(["rejected", "auth", "cancelled"]), "no",
                    rng.choice(operations))
                device_records.dismiss_failures(conn, device_id, action, some(rng, ips, len(ips)) if ips else [])
            device_records.add_unconfirmed(conn, device_id, some(rng, IPS))
        for ip in some(rng, IPS, 4):
            conn.execute("INSERT INTO lockout_skips (device_id, ip, address) VALUES (?, ?, 'x')",
                         (devices[4], ip))
        for ip in some(rng, IPS, 4):
            conn.execute(
                """INSERT INTO push_statuses (block_entry_id, device_id, status, note)
                   SELECT id, ?, 'success', 'route' FROM block_entries WHERE ip_address = ?""",
                (devices[3], ip))

    with get_db(db) as conn:
        items = operation_routes._operation_items(conn, operations)
        totals = operation_routes._operation_totals(conn, operations, ip_limit=len(IPS))

    for operation_id in operations:
        own = [item for key, item in items.items() if key[0] == operation_id]
        total = totals[operation_id]
        assert total["counts"] == {c: sum(i["category"] == c for i in own)
                                   for c in operation_routes.CATEGORIES}
        assert total["ips"] == {i["ip"] for i in own}
        assert total["names"] == {i["device"] for i in own}
        assert total["noted"] == sum(bool(i["note"]) for i in own)
        assert lockout.summarize(total["skipped"]) == lockout.summarize(
            [i["skip_reason"] for i in own if i["skip_reason"]])


@pytest.mark.parametrize("seed", range(12))
def test_device_counts_match_the_pending_work_of_each_device(db, seed, monkeypatch):
    monkeypatch.setattr(pending_work, "_DEVICES_PER_STATEMENT", 2)
    rng = random.Random(seed)
    list_ips(db, some(rng, IPS))
    devices = [add_device(db, hostname=f"d{n}.invalid",
                          device_type=rng.choice(["linux", "cisco_ios"]),
                          decommissioning=int(rng.random() < 0.25))
               for n in range(7)]
    with get_db(db) as conn:
        for device_id in devices:
            recorded = some(rng, IPS)
            device_records.add_unconfirmed(conn, device_id, recorded)
            device_records.confirm(conn, device_id, some(rng, recorded))
            conn.executemany(
                "UPDATE device_records SET seeded = 1 WHERE device_id = ? AND ip = ?",
                [(device_id, ip) for ip in some(rng, recorded, len(recorded) // 3 or None)])
            for action in ("add", "remove"):
                device_records.record_failures(
                    conn, device_id, action, some(rng, IPS, 6),
                    rng.choice(["rejected", "config", "cancelled"]))
            conn.executemany(
                "INSERT INTO lockout_skips (device_id, ip, address) VALUES (?, ?, 'x')",
                [(device_id, ip) for ip in some(rng, IPS, 3)])

    with get_db(db) as conn:
        counts, applied = pending_work.device_counts(conn)
        for device_id in devices:
            assert counts[device_id] == (len(pending_work.pending_adds(conn, device_id))
                                         + len(pending_work.pending_removes(conn, device_id)))
    for row in query(db, """SELECT m.id, COUNT(b.id) AS n FROM managed_devices m
            LEFT JOIN device_records r ON r.device_id = m.id AND r.confirmed = 1
            LEFT JOIN block_entries b ON b.ip_address = r.ip
            WHERE m.decommissioning IS NOT 1 GROUP BY m.id"""):
        assert applied.get(row["id"], 0) == row["n"]


@pytest.mark.parametrize("value", [
    "0.0.0.0/32", "1.2.3.4/32", "255.255.255.255/32", "10.200.30.9/32",
    "1.2.3.4", "01.2.3.4/32", "256.1.1.1/32", "1.2.3.4/24", " 1.2.3.4/32",
    "1.2.3.4/32\n", "::1/128", "nonsense",
])
def test_canonical_fast_path_matches_parsing(value):
    try:
        network = parse_network(value)
    except ValueError:
        assert canonical_ip(value) == value
        assert ip_variants(value) == [value]
        return
    canonical = str(network)
    assert canonical_ip(value) == canonical
    bare = ([str(network.network_address)]
            if network.prefixlen == network.max_prefixlen else [])
    expected = [canonical, *bare]
    assert ip_variants(value) == expected + ([] if value in expected else [value])


def test_reused_connections_keep_transactions_and_durability(db):
    with reuse_connections(db):
        with get_db(db) as first:
            first.execute("INSERT INTO block_entries (ip_address, added_by) VALUES ('a', 't')")
            with get_db(db) as nested:
                assert nested is not first
        assert not first.in_transaction
        # Committed: visible to a connection from outside the pool
        other = sqlite3.connect(db)
        assert other.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0] == 1
        other.close()
        for error in (RuntimeError, KeyboardInterrupt):
            with pytest.raises(error):
                with get_db(db) as conn:
                    conn.execute("DELETE FROM block_entries")
                    raise error
        with get_db(db) as conn:
            assert not conn.in_transaction
            assert conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0] == 1
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")  # closed when the block ended


def test_dispatch_connections_do_not_grow_with_chunks(db, monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    device_id = add_device(db)
    ips = [f"198.18.{n >> 8}.{n & 255}/32" for n in range(5000)]  # 10 chunks
    list_ips(db, ips)
    with get_db(db) as conn:
        op_queue.enqueue(conn, device_id, "add", ips, "api", "op")
    opened = []
    connect = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect",
                        lambda *a, **k: opened.append(1) or connect(*a, **k))

    PushOrchestrator(db).dispatch_batch(device_id)

    assert len(fleet.device(device_id).calls) == 10
    assert len(opened) <= 5


def test_per_chunk_status_queries_use_the_entry_and_device_key(db, monkeypatch):
    """Using the device index instead reads every status of the device per chunk."""
    FakeFleet().install(monkeypatch)
    device_id = add_device(db)
    list_ips(db, IPS)
    with get_db(db) as conn:
        op_queue.enqueue(conn, device_id, "add", IPS, "api", "op")
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    PushOrchestrator(db).dispatch_batch(device_id)
    RulesEngine(db).get_operation_status("op")

    wanted = [s for s in statements
              if s.startswith("SELECT block_entry_id FROM push_statuses")
              or "ps.note" in s and "FROM block_entries be" in s]
    assert len(wanted) == 2
    with get_db(db) as conn:
        for sql in wanted:
            plan = " ".join(row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + sql))
            assert "block_entry_id=? AND device_id=?" in plan, plan
