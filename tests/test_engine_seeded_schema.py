"""The ``seeded`` and ``updated_at`` columns of ``device_records``.

``seeded`` marks a record created from history by the upgrade, so that its
removal can be checked against the device first. ``updated_at`` records the last
write.

**Validates: Requirements 2.6, 28.1**
"""

from datetime import datetime, timedelta, timezone

import pytest

from database import get_db, init_db
from engine_fakes import query
from services import clock, device_records
from test_engine_records_schema import (
    A5C30ED, CISCO, LINUX, PFSENSE, block, build, dump, ip, pushed, row)


def seeded(path):
    return {(r["device_id"], r["ip"]): r["seeded"]
            for r in query(path, "SELECT * FROM device_records")}


def earlier_build(tmp_path, records, statements=()):
    """A database seeded before the columns existed, holding *records*."""
    path = build(tmp_path, A5C30ED, list(statements))
    init_db(path)
    with get_db(path) as conn:
        conn.execute("ALTER TABLE device_records DROP COLUMN seeded")
        conn.execute("ALTER TABLE device_records DROP COLUMN updated_at")
        conn.execute("DELETE FROM device_records")
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, ?)", records)
    return path


def test_e59_upgrade_seeding_marks_every_record(tmp_path):
    path = build(tmp_path, A5C30ED, [
        block(1), pushed(1, CISCO, "success"),
        row(LINUX, "remove", "failed", [ip(2)]),
    ])

    init_db(path)
    assert seeded(path) == {(CISCO, ip(1)): 1, (LINUX, ip(2)): 1}

    before = dump(path)
    init_db(path)
    assert dump(path) == before


def test_e59_earlier_build_marks_unconfirmed_pending_removes_once(tmp_path):
    path = earlier_build(tmp_path, [
        (CISCO, ip(1), 0),  # listed: a pending add
        (CISCO, ip(2), 0),  # unlisted: a pending remove
        (CISCO, ip(3), 1),  # confirmed
        (LINUX, ip(4), 0),  # a removal that failed for good is still pending
        (PFSENSE, ip(1), 0),  # listed, but the device is being decommissioned
        (PFSENSE, ip(5), 1),
    ], [block(1)])
    with get_db(path) as conn:
        conn.execute("UPDATE managed_devices SET decommissioning = 1 WHERE id = ?", (PFSENSE,))
        conn.execute("INSERT INTO failed_items (device_id, ip, action, kind) "
                     "VALUES (?, ?, 'remove', 'auth')", (LINUX, ip(4)))

    init_db(path)

    assert seeded(path) == {
        (CISCO, ip(1)): 0, (CISCO, ip(2)): 1, (CISCO, ip(3)): 0,
        (LINUX, ip(4)): 1, (PFSENSE, ip(1)): 1, (PFSENSE, ip(5)): 0,
    }

    # A record that becomes a pending removal later is not marked
    with get_db(path) as conn:
        conn.execute("DELETE FROM block_entries")
    before = dump(path)
    init_db(path)
    assert dump(path) == before


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A database with one device and a clock that ``tick()`` advances."""
    path = str(tmp_path / "new.db")
    init_db(path)
    with get_db(path) as conn:
        conn.execute("INSERT INTO managed_devices (id, hostname, device_type) "
                     "VALUES (1, 'device.invalid', 'pfsense')")
    now = [datetime(2025, 1, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(clock, "now", lambda: now[0])

    def tick():
        now[0] += timedelta(microseconds=1)
        return now[0].strftime("%Y-%m-%d %H:%M:%S.%f")

    return path, tick


def record(path, n=1):
    rows = query(path, "SELECT * FROM device_records WHERE ip = ?", (ip(n),))
    return rows[0] if rows else None


@pytest.mark.parametrize("method", [None, "null_route"])
def test_e59_add_clears_seeded(db, method):
    path, tick = db
    with get_db(path) as conn:
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed, seeded) VALUES (1, ?, 1, 1)",
            [(ip(1),), (ip(2),)])
    now = tick()

    with get_db(path) as conn:
        device_records.add_unconfirmed(conn, 1, [ip(1), ip(3)], method)

    assert (record(path, 1)["seeded"], record(path, 1)["updated_at"]) == (0, now)
    assert (record(path, 3)["seeded"], record(path, 3)["updated_at"]) == (0, now)
    assert (record(path, 2)["seeded"], record(path, 2)["updated_at"]) == (1, None)


def test_e59_every_write_sets_updated_at_and_only_add_clears_seeded(db):
    path, tick = db
    with get_db(path) as conn:
        conn.execute(
            "INSERT INTO device_records (device_id, ip, confirmed, methods, seeded) "
            "VALUES (1, ?, 0, '[\"null_route\", \"floating_rule\"]', 1)", (ip(1),))
    writes = [
        lambda conn: device_records.confirm(conn, 1, [ip(1)]),
        lambda conn: device_records.unconfirm(conn, 1, [ip(1)]),
        lambda conn: device_records.unconfirm(conn, 1),
        lambda conn: device_records.delete_records(conn, 1, [ip(1)], "null_route"),
    ]
    for write in writes:
        now = tick()
        with get_db(path) as conn:
            write(conn)
        assert (record(path)["seeded"], record(path)["updated_at"]) == (1, now)
