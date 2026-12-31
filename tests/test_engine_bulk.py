"""Batched blocklist adds and removes (E-06)."""

import sqlite3

import pytest

from database import get_db
from services.blocklist_service import BlocklistService
from tests.engine_fakes import add_device, make_db, query


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    with get_db(path) as conn:
        conn.execute(
            "UPDATE app_settings SET protected_ranges = ? WHERE id = 1",
            ("192.168.0.0/16\nnot-a-network\n2001:db8:ffff::/48",),
        )
    return path


@pytest.fixture
def service(db_path):
    return BlocklistService(db_path)


def _ips(count):
    return [f"10.{i // 65536}.{i // 256 % 256}.{i % 256}" for i in range(count)]


def _listed(db_path):
    return [r["ip_address"] for r in query(db_path, "SELECT ip_address FROM block_entries ORDER BY id")]


def _count_database_work(monkeypatch, call):
    """Run *call* and return (connections opened, statements executed)."""
    connections, statements = [], []
    real_connect = sqlite3.connect

    def connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        connections.append(conn)
        # A foreign key cascade reports its parent statement again for every row,
        # so consecutive repeats count once
        conn.set_trace_callback(
            lambda sql: statements[-1:] == [sql] or statements.append(sql))
        return conn

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        call()
    return len(connections), len(statements)


@pytest.mark.parametrize("skip_invalid", [False, True])
def test_e06_bulk_add_and_remove_work_does_not_grow_per_ip(service, monkeypatch, skip_invalid):
    small, large = _ips(5), _ips(405)[5:]

    def add(ips):
        return _count_database_work(
            monkeypatch, lambda: service.add_ips_bulk(ips, "u", skip_invalid=skip_invalid))

    def remove(ips):
        return _count_database_work(monkeypatch, lambda: service.remove_ips_bulk(ips))

    small_add, large_add = add(small), add(large)
    assert small_add == large_add
    assert large_add[0] == 1
    small_remove, large_remove = remove(small), remove(large)
    assert small_remove == large_remove
    assert large_remove[0] == 1


def test_add_and_remove_across_several_chunks(service, db_path):
    ips = _ips(1203)
    expected = [f"{ip}/32" for ip in ips]

    result = service.add_ips_bulk(ips, "alice", "bulk")

    assert result["errors"] == [] and result["skipped"] == []
    assert [e["ip_address"] for e in result["added"]] == expected
    assert set(result["added"][0]) == {"id", "ip_address", "added_by", "added_at", "note"}
    assert (result["added"][-1]["added_by"], result["added"][-1]["note"]) == ("alice", "bulk")

    removed = service.remove_ips_bulk(ips + ips[:2] + ["203.0.113.9"])

    assert removed == {"removed": expected, "errors": []}
    assert _listed(db_path) == []


def test_rejected_batch_reports_every_error_and_adds_nothing(service, db_path):
    result = service.add_ips_bulk(["bad", "10.0.0.1", "10.0.0.1/32", "192.168.1.1"], "u")

    assert result["added"] == [] and result["skipped"] == []
    assert result["errors"][0].startswith("Invalid IP address 'bad': ")
    assert result["errors"][1:] == [
        "Duplicate IP in batch: 10.0.0.1/32",
        "IP 192.168.1.1/32 is within protected range 192.168.0.0/16",
    ]
    assert _listed(db_path) == []


def test_already_listed_ips_across_chunks(service, db_path):
    ips = _ips(700)
    listed = [ips[650], ips[3]]
    service.add_ips_bulk(listed, "u")
    batch = [ips[650], *ips[:650], *ips[651:]]

    rejected = service.add_ips_bulk(batch, "u")

    assert rejected["added"] == []
    assert rejected["errors"] == [
        f"IP address {ips[650]}/32 is already in the blocklist",
        f"IP address {ips[3]}/32 is already in the blocklist",
    ]

    skipping = service.add_ips_bulk(batch + ["bad", "2001:db8:ffff::1"], "u", skip_invalid=True)

    assert skipping["errors"] == []
    assert skipping["skipped"] == ["bad", "2001:db8:ffff::1/128", f"{ips[650]}/32", f"{ips[3]}/32"]
    assert len(skipping["added"]) == 698
    assert len(_listed(db_path)) == 700


def test_invalid_entry_rejects_the_whole_removal(service, db_path):
    service.add_ips_bulk(["10.0.0.1"], "u")

    result = service.remove_ips_bulk(["10.0.0.1", "bad"])

    assert result["removed"] == []
    assert result["errors"][0].startswith("Invalid IP address 'bad': ")
    assert _listed(db_path) == ["10.0.0.1/32"]


def test_supplied_connection_leaves_the_transaction_to_the_caller(service, db_path):
    service.add_ips_bulk(["10.0.0.1"], "u")

    with pytest.raises(RuntimeError):
        with get_db(db_path) as conn:
            added = service.add_ips_bulk(["10.0.0.2"], "u", conn=conn)
            removed = service.remove_ips_bulk(["10.0.0.1"], conn=conn)
            raise RuntimeError("enqueue failed")

    assert [e["ip_address"] for e in added["added"]] == ["10.0.0.2/32"]
    assert removed["removed"] == ["10.0.0.1/32"]
    assert _listed(db_path) == ["10.0.0.1/32"]


def test_removal_deletes_push_statuses(service, db_path):
    device_id = add_device(db_path)
    entry = service.add_ips_bulk(["10.0.0.1"], "u")["added"][0]
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (?, ?, 'success')",
            (entry["id"], device_id),
        )

    service.remove_ips_bulk(["10.0.0.1"])

    assert query(db_path, "SELECT * FROM push_statuses") == []
