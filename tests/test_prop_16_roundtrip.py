"""Property 16: Block then unblock restores.

**Validates: Requirements 10.5, 11.6**
"""

import ipaddress
import shutil
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from database import get_db, init_db
from engine_fakes import FakeFleet, add_device, query
from services import device_records
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10

# The blocklist before the round trip. The new IPs come from other ranges.
LISTED = ("203.0.113.1/32", "203.0.113.2/32", "203.0.113.128/25",
          "2001:db8:a::1/128", "2001:db8:b::/64")
NEW_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "198.51.100.1/32", "198.51.100.2/32", "198.51.100.64/26", "192.0.2.0/24",
    "2001:db8:c::1/128", "2001:db8:c::2/128", "2001:db8:d::/64"))
DEVICE_TYPES = ("linux", "pfsense", "cisco_ios", "aws_waf", "azure_nsg", "oci_nsg")


@st.composite
def spellings(draw, net):
    """One of the ways a user can write *net*."""
    forms = [str(net), net.exploded, net.exploded.upper(), f"  {net} "]
    if net.prefixlen == net.max_prefixlen:
        forms.append(str(net.network_address))
    else:  # host bits are dropped
        forms.append(f"{net.network_address + 1}/{net.prefixlen}")
    return draw(st.sampled_from(forms))


@st.composite
def new_ips(draw):
    nets = draw(st.lists(st.sampled_from(NEW_NETWORKS), min_size=1, max_size=5, unique=True))
    ips = [draw(spellings(net)) for net in nets]
    # Now and then more than one chunk of 500
    if draw(st.integers(0, 19)) == 0:
        ips += [f"10.20.{n // 256}.{n % 256}" for n in range(520)]
    return ips


statuses = st.fixed_dictionaries({
    "status": st.sampled_from(("pending", "in_progress", "success", "failed", "retrying")),
    "error_message": st.sampled_from((None, "refused")),
    "retry_count": st.integers(0, 3),
    "note": st.sampled_from((None, "blackhole 203.0.113.0/24")),
})


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    path = tmp_path_factory.mktemp("prop16") / "template.db"
    init_db(str(path))
    return path


def snapshot(db):
    return (query(db, "SELECT * FROM block_entries ORDER BY id"),
            query(db, "SELECT * FROM push_statuses ORDER BY id"),
            query(db, "SELECT * FROM device_records ORDER BY device_id, ip"),
            query(db, "SELECT * FROM failed_items ORDER BY device_id, ip, action"))


def drain(orchestrator):
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


# Feature: engine-scale-review, Property 16: Block then unblock restores
@settings(max_examples=120, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.large_base_example])
@given(data=st.data(), ips=new_ips(),
       listed=st.lists(st.sampled_from(LISTED), unique=True),
       device_types=st.lists(st.sampled_from(DEVICE_TYPES), max_size=4),
       dispatch=st.booleans())
def test_prop_16_block_then_unblock_restores(template, data, ips, listed, device_types,
                                             dispatch):
    """**Validates: Requirements 10.5, 11.6**"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        FakeFleet().install(monkeypatch)
        device_ids = [add_device(db, device_type) for device_type in device_types]
        with get_db(db) as conn:
            for ip in listed:
                entry = conn.execute(
                    "INSERT INTO block_entries (ip_address, added_by, note) "
                    "VALUES (?, 't', 'kept')", (ip,)).lastrowid
                for device_id in device_ids:
                    if data.draw(st.booleans()):
                        device_records.add_unconfirmed(conn, device_id, [ip])
                    if data.draw(st.booleans()):
                        device_records.record_failures(conn, device_id, "add", [ip], "auth")
                    if data.draw(st.booleans()):
                        row = {"block_entry_id": entry, "device_id": device_id,
                               **data.draw(statuses)}
                        conn.execute(
                            f"INSERT INTO push_statuses ({', '.join(row)}) "
                            f"VALUES ({', '.join('?' for _ in row)})", list(row.values()))
        before = snapshot(db)
        engine = RulesEngine(db)
        orchestrator = PushOrchestrator(db)

        try:
            blocked = engine.process_block(ips, "analyst", note="round trip")
            assert blocked["errors"] == [] and len(blocked["ips_added"]) == len(ips)
            if dispatch:
                event("dispatched between block and unblock")
                drain(orchestrator)
            unblocked = engine.process_unblock(ips, "analyst")
            assert unblocked["errors"] == []
            assert sorted(unblocked["ips_removed"]) == sorted(blocked["ips_added"])
            # Records of sent IPs stay until their removal is confirmed
            changed = [i for i, (a, b) in enumerate(zip(snapshot(db), before)) if a != b]
            assert changed == [] or (dispatch and changed == [2]), changed
            # Neither the queued adds nor the removals may bring anything back
            drain(orchestrator)
            assert snapshot(db) == before
        finally:
            orchestrator.stop()
            orchestrator.wait_idle(WAIT)
            orchestrator._pool.shutdown(wait=False)
