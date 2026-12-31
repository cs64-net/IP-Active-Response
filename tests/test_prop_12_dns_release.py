"""Property 12: Dropped DNS IPs are released in chunks.

**Validates: Requirements 9.3, 9.4**

One refresh drops up to about two chunks of addresses. The unblock request or the
lookup of one record type may fail, and a later healthy refresh follows.
"""

import math

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_fakes import add_device
from engine_model import temp_db
from services.dns_block_manager import DNSBlockManager
from services.op_queue import CHUNK_SIZE


def address(n):
    """Host *n*; every third one is IPv6."""
    return f"2001:db8::{n + 1:x}" if n % 3 == 0 else f"198.18.{n // 250}.{n % 250 + 1}"


def prefixed(ip):
    return f"{ip}/128" if ":" in ip else f"{ip}/32"


counts = st.one_of(st.integers(1, 30), st.integers(CHUNK_SIZE - 20, 2 * CHUNK_SIZE + 100))


# Feature: engine-scale-review, Property 12: Dropped DNS IPs are released in chunks
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(count=counts, keep_every=st.integers(1, 7), manual_every=st.integers(1, 7),
       feed_every=st.integers(1, 7),
       failure=st.sampled_from((None, None, "unblock", "A", "AAAA")))
def test_prop_12_dropped_dns_ips_are_released_in_chunks(
        count, keep_every, manual_every, feed_every, failure):
    """**Validates: Requirements 9.3, 9.4**"""
    with temp_db() as (db, monkeypatch):
        device_id = add_device(db, "cisco_ios")
        manager = DNSBlockManager(db_path=db)
        rules = manager.rules_engine
        old = [address(n) for n in range(count)]
        kept = set(old[::keep_every + 1])
        manual = {ip for ip in old[::manual_every + 1]}
        fed = {ip for ip in old[1::feed_every + 1]}

        if manual:
            rules.process_block(sorted(manual), "admin")
        rules.process_block(old, "dns:x.example.com", skip_invalid=True)
        with get_db(db) as conn:
            conn.execute("INSERT INTO dns_block_entries "
                         "(id, domain, dns_server, refresh_interval, stale_cleanup) "
                         "VALUES (1, 'x.example.com', '192.0.2.53', 300, 1)")
            conn.executemany("INSERT INTO dns_resolved_ips (dns_block_entry_id, ip_address) "
                             "VALUES (1, ?)", [(ip,) for ip in old])
            conn.execute("INSERT INTO feeds (id, name, url) "
                         "VALUES (1, 'f', 'https://f.invalid/list')")
            conn.executemany("INSERT INTO feed_entries (feed_id, ip_address) VALUES (1, ?)",
                             [(prefixed(ip),) for ip in fed])

        fault = {"now": failure}

        def dig(domain, server, record_type="A"):
            if fault["now"] == record_type:
                raise OSError("no answer")
            return "\n".join(ip for ip in sorted(kept)
                             if (":" in ip) == (record_type == "AAAA"))

        real_unblock, requests = rules.process_unblock, []

        def unblock(ips, user, **kwargs):
            requests.append(len(ips))
            if fault["now"] == "unblock":
                raise RuntimeError("database is locked")
            return real_unblock(ips, user, **kwargs)

        monkeypatch.setattr(manager, "_execute_dig", dig)
        monkeypatch.setattr(rules, "process_unblock", unblock)

        def state():
            with get_db(db) as conn:
                listed = {r[0] for r in conn.execute("SELECT ip_address FROM block_entries")}
                stored = {r[0] for r in conn.execute("SELECT ip_address FROM dns_resolved_ips")}
                rows = conn.execute(
                    "SELECT COUNT(DISTINCT operation_id), COUNT(*), IFNULL(SUM(ip_count), 0) "
                    "FROM operation_queue WHERE action = 'remove' AND device_id = ?",
                    (device_id,)).fetchone()
            return listed, stored, tuple(rows)

        releasable = set(old) - kept - manual - fed
        # A family whose lookup failed says nothing about its addresses
        unknown = {ip for ip in old if failure in ("A", "AAAA")
                   and (":" in ip) == (failure == "AAAA")}
        # With nothing answered at all, the whole lookup has failed
        if failure in ("A", "AAAA") and all(
                (":" in ip) == (failure == "AAAA") for ip in kept):
            unknown = set(old)

        def expect(released):
            listed, stored, rows = state()
            assert listed == {prefixed(ip) for ip in set(old) - released}
            number = len(released)
            assert rows == (min(number, 1), math.ceil(number / CHUNK_SIZE), number)
            return stored

        manager.refresh_entry(1)
        if failure == "unblock":
            stored = expect(set())
            assert releasable <= stored  # still eligible for the next refresh
        else:
            stored = expect(releasable - unknown)
            assert releasable & unknown <= stored
        assert len(requests) <= 1

        fault["now"] = None
        requests.clear()
        with get_db(db) as conn:
            conn.execute("DELETE FROM operation_queue WHERE action = 'remove'")
        first = set() if failure == "unblock" else releasable - unknown
        manager.refresh_entry(1)
        listed, stored, rows = state()
        rest = releasable - first
        assert listed == {prefixed(ip) for ip in set(old) - releasable}
        assert stored == kept
        assert rows == (min(len(rest), 1), math.ceil(len(rest) / CHUNK_SIZE), len(rest))
        assert len(requests) <= 1
