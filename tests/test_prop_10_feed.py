"""Property 10: Feed records what was applied.

**Validates: Requirements 4.5, 6.5, 6.6, 9.4**

The real feed sync and rules engine run. Chosen add and unblock chunks fail, and
triggers log every write to ``feed_entries``.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_model import temp_db
from services.feed_manager import FeedManager

POOL = [f"203.0.113.{n}/32" for n in range(1, 8)] + ["2001:db8::1/128"]

ips = st.sets(st.sampled_from(POOL), max_size=len(POOL))
refresh = st.fixed_dictionaries({
    "content": ips,
    "bad_add": ips,      # a chunk holding one of these fails to be added
    "bad_remove": ips,   # a chunk holding one of these fails to be unblocked
    "raises": st.booleans(),  # the unblock raises, or returns errors
})


def chunks(values, size):
    values = sorted(values)
    return [values[i:i + size] for i in range(0, len(values), size)]


def entries(db):
    with get_db(db) as conn:
        return {r[0]: r[1] for r in conn.execute(
            "SELECT ip_address, id FROM feed_entries WHERE feed_id = 1")}


def blocked(db):
    with get_db(db) as conn:
        return {r[0] for r in conn.execute("SELECT ip_address FROM block_entries")}


# Feature: engine-scale-review, Property 10: Feed records what was applied
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(size=st.integers(1, 3), manual=ips, refreshes=st.lists(refresh, min_size=1, max_size=5))
def test_prop_10_feed_records_what_was_applied(size, manual, refreshes):
    """**Validates: Requirements 4.5, 6.5, 6.6, 9.4**"""
    with temp_db() as (db, monkeypatch):
        manager = FeedManager(db_path=db)
        engine, rules = manager.diff_sync_engine, manager.rules_engine
        engine.CHUNK_SIZE = size
        with get_db(db) as conn:
            conn.execute("INSERT INTO feeds (id, name, url) "
                         "VALUES (1, 'f', 'https://f.invalid/list')")
            conn.execute("CREATE TABLE writes (kind TEXT, ip TEXT)")
            for kind, row in (("insert", "new"), ("delete", "old"), ("update", "new")):
                conn.execute(
                    f"CREATE TRIGGER w_{kind} AFTER {kind} ON feed_entries BEGIN "
                    f"INSERT INTO writes VALUES ('{kind}', {row}.ip_address); END")
        if manual:
            rules.process_block(sorted(manual), "admin")

        real_block, real_unblock = rules.process_block, rules.process_unblock
        fail = {}

        def block(chunk, *args, **kwargs):
            if fail["bad_add"] & set(chunk):
                raise RuntimeError("database is locked")
            return real_block(chunk, *args, **kwargs)

        def unblock(chunk, user, **kwargs):
            if fail["bad_remove"] & set(chunk):
                if fail["raises"]:
                    raise RuntimeError("database is locked")
                return {"operation_id": "x", "ips_removed": [], "errors": ["rejected"]}
            return real_unblock(chunk, user, **kwargs)

        monkeypatch.setattr(rules, "process_block", block)
        monkeypatch.setattr(rules, "process_unblock", unblock)

        def sync(content):
            engine.apply_diff(1, "f", engine.compute_diff(1, set(content)))

        for event in refreshes:
            fail.update(event)
            before = entries(db)
            with get_db(db) as conn:
                conn.execute("DELETE FROM writes")

            sync(event["content"])

            added = {ip for chunk in chunks(event["content"] - set(before), size)
                     if not event["bad_add"] & set(chunk) for ip in chunk}
            dropped = set(before) - event["content"]
            held = dropped & manual
            removed = {ip for chunk in chunks(dropped - held, size)
                       if not event["bad_remove"] & set(chunk) for ip in chunk}

            after = entries(db)
            assert set(after) == (set(before) - held - removed) | added
            # What could not be removed is still blocked and still eligible
            assert dropped - held - removed <= blocked(db) & set(after)
            assert blocked(db) == set(after) | manual
            # Only differences are written
            assert {ip: after[ip] for ip in set(before) & set(after)} == {
                ip: before[ip] for ip in set(before) & set(after)}
            with get_db(db) as conn:
                writes = sorted(tuple(r) for r in conn.execute("SELECT * FROM writes"))
            assert writes == sorted([("insert", ip) for ip in added]
                                    + [("delete", ip) for ip in held | removed])

        # Once nothing fails, a refresh leaves exactly the feed content
        fail.update(bad_add=set(), bad_remove=set())
        last = refreshes[-1]["content"]
        sync(last)
        assert set(entries(db)) == last
        assert blocked(db) == last | manual
