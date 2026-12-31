"""Property 11: Source ownership.

**Validates: Requirements 9.1, 9.2**

Every source adds its IPs through its own entry point (manual block, feed text,
``dig`` output, honeypot alert) in a random textual form, then drops some
through its own removal paths. The blocklist must always be exactly what some
source still references.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_model import temp_db
from services.dns_block_manager import DNSBlockManager
from services.feed_manager import FeedManager
from services.honeypot_manager import HoneypotManager
from services.ip_validation import canonical_ip
from services.rules_engine import RulesEngine

HOSTS = {
    "203.0.113.1/32": ("203.0.113.1", "203.0.113.1/32"),
    "203.0.113.2/32": ("203.0.113.2", "203.0.113.2/32"),
    "2001:db8::a/128": ("2001:db8::a", "2001:DB8::A", "2001:0db8:0:0:0:0:0:000a",
                        "2001:db8::a/128"),
}
# Networks come from manual blocks and feeds only
NETWORKS = {
    "198.51.100.0/24": ("198.51.100.0/24", "198.51.100.77/24"),
    "2001:db8:1::/64": ("2001:db8:1::/64", "2001:0DB8:0001::5/64"),
}
ALL = {**HOSTS, **NETWORKS}
FEEDS, HONEYPOTS = (1, 2), (1, 2)


def spelled(forms, bare_only=False):
    """Strategy for ``{canonical IP: one spelling of it}``."""
    return st.fixed_dictionaries({}, optional={
        ip: st.sampled_from([f for f in spellings if not bare_only or "/" not in f])
        for ip, spellings in forms.items()})


keep = st.sets(st.sampled_from(sorted(ALL)))
drop = st.one_of(
    st.tuples(st.just("feed"), st.sampled_from(FEEDS), keep),
    st.tuples(st.just("delete_feed"), st.sampled_from(FEEDS)),
    st.tuples(st.just("dns"), keep),
    st.tuples(st.just("delete_dns")),
    st.tuples(st.just("delete_honeypot"), st.sampled_from(HONEYPOTS)),
    st.tuples(st.just("honeypot_unblock"), st.sampled_from(sorted(HOSTS))),
    st.tuples(st.just("expire"), st.sets(st.tuples(
        st.sampled_from(HONEYPOTS), st.sampled_from(sorted(HOSTS))))),
)


# Feature: engine-scale-review, Property 11: Source ownership
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(manual=spelled(ALL),
       feeds=st.tuples(spelled(ALL), spelled(ALL)),
       dns=spelled(HOSTS, bare_only=True),
       honeypots=st.tuples(spelled(HOSTS), spelled(HOSTS)),
       drops=st.lists(drop, min_size=1, max_size=8))
def test_prop_11_source_ownership(manual, feeds, dns, honeypots, drops):
    """**Validates: Requirements 9.1, 9.2**"""
    with temp_db() as (db, monkeypatch):
        rules = RulesEngine(db)
        feed_manager = FeedManager(db_path=db)
        dns_manager = DNSBlockManager(db_path=db)
        honeypot_manager = HoneypotManager(db_path=db)
        answers = {}
        monkeypatch.setattr(
            dns_manager, "_execute_dig",
            lambda domain, server, record_type="A": "\n".join(
                text for text in answers.values()
                if (":" in text) == (record_type == "AAAA")))

        def sync(feed_id, contents):
            engine = feed_manager.diff_sync_engine
            parsed = feed_manager.feed_parser.parse_content("\n".join(contents) + "\n#\n")
            engine.apply_diff(feed_id, f"f{feed_id}",
                              engine.compute_diff(feed_id, parsed.ip_set))

        with get_db(db) as conn:
            for n in FEEDS:
                conn.execute("INSERT INTO feeds (id, name, url) VALUES (?, ?, ?)",
                             (n, f"f{n}", f"https://f{n}.invalid/list"))
            for n in HONEYPOTS:
                conn.execute(
                    "INSERT INTO honeypot_instances "
                    "(id, name, ip_address, token_hash, token_prefix) "
                    "VALUES (?, ?, ?, ?, 'x')", (n, f"trap{n}", f"192.0.2.{n}", f"h{n}"))

        # Manual first: a later manual block of a listed IP is rejected
        if manual:
            rules.process_block(list(manual.values()), "admin")
        for n, contents in zip(FEEDS, feeds):
            sync(n, contents.values())
        answers.update(dns)
        entry = dns_manager.create_entry(
            "x.example.com", "192.0.2.53", 300, stale_cleanup=True)["id"]
        for n, alerts in zip(HONEYPOTS, honeypots):
            for text in alerts.values():
                honeypot_manager.process_alert(n, text, "ssh", "2030-01-01 00:00:00")

        refs = {("manual", 0): set(manual), ("dns", 0): set(dns),
                **{("feed", n): set(c) for n, c in zip(FEEDS, feeds)},
                **{("honeypot", n): set(a) for n, a in zip(HONEYPOTS, honeypots)}}
        old = set()  # honeypot references past the timeout

        def check(event):
            with get_db(db) as conn:
                listed = {r[0] for r in conn.execute("SELECT ip_address FROM block_entries")}
            assert listed == set().union(*refs.values()), event

        check("setup")
        for event in drops:
            kind, args = event[0], event[1:]
            if kind == "feed":
                feed_id, kept = args
                if ("feed", feed_id) not in refs:
                    continue
                refs["feed", feed_id] &= kept
                sync(feed_id, [ALL[ip][-1] for ip in refs["feed", feed_id]])
            elif kind == "delete_feed":
                if refs.pop(("feed", args[0]), None) is None:
                    continue
                feed_manager.delete_feed(args[0])
            elif kind in ("dns", "delete_dns"):
                if ("dns", 0) not in refs:
                    continue
                kept = refs["dns", 0] & args[0] if kind == "dns" else set()
                answers.clear()
                answers.update({ip: dns[ip] for ip in kept})
                if kept:
                    refs["dns", 0] = kept
                    dns_manager.refresh_entry(entry)
                else:  # an empty answer counts as a failed lookup
                    del refs["dns", 0]
                    dns_manager.delete_entry(entry)
            elif kind == "delete_honeypot":
                if refs.pop(("honeypot", args[0]), None) is None:
                    continue
                honeypot_manager.delete_instance(args[0])
            elif kind == "honeypot_unblock":
                holders = [k for k in refs if k[0] == "honeypot" and args[0] in refs[k]]
                if not holders:
                    continue
                for key in holders:
                    refs[key].discard(args[0])
                honeypot_manager.unblock_ip(args[0])
            else:
                with get_db(db) as conn:
                    for n, ip in args[0]:
                        if ip in refs.get(("honeypot", n), ()):
                            old.add((n, ip))
                            conn.execute(
                                "UPDATE honeypot_block_entries "
                                "SET blocked_at = '2000-01-01 00:00:00' "
                                "WHERE instance_id = ? AND ip_address = ?",
                                (n, canonical_ip(ip)))
                honeypot_manager.run_expiry_check()
                traps = [k for k in refs if k[0] == "honeypot"]
                for ip in HOSTS:
                    holders = [k for k in traps if ip in refs[k]]
                    if all((k[1], ip) in old for k in holders):
                        for key in holders:
                            refs[key].discard(ip)
            check(event)
