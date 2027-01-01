"""Property 38: The stored name is the name used.

**Validates: Requirements 20.2, 20.3, 20.4, 20.5**

Devices are added through ``DeviceManager`` and their clients are built by the
real registry factories (no connection is opened by a constructor). pfSense is
also driven against the fake web interface, which records each alias touched.
"""

import sqlite3
import string

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from database import get_db, init_db
from engine_model import temp_db
from services.device_manager import DeviceManager
from services.push_orchestrator import client_factory
from services.reconciliation_engine import ReconciliationEngine
from test_client_pfsense import FakeAliases, alias, rules_page

# Valid on every device type
names = st.tuples(
    st.sampled_from(string.ascii_letters),
    st.text(string.ascii_letters + string.digits + "_", min_size=3, max_size=20),
).map(lambda p: "Z" + p[0] + p[1])

HOST = "device.invalid"
# type: (add a device with this name, the names its client uses)
TYPES = {
    "pfsense": (lambda m, n: m.add_pfsense(HOST, "u", "p", "floating_rule", group_name=n),
                lambda c: (c.alias_name,)),
    "cisco_ios": (lambda m, n: m.add_cisco_ios(HOST, 22, "u", "p", "e", acl_name=n),
                  lambda c: (c.acl_name,)),
    "cisco_asa": (lambda m, n: m.add_cisco_asa(HOST, 22, "u", "p", "e", object_group_name=n),
                  lambda c: (c.object_group_name,)),
    "fortinet": (lambda m, n: m.add_fortinet(HOST, 22, "u", "p", address_group_name=n),
                 lambda c: (c.address_group_name,)),
    "palo_alto": (lambda m, n: m.add_palo_alto(HOST, 22, "u", "p", address_group_name=n),
                  lambda c: (c.address_group_name,)),
    "unifi": (lambda m, n: m.add_unifi(HOST, 443, "u", "p", network_list_name=n),
              lambda c: (c.network_list_name,)),
    "juniper_srx": (lambda m, n: m.add_juniper_srx(HOST, 22, "u", "p", address_group_name=n),
                    lambda c: (c.address_group_name,)),
    "juniper_mx": (lambda m, n: m.add_juniper_mx(HOST, 22, "u", "p", address_group_name=n),
                   lambda c: (c.address_group_name,)),
    "checkpoint": (lambda m, n: m.add_checkpoint(HOST, 443, "u", "p", object_group_name=n),
                   lambda c: (c.object_group_name,)),
    "aws_waf": (lambda m, n: m.add_aws_waf(HOST, "k", "s", "eu-west-1", n),
                lambda c: (c._ipv4_ip_set_name, c._ipv6_ip_set_name)),
}


def set_default(db, name):
    with get_db(db) as conn:
        conn.execute("UPDATE app_settings SET default_object_name = ?", (name,))


def stored(db, device_id):
    with get_db(db) as conn:
        return dict(conn.execute(
            "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone())


# Feature: engine-scale-review, Property 38: The stored name is the name used
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(kind=st.sampled_from(sorted(TYPES)), given_name=st.one_of(st.just(""), names),
       default=names, later=names)
def test_prop_38_the_stored_name_is_the_name_used(kind, given_name, default, later):
    """**Validates: Requirements 20.2, 20.3, 20.4**"""
    add, used = TYPES[kind]
    with temp_db() as (db, _):
        set_default(db, default)
        device_id = add(DeviceManager(db), given_name)["id"]
        expected = given_name or default  # 20.2
        if kind == "aws_waf":
            expected = (f"{expected}-ipv4", f"{expected}-ipv6")
        else:
            expected = (expected,)

        set_default(db, later)

        assert used(client_factory(kind, db)(stored(db, device_id))) == expected


POOL = [f"10.0.0.{n}/32" for n in range(1, 6)]
ips = st.lists(st.sampled_from(POOL), min_size=1, max_size=3, unique=True)


# Feature: engine-scale-review, Property 38: The stored name is the name used
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(name=names, default=names,
       calls=st.lists(st.tuples(st.sampled_from(("add", "remove")), ips), max_size=4))
def test_prop_38_pfsense_calls_touch_only_the_stored_alias(name, default, calls):
    """**Validates: Requirements 20.3, 20.4**"""
    assume(default != name)
    with temp_db() as (db, monkeypatch):
        others = ("soc_blocklist", "SOC_BLOCKLIST", default)
        fake = FakeAliases(alias("192.0.2.1/32", name="soc_blocklist"),
                           alias("192.0.2.2/32", name="SOC_BLOCKLIST"),
                           alias("192.0.2.3/32", name=default))
        fake.rules = rules_page(name)
        fake.install(monkeypatch)
        before = {other: fake.entries(other) for other in others}
        device_id = DeviceManager(db).add_pfsense(
            "pfsense.invalid", "admin", "placeholder", "floating_rule",
            group_name=name)["id"]
        set_default(db, default)
        device = stored(db, device_id)
        client = client_factory("pfsense", db)(device)

        wanted = set()
        client.add_rules_bulk(["10.0.0.9/32"])
        wanted.add("10.0.0.9/32")
        for action, chunk in calls:
            if action == "add":
                client.add_rules_bulk(chunk)
                wanted.update(chunk)
            else:
                client.remove_rules_bulk(chunk)
                wanted.difference_update(chunk)

        assert set(fake.entries(name)) == wanted
        assert ReconciliationEngine(db).get_actual_state(device) == wanted
        assert {other: fake.entries(other) for other in others} == before


ROWS = st.lists(
    st.tuples(
        st.sampled_from(("pfsense", "cisco_asa", "cisco_ios", "palo_alto", "fortinet")),
        st.sampled_from(("floating_rule", "null_route")),
        st.one_of(st.sampled_from(("SOC_BLOCKLIST", "soc_blocklist", "bad name!")), names)),
    min_size=1, max_size=5)


def names_by_host(path):
    with sqlite3.connect(path) as conn:
        return dict(conn.execute("SELECT hostname, group_name FROM managed_devices"))


# Feature: engine-scale-review, Property 38: The stored name is the name used
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(rows=ROWS, chosen=names)
def test_prop_38_upgrade_keeps_the_names_in_use(rows, chosen):
    """**Validates: Requirements 20.3, 20.5**"""
    with temp_db() as (db, _):
        with sqlite3.connect(db) as conn:  # as before the upgrade
            conn.execute("ALTER TABLE app_settings DROP COLUMN pfsense_names_kept")
            conn.executemany(
                "INSERT INTO managed_devices "
                "(hostname, device_type, block_method, group_name) VALUES (?, ?, ?, ?)",
                [(f"d{n}", *row) for n, row in enumerate(rows)])

        init_db(db)

        expected = {f"d{n}": "soc_blocklist" if kind == "pfsense" else group
                    for n, (kind, _, group) in enumerate(rows)}
        assert names_by_host(db) == expected

        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE managed_devices SET group_name = ?", (chosen,))
        init_db(db)  # a later start keeps what the user chose
        assert set(names_by_host(db).values()) == {chosen}
