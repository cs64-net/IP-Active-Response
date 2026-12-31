"""The stored Object_Name is the name used on the device (Requirements 20.4, 20.5)."""

import sqlite3
from types import SimpleNamespace

from database import init_db
from engine_fakes import make_db
from services.push_orchestrator import CLIENT_REGISTRY
from services.reconciliation_engine import ReconciliationEngine
from test_client_pfsense import FakeAliases, alias, rules_page


def names(path):
    with sqlite3.connect(path) as conn:
        return dict(conn.execute("SELECT hostname, group_name FROM managed_devices"))


def test_upgrade_keeps_the_names_in_use_even_after_the_default_column_exists(tmp_path):
    path = str(tmp_path / "upgrade.db")
    init_db(path)
    with sqlite3.connect(path) as conn:
        # As left by 20.1: default_object_name is there, the upgrade has not run
        conn.execute("ALTER TABLE app_settings DROP COLUMN pfsense_names_kept")
        conn.executemany(
            "INSERT INTO managed_devices (hostname, device_type, block_method, group_name) "
            "VALUES (?, ?, ?, ?)",
            [("pf-null", "pfsense", "null_route", "SOC_BLOCKLIST"),
             ("pf-alias", "pfsense", "floating_rule", "other"),
             ("asa", "cisco_asa", "alias_only", "bad name!")])

    init_db(path)
    assert names(path) == {"pf-null": "soc_blocklist", "pf-alias": "soc_blocklist",
                           "asa": "bad name!"}

    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE managed_devices SET group_name = 'chosen' WHERE hostname = 'pf-null'")
    init_db(path)
    assert names(path)["pf-null"] == "chosen"  # the upgrade runs once


def test_pfsense_reads_and_writes_use_the_stored_name(tmp_path, monkeypatch):
    make_db(tmp_path, monkeypatch)  # client settings are read from the database
    fake = FakeAliases(alias("192.0.2.1/32", name="soc_blocklist"))
    fake.rules = rules_page("Edge_List")
    fake.install(monkeypatch)
    device = {"hostname": "pfsense.invalid", "device_type": "pfsense", "web_username": "admin",
              "web_password": "placeholder", "block_method": "floating_rule",
              "group_name": "Edge_List"}

    client = CLIENT_REGISTRY["pfsense"](device)
    client.add_rules_bulk(["10.0.0.1"])
    assert fake.entries("Edge_List") == ["10.0.0.1/32"]
    with monkeypatch.context() as patch:  # the alias fake has no route page
        patch.setattr(client, "_read_routes", lambda: (None, SimpleNamespace(pending=False)))
        assert client.read_block_state()[1] == {"10.0.0.1/32"}
    assert ReconciliationEngine().get_actual_state(device) == {"10.0.0.1/32"}
    client.remove_rules_bulk(["10.0.0.1"])
    assert fake.entries("soc_blocklist") == ["192.0.2.1/32"]


def test_floating_rules_are_matched_by_the_alias_they_reference(monkeypatch):
    fake = FakeAliases()
    client = fake.install(monkeypatch)
    created = []
    def save(rule):
        created.append(rule)
        fake.rules = rules_page("other_list", "soc_blocklist")  # the read-back sees them

    monkeypatch.setattr(client, "_create_single_floating_rule", save)

    fake.rules = rules_page("other_list")  # our description, another alias
    client.create_floating_rule("soc_blocklist")
    assert [r.get("src") or r.get("dst") for r in created] == ["soc_blocklist"] * 2

    created.clear()
    fake.rules = rules_page("other_list", "soc_blocklist")
    client.create_floating_rule("soc_blocklist")
    assert created == []


def test_removing_floating_rules_leaves_those_of_other_aliases(monkeypatch):
    fake = FakeAliases()
    client = fake.install(monkeypatch)
    fake.rules = rules_page("other_list", "soc_blocklist")
    deleted = []
    post = fake.post

    def delete(path, data):
        if data.get("act") != "del":
            return post(path, data)
        deleted.append(data["id"])
        if len(deleted) == 2:
            fake.rules = rules_page("other_list")
        return post("index.php", data)

    monkeypatch.setattr(fake, "post", delete)
    client.remove_floating_rules("soc_blocklist")
    assert deleted == ["3", "2"]
