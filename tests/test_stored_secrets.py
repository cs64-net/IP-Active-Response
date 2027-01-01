"""Credentials are encrypted when stored and opened only to connect (Requirement 12)."""
import json
import logging
import sqlite3

import pytest

from config import Config
from conftest import login
from database import get_db, init_db
from engine_fakes import add_device, make_db, query
from routes import honeypot_routes
from services import push_orchestrator, stored_secrets, vault
from services.alert_forwarder import AlertForwarder
from services.device_manager import DeviceManager
from services.honeypot_manager import HoneypotManager
from services.redaction import redact
from services.rules_engine import RulesEngine
from services.status_monitor import StatusMonitor

SECRET = "PLAIN-marker-secret"
SECRET2 = "PLAIN-marker-second"

ADDS = {
    "pfsense": lambda dm: dm.add_pfsense("fw.invalid", "admin", SECRET, "null_route"),
    "linux": lambda dm: dm.add_linux("fw.invalid", 22, "u", SECRET, ssh_key=SECRET2,
                                     sudo_password=SECRET),
    "cisco_ios": lambda dm: dm.add_cisco_ios("fw.invalid", 22, "u", SECRET, SECRET2),
    "cisco_asa": lambda dm: dm.add_cisco_asa("fw.invalid", 22, "u", SECRET, SECRET2),
    "fortinet": lambda dm: dm.add_fortinet("fw.invalid", connection_protocol="https",
                                           api_key=SECRET),
    "palo_alto": lambda dm: dm.add_palo_alto("fw.invalid", username="u", password=SECRET),
    "unifi": lambda dm: dm.add_unifi("fw.invalid", 443, "u", SECRET),
    "aws_waf": lambda dm: dm.add_aws_waf("fw", "AK", SECRET, "eu-west-1", "set"),
    "azure_nsg": lambda dm: dm.add_azure_nsg("fw", "t", "c", SECRET, "s", "rg", "nsg"),
    "gcp_firewall": lambda dm: dm.add_gcp_firewall("fw", SECRET, "project", "net"),
    "oci_nsg": lambda dm: dm.add_oci_nsg("fw", "t", "u", SECRET, "fp", "r", "ocid"),
    "juniper_srx": lambda dm: dm.add_juniper_srx("fw.invalid", 22, "u", SECRET),
    "juniper_mx": lambda dm: dm.add_juniper_mx("fw.invalid", 22, "u", SECRET),
    "checkpoint": lambda dm: dm.add_checkpoint("fw.invalid", 443, "u", SECRET, domain="dom"),
}


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    client.csrf = login(client)  # in the app's database, before the test one replaces it
    client.db = make_db(tmp_path, monkeypatch)
    return client


def row(db):
    [found] = query(db, "SELECT * FROM managed_devices")
    return found


def database_bytes(tmp_path):
    return b"".join(path.read_bytes() for path in tmp_path.glob("engine.db*"))


@pytest.mark.parametrize("kind", ADDS)
def test_an_added_device_stores_no_plaintext_and_connects_with_it(db, tmp_path, kind):
    ADDS[kind](DeviceManager(db))
    stored = row(db)

    assert b"PLAIN-marker" not in database_bytes(tmp_path)
    revealed = stored_secrets.reveal(stored, db)
    assert SECRET in "".join(str(value) for value in revealed.values())
    assert stored_secrets.unreadable(stored, db) == []


@pytest.mark.parametrize("value", [SECRET, "moved"])
def test_a_plaintext_or_moved_value_is_refused_as_an_auth_failure(db, value):
    if value == "moved":
        value = vault.encrypt(SECRET, "managed_devices", "ssh_password", 999, db)
    device_id = add_device(db, "cisco_ios")
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET ssh_password = ? WHERE id = ?",
                     (value, device_id))

    with pytest.raises(stored_secrets.SecretError, match="Enter it again") as refused:
        push_orchestrator.client_factory("cisco_ios", db)(row(db))
    assert refused.value.kind == "auth"


def test_editing_encrypts_the_new_value_and_blank_keeps_the_old_one(db, tmp_path):
    manager = DeviceManager(db)
    device_id = ADDS["cisco_ios"](manager)["id"]

    manager.update_device(device_id, ssh_password="PLAIN-marker-new", enable_password="")

    revealed = stored_secrets.reveal(row(db), db)
    assert revealed["ssh_password"] == "PLAIN-marker-new"
    assert revealed["enable_password"] == SECRET2
    assert b"PLAIN-marker" not in database_bytes(tmp_path)


def test_unreadable_cloud_credentials_must_all_be_entered_again(db, monkeypatch):
    manager = DeviceManager(db)
    device_id = ADDS["aws_waf"](manager)["id"]
    monkeypatch.setattr(Config, "SECRET_KEY", "another-key")

    with pytest.raises(ValueError, match="missing: access_key, ip_set_scope"):
        manager.merge_cloud_credentials(device_id, {"secret_key": "new"})

    entered = {"access_key": "a", "secret_key": "b", "ip_set_scope": "CLOUDFRONT"}
    assert json.loads(manager.merge_cloud_credentials(device_id, entered)) == entered


def test_a_push_with_an_unreadable_password_fails_without_connecting(db, monkeypatch):
    device_id = ADDS["cisco_ios"](DeviceManager(db))["id"]
    monkeypatch.setattr(Config, "SECRET_KEY", "another-key")
    built = []
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "cisco_ios", built.append)
    RulesEngine(db).process_block(["203.0.113.5"], "analyst")

    push_orchestrator.PushOrchestrator(db).dispatch_batch(device_id)

    [operation] = query(db, "SELECT status, failure_kind, error_message FROM operation_queue")
    assert (operation["status"], operation["failure_kind"]) == ("failed", "auth")
    assert "Enter it again" in operation["error_message"]
    assert built == []


def test_redaction_masks_the_credentials_of_a_stored_row(db):
    stored = ADDS["linux"](DeviceManager(db))

    assert SECRET not in redact(f"rejected {SECRET} and {SECRET2}", stored, db)


def test_a_cloud_device_with_unreadable_credentials_is_not_reported_offline(db, monkeypatch):
    stored = ADDS["azure_nsg"](DeviceManager(db))
    monkeypatch.setattr(Config, "SECRET_KEY", "another-key")

    assert StatusMonitor(db).check_device(stored) == "online"


def test_the_devices_page_asks_for_re_entry_and_shows_no_stored_value(web, monkeypatch):
    ADDS["cisco_ios"](DeviceManager(web.db))
    page = web.get("/devices").get_data(as_text=True)
    assert "cannot be decrypted" not in page
    assert SECRET not in page and vault.PREFIX not in page

    monkeypatch.setattr(Config, "SECRET_KEY", "another-key")
    page = web.get("/devices").get_data(as_text=True)
    assert "stored password, enable password cannot be decrypted" in page
    assert row(web.db)["ssh_password"] not in page


def test_the_edit_form_replaces_an_https_api_key(web):
    device_id = ADDS["fortinet"](DeviceManager(web.db))["id"]

    web.post(f"/devices/edit/{device_id}", data={"api_key": "new-key"},
             headers={"X-CSRF-Token": web.csrf})

    revealed = stored_secrets.reveal(row(web.db), web.db)
    assert json.loads(revealed["cloud_credentials"]) == {"api_key": "new-key"}


def test_the_elasticsearch_key_is_stored_encrypted(db, tmp_path):
    manager = HoneypotManager(db)

    saved = manager.update_settings(elastic_api_key=SECRET)

    assert saved["elastic_api_key"] == SECRET
    assert b"PLAIN-marker" not in database_bytes(tmp_path)
    forwarder = AlertForwarder.__new__(AlertForwarder)  # no worker thread
    forwarder.db_path = db
    assert forwarder._read_settings()["elastic_api_key"] == SECRET


def test_the_saved_elasticsearch_key_does_not_follow_a_host_change(web, monkeypatch):
    manager = HoneypotManager(web.db)
    manager.update_settings(elastic_host="https://es.invalid:9200", elastic_api_key=SECRET)
    monkeypatch.setattr(honeypot_routes, "_honeypot_manager", manager)

    def save(host, key=""):
        web.post("/honeypot/settings", data={"elastic_host": host, "elastic_api_key": key},
                 headers={"X-CSRF-Token": web.csrf})
        saved = manager.get_settings()
        return saved["elastic_host"], saved["elastic_api_key"]

    assert save("https://other.invalid:9200") == ("https://es.invalid:9200", SECRET)
    assert save("https://es.invalid:9200") == ("https://es.invalid:9200", SECRET)
    assert save("https://other.invalid:9200", "new") == ("https://other.invalid:9200", "new")


def legacy_database(db):
    """Rows as the previous version left them: plaintext, with old copies in free space.

    Returns an idle connection, which keeps the -wal and -shm files in place.
    """
    idle = sqlite3.connect(db)
    idle.execute("PRAGMA journal_mode=WAL")
    ids = {kind: add_device(db, kind) for kind in ("linux", "cisco_ios", "checkpoint")}
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET ssh_password = ?, ssh_key = ?, "
                     "sudo_password = 'v1:PLAIN-marker' WHERE id = ?",
                     (SECRET, "PLAIN-marker-key\n" * 600, ids["linux"]))
        conn.execute("UPDATE managed_devices SET enable_password = ? WHERE id = ?",
                     (SECRET2, ids["cisco_ios"]))
        conn.execute("UPDATE managed_devices SET cloud_credentials = 'domain-name' WHERE id = ?",
                     (ids["checkpoint"],))
        conn.execute("UPDATE app_settings SET elastic_api_key = ?, secrets_scrubbed = 0",
                     (SECRET,))
    with get_db(db) as conn:  # a removed device leaves its values in free pages
        conn.execute("INSERT INTO managed_devices (hostname, device_type, ssh_key) "
                     "VALUES ('gone', 'linux', ?)", ("PLAIN-marker-gone\n" * 600,))
    with get_db(db) as conn:
        conn.execute("DELETE FROM managed_devices WHERE hostname = 'gone'")
    return idle


def stored_values(db):
    return (query(db, "SELECT * FROM managed_devices ORDER BY id"),
            query(db, "SELECT elastic_api_key FROM app_settings"))


def test_upgrade_leaves_no_plaintext_in_any_database_file(db, tmp_path):
    idle = legacy_database(db)
    assert b"PLAIN-marker" in database_bytes(tmp_path)

    init_db(db)

    assert {path.name for path in tmp_path.glob("engine.db*")} == {
        "engine.db", "engine.db-wal", "engine.db-shm"}
    assert b"PLAIN-marker" not in database_bytes(tmp_path)
    devices = {d["device_type"]: d for d in stored_values(db)[0]}
    linux = stored_secrets.reveal(devices["linux"], db)
    assert (linux["ssh_password"], linux["sudo_password"]) == (SECRET, "v1:PLAIN-marker")
    assert linux["ssh_key"] == "PLAIN-marker-key\n" * 600
    assert stored_secrets.reveal(devices["cisco_ios"], db)["enable_password"] == SECRET2
    assert devices["checkpoint"]["cloud_credentials"] == "domain-name"
    assert stored_secrets.open_elastic_key(stored_values(db)[1][0]["elastic_api_key"],
                                           db) == SECRET
    idle.close()


@pytest.mark.parametrize("key", [None, "another-key"])
def test_upgrade_never_encrypts_a_value_twice(db, monkeypatch, key):
    legacy_database(db).close()
    init_db(db)
    before = stored_values(db)
    if key:
        monkeypatch.setattr(Config, "SECRET_KEY", key)

    init_db(db)

    assert stored_values(db) == before


def test_an_unfinished_scrub_is_completed_at_the_next_start(db, tmp_path, caplog):
    idle = legacy_database(db)
    idle.execute("BEGIN")
    idle.execute("SELECT * FROM managed_devices").fetchall()  # an open reader

    init_db(db)

    assert "retried at the next start" in caplog.text
    assert query(db, "SELECT secrets_scrubbed FROM app_settings")[0]["secrets_scrubbed"] == 0
    idle.rollback()

    init_db(db)

    assert b"PLAIN-marker" not in database_bytes(tmp_path)
    assert query(db, "SELECT secrets_scrubbed FROM app_settings")[0]["secrets_scrubbed"] == 1
    idle.close()


def test_an_unreadable_elasticsearch_key_is_not_used(web, monkeypatch, caplog):
    HoneypotManager(web.db).update_settings(
        elastic_enabled=1, elastic_host="https://es.invalid:9200", elastic_api_key=SECRET)
    monkeypatch.setattr(Config, "SECRET_KEY", "another-key")
    forwarder = AlertForwarder.__new__(AlertForwarder)
    forwarder.db_path = web.db
    forwarder._es_client = None  # using it would raise

    with caplog.at_level(logging.ERROR):
        forwarder._process_item({"attacker_ip": "203.0.113.5"})

    assert "Enter it again" in caplog.text
    assert HoneypotManager(web.db).get_settings()["elastic_api_key"] == ""
    monkeypatch.setattr(honeypot_routes, "_honeypot_manager", HoneypotManager(web.db))
    assert "The stored API key cannot be decrypted" in web.get("/honeypot").get_data(as_text=True)
    reply = web.post("/honeypot/test-elasticsearch", json={"elastic_host": "https://es.invalid:9200"},
                     headers={"X-CSRF-Token": web.csrf}).get_json()
    assert reply["success"] is False and "Enter it again" in reply["message"]
