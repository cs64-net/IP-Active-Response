"""Default Object_Name and per-device-type naming rules.

Requirements 20.1 to 20.3 and 20.6 to 20.8.
"""

import pytest

from conftest import login
from database import get_db
from services import object_names
from services.device_manager import DeviceManager


@pytest.fixture
def web(client):
    """A logged-in client; added devices and the default are removed afterwards."""
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    yield client
    with get_db() as conn:
        conn.execute("DELETE FROM managed_devices WHERE hostname LIKE 'name-%.invalid'")
        conn.execute("UPDATE app_settings SET default_object_name = 'SOC_BLOCKLIST' WHERE id = 1")


def set_default(web, name):
    return web.post("/settings/update", data={"default_object_name": name},
                    follow_redirects=True).get_data(as_text=True)


def default():
    with get_db() as conn:
        return object_names.default_name(conn)


def device(hostname):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM managed_devices WHERE hostname = ?",
                           (hostname,)).fetchone()
    return dict(row) if row else None


def asa(hostname, name=""):
    return DeviceManager().add_cisco_asa(hostname, 22, "u", "p", "e", object_group_name=name)


@pytest.mark.parametrize("kind, name, valid", [
    ("pfsense", "a" * 31, True), ("pfsense", "a" * 32, False), ("pfsense", "LAN", False),
    ("cisco_ios", "a" * 61, True), ("cisco_ios", "a" * 62, False), ("cisco_ios", "1a", False),
    ("juniper_srx", "a" * 59, True), ("juniper_mx", "a" * 60, False),
    ("checkpoint", "a" * 60, True), ("checkpoint", "a.b", False),
    ("unifi", "a" * 62, False), ("aws_waf", "a" * 123, True), ("aws_waf", "a" * 124, False),
    ("cisco_asa", "a b", False), ("linux", "anything at all", True),
])
def test_rules(kind, name, valid):
    assert (object_names.validate(kind, name) is None) is valid


def test_message_names_type_rule_and_each_invalid_character():
    message = object_names.validate("palo_alto", "a.b c.")
    assert "Palo Alto" in message and "'.', ' '." in message and "at most 63" in message


def test_blank_name_stores_the_default_and_changing_it_leaves_devices(web):
    asa("name-old.invalid")
    set_default(web, "RANGE_BLOCK")
    asa("name-new.invalid")
    assert device("name-old.invalid")["group_name"] == "SOC_BLOCKLIST"
    assert device("name-new.invalid")["group_name"] == "RANGE_BLOCK"

    DeviceManager().add_pfsense("name-pf.invalid", "u", "p", "floating_rule")
    assert device("name-pf.invalid")["group_name"] == "RANGE_BLOCK"
    DeviceManager().add_aws_waf("name-aws.invalid", "k", "s", "eu-west-1", "")
    aws = device("name-aws.invalid")
    assert (aws["ipv4_group_name"], aws["ipv6_group_name"]) == (
        "RANGE_BLOCK-ipv4", "RANGE_BLOCK-ipv6")


@pytest.mark.parametrize("name", ["has-dash", "1abc", "a" * 32, "any"])
def test_default_must_pass_every_rule(web, name):
    assert "Settings not saved" in set_default(web, name)
    assert default() == "SOC_BLOCKLIST"


@pytest.mark.parametrize("name", ["bad.name", "bad name"])
def test_wizard_and_form_reject_bad_names(web, name):
    fields = {"device_type": "palo_alto", "hostname": "name-pa.invalid",
              "ssh_username": "u", "ssh_password": "p", "group_name": name}
    for response in (web.post("/devices/add-json", json=fields),
                     web.post("/devices/add", data=fields,
                              headers={"X-Requested-With": "XMLHttpRequest"})):
        assert response.status_code == 400
        assert "Palo Alto" in response.get_json()["message"]
    assert device("name-pa.invalid") is None


def test_edit_validates_only_a_changed_name(web):
    row = asa("name-edit.invalid")
    with get_db() as conn:  # stored before the rules existed
        conn.execute("UPDATE managed_devices SET group_name = ? WHERE id = ?",
                     ("x" * 70, row["id"]))
    url = f"/devices/edit/{row['id']}"
    web.post(url, data={"group_name": "x" * 70, "friendly_name": "kept"})
    assert device("name-edit.invalid")["friendly_name"] == "kept"

    page = web.post(url, data={"group_name": "y" * 70}, follow_redirects=True)
    assert "longer than 64" in page.get_data(as_text=True)
    assert device("name-edit.invalid")["group_name"] == "x" * 70


def test_pages_offer_the_default(web):
    set_default(web, "RANGE_BLOCK")
    assert 'value="RANGE_BLOCK"' in web.get("/settings/general").get_data(as_text=True)
    page = web.get("/devices").get_data(as_text=True)
    assert 'placeholder="RANGE_BLOCK"' in page
