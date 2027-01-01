"""Edit Device dialog and password dialog defects (docs/UI_INVENTORY.md X-1 to X-3)."""
import json
import os
import re
from html.parser import HTMLParser

import pytest

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db, query
from services import stored_secrets

CLOUD = {
    "aws_waf": ("edit_aws_waf_", {"access_key": "AK", "secret_key": "SK"},
                {"ip_set_scope": "CLOUDFRONT"}),
    "azure_nsg": ("edit_azure_", {"tenant_id": "t", "client_id": "c", "client_secret": "s",
                                  "subscription_id": "sub", "resource_group": "rg"}, {}),
    "gcp_firewall": ("edit_gcp_", {"service_account_json": "{}", "network_name": "net"}, {}),
    "oci_nsg": ("edit_oci_", {"tenancy_ocid": "ten", "user_ocid": "usr",
                              "api_key_pem": "pem", "fingerprint": "fp"}, {}),
}


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    client.csrf = login(client)  # in the app's database, before the test one replaces it
    client.db = make_db(tmp_path, monkeypatch)
    return client


def edit(web, device_id, data, **kwargs):
    headers = {"X-CSRF-Token": web.csrf, **kwargs.pop("headers", {})}
    return web.post(f"/devices/edit/{device_id}", data=data, headers=headers, **kwargs)


def stored(web):
    [row] = query(web.db, "SELECT * FROM managed_devices")
    return row


def credentials(web):
    return json.loads(stored_secrets.open_device_value(stored(web), "cloud_credentials", web.db))


@pytest.mark.parametrize("kind", CLOUD)
def test_cloud_credentials_are_replaced_and_blanks_keep_them(web, kind, caplog):
    prefix, keys, extra = CLOUD[kind]
    old = {**{k: f"old-{k}" for k in keys}, **extra}
    device_id = add_device(web.db, kind, cloud_credentials=json.dumps(old))
    blank = {prefix + k: "" for k in keys}

    edit(web, device_id, {**blank, "friendly_name": "kept"})
    assert credentials(web) == old

    first = next(iter(keys))
    edit(web, device_id, {**blank, prefix + first: "NEW-VALUE"})
    assert credentials(web) == {**old, first: "NEW-VALUE"}

    new = {k: f"NEW-{v}\r\nline2" for k, v in keys.items()}
    page = edit(web, device_id, {prefix + k: v for k, v in new.items()},
                follow_redirects=True).get_data(as_text=True)
    assert credentials(web) == {
        **{k: v.replace("\r\n", "\n") for k, v in new.items()}, **extra}
    assert "Device updated successfully." in page
    assert not any(v.split("\r\n")[0] in page + caplog.text for v in new.values())


class FormValues(HTMLParser):
    """What a browser submits for the form posting to *action*, left as rendered."""

    def __init__(self, action):
        super().__init__()
        self.action, self.data = action, {}
        self.inside, self.select = False, None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.inside = attrs.get("action") == self.action
        if not self.inside:
            return
        name = attrs.get("name")
        if tag == "input" and name:
            if attrs.get("type") != "checkbox" or "checked" in attrs:
                self.data[name] = attrs.get("value") or ""
        elif tag == "textarea":
            self.data[name] = ""
        elif tag == "select":
            self.select = name
        elif tag == "option" and self.select:
            if "selected" in attrs or self.select not in self.data:
                self.data[self.select] = attrs.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False
        elif tag == "select":
            self.select = None


def dialog_values(web, device_id):
    form = FormValues(f"/devices/edit/{device_id}")
    form.feed(web.get("/devices").get_data(as_text=True))
    assert "friendly_name" in form.data
    return form.data


def save(web, device_id, data):
    return edit(web, device_id, data, headers={"X-Requested-With": "fetch"}).get_json()


SAVED = {"success": True, "message": "Device updated successfully."}


@pytest.mark.parametrize("kind", [
    "pfsense", "linux", "cisco_ios", "cisco_asa", "fortinet", "palo_alto", "unifi",
    "checkpoint", "juniper_srx", "juniper_mx", *CLOUD])
def test_saving_the_edit_dialog_of_each_device_type(web, kind):
    columns = {"group_name": "SOC_BLOCKLIST"}
    if kind in ("juniper_srx", "juniper_mx"):
        columns["block_method"] = "address_group"
    device_id = add_device(web.db, kind, **columns)

    data = {**dialog_values(web, device_id), "friendly_name": "renamed"}

    assert save(web, device_id, data) == SAVED
    assert stored(web)["friendly_name"] == "renamed"


@pytest.mark.parametrize("kind", ["fortinet", "palo_alto"])
def test_connection_protocol_changes_only_with_the_new_protocols_credentials(web, kind):
    device_id = add_device(web.db, kind, group_name="SOC_BLOCKLIST",
                           connection_protocol="https",
                           cloud_credentials=json.dumps({"api_key": "KEY"}))
    data = dialog_values(web, device_id)
    assert data["connection_protocol"] == "https"

    refused = save(web, device_id, {**data, "connection_protocol": "telnet"})
    assert not refused["success"] and "Invalid connection protocol" in refused["message"]
    refused = save(web, device_id, {**data, "connection_protocol": "ssh"})
    assert not refused["success"] and "SSH username and password" in refused["message"]
    assert stored(web)["connection_protocol"] == "https"

    assert save(web, device_id, {**data, "connection_protocol": "ssh",
                                 "ssh_username": "admin", "ssh_password": "pw"}) == SAVED
    assert stored(web)["connection_protocol"] == "ssh"
    assert save(web, device_id, {**data, "connection_protocol": "https"}) == SAVED
    assert stored(web)["connection_protocol"] == "https"


def test_https_is_refused_without_a_stored_api_key(web):
    device_id = add_device(web.db, "fortinet", group_name="SOC_BLOCKLIST",
                           connection_protocol="ssh", ssh_username="admin",
                           ssh_password="pw")
    refused = save(web, device_id, {"connection_protocol": "https"})
    assert not refused["success"] and "API key" in refused["message"]
    assert stored(web)["connection_protocol"] == "ssh"


def test_cloud_edit_form_has_the_credential_inputs_and_no_stored_values(web):
    for kind, (_, keys, _extra) in CLOUD.items():
        add_device(web.db, kind, hostname=f"{kind}.invalid",
                   cloud_credentials=json.dumps({k: f"SECRET-{k}" for k in keys}))
    page = web.get("/devices").get_data(as_text=True)
    for prefix, keys, _extra in CLOUD.values():
        assert all(f'name="{prefix}{k}"' in page for k in keys)
    assert "SECRET-" not in page


def test_edit_never_stores_a_pfsense_block_method(web):
    """Only the switch endpoint changes it, because it sets up the rules."""
    device_id = add_device(web.db, "pfsense", block_method="null_route")
    data = {"block_method": "floating_rule", "friendly_name": "a"}

    page = edit(web, device_id, data, follow_redirects=True).get_data(as_text=True)
    assert "block method was not changed" in page
    saved = edit(web, device_id, data, headers={"X-Requested-With": "fetch"})
    assert saved.get_json() == {"success": True, "message": "Device updated successfully."}
    assert (stored(web)["block_method"], stored(web)["friendly_name"]) == ("null_route", "a")


def test_pfsense_dialog_submits_the_cleanup_choice_to_the_switch_endpoint(web):
    device_id = add_device(web.db, "pfsense", block_method="null_route")
    page = web.get("/devices").get_data(as_text=True)
    assert f'name="cleanup_old" value="1" id="cleanup-old-{device_id}" checked' in page
    assert '"/settings/switch-block-method/0"' in page
    assert "cleanup_old: cleanupOld" in page


def test_forced_password_dialog_does_not_repeat_the_settings_dialog_id(web):
    settings = web.get("/settings/users").get_data(as_text=True)
    set_flag = "UPDATE users SET must_change_password = ? WHERE username = 'analyst'"
    with get_db(os.environ["DATABASE_PATH"]) as conn:
        conn.execute(set_flag, (1,))
    try:
        forced = web.get("/devices").get_data(as_text=True)
    finally:
        with get_db(os.environ["DATABASE_PATH"]) as conn:
            conn.execute(set_flag, (0,))
    modals = [set(re.findall(r'<div class="modal fade" id="([^"]+)"', page))
              for page in (settings, forced)]
    assert "changePasswordModal" in modals[0] and "forcePasswordModal" in modals[1]
    assert "changePasswordModal" not in modals[1]
