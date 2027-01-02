"""Sophos Firewall against a simulated XML API.

**Validates: Requirements 1.1, 2.5**
"""

import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import pytest

from clients.errors import DeviceError
from clients.vendors import sophos
from vendor_conformance import HttpDevice, VendorConformance

USER = "api-admin"
PASSWORD = "sim-secret-value"


class Device(HttpDevice):
    """IP hosts and IP host groups; a group update replaces its member list."""

    def __init__(self, password=PASSWORD):
        self.password = password
        self.hosts = {}  # name -> dict of the record's elements
        self.groups = {}  # name -> (description, [host names])
        self.requests = []
        self._put_host("web1", "192.0.2.1", "someone else")
        self._put_host("IPAR_other", "203.0.113.7", "")
        self.groups["web_servers"] = ("someone else", ["web1", "IPAR_other"])

    def _put_host(self, name, address, description):
        self.hosts[name] = {"Name": name, "IPFamily": "IPv4", "Description": description,
                            "HostType": "IP", "IPAddress": address}

    def _ours(self):
        return {name for d, members in self.groups.values() if d == sophos.OWNER
                for name in members}

    def managed(self):
        return {sophos._host_address(ET.fromstring(_record("IPHost", self.hosts[n])))
                for n in self._ours()}

    def unrelated(self):
        return ({n: h for n, h in self.hosts.items() if h["Description"] != sophos.OWNER},
                {n: g for n, g in self.groups.items() if g[0] != sophos.OWNER})

    @staticmethod
    def _xml(request):
        found = re.search(r'name="reqxml"\r\n\r\n(.*)\r\n--', request.body, re.DOTALL)
        return ET.fromstring(found.group(1))

    def is_write(self, request):
        xml = self._xml(request)
        return xml.find("Set") is not None or xml.find("Remove") is not None

    def handle(self, request):
        assert (request.method, request.path) == ("POST", "/webconsole/APIController")
        assert not request.query and request.url.startswith("https://sim.invalid:4444/")
        assert request.headers["Content-Type"].startswith("multipart/form-data")
        xml = self._xml(request)
        self.requests.append(xml)
        if (xml.findtext("Login/Username"), xml.findtext("Login/Password")) != (
                USER, self.password):
            return 200, _reply("<Login><status>Authentication Failure</status></Login>")
        body = "<Login><status>Authentication Successful</status></Login>"
        operation = next((e for e in xml if e.tag != "Login"), None)
        if operation is None:
            return 200, _reply(body)
        item = operation[0]
        if operation.tag == "Get":
            return 200, _reply(body + self._list(item.tag))
        code = self._change(operation, item)
        return 200, _reply(body + f'<{item.tag} transactionid=""><Status code="{code}">'
                                  f"text</Status></{item.tag}>")

    def _list(self, tag):
        if tag == "IPHost":
            records = [_record(tag, h) for h in self.hosts.values()]
        else:
            records = [
                f"<IPHostGroup><Name>{escape(n)}</Name><Description>{escape(d)}</Description>"
                "<HostList>" + "".join(f"<Host>{escape(m)}</Host>" for m in members)
                + "</HostList><IPFamily>IPv4</IPFamily></IPHostGroup>"
                for n, (d, members) in self.groups.items()]
        return "".join(records) or (
            f"<{tag}><Status>No. of records Zero.</Status></{tag}>")

    def _change(self, operation, item):
        name = item.findtext("Name")
        table = self.hosts if item.tag == "IPHost" else self.groups
        if operation.tag == "Remove":
            assert item.tag == "IPHost"
            if name not in table or any(name in m for _, m in self.groups.values()):
                return "500"
            del table[name]
            return "200"
        adding = operation.get("operation") == "add"
        assert adding or operation.get("operation") == "update"
        if adding and name in table:
            return "502"
        if not adding and name not in table:
            return "500"
        if item.tag == "IPHost":
            record = {e.tag: e.text for e in item}
            fields = {"IP": {"IPAddress"}, "Network": {"IPAddress", "Subnet"}}
            assert fields[record["HostType"]] <= set(record) and len(name) <= 60
            assert all(len(record[k]) <= 15 for k in fields[record["HostType"]])
            table[name] = record
        else:
            members = [h.text for h in item.findall("HostList/Host")]
            if any(m not in self.hosts for m in members):
                return "500"
            table[name] = (item.findtext("Description"), members)
        return "200"


def _record(tag, values):
    inner = "".join(f"<{k}>{escape(v or '')}</{k}>" for k, v in values.items())
    return f'<{tag} transactionid="">{inner}</{tag}>'


def _reply(body):
    return f'<?xml version="1.0" encoding="UTF-8"?><Response APIVersion="2300.1">{body}</Response>'


class TestSophos(VendorConformance):
    device_type = "sophos"
    settings = {"username": USER}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        device = Device()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def test_hosts_groups_and_cleanup(self, device):
        client = self._client()
        client.add_rules_bulk(["192.0.2.1", "198.51.100.0/24"])
        assert device.groups["SOC_BLOCKLIST"] == (
            sophos.OWNER, ["IPAR_192.0.2.1", "IPAR_198.51.100.0_24"])
        assert device.hosts["IPAR_198.51.100.0_24"]["Subnet"] == "255.255.255.0"
        client.remove_rules_bulk(["192.0.2.1", "198.51.100.0/24"])
        assert device.groups["SOC_BLOCKLIST"] == (sophos.OWNER, [])
        assert set(device.hosts) == {"web1", "IPAR_other"}

    def test_a_host_used_by_another_group_stays(self, device):
        client = self._client()
        client.add_rules_bulk(["192.0.2.1"])
        device.groups["web_servers"][1].append("IPAR_192.0.2.1")
        assert client.remove_rules_bulk(["192.0.2.1"])["success"] == ["192.0.2.1"]
        assert "IPAR_192.0.2.1" in device.hosts

    def test_names_that_are_not_ours_are_left_alone(self, device):
        device._put_host("IPAR_192.0.2.9", "192.0.2.9", "someone else")
        before = device.unrelated()
        result = self._client().add_rules_bulk(["192.0.2.9"])
        assert result["failed"][0]["ip"] == "192.0.2.9"
        with pytest.raises(DeviceError) as error:
            self._client(group_name="web_servers").add_rules_bulk(["192.0.2.1"])
        assert error.value.kind == "config" and device.unrelated() == before

    def test_the_host_limit_and_ipv6_are_reported(self, device, monkeypatch):
        monkeypatch.setattr(sophos, "MAX_HOSTS", len(device.hosts) + 1)
        result = self._client().add_rules_bulk(["192.0.2.20", "192.0.2.21", "2001:db8::1"])
        assert result["success"] == ["192.0.2.20"]
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.21", "2001:db8::1"]

    def test_credentials_are_escaped_and_only_in_the_body(self, monkeypatch):
        password = "p<&>'\"]]>word"
        device = Device(password)
        device.install(monkeypatch)
        client = self._client(password=password)
        assert client.probe().kind is None
        assert device.requests[-1].findtext("Login/Password") == password
        assert self._client(password="wrong-one").probe().kind == "auth"

    @pytest.mark.parametrize("reply, kind", [
        (_reply('<Status code="532">API is disabled</Status>'), "config"),
        (_reply('<Status code="534">IP not allowed</Status>'), "config"),
        ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
         "<Response>&x;</Response>", "rejected"),
        (_reply("<Login><status>Authentication Successful</status></Login>"), "rejected"),
    ])
    def test_replies_that_confirm_nothing(self, device, monkeypatch, reply, kind):
        monkeypatch.setattr(device, "handle", lambda request: (200, reply))
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == kind and device.writes == 0
