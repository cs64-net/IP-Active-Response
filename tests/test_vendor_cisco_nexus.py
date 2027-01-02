"""Cisco Nexus against a simulated NX-API switch.

**Validates: Requirements 1.1, 1.3, 2.1, 2.2, 2.3, 2.4**
"""

import base64

import pytest

from clients.errors import DeviceError
from vendor_conformance import HttpDevice, VendorConformance

PASSWORD = "sim-secret-nexus"
NAME = "SOC_BLOCKLIST"
MARKS = {"192.0.0.8/32", "100::8/128"}
OWN_GROUPS = (("ip", NAME), ("ipv6", NAME + "_v6"))


def _address(words):
    """``host X`` or ``X/len`` as the network it stands for."""
    text = words[1] if words[0] == "host" else words[0]
    if "/" not in text:
        text += "/128" if ":" in text else "/32"
    return text


class Switch(HttpDevice):
    """Running configuration of a switch that already holds other people's work."""

    def __init__(self):
        self.commands = []  # every configuration request
        self.refuse = set()  # configuration commands the CLI rejects
        self.groups = {("ip", "web_servers"): {10: "host 192.0.2.1", 20: "203.0.113.7/32"}}
        self.routes = ["ip route 0.0.0.0/0 10.0.0.1",
                       "ip route 192.0.2.50/32 Null0 tag 100",
                       "ipv6 route 2001:db8:ffff::/48 Null0 name keep"]
        self.vrf_routes = ["ip route 192.0.2.1/32 Null0"]  # under "vrf context"

    def _entries(self, key):
        return {_address(line.split()) for line in self.groups.get(key, {}).values()}

    def _own_route(self, line):
        return line.endswith("Null0 tag 59999")

    def managed(self):
        grouped = {e for key in OWN_GROUPS for e in self._entries(key)} - MARKS
        return grouped | {r.split()[2] for r in self.routes if self._own_route(r)}

    def unrelated(self):
        return ({key: dict(v) for key, v in self.groups.items() if key not in OWN_GROUPS},
                sorted(r for r in self.routes if not self._own_route(r)), list(self.vrf_routes))

    def is_write(self, request):
        return (request.json or {}).get("ins_api", {}).get("type") == "cli_conf"

    def handle(self, request):
        expected = "Basic " + base64.b64encode(f"api:{PASSWORD}".encode()).decode()
        if request.headers.get("Authorization") != expected:
            return 401, "unauthorized"
        assert (request.method, request.path) == ("POST", "/ins")
        message = request.json["ins_api"]
        assert (message["version"], message["output_format"]) == ("1.0", "json")
        commands = message["input"].split(" ;")
        if message["type"] == "cli_show_ascii":
            outputs = [{"code": "200", "msg": "Success", "body": self._show(commands[0])}]
        else:
            assert message["type"] == "cli_conf"
            self.commands.append(commands)
            outputs = self._configure(commands)
        return 200, {"ins_api": {"outputs": {
            "output": outputs[0] if len(outputs) == 1 else outputs}}}

    def _show(self, command):
        if command == "show version":
            return "Cisco Nexus Operating System (NX-OS) Software\n"
        if command == "show object-group":
            text = ""
            for (keyword, name), entries in self.groups.items():
                version = "IPv4" if keyword == "ip" else "IPv6"
                text += f"{version} address object-group {name}\n"
                text += "".join(f"\t{seq} {line}\n" for seq, line in sorted(entries.items()))
            return text
        assert command == "show running-config | include '^ip(v6)* route'"
        return "".join(f"{line}\n" for line in self.routes)

    def _configure(self, commands):
        outputs, group = [], None
        for command in commands:
            words = command.split()
            if command in self.refuse or not self._apply(words, group):
                outputs.append({"code": "400", "msg": "CLI execution error",
                                "clierror": "% Invalid command"})
                break  # stop on error
            if words[0] == "object-group":
                group = (words[1], words[3])
                self.groups.setdefault(group, {})
            outputs.append({"code": "200", "msg": "Success", "body": {}})
        return outputs

    def _apply(self, words, group):
        if words[0] == "object-group":
            return words[1] in ("ip", "ipv6") and words[2] == "address"
        negate = words[0] == "no"
        words = words[1:] if negate else words
        if words[0] in ("ip", "ipv6"):
            assert words[1] == "route" and words[3:5] == ["Null0", "tag"]
            prefix = f"{words[0]} route {words[2]} Null0"
            same = [r for r in self.routes if r == prefix or r.startswith(prefix + " ")]
            for route in same:  # same destination and next hop: one route
                self.routes.remove(route)
            if not negate:
                self.routes.append(" ".join(words))
            return True
        if group is None:
            return False
        entries = self.groups[group]
        if negate:
            return entries.pop(int(words[0]), None) is not None
        entries[max(entries, default=0) + 10] = " ".join(words)
        return True


class TestCiscoNexus(VendorConformance):
    device_type = "cisco_nexus"
    settings = {"username": "api"}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Switch()

    @pytest.fixture
    def switch(self, monkeypatch):
        device = Switch()
        device.install(monkeypatch)
        return device

    def test_the_groups_carry_the_owner_mark(self, switch):
        client = self.client("address_group")
        client.add_rules_bulk(["192.0.2.1", "198.51.100.0/24"])
        assert switch.groups[("ip", NAME)] == {
            10: "host 192.0.0.8", 20: "host 192.0.2.1", 30: "198.51.100.0/24"}
        assert switch.groups[("ipv6", NAME + "_v6")] == {10: "host 100::8"}
        assert client.remove_rules_bulk(["192.0.2.1"])["success"] == ["192.0.2.1"]
        assert switch.commands[-1] == [f"object-group ip address {NAME}", "no 20"]
        reserved = client.add_rules_bulk(["192.0.0.8"])["failed"]
        assert "reserved" in reserved[0]["error"]

    @pytest.mark.parametrize("key", OWN_GROUPS)
    def test_a_group_of_someone_else_is_not_changed(self, switch, key):
        switch.groups[key] = {10: "host 192.0.2.99"}
        for call in (self.client("address_group").add_rules_bulk,
                     self.client("address_group").remove_rules_bulk):
            with pytest.raises(DeviceError) as error:
                call(["192.0.2.99"])
            assert error.value.kind == "config"
        assert switch.commands == []

    def test_an_unexpected_group_line_stops_the_write(self, switch):
        switch.groups[("ip", NAME)] = {10: "host 192.0.0.8", 20: "something else entirely"}
        with pytest.raises(DeviceError):
            self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert switch.commands == []

    @pytest.mark.parametrize("method", ["address_group", "null_route"])
    def test_a_refused_command_does_not_fail_the_rest(self, switch, method):
        switch.refuse = {"host 192.0.2.10", "ip route 192.0.2.10/32 Null0 tag 59999"}
        ips = ["192.0.2.1", "192.0.2.10", "192.0.2.100"]
        result = self.client(method).add_rules_bulk(ips)
        assert result["success"] == ["192.0.2.1", "192.0.2.100"]
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.10"]
        assert switch.managed() == {"192.0.2.1/32", "192.0.2.100/32"}

    def test_manual_routes_are_neither_overwritten_nor_removed(self, switch):
        before = list(switch.routes)
        switch.routes.append("ip route 203.0.113.0/24 10.0.0.1")
        client = self.client("null_route")
        added = client.add_rules_bulk(["192.0.2.50", "203.0.113.0/24", "2001:db8:ffff::1"])
        assert added["skipped"] == ["192.0.2.50", "2001:db8:ffff::1"]
        assert [f["ip"] for f in added["failed"]] == ["203.0.113.0/24"]
        assert set(added["notes"]) == {"192.0.2.50", "2001:db8:ffff::1"}
        removed = client.remove_rules_bulk(["192.0.2.50", "203.0.113.0/24"])
        assert removed["skipped"] == ["192.0.2.50", "203.0.113.0/24"]
        assert switch.commands == []
        assert switch.routes == before + ["ip route 203.0.113.0/24 10.0.0.1"]

    def test_an_unknown_header_of_our_group_stops_the_write(self, switch, monkeypatch):
        monkeypatch.setattr(switch, "_show",
                            lambda command: f"IPv6 object-group address {NAME}_v6\n")
        with pytest.raises(DeviceError):
            self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert switch.commands == []

    def test_a_route_of_a_vrf_is_not_counted(self, switch):
        switch.routes += ["vrf context other", "  ip route 192.0.2.1/32 Null0 tag 59999"]
        switch.routes.remove("vrf context other")
        assert self.client("null_route").list_entries() == set()

    def test_large_batches_are_split_by_the_application(self):
        assert self.spec.batch_size == 100
