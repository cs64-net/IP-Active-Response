"""Stateful fake devices for the client property tests (Properties 13 and 47).

The real client classes run; only the transport (shell, HTTP session or SDK
object) is replaced. Each fake keeps what is *in force* on the device, so a
change that was only staged, or saved but not applied, does not count.

Every device interaction passes through ``Faults``, which can make it fail:
``reject`` (error reply, nothing changes), ``silence`` (no reply), ``drop``
(connection lost) and ``garbled`` (truncated or unreadable reply).
"""

import copy
import ipaddress
import re
import socket
from concurrent import futures
from types import SimpleNamespace

import requests

import oci_stub  # noqa: F401  (must come before the OCI client import)
import oci

import clients.pfsense_client as pfsense_module
from clients.aws_waf_client import AwsWafClient
from clients.checkpoint_client import CheckPointClient
from clients.cisco_asa_client import CiscoASAClient
from clients.cisco_ios_client import CiscoIOSClient
from clients.fortinet_client import PLACEHOLDERS, FortinetClient
from clients.juniper_mx_client import JuniperMxClient
from clients.juniper_srx_client import JuniperSrxClient
from clients.linux_client import LinuxClient
from clients.oci_nsg_client import OciNsgClient
from clients.palo_alto_client import PaloAltoClient
from clients.unifi_client import UniFiClient
from fake_routes import FakeLinux, FakePfSense
from fake_shell import FakeShell
from test_client_cloud import stateful
from test_client_errors_cloud import aws_error, azure, azure_error, gcp
from test_client_juniper import Junos
from test_client_pfsense import FakeAliases

from azure.core import exceptions as azure_errors
from botocore import exceptions as boto_errors
from google.api_core import exceptions as gcp_errors

HOSTS_V4 = ["192.0.2.1/32", "192.0.2.10/32", "192.0.2.100/32", "10.0.0.0/32"]
HOSTS_V6 = ["2001:db8::1/128", "2001:db8::10/128", "2001:db8::32/128", "2001:db8::/128"]
RANGES = ["192.0.2.0/24", "10.0.0.0/24", "10.0.0.0/16", "2001:db8::/32", "2001:db8::/64"]
# Addresses that are easy to confuse: shared text, or only the prefix differs
POOL = HOSTS_V4 + HOSTS_V6 + RANGES


def net(value):
    return str(ipaddress.ip_network(str(value).strip(), strict=False))


class Faults:
    """Numbers the device interactions and fails the chosen ones."""

    def __init__(self):
        self.reset()

    def reset(self, plan=None, first_read=None):
        self.plan = dict(plan or {})    # interaction number -> fault
        self.first_read = first_read    # fault of the next read
        self.log = []                   # (kind, fault)

    def next(self, kind):
        """*kind* is "read" (of a list, group or rule set), "write" or "other"."""
        fault = self.plan.get(len(self.log))
        if kind == "read" and self.first_read:
            fault, self.first_read = self.first_read, None
        self.log.append((kind, fault))
        return fault

    def writes_after_a_failed_read(self):
        failed = [i for i, (kind, fault) in enumerate(self.log) if kind == "read" and fault]
        return [i for i, (kind, _) in enumerate(self.log)
                if failed and i > failed[0] and kind == "write"]


class Harness:
    """One client type on one fake device.

    ``make`` returns a new client, ``state`` the networks in force.
    """

    pool = POOL
    hosts_only = False   # ranges are refused by the device
    covering = False     # a broader route counts as blocking (limited `ip`)
    remove_only = False

    def __init__(self, monkeypatch):
        self.faults = Faults()
        self.monkeypatch = monkeypatch
        self.setup()

    def setup(self):
        pass

    def seed(self, ips):
        """Put *ips* on the device with the client itself, without faults."""
        if ips:
            result = self.make().add_rules_bulk(list(ips))
            assert not result["failed"], result


class _Session:
    def close(self):
        pass


# --- CLI devices ---


class CliShell(FakeShell):
    """A shell whose lines pass through ``Faults``.

    ``handle(line)`` changes the device and returns the reply. ``reject`` is
    the error a refused line gets.
    """

    def __init__(self, faults, handle, kind, reject, prompt):
        self.faults, self.handle, self.kind, self.reject = faults, handle, kind, reject
        super().__init__(self._reply, prompt=prompt, chunk=65535)

    def _reply(self, line):
        if line.startswith("!") or not line.strip():  # the end marker of a block
            return ""
        fault = self.faults.next(self.kind(line))
        if fault is None:
            return self.handle(line)
        if fault == "silence":
            return None
        if fault == "drop":
            self.closed = True
            raise OSError("connection reset")
        if fault == "garbled" and self.kind(line) == "read":
            output = self.handle(line)
            # Half of a short "not found" reply would still say it in full, which
            # is a successful read, so the cut also stops before those words
            return output[:len(output) // 2].split("not found")[0]
        if fault == "garbled" and line == "commit":
            return "Commit job 4 is in"
        return self.reject


class Cisco(Harness):
    header = {}

    def setup(self):
        self.lists = {}
        for module in ("cisco_ios_client", "cisco_asa_client"):
            self.monkeypatch.setattr(f"clients.{module}.READ_TIMEOUT", 0.05)
        self.monkeypatch.setattr("clients.cli_batch.PER_LINE_TIMEOUT", 0)

    def make(self):
        client = self.cls("h.invalid", 22, "u", "placeholder", "placeholder")
        session = {"config": False, "list": None}
        shell = CliShell(self.faults, lambda line: self.handle(session, line),
                         self.kind, self.error, "device(config)# ")
        client._get_ssh_shell = lambda: (_Session(), shell)
        return client

    @staticmethod
    def kind(line):
        return "other" if line.startswith(("terminal", "configure", "end")) else "write"

    def handle(self, session, line):
        if line.startswith("terminal"):
            return ""
        if line == "configure terminal":
            session["config"] = True
            return ""
        if line == "end":
            session.update(config=False, list=None)
            return ""
        verb_removes = line.startswith("no ")
        words = line.removeprefix("no ").split()
        name = self.list_name(words)
        if name:
            if not session["config"]:
                return self.error
            session["list"] = name
            return ""
        if session["list"] is None:
            return self.error
        entries = self.lists.setdefault(session["list"], set())
        entry = self.entry(words)
        if verb_removes:
            if entry not in entries:
                return self.not_there
            entries.remove(entry)
        elif entry in entries:
            return self.already
        else:
            entries.add(entry)
        return ""

    def state(self):
        return set().union(*self.lists.values()) if self.lists else set()


class CiscoIos(Cisco):
    cls = CiscoIOSClient
    error = "% Invalid input detected at '^' marker."
    already = "% Entry already exists"
    not_there = "% Entry does not exist"

    @staticmethod
    def list_name(words):
        if words[:3] == ["ip", "access-list", "extended"]:
            return words[3]
        return words[2] if words[:2] == ["ipv6", "access-list"] else None

    @staticmethod
    def entry(words):
        assert words[0] == "deny" and words[-1] == "any", words
        spec = words[2:-1]
        if spec[0] == "host":
            return net(spec[1])
        if len(spec) == 2:  # address and wildcard mask
            mask = ipaddress.ip_address(int(ipaddress.ip_address(spec[1])) ^ 0xFFFFFFFF)
            return net(f"{spec[0]}/{mask}")
        return net(spec[0])


class CiscoAsa(Cisco):
    cls = CiscoASAClient
    error = "ERROR: % Invalid input detected at '^' marker."
    already = "Adding obj to grp failed; object already exists"
    not_there = "Removing obj from grp failed; object does not exist"

    @staticmethod
    def list_name(words):
        return words[2] if words[:2] == ["object-group", "network"] else None

    @staticmethod
    def entry(words):
        assert words[0] == "network-object", words
        if words[1] == "host":
            return net(words[2])
        return net("/".join(words[1:]))


# --- FortiGate ---

_NOT_FOUND = "entry is not found in table\nCommand fail. Return code -3"
_IN_USE = "Command fail. Return code -23"


class FortiGate(Harness):
    """address and address6 objects in addrgrp and addrgrp6, over SSH."""

    def setup(self):
        self.tables = {name: {} for name in ("address", "address6", "addrgrp", "addrgrp6")}
        self.monkeypatch.setattr("clients.fortinet_client.READ_TIMEOUT", 0.05)
        self.monkeypatch.setattr("clients.cli_batch.PER_LINE_TIMEOUT", 0)

    def make(self):
        client = FortinetClient("h.invalid", username="u")
        session = {}
        shell = CliShell(self.faults, lambda line: self.handle(session, line), self.kind,
                         "Command fail. Return code -61", "FGT # ")
        client._get_ssh_shell = lambda: (_Session(), shell)
        return client

    @staticmethod
    def kind(line):
        if line.startswith("show "):
            return "read"
        return "write" if line.startswith(("set ", "append ", "unselect ", "delete ")) else "other"

    def state(self):
        found = set()
        placeholders = {name for name, _ in PLACEHOLDERS.values()}
        for suffix in ("", "6"):
            group = self.tables["addrgrp" + suffix]
            for name, members in group.items():
                if name.startswith("SOC_BLOCKLIST"):
                    found |= {self.tables["address" + suffix][m] for m in members
                              if m not in placeholders}
        return found

    def _used(self, table, name):
        group = self.tables["addrgrp6" if table.endswith("6") else "addrgrp"]
        return any(name in members for members in group.values())

    def _save(self, session):
        """Store the entry being edited. Returns an error or ""."""
        if "edit" not in session:
            return ""
        table, (name, value) = session["table"], session.pop("edit")
        if table.startswith("addrgrp") and not value:
            return "node_check_object fail! for member\nCommand fail. Return code -61"
        if value is not None:
            self.tables[table][name] = value
        return ""

    def handle(self, session, line):
        words = line.split()
        quoted = re.findall(r'"([^"]*)"', line)
        if words[0] == "show":
            return self.show(words[2], quoted[0] if quoted else None)
        if words[0] == "config":
            session.clear()
            session["table"] = words[2]
            return ""
        table = session.get("table")
        if table is None:
            return "Unknown action 0"
        group = table.startswith("addrgrp")
        if words[0] == "edit":
            entry = self.tables[table].get(quoted[0])
            session["edit"] = (quoted[0], list(entry or []) if group else entry)
        elif words[0] in ("next", "end"):
            error = self._save(session)
            if words[0] == "end":
                session.clear()
            return error
        elif words[0] == "delete":
            name = quoted[0]
            if name not in self.tables[table]:
                return _NOT_FOUND
            if not group and self._used(table, name):
                return _IN_USE
            del self.tables[table][name]
        elif "edit" not in session:
            return "Unknown action 0"
        elif words[0] == "set":
            key = "ip6" if table == "address6" else "subnet"
            if words[1] != key:
                return "Command fail. Return code -61 (parse error)"
            session["edit"] = (session["edit"][0], net(words[2]))
        elif words[0] == "append":
            addresses = self.tables["address6" if table.endswith("6") else "address"]
            if quoted[0] not in addresses:
                return "entry not found in datasource\nCommand fail. Return code -3"
            if quoted[0] not in session["edit"][1]:
                session["edit"][1].append(quoted[0])
        elif words[0] == "unselect":
            if quoted[0] in session["edit"][1]:
                session["edit"][1].remove(quoted[0])
        return ""

    def show(self, table, name):
        names = [name] if name else list(self.tables[table])
        if name and name not in self.tables[table]:
            return _NOT_FOUND
        lines = [f"config firewall {table}"]
        for entry in names:
            value = self.tables[table][entry]
            lines.append(f'    edit "{entry}"')
            if table.startswith("addrgrp"):
                lines.append("        set member " + " ".join(f'"{m}"' for m in value))
            else:
                lines.append(f"        set {'ip6' if table.endswith('6') else 'subnet'} {value}")
            lines.append("    next")
        return "\n".join(lines + ["end"])


class _Reply:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self.body, self.text, self.headers = status, body, text, {}

    def json(self):
        if self.body is None:
            raise ValueError("not JSON")
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code), response=self)


def _http_fault(fault, rejected):
    """The reply for a failed HTTP request; raises for silence and loss."""
    if fault == "silence":
        raise requests.exceptions.ReadTimeout("no reply")
    if fault == "drop":
        raise requests.exceptions.ConnectionError("connection reset")
    return rejected if fault == "reject" else _Reply(200, text='<html><body>{"st')


def _session(send):
    """A ``requests.Session`` class that passes every call to ``send``."""

    class Session:
        verify = True

        def __getattr__(self, method):
            return lambda url, **kwargs: send(method, url, kwargs)

    return Session


class FortiGateApi(FortiGate):
    def setup(self):
        super().setup()
        self.monkeypatch.setattr(requests, "Session", _session(self.send))

    def make(self):
        return FortinetClient("h.invalid", connection_protocol="https", api_key="k")

    def send(self, method, url, kwargs):
        parts = url.split("/cmdb/firewall/")[1].split("/")
        table, name = parts[0], parts[1] if len(parts) > 1 else None
        group = table.startswith("addrgrp")
        kind = "write" if method != "get" else "read" if group else "other"
        fault = self.faults.next(kind)
        if fault:
            return _http_fault(fault, _Reply(500, {"status": "error"}))
        ok = _Reply(200, {"status": "success"})
        refused = _Reply(500, {"status": "error"})
        entries = self.tables[table]
        body = kwargs.get("json")
        if method == "get":
            if name not in entries:
                return _Reply(404, {"status": "error"})
            if not group:
                return ok
            return _Reply(200, {"results": [
                {"member": [{"name": m} for m in entries[name]]}]})
        if method == "delete":
            if name not in entries:
                return _Reply(404, {"status": "error"})
            if not group and self._used(table, name):
                return refused
            del entries[name]
            return ok
        if group:
            members = [m["name"] for m in body["member"]]
            addresses = self.tables["address6" if table.endswith("6") else "address"]
            name = name or body["name"]
            if not members or not set(members) <= set(addresses) \
                    or (method == "post" and name in entries):
                return refused
            entries[name] = members
            return ok
        if body["name"] in entries or ("ip6" in body) != table.endswith("6"):
            return refused
        entries[body["name"]] = net(body.get("subnet") or body.get("ip6"))
        return ok


# --- Palo Alto ---

# PAN-OS object names: letters, numbers, spaces, hyphens, underscores, periods
_PAN_NAME = re.compile(r"[A-Za-z0-9 _.-]+")


class PaloAlto(Harness):
    """A candidate configuration and the committed one, over SSH."""

    def setup(self):
        self.candidate = {"address": {}, "group": {}}
        self.committed = copy.deepcopy(self.candidate)
        for name in ("READ_TIMEOUT", "COMMIT_TIMEOUT"):
            self.monkeypatch.setattr(f"clients.palo_alto_client.{name}", 0.05)
        self.monkeypatch.setattr("clients.cli_batch.PER_LINE_TIMEOUT", 0)

    def make(self):
        client = PaloAltoClient("h.invalid", username="u")
        shell = CliShell(self.faults, self.handle, self.kind,
                         "Server error : op failed", "admin@fw# ")
        client._get_ssh_shell = lambda: (_Session(), shell)
        return client

    @staticmethod
    def kind(line):
        return "write" if line.startswith(("delete ", "set address")) else "other"

    def state(self):
        config = self.committed
        return {config["address"][m] for name, members in config["group"].items()
                if name == "SOC_BLOCKLIST" for m in members}

    def commit(self):
        self.committed = copy.deepcopy(self.candidate)

    def set_address(self, name, value):
        if not _PAN_NAME.fullmatch(name):
            return False
        self.candidate["address"][name] = net(value)
        return True

    def add_member(self, group, name):
        if name not in self.candidate["address"]:
            return False
        members = self.candidate["group"].setdefault(group, [])
        if name not in members:
            members.append(name)
        return True

    def remove_member(self, group, name):
        members = self.candidate["group"].get(group, [])
        if name not in members:
            return False
        members.remove(name)
        return True

    def delete_address(self, name):
        """True if deleted, None if absent, False while it is a member."""
        if name not in self.candidate["address"]:
            return None
        if any(name in m for m in self.candidate["group"].values()):
            return False
        del self.candidate["address"][name]
        return True

    def handle(self, line):
        words = line.split()
        if line == "commit":
            self.commit()
            return "Configuration committed successfully"
        if words[:2] == ["set", "cli"] or line == "configure":
            return ""
        if words[:2] == ["set", "address"]:
            return "" if self.set_address(words[2], words[4]) else "Invalid syntax."
        if words[:2] == ["set", "address-group"]:
            return "" if self.add_member(words[2], words[4]) else \
                "Server error : is not a valid reference"
        if words[:2] == ["delete", "address-group"]:
            return "[edit]" if self.remove_member(words[2], words[4]) else \
                "Object doesn't exist"
        assert words[:2] == ["delete", "address"], line
        done = self.delete_address(words[2])
        if done is None:
            return "Object doesn't exist"
        return "[edit]" if done else "Server error : cannot delete, it is referenced"


class PaloAltoApi(PaloAlto):
    def setup(self):
        super().setup()
        self.monkeypatch.setattr(requests, "Session", _session(self.send))

    def make(self):
        return PaloAltoClient("h.invalid", connection_protocol="https", api_key="k")

    def send(self, method, url, kwargs):
        params = kwargs["params"]
        kind = "write" if params.get("action") in ("set", "delete") else "other"
        fault = self.faults.next(kind)
        if fault:
            return _http_fault(fault, self.reply("error"))
        if params["type"] == "commit":
            return self.reply("success", "<result><job>7</job></result>")
        if params["type"] == "op":  # the commit job takes effect when it finishes
            self.commit()
            return self.reply("success", "<result><job><status>FIN</status>"
                                         "<result>OK</result></job></result>")
        xpath = params["xpath"]
        group = re.search(r"/address-group/entry\[@name='([^']*)'\]", xpath)
        if params["action"] == "set":
            if group:
                members = re.findall(r"<member>([^<]*)</member>", params["element"])
                done = all([self.add_member(group[1], m) for m in members])
            else:
                name = re.search(r"/address/entry\[@name='([^']*)'\]", xpath)[1]
                done = self.set_address(
                    name, re.search(r">([^<]+)<", params["element"])[1])
            return self.reply("success" if done else "error")
        if group:
            member = re.search(r"member\[text\(\)='([^']*)'\]", xpath)[1]
            done = True if self.remove_member(group[1], member) else None
        else:
            done = self.delete_address(
                re.search(r"/address/entry\[@name='([^']*)'\]", xpath)[1])
        if done is None:
            return self.reply("success", "<msg>Object doesn't exist</msg>", ' code="7"')
        return self.reply("success" if done else "error")

    @staticmethod
    def reply(status, inner="", attributes=""):
        return _Reply(200, text=f'<response status="{status}"{attributes}>{inner}</response>')


# --- Junos ---


class JunosDevice(Junos):
    """The Junos fake of test_client_juniper with a committed configuration."""

    def __init__(self, faults):
        super().__init__()
        self.faults = faults
        self.committed = self.snapshot()

    def snapshot(self):
        return copy.deepcopy((self.lists, self.sets, self.addresses, self.routes))

    def sendall(self, data):
        self.hung = False  # a new session after a lost one
        self.closed = False
        super().sendall(data)

    def _answer(self, line):
        if line.startswith("!") or line.startswith("set cli") or line == "configure":
            return ""
        kind = ("read" if line.startswith("show") else
                "write" if line.startswith(("set ", "delete ")) else "other")
        fault = self.faults.next(kind)
        if fault == "silence":
            return None
        if fault == "drop":
            self.closed = True
            raise OSError("connection reset")
        if fault == "garbled" and kind == "read":
            output = super()._answer(line)
            return output[:len(output) // 2] + "\n---(more)---"
        if fault == "garbled" and line == "commit":
            return "commit comp"
        if fault:
            return "error: command failed"
        if line == "commit":
            # Junos refuses a set member that has no address
            if any(m not in self.addresses for members in self.sets.values() for m in members):
                return "error: configuration check-out failed"
            self.committed = self.snapshot()
        return super()._answer(line)


class Juniper(Harness):
    cls = JuniperSrxClient
    method = "address_group"

    def setup(self):
        self.device = JunosDevice(self.faults)
        for module in ("juniper_mx_client", "juniper_srx_client"):
            for name in ("READ_TIMEOUT", "COMMIT_TIMEOUT"):
                self.monkeypatch.setattr(f"clients.{module}.{name}", 0.05)
        self.monkeypatch.setattr("clients.cli_batch.PER_LINE_TIMEOUT", 0)

    def make(self):
        client = self.cls("h.invalid", 22, "u", "placeholder", block_method=self.method)
        self.device._buffer = b""
        client._get_ssh_shell = lambda: (_Session(), self.device)
        return client

    def state(self):
        lists, sets, addresses, routes = self.device.committed
        if self.method == "null_route":
            return {net(path.split()[-1]) for path, attributes in routes.items()
                    if "discard" in attributes}
        if self.cls is JuniperMxClient:
            return {net(e) for entries in lists.values() for e in entries}
        return {net(addresses[m]) for members in sets.values() for m in members}


class SrxSet(Juniper):
    pass


class SrxRoute(Juniper):
    method = "null_route"


class MxList(Juniper):
    cls = JuniperMxClient


class MxRoute(Juniper):
    cls = JuniperMxClient
    method = "null_route"


# --- Check Point ---


class CheckPoint(Harness):
    """Hosts and one group, with publish and discard."""

    hosts_only = True  # a host object cannot hold a range

    def setup(self):
        self.live = {"hosts": {}, "group": set()}
        self.published = copy.deepcopy(self.live)
        self.monkeypatch.setattr(requests, "Session", _session(self.send))

    def make(self):
        return CheckPointClient("h.invalid", 443, "u", "placeholder")

    def state(self):
        return {self.published["hosts"][n] for n in self.published["group"]}

    def send(self, method, url, kwargs):
        endpoint, body = url.rsplit("/", 1)[1], kwargs["json"]
        kind = ("read" if endpoint == "show-group" else
                "write" if endpoint in ("add-host", "set-group", "delete-host") else "other")
        fault = self.faults.next(kind)
        if fault:
            return _http_fault(fault, _Reply(400, {"code": "err", "message": "refused"}))
        return _Reply(200, self.answer(endpoint, body))

    def answer(self, endpoint, body):
        not_found = {"code": "generic_err_object_not_found", "message": "Not found"}
        refused = {"code": "err_validation_failed", "message": "Validation failed"}
        hosts, group, name = self.live["hosts"], self.live["group"], body.get("name")
        if endpoint == "login":
            return {"sid": "s"}
        if endpoint == "publish":
            return {"task-id": "t"}
        if endpoint == "show-task":
            self.published = copy.deepcopy(self.live)
            return {"tasks": [{"status": "succeeded"}]}
        if endpoint == "discard":
            self.live = copy.deepcopy(self.published)
            return {"message": "OK"}
        if endpoint == "add-host":
            if name in hosts:
                return {**refused, "errors": [
                    {"message": f"More than one object named '{name}' exists."}]}
            try:
                address = ipaddress.ip_address(body["ip-address"])
            except ValueError:
                return refused
            hosts[name] = net(address)
            return {"uid": name}
        if endpoint in ("set-group", "show-group"):
            if name != "SOC_BLOCKLIST":
                return not_found
            if endpoint == "show-group":
                return {"uid": name, "members": [{"name": m} for m in group]}
            add = set(body["members"].get("add", []))
            remove = set(body["members"].get("remove", []))
            if not add <= set(hosts) or not remove <= group:
                return not_found
            group |= add
            group -= remove
            return {"uid": name}
        if endpoint == "delete-host":
            if name not in hosts:
                return not_found
            if name in group:
                return refused
            del hosts[name]
            return {"message": "OK"}
        return {}


# --- UniFi ---


class UniFi(Harness):
    def setup(self):
        self.groups = {}
        self.fetching_token = False
        self.monkeypatch.setattr(requests, "Session", _session(self.send))

    def make(self):
        return UniFiClient("h.invalid", 443, "u", "placeholder")

    def state(self):
        return {net(m) for members in self.groups.values() for m in members}

    def send(self, method, url, kwargs):
        rejected = _Reply(200, {"meta": {"rc": "error", "msg": "api.err"}, "data": []})
        if url.endswith("/auth/login"):
            self.fetching_token = True  # the login is followed by a GET for a header
            kind = "other"
        elif self.fetching_token:
            self.fetching_token = False
            kind = "other"
        else:
            kind = "read" if method == "get" else "write"
        fault = self.faults.next(kind)
        if fault:
            return _http_fault(fault, rejected)
        data = []
        if method in ("put", "post") and kind == "write":
            body = kwargs["json"]
            self.groups[body["name"]] = list(body["group_members"])
        elif method == "get":
            data = [{"name": n, "_id": n, "group_members": list(m)}
                    for n, m in self.groups.items()]
        return _Reply(200, {"meta": {"rc": "ok"}, "data": data})


# --- Cloud ---


class Aws(Harness):
    """An IPv4 and an IPv6 IP set."""

    def setup(self):
        self.sets = {"soc-ipv4": [], "soc-ipv6": []}
        self.monkeypatch.setattr("time.sleep", lambda seconds: None)

    def make(self):
        client = AwsWafClient("id", "secret-placeholder", "us-east-1", "soc")
        client.wafv2 = SimpleNamespace(
            list_ip_sets=self.call("read", lambda **kw: {"IPSets": [
                {"Name": n, "Id": n, "LockToken": "t"} for n in self.sets]}),
            get_ip_set=self.call("read", lambda **kw: {
                "IPSet": {"Id": kw["Id"], "Addresses": list(self.sets[kw["Id"]])},
                "LockToken": "t"}),
            update_ip_set=self.call("write", self.update))
        return client

    def update(self, **kwargs):
        self.sets[kwargs["Id"]] = list(kwargs["Addresses"])
        return {"NextLockToken": "t"}

    def call(self, kind, real):
        def send(**kwargs):
            fault = self.faults.next(kind)
            if fault == "silence":
                raise boto_errors.ReadTimeoutError(endpoint_url="x")
            if fault == "drop":
                raise boto_errors.EndpointConnectionError(endpoint_url="x")
            if fault:
                raise aws_error("WAFInvalidParameterException")
            return real(**kwargs)
        return send

    def state(self):
        return {net(a) for addresses in self.sets.values() for a in addresses}


def _wrap(faults, owner, name, kind, errors):
    """Put ``faults`` in front of the SDK method ``owner.name``."""
    real = getattr(owner, name)

    def send(*args, **kwargs):
        fault = faults.next(kind)
        if fault:
            raise errors.get(fault, errors["reject"])
        return real(*args, **kwargs)

    setattr(owner, name, send)


class Azure(Harness):
    def setup(self):
        self.client, self.sources = stateful(azure)
        fake = self.client.network_client
        errors = {"reject": azure_error(400), "drop": azure_errors.ServiceRequestError("x"),
                  "silence": azure_errors.ServiceResponseTimeoutError("x")}
        _wrap(self.faults, fake.network_security_groups, "get", "read", errors)
        for name in ("begin_create_or_update", "begin_delete"):
            _wrap(self.faults, fake.security_rules, name, "write", errors)

    def make(self):
        return self.client

    def state(self):
        return {net(s) for s in self.sources()}


class Gcp(Harness):
    def setup(self):
        self.client, self.sources = stateful(gcp)
        fake = self.client.firewalls_client
        errors = {"reject": gcp_errors.BadRequest("why"), "silence": futures.TimeoutError(),
                  "drop": requests.exceptions.ConnectionError("x")}
        _wrap(self.faults, fake, "list", "read", errors)
        for name in ("insert", "delete"):
            _wrap(self.faults, fake, name, "write", errors)

    make = Azure.make
    state = Azure.state


class Oci(Harness):
    """Remove only: an NSG rule cannot block, so adds are refused."""

    remove_only = True

    def setup(self):
        self.rules = []
        errors = {"reject": oci.exceptions.ServiceError(409, "Code", {}, "why"),
                  "silence": oci.exceptions.ConnectTimeout("x"),
                  "drop": oci.exceptions.RequestException("x")}
        network = SimpleNamespace(
            list_network_security_group_security_rules=lambda nsg: SimpleNamespace(
                data=list(self.rules)),
            remove_network_security_group_security_rules=self.remove)
        _wrap(self.faults, network, "list_network_security_group_security_rules",
              "read", errors)
        _wrap(self.faults, network, "remove_network_security_group_security_rules",
              "write", errors)
        self.monkeypatch.setattr(oci.core, "VirtualNetworkClient", lambda config: network)

    def remove(self, nsg, details):
        self.rules = [r for r in self.rules if r.id not in details.security_rule_ids]

    def seed(self, ips):
        self.rules = [SimpleNamespace(
            id=ip, description=f"SOC IP Blocker - block {ip}", direction="INGRESS",
            source=ip, source_type="CIDR_BLOCK") for ip in ips]

    def make(self):
        return OciNsgClient("tenancy", "user", "key-placeholder", "fingerprint",
                            "region", "nsg")

    def state(self):
        return {r.source for r in self.rules}


# --- pfSense ---


def _web_fault(fault):
    """A failed web interface request: a page that is not the expected one."""
    if fault == "silence":
        raise requests.exceptions.ReadTimeout("no reply")
    if fault == "drop":
        raise requests.exceptions.ConnectionError("connection reset")
    return "<html><body><input type='hidden' name='__csrf_magic' value=\"token\" />50"


class PfRoutes(Harness):
    """Null routes. A saved route is in force once applied, a deleted one at once."""

    def setup(self):
        harness = self
        self.applied = set()

        class Device(FakePfSense):
            def get(self, path):
                fault = harness.faults.next(
                    "read" if path == "system_routes.php" else "other")
                return _web_fault(fault) if fault else super().get(path)

            def post(self, path, data):
                kind = "write" if "save" in data or "act" in data else "other"
                fault = harness.faults.next(kind)
                if fault:
                    return _web_fault(fault)
                page = super().post(path, data)
                current = {net(r.network) for r in self.routes}
                if "apply" in data and not self.dirty:
                    harness.applied = current
                elif "act" in data:
                    harness.applied &= current
                return page

        self.device = Device()
        self.client = self.device.install(self.monkeypatch)

    def make(self):
        return pfsense_module.PfSenseClient("pfsense.invalid", "admin", "placeholder")

    def state(self):
        return set(self.applied)


class PfAlias(Harness):
    """The alias used by the floating rules, in force once applied."""

    def setup(self):
        harness = self
        self.applied = set()

        class Device(FakeAliases):
            last_get = None

            def get(self, path):
                # Some pages are fetched only for their CSRF token: the login
                # page, an empty edit form and a page about to be posted to
                token_only = (path == "index.php" or path.endswith("_edit.php")
                              or path == self.last_get
                              or any(k == "write" for k, _ in harness.faults.log))
                self.last_get = path
                kind = "other" if token_only else "read"
                fault = harness.faults.next(kind)
                if fault:
                    return SimpleNamespace(text=_web_fault(fault), status_code=200,
                                           raise_for_status=lambda: None)
                return super().get(path)

            def post(self, path, data):
                kind = "write" if "save" in data or "act" in data else "other"
                fault = harness.faults.next(kind)
                if fault:
                    return SimpleNamespace(text=_web_fault(fault), status_code=200,
                                           raise_for_status=lambda: None)
                response = super().post(path, data)
                if "apply" in data and not self.dirty:
                    harness.applied = {net(e) for a in self.aliases for e in a["entries"]}
                return response

        self.device = Device()
        self.device.install(self.monkeypatch)

    def make(self):
        return pfsense_module.PfSenseClient(
            "pfsense.invalid", "admin", "placeholder", block_method="floating_rule",
            alias_name="soc_blocklist")

    def state(self):
        return set(self.applied)


# --- Linux ---


class Linux(Harness):
    busybox = False

    def setup(self):
        harness = self

        class Device(FakeLinux):
            def run(self, cmd):
                kind = ("read" if "route show" in cmd else
                        "write" if "route add" in cmd or "route del" in cmd else "other")
                fault = harness.faults.next(kind)
                if fault == "silence":
                    raise socket.timeout()
                if fault == "drop":
                    raise EOFError("connection closed")
                if fault:
                    return 2, "", "RTNETLINK answers: Operation not permitted"
                return super().run(cmd)

        self.device = Device(busybox=self.busybox)
        self.device.install(self.monkeypatch)

    def make(self):
        return LinuxClient("linux.invalid", 22, "root")

    def state(self):
        return {str(r.net) for r in self.device.routes
                if r.type == "blackhole" and r.proto == "201"}


class BusyBox(Linux):
    busybox = True
    covering = True


HARNESSES = [CiscoIos, CiscoAsa, FortiGate, FortiGateApi, PaloAlto, PaloAltoApi,
             SrxSet, SrxRoute, MxList, MxRoute, CheckPoint, UniFi, Aws, Azure, Gcp, Oci,
             PfRoutes, PfAlias, Linux, BusyBox]
