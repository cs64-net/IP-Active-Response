"""Cisco Nexus (NX-OS) client.

Endpoints: POST /ins, the NX-API CLI message format (``ins_api``, JSON), with
    ``cli_show_ascii`` to read and ``cli_conf`` to configure. Commands are
    joined with " ;"; each has its own ``code`` ("200" is success), ``msg`` and
    ``clierror``. NX-API has to be enabled on the switch (``feature nxapi``).
Commands: ``show version``, ``show object-group``,
    ``show running-config | include '^ip(v6)* route'``,
    ``object-group ip address <name>``, ``object-group ipv6 address <name>``,
    ``host <address>``, ``<prefix>``, ``no <sequence>``,
    ``ip route <prefix> Null0 tag <tag>``, ``ipv6 route <prefix> Null0 tag <tag>``
    and their ``no`` forms.
Authentication: HTTP Basic with a switch account that may configure.
Limits: object group names up to 64 characters. No documented limit on entries
    or routes was found; the switch rejects what does not fit its tables. This
    client sends at most 100 addresses per request (its own choice).

Object groups: NX-OS object groups have no confirmed description, so a group
this application created is recognised by a marker entry that it puts in it:
192.0.0.8 (the IPv4 dummy address) or 100::8 (in the IPv6 discard prefix). A
group of that name without the marker is never changed. IPv4 addresses go in
``<name>``, IPv6 addresses in ``<name>_v6``. Both groups are referenced in deny
rules as ``addrgroup <name>``.

Null0 routes: default VRF only. A route is this application's if it points to
Null0 and has the configured tag. No other route is changed or overwritten.
Routes match the destination, so they stop traffic towards a blocked address.

Changes are made to the running configuration. The application does not run
``copy running-config startup-config``, which would also save other people's
unsaved changes, so blocks are lost on reload unless the configuration is saved.

Sources: cisco.com answered automated retrieval of its guides with HTTP 403, so
the Cisco pages marked "excerpt" were read only as search excerpts, and several
facts rest on Red Hat's NX-OS collection and other third-party code or output.
    Endpoint, request types, " ;" between commands, per-command reply codes, and
    show commands with "| include" (Red Hat's NX-API plugin):
        https://raw.githubusercontent.com/ansible-collections/cisco.nxos/main/plugins/httpapi/nxos.py
    HTTP Basic authentication of that plugin:
        https://raw.githubusercontent.com/ansible-collections/ansible.netcommon/main/plugins/connection/httpapi.py
    NX-API CLI guide (excerpt):
        https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x/m-nx-api-cli.pdf
    ``show object-group`` and its IPv4 output on a Nexus 9000v:
        https://raw.githubusercontent.com/kecorbin/consul-cisco-network-automation/master/README.md
    ``object-group ip address``, names up to 64 characters (excerpt):
        https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5600/sw/command/reference/security/7x/n5600-sec-cr/n5600-sec_cmds_o.html
    ``object-group ipv6 address``, ``host``, prefixes and ``addrgroup``:
        https://raw.githubusercontent.com/darrellroot/Network-Mom-ACL-Analyzer/HEAD/Network%20Mom%20ACL%20AnalyzerTests/TestNxosV6.swift
    ``no <sequence>`` in an NX-OS object group (a configuration linter's tests):
        https://raw.githubusercontent.com/Y-Ysss/vscode-cisco-config-highlight/HEAD/src/providers/diagnostics/rules/objectGroupNetwork.test.ts
    ``ip route`` and ``ipv6 route`` with a tag (Cisco DevNet):
        https://developer.cisco.com/docs/nx-os-n3k-n9k-api-ref-7-x/configuring-static-routes/
    IPv4 and IPv6 route line syntax, including Null interfaces:
        https://raw.githubusercontent.com/ansible-collections/cisco.nxos/main/plugins/module_utils/network/nxos/rm_templates/static_routes.py
    Null0 routes, tags and indented VRF routes in NX-OS running configuration:
        https://raw.githubusercontent.com/ansible-collections/cisco.nxos/main/tests/unit/modules/network/nxos/test_nxos_static_routes.py
    The route show command:
        https://raw.githubusercontent.com/ansible-collections/cisco.nxos/main/plugins/module_utils/network/nxos/facts/static_routes/static_routes.py
Not confirmed by any source read: the header of an IPv6 group in ``show
object-group`` (assumed "IPv6 address object-group <name>"; any other header
naming our group stops the change), and how many commands one request may hold
(commands the switch did not answer are sent again).
Checked: 2027-01-02
Logo: simpleicons.org 16.42.0 Cisco mark (as for cisco_ios), CC0
"""

import ipaddress
import re

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.null_routes import (CONFLICT, SKIP, Route, RouteTable, classify_add,
                                 classify_remove, parse_destination)
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

SOURCES = (
    "https://raw.githubusercontent.com/ansible-collections/cisco.nxos/main/plugins/httpapi/nxos.py",
    "https://developer.cisco.com/docs/nx-os-n3k-n9k-api-ref-7-x/configuring-static-routes/",
)
MARKERS = {4: "192.0.0.8/32", 6: "100::8/128"}  # say that a group is ours
KEYWORDS = {4: "ip", 6: "ipv6"}
ROUTE_COMMAND = "show running-config | include '^ip(v6)* route'"
_HEADER = re.compile(r"(IPv4|IPv6) address object-group (\S+)\s*")
_ENTRY = re.compile(r"\s+(\d+)\s+(?:host\s+(\S+)|(\S+/\d+)|(\S+)\s+(\S+))\s*")


def _unreadable(line):
    return DeviceError("rejected", f"Unexpected line in the switch's reply: {line[:120]!r}")


def _member(entry: str) -> str:
    """The object group command that adds *entry*, a network in one spelling."""
    net = ipaddress.ip_network(entry)
    if net.prefixlen == net.max_prefixlen:
        return f"host {net.network_address}"
    return str(net)


class CiscoNexusClient(VendorClient):

    # -- NX-API -----------------------------------------------------------

    def _cli(self, kind, commands):
        """Send *commands*; one reply per command the switch ran."""
        payload = {"ins_api": {
            "version": "1.0", "type": kind, "chunk": "0", "sid": None,
            "input": " ;".join(commands), "output_format": "json"}}
        # A failed command may come with an error status; its code decides
        response = self.request(
            "POST", "/ins", expect=(200, 400, 500), json=payload,
            auth=(self.connection.settings["username"], self.connection.secrets["password"]))
        reply = self.json(response)
        try:
            outputs = reply["ins_api"]["outputs"]["output"]
        except (KeyError, TypeError):
            outputs = None
        outputs = [outputs] if isinstance(outputs, dict) else outputs
        if (not isinstance(outputs, list) or not outputs
                or len(outputs) > len(commands)
                or not all(isinstance(o, dict) and "code" in o for o in outputs)):
            raise DeviceError("rejected", f"The switch sent no usable reply "
                                          f"(HTTP {response.status_code}).")
        return outputs

    @staticmethod
    def _error(output):
        return " ".join(str(output.get(k, "")).strip()
                        for k in ("code", "msg", "clierror")).strip()[:200]

    def _show(self, command):
        output = self._cli("cli_show_ascii", [command])[0]
        if str(output["code"]) != "200":
            raise DeviceError("rejected", f"{command} failed: {self._error(output)}")
        body = output.get("body")
        if body == {}:
            return ""
        if not isinstance(body, str):
            raise DeviceError("rejected", f"{command} returned no output.")
        return body

    def check(self):
        if "NX-OS" not in self._show("show version"):
            raise DeviceError("rejected", "Not a Cisco NX-OS switch.")

    # -- reading ----------------------------------------------------------

    def _name(self, family):
        return self.connection.object_name + ("_v6" if family == 6 else "")

    def _context(self, family):
        return f"object-group {KEYWORDS[family]} address {self._name(family)}"

    def _groups(self):
        """``{family: {network: sequence} or None}`` of our two object groups."""
        groups = {4: None, 6: None}
        current = None
        for line in self._show("show object-group").splitlines():
            if not line.strip():
                continue
            if not line[0].isspace():
                current = None
                header = _HEADER.fullmatch(line)
                if header:
                    family = 4 if header[1] == "IPv4" else 6
                    if header[2] == self._name(family):
                        current = groups[family] = {}
                elif {self._name(4), self._name(6)} & set(line.split()):
                    # ours in a form not understood: do not take it for absent
                    raise _unreadable(line)
                continue
            if current is None or line.split()[0] == "description":
                continue
            entry = _ENTRY.fullmatch(line)
            if not entry:
                raise _unreadable(line)
            if entry[4]:  # address and wildcard: never added by this application
                continue
            try:
                current[network(entry[2] or entry[3])] = int(entry[1])
            except ValueError:
                raise _unreadable(line) from None
        for family, entries in groups.items():
            if entries is not None and MARKERS[family] not in entries:
                raise DeviceError(
                    "config", f"Object group '{self._name(family)}' was not created by "
                              "this application; choose another name.")
        return groups

    @property
    def _tag(self):
        return str(int(self.connection.settings["route_tag"]))

    def _routes(self):
        """The static routes of the default VRF."""
        routes = []
        for line in self._show(ROUTE_COMMAND).splitlines():
            words = line.split()
            if not words or line[0].isspace():  # indented: a route of a VRF
                continue
            if len(words) < 3 or words[0] not in ("ip", "ipv6") or words[1] != "route":
                raise _unreadable(line)
            if words[2] == "static":  # "ip route static bfd ..." is no route
                continue
            try:
                destination = parse_destination(words[2])
            except ValueError:
                raise _unreadable(line) from None
            null = len(words) > 3 and words[3].lower() == "null0"
            tag = words[words.index("tag") + 1] if "tag" in words[4:-1] else None
            routes.append(Route(destination, null, null and tag == self._tag, line.strip()))
        return RouteTable(routes)

    def list_entries(self):
        if self.connection.block_method == "null_route":
            return {str(r.network) for r in self._routes().routes() if r.owned}
        return {entry for family, entries in self._groups().items() if entries
                for entry in entries if entry != MARKERS[family]}

    # -- writing ----------------------------------------------------------

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ips, adding):
        results = {"success": [], "skipped": [], "failed": []}
        wanted = {}  # network -> the spellings it was asked for in
        for ip in ips:
            wanted.setdefault(network(ip), []).append(ip)
        try:
            if self.connection.block_method == "null_route":
                self._change_routes(wanted, adding, results)
            else:
                self._change_groups(wanted, adding, results)
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        return results

    def _configure(self, context, changes, results):
        """Run ``(spellings, command)`` *changes*, in *context* if given.

        The switch may stop at a command it refuses, so the ones it did not run
        are sent again.
        """
        head = [context] if context else []
        while changes:
            outputs = self._cli("cli_conf", head + [command for _, command in changes])
            if context:
                if str(outputs[0]["code"]) != "200":
                    raise DeviceError("rejected",
                                      f"{context} failed: {self._error(outputs[0])}")
                outputs = outputs[1:]
                if not outputs:
                    raise DeviceError("rejected", "The switch did not confirm the change.")
            for (ips, _), output in zip(changes, outputs):
                if str(output["code"]) == "200":
                    results["success"] += ips
                else:
                    results["failed"] += [{"ip": ip, "error": self._error(output)}
                                          for ip in ips]
            changes = changes[len(outputs):]

    def _create_groups(self, groups):
        commands = []
        for family, entries in groups.items():
            if entries is None:
                commands += [self._context(family), _member(MARKERS[family])]
        if not commands:
            return
        outputs = self._cli("cli_conf", commands)
        if len(outputs) != len(commands) or any(str(o["code"]) != "200" for o in outputs):
            failed = next((o for o in outputs if str(o["code"]) != "200"), outputs[-1])
            raise DeviceError("rejected",
                              f"The object group was not created: {self._error(failed)}")

    def _change_groups(self, wanted, adding, results):
        groups = self._groups()  # raises before anything is written
        changes = {4: [], 6: []}
        for entry, ips in wanted.items():
            family = ipaddress.ip_network(entry).version
            present = groups[family] or {}
            if entry == MARKERS[family]:
                results["failed"] += [{"ip": ip, "error": "This address is reserved as the "
                                                          "object group's owner mark."}
                                      for ip in ips]
            elif (entry in present) == adding:
                results["skipped"] += ips
            else:
                command = _member(entry) if adding else f"no {present[entry]}"
                changes[family].append((ips, command))
        if adding:  # both, so that deny rules can name both from the start
            self._create_groups(groups)
        for family, items in changes.items():
            self._configure(self._context(family), items, results)

    def _change_routes(self, wanted, adding, results):
        table = self._routes()  # raises before anything is written
        changes = []
        for entry, ips in wanted.items():
            destination = ipaddress.ip_network(entry)
            command = f"{KEYWORDS[destination.version]} route {entry} Null0 tag {self._tag}"
            if adding:
                decision = classify_add(destination, table)
                note = decision.route
                if decision.action == CONFLICT:
                    results["failed"] += [{"ip": ip, "error": f"A route that is not this "
                                           f"application's exists: {note.text}"} for ip in ips]
                    continue
                skip = decision.action == SKIP
            else:
                decision = classify_remove(destination, table)
                note, skip = decision.note, not decision.owned
                command = f"no {command}"
            if note:
                for ip in ips:
                    results.setdefault("notes", {})[ip] = note.text
            if skip:
                results["skipped"] += ips
            else:
                changes.append((ips, command))
        self._configure(None, changes, results)


SPEC = VendorSpec(
    device_type="cisco_nexus",
    label="Cisco Nexus",
    summary="Object group or Null0 routes via NX-API",
    api_name="NX-API CLI",
    doc_sources=SOURCES,
    block_methods=(
        BlockMethod("address_group", "Object group"),
        BlockMethod("null_route", "Null0 routes", uses_object=False),
    ),
    create_client=CiscoNexusClient,
    fields=(
        Field("username", "Username", required=True),
        Field("password", "Password", "password", secret=True, required=True),
        Field("route_tag", "Route tag", "number", default=59999, fixed=True,
              routes_only=True,
              minimum=1, maximum=4294967295,
              help="Null0 routes only. Routes with this tag are managed by this "
                   "application, so use a tag that no other route has."),
    ),
    object_name=ObjectName("Object group", maximum=64, suffix="_v6", derived="_v6",
                           reference="reference it in a deny ACL rule with addrgroup; "
                                     "IPv6 addresses are in the group ending in _v6"),
    batch_size=100,
    supports_reconcile=True,
)
