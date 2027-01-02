"""Sophos Firewall (SFOS) client: an IP host group through the XML API.

Endpoints: every call is a POST of the multipart form field ``reqxml`` to
``/webconsole/APIController`` on the web admin port (4444 by default).
``<Get>`` reads ``IPHost`` and ``IPHostGroup``; ``<Set operation="add">`` and
``<Set operation="update">`` write them; ``<Remove>`` deletes an ``IPHost``.
Authentication: ``<Login><Username/><Password/></Login>`` inside each request.
The credentials are only ever in the request body, never in the URL.
API access: off by default. Turn it on and add this server under
Administration > API access > Allowed IP hosts (at most 64 entries).
Replies: a request is confirmed by ``<Status code="200">`` on the entity. Codes
532 (API access disabled) and 534 (address not allowed) answer the whole
request.
Limits: 16,000 hosts on the firewall, all host types together; host names of 60
characters; IPv4 address fields of 15 characters. No limit of group members or
of request size is documented.
IPv6: not supported here. The API lists the IPv6 family but documents its
address fields with 15 characters and shows no IPv6 syntax.

The group and each host carry the description ``ip-active-response``; nothing
without it is changed. A group update replaces the member list, so members are
read first and the group is read again afterwards to confirm the change.

Reply shapes of a login failure, of an empty list, and of codes 532 and 534 are
not on docs.sophos.com; they follow Sophos's own SDK (last URL below).

Sources:
https://docs.sophos.com/nsg/sophos-firewall/23.0/api/apiContentPage.html
https://docs.sophos.com/nsg/sophos-firewall/23.0/api/SYSTEM/Host%20and%20Services/IPHost/operations/AddIPHost&EditIPHost.html
https://docs.sophos.com/nsg/sophos-firewall/23.0/api/SYSTEM/Host%20and%20Services/IPHost/operations/Delete%20Ip%20Host.html
https://docs.sophos.com/nsg/sophos-firewall/23.0/api/SYSTEM/Host%20and%20Services/IPHostGroup/operations/AddIpHostGroup&EditIpHostGroup.html
https://docs.sophos.com/nsg/sophos-firewall/22.0/help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/API/APIConfiguration/
https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/HostsAndServices/
https://github.com/sophos/sophos-firewall-sdk/blob/main/sophosfirewall_python/api_client.py
Checked: 2027-01-01
"""

import ipaddress
import logging
import xml.etree.ElementTree as ET

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

OWNER = "ip-active-response"  # description of what the application created
HOST_PREFIX = "IPAR_"
MAX_HOSTS = 16000
PATH = "/webconsole/APIController"
_NO_RECORDS = ("No. of records Zero.", "Number of records Zero.")
_CONFIG_CODES = ("532", "534")


def _element(tag, text=None, **attributes):
    element = ET.Element(tag, attributes)
    element.text = text
    return element


def _child(parent, tag, text=None):
    element = ET.SubElement(parent, tag)
    element.text = text
    return element


def _parse(content: bytes):
    """The reply as a tree. A document type, and so any entity, is refused."""
    try:
        text = content.decode("utf-8-sig")
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError("document type")
        root = ET.fromstring(text)
    except (ValueError, ET.ParseError):
        raise DeviceError("rejected", "The firewall sent an unreadable reply.") from None
    if root.tag != "Response":
        raise DeviceError("rejected", "The firewall sent an unexpected reply.")
    return root


def _host_name(entry: str) -> str:
    address, prefix = entry.split("/")
    return HOST_PREFIX + (address if prefix == "32" else f"{address}_{prefix}")


def _host_address(record):
    """The network an IP host record holds, or None if it cannot be told."""
    kind = record.findtext("HostType")
    address = record.findtext("IPAddress")
    mask = record.findtext("Subnet") if kind == "Network" else "255.255.255.255"
    if kind not in ("IP", "Network") or not address or not mask:
        return None
    try:
        return network(f"{address}/{mask}")
    except ValueError:
        return None


def _members(group) -> list:
    return [h.text for h in group.findall("HostList/Host") if h.text]


class SophosClient(VendorClient):

    # ── Transport ──

    def _send(self, operation=None):
        """POST one request and return the reply of an accepted login."""
        root = ET.Element("Request")
        login = _child(root, "Login")
        _child(login, "Username", self.connection.settings["username"])
        _child(login, "Password", self.connection.secrets["password"])
        if operation is not None:
            root.append(operation)
        xml = ET.tostring(root, encoding="unicode")
        response = self.request("POST", PATH, files={"reqxml": (None, xml)})
        reply = _parse(response.content)

        status = reply.find("Status")
        if status is not None:
            code = status.get("code")
            raise DeviceError(
                "config" if code in _CONFIG_CODES else "rejected",
                f"The firewall refused the request (status {code}). Check that API "
                "access is on and that this server is an allowed IP host.")
        login_status = (reply.findtext("Login/status") or "").strip()
        if login_status == "Authentication Failure":
            raise DeviceError("auth", "The firewall refused the login.")
        if not login_status.lower().endswith("successful"):
            raise DeviceError("rejected", "The firewall did not confirm the login.")
        return reply

    def _get(self, entity: str) -> list:
        operation = ET.Element("Get")
        _child(operation, entity)
        records = self._send(operation).findall(entity)
        if (len(records) == 1 and records[0].find("Name") is None
                and (records[0].findtext("Status") or "").strip() in _NO_RECORDS):
            return []
        if not records or any(not r.findtext("Name") for r in records):
            raise DeviceError("rejected", f"The firewall did not list its {entity} objects.")
        return records

    def _change(self, operation, entity: str):
        status = self._send(operation).find(f"{entity}/Status")
        code = None if status is None else status.get("code")
        if code != "200":
            raise DeviceError("rejected", f"{entity} change was not confirmed "
                                          f"(status {code}).")

    # ── Reading ──

    def _group(self, groups):
        """The application's group, or None. Raises if the name is someone else's."""
        for group in groups:
            if group.findtext("Name") == self.connection.object_name:
                if group.findtext("Description") != OWNER:
                    raise DeviceError(
                        "config", "An IP host group of this name was not created by "
                                  "this application; choose another name.")
                return group
        return None

    def _state(self):
        """``(all groups, our group or None, host name -> record)``."""
        hosts = {r.findtext("Name"): r for r in self._get("IPHost")}
        groups = self._get("IPHostGroup")
        return groups, self._group(groups), hosts

    @staticmethod
    def _owned(hosts, name, entry) -> bool:
        record = hosts.get(name)
        return (record is not None and record.findtext("Description") == OWNER
                and _host_address(record) == entry)

    def check(self):
        self._group(self._get("IPHostGroup"))

    def list_entries(self):
        _, group, hosts = self._state()
        if group is None:
            return set()
        records = (hosts.get(name) for name in _members(group))
        return {_host_address(r) for r in records
                if r is not None and r.findtext("Description") == OWNER} - {None}

    # ── Writing ──

    def _add_host(self, name: str, entry: str):
        value = ipaddress.ip_network(entry)
        operation = _element("Set", operation="add")
        host = _child(operation, "IPHost")
        _child(host, "Name", name)
        _child(host, "IPFamily", "IPv4")
        _child(host, "Description", OWNER)
        _child(host, "HostType", "IP" if value.prefixlen == 32 else "Network")
        _child(host, "IPAddress", str(value.network_address))
        if value.prefixlen != 32:
            _child(host, "Subnet", str(value.netmask))
        self._change(operation, "IPHost")

    def _write_group(self, members: list, exists: bool):
        operation = _element("Set", operation="update" if exists else "add")
        group = _child(operation, "IPHostGroup")
        _child(group, "Name", self.connection.object_name)
        _child(group, "Description", OWNER)
        host_list = _child(group, "HostList")
        for name in members:
            _child(host_list, "Host", name)
        _child(group, "IPFamily", "IPv4")
        self._change(operation, "IPHostGroup")

    def _members_now(self) -> set:
        group = self._group(self._get("IPHostGroup"))
        return set() if group is None else set(_members(group))

    def _delete_hosts(self, names: list):
        """Best effort: the addresses are already out of the group.

        A host that stays (a rule may use it) is reused by a later block.
        """
        for name in names:
            operation = ET.Element("Remove")
            _child(_child(operation, "IPHost"), "Name", name)
            try:
                self._change(operation, "IPHost")
            except DeviceError as error:
                logger.warning("IP host %s was left on the firewall: %s", name, error)
                if error.kind != "rejected":
                    return

    def add_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}  # host name -> addresses as given
        try:
            _, group, hosts = self._state()  # raises before anything is written
            members = [] if group is None else _members(group)
            room = MAX_HOSTS - len(hosts)
            for ip in ip_addresses:
                entry = network(ip)
                if ipaddress.ip_network(entry).version != 4:
                    results["failed"].append({"ip": ip, "error": "IPv6 is not supported."})
                    continue
                name = _host_name(entry)
                if name in hosts and not self._owned(hosts, name, entry):
                    results["failed"].append({"ip": ip, "error":
                        f"IP host {name} exists and was not created by this "
                        "application, or was changed."})
                elif name in members:
                    results["skipped"].append(ip)
                elif name in pending:
                    pending[name].append(ip)
                elif name in hosts:
                    pending[name] = [ip]
                elif room <= 0:
                    results["failed"].append({"ip": ip, "error":
                        f"The firewall holds at most {MAX_HOSTS} hosts."})
                else:
                    try:
                        self._add_host(name, entry)
                    except DeviceError as error:
                        if error.kind != "rejected":
                            raise
                        results["failed"].append({"ip": ip, "error": str(error)})
                        continue
                    room -= 1
                    pending[name] = [ip]
            if pending:
                self._write_group(members + list(pending), group is not None)
                present = self._members_now()
                for name, ips in pending.items():
                    if name in present:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": "The group does not hold the address."}
                            for ip in ips]
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        return results

    def remove_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending, unused = {}, []
        try:
            groups, group, hosts = self._state()
            members = [] if group is None else _members(group)
            elsewhere = {name for other in groups
                         if other.findtext("Name") != self.connection.object_name
                         for name in _members(other)}
            for ip in ip_addresses:
                entry = network(ip)
                name = _host_name(entry) if "." in entry else None
                if name in members:
                    if not self._owned(hosts, name, entry):
                        results["failed"].append({"ip": ip, "error":
                            f"IP host {name} was not created by this application, "
                            "or was changed."})
                        continue
                    pending.setdefault(name, []).append(ip)
                else:
                    results["skipped"].append(ip)
                if name and self._owned(hosts, name, entry) and name not in elsewhere:
                    unused.append(name)
            if pending:
                self._write_group([m for m in members if m not in pending], True)
                present = self._members_now()
                for name, ips in pending.items():
                    if name not in present:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": "The group still holds the address."}
                            for ip in ips]
                unused = [name for name in unused if name not in present]
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        self._delete_hosts(list(dict.fromkeys(unused)))
        return results


SPEC = VendorSpec(
    device_type="sophos",
    label="Sophos Firewall",
    summary="IP host group via XML API",
    api_name="Sophos Firewall XML API",
    doc_sources=(
        "https://docs.sophos.com/nsg/sophos-firewall/23.0/api/apiContentPage.html",
        "https://docs.sophos.com/nsg/sophos-firewall/23.0/api/SYSTEM/Host%20and%20Services/"
        "IPHostGroup/operations/AddIpHostGroup&EditIpHostGroup.html",
    ),
    block_methods=(BlockMethod("address_group", "IP host group", limit=MAX_HOSTS),),
    create_client=SophosClient,
    fields=(
        Field("username", "Administrator", required=True,
              help="API access must be on and this server an allowed IP host."),
        Field("password", "Password", "password", secret=True, required=True),
    ),
    object_name=ObjectName("IP host group", maximum=60,
                           reference="reference it in a drop firewall rule"),
    port=4444,
    ipv6=False,
    batch_size=100,
    supports_reconcile=True,
    icon="bi-shield-lock",
)
