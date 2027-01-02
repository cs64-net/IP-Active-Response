"""Aruba EdgeConnect SD-WAN client: an address group on Orchestrator (9.3 or later).

Every change is STAGED. The application stores it on Orchestrator and no source
says when or how an address group reaches the appliances, so nothing here is
reported as in force.

Endpoints (all below https://<orchestrator>/gms/rest):
  GET  /gms/versions                          {"current": "9.x.y.z", ...}
  GET  /ipObjects/addressGroup?name=<name>    the group, 404 if there is none
  POST /ipObjects/addressGroup                create (or replace), 204
  PUT  /ipObjects/addressGroup                replace an existing group, 204
A group is {"name", "type": "AG", "rules": [{"includedIPs", "excludedIPs",
"includedGroups", "comment"}]}.

Authentication: API key in the X-Auth-Token header.

Limits: group names have 1 to 64 letters, digits, '.', '_' or '-'. A group needs
at least one rule, and a rule at least one included address or group. No limit on
the number of addresses is documented.

Ownership: every rule carries the application's comment. A group with any other
rule, or with exclusions or nested groups, is not written to.

Not used on purpose:
- DELETE /ipObjects/addressGroup?name= also cleans up rules that reference the
  group, which could take an Admin's deny rule with it. When the last address is
  removed, the group is kept with a placeholder from the documentation range
  192.0.2.0/24 (RFC 5737).
- POST /ipObjects/addressGroup/merge consolidates groups in the Orchestrator
  database. It is not documented to send anything to appliances.

Assumptions, not confirmed by a source or a real system:
- A template apply or push from Orchestrator is how the group reaches the
  appliances. Whether it does, or whether Orchestrator distributes groups by
  itself, is unknown. The Admin has to check on an appliance.
- IPv6 is accepted: the rule schema and the POST reference name IPv6, while the
  PUT reference names only "IPv4 or CIDR".
- /gms/versions is the SDK's call; the reply shape comes from its docstring.
- A 404 for the group means it does not exist, on 9.3 or later.

Sources:
  https://developer.arubanetworks.com/edgeconnect/reference/acladdressgroupsget430
  https://developer.arubanetworks.com/edgeconnect/reference/addressgroupspost425
  https://developer.arubanetworks.com/edgeconnect/reference/addressgroupsput426
  https://developer.arubanetworks.com/edgeconnect/reference/acladdressgroupsdelete429
  https://developer.arubanetworks.com/edgeconnect/reference/acladdressgroupmerge428
  https://github.com/aruba/pyedgeconnect/blob/main/pyedgeconnect/__init__.py
  https://github.com/aruba/pyedgeconnect/blob/main/pyedgeconnect/orch/_ip_objects.py
  https://github.com/aruba/pyedgeconnect/blob/main/pyedgeconnect/orch/_gms_server.py
  https://www.arubanetworks.com/techdocs/sdwan/docs/orch/configuration/templates/apply-template-groups/
  (read as a search excerpt only; the site refused a direct fetch)
Checked: 2027-01-02
Logo: github.com/homarr-labs/dashboard-icons svg/aruba.svg, Apache-2.0
"""

import re

from clients.errors import DeviceError
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

OWNER = "ip-active-response: managed, do not edit"
EMPTY = "ip-active-response: placeholder, nothing is blocked"
PLACEHOLDER = "192.0.2.0/32"
GROUPS = "/gms/rest/ipObjects/addressGroup"
# Must start with "staged: ", which the application reads as not yet in force
NOTE = ("staged: saved on Orchestrator, not confirmed on appliances; "
        "push it from Orchestrator and check an appliance")


class EdgeConnectClient(VendorClient):
    def _call(self, method: str, path: str, **kwargs):
        return self.request(method, path, headers={
            "X-Auth-Token": self.connection.secrets.get("api_key", ""),
            "Accept": "application/json"}, **kwargs)

    def check(self) -> None:
        current = self.json(self._call("GET", "/gms/rest/gms/versions")).get("current")
        match = re.match(r"(\d+)\.(\d+)", str(current))
        if not match:
            raise DeviceError("rejected", "Orchestrator did not report its version.")
        if (int(match[1]), int(match[2])) < (9, 3):
            raise DeviceError("config", "Orchestrator 9.3 or later is required.")

    def _read(self):
        """``(exists, addresses)`` of the group; raises unless it is safe to replace."""
        self.check()
        name = self.connection.object_name
        response = self._call("GET", GROUPS, params={"name": name}, expect=(200, 404))
        if response.status_code == 404:
            return False, []
        group = self.json(response)
        rules = group.get("rules")
        if (group.get("name") != name or group.get("type") != "AG"
                or not isinstance(rules, list) or not rules
                or not all(isinstance(rule, dict) for rule in rules)):
            raise DeviceError("rejected", "Orchestrator sent an incomplete address group.")
        addresses = []
        for rule in rules:
            if (rule.get("comment") not in (OWNER, EMPTY)
                    or rule.get("excludedIPs") or rule.get("includedGroups")):
                raise DeviceError(
                    "config", f"Address group '{name}' exists and was not created, or was "
                              "since edited, outside this application. Use another name.")
            included = rule.get("includedIPs")
            if not isinstance(included, list) or not included:
                raise DeviceError("rejected", "Orchestrator sent an incomplete address group.")
            if rule["comment"] == OWNER:
                addresses += included
            elif included != [PLACEHOLDER]:  # a write would drop what was added
                raise DeviceError(
                    "config", f"Address group '{name}' has entries added to its "
                              "placeholder rule. Move them out, or use another name.")
        try:
            for address in addresses:
                network(address)
        except ValueError:
            raise DeviceError("config", f"Address group '{name}' holds an entry that is "
                                        "not an address or range.") from None
        return True, addresses

    def _write(self, exists: bool, addresses: list) -> None:
        """Replace the whole group; only a 204 confirms it."""
        self._call("PUT" if exists else "POST", GROUPS, expect=(204,), json={
            "name": self.connection.object_name,
            "type": "AG",
            "rules": [{
                "includedIPs": addresses or [PLACEHOLDER],
                "excludedIPs": [],
                "includedGroups": [],
                "comment": OWNER if addresses else EMPTY,
            }],
        })

    def _change(self, ip_addresses: list, add: bool) -> dict:
        # One request replaces the group, so a failure confirms no address. Nothing
        # is put in the error's lists: the application would show it as in force.
        exists, current = self._read()
        held = {network(address): address for address in current}
        success, skipped = [], []
        for ip in ip_addresses:
            key = network(ip)
            if (key in held) == add:
                skipped.append(ip)
                continue
            success.append(ip)
            if add:
                held[key] = ip
            else:
                del held[key]
        if success:
            self._write(exists, list(held.values()))
        # Already present or absent on Orchestrator may still be unpushed
        return {"success": success, "skipped": skipped, "failed": [],
                "notes": dict.fromkeys(success + skipped, NOTE)}

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        return self._change(ip_addresses, True)

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        return self._change(ip_addresses, False)


SPEC = VendorSpec(
    device_type="aruba_edgeconnect",
    label="Aruba EdgeConnect",
    summary="Orchestrator address group, staged until you push it",
    api_name="Orchestrator REST API",
    doc_sources=(
        "https://developer.arubanetworks.com/edgeconnect/reference/acladdressgroupsget430",
        "https://developer.arubanetworks.com/edgeconnect/reference/addressgroupspost425",
        "https://developer.arubanetworks.com/edgeconnect/reference/addressgroupsput426",
        "https://github.com/aruba/pyedgeconnect/blob/main/pyedgeconnect/orch/_ip_objects.py",
    ),
    block_methods=(BlockMethod("address_group", "Address group"),),
    create_client=EdgeConnectClient,
    fields=(Field(
        "api_key", "Orchestrator API key", "password", secret=True, required=True,
        max_length=512,
        help="A key with read and write access (Orchestrator 9.3 or later). Changes are "
             "only STAGED on Orchestrator: this application cannot push them to "
             "appliances. After a change, push or apply the configuration that uses the "
             "address group from Orchestrator (for template groups: Configuration > "
             "Templates > Apply Template Groups, select the appliances, Apply), then "
             "check on an appliance that the group holds the blocked addresses."),),
    host="Orchestrator hostname / IP",
    object_name=ObjectName(
        "Address group", maximum=64,
        allowed="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-",
        reference="reference it in a deny rule, then push from Orchestrator"),
)
