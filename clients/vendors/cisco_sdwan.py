"""Cisco Catalyst SD-WAN Manager (vManage) client: data prefix lists.

IPv4 addresses go into the data prefix list of the chosen name, IPv6 addresses
into a data IPv6 prefix list named ``<name>-v6``. An Admin refers to them in a
data policy of the centralized policy.

Endpoints, on ``https://<manager>``: ``POST /j_security_check``; ``POST
/logout``; and under ``/dataservice``: ``GET client/token``; ``GET`` and ``POST
template/policy/list/dataprefix`` (``dataipv6prefix``); ``GET`` and ``PUT
template/policy/list/dataprefix/{listId}``; and, only with automatic activation,
``GET template/policy/vsmart``, ``POST
template/policy/vsmart/activate/{policyId}?confirm=true`` with
``{"isEdited": true}`` and ``GET device/action/status/{id}``.
Authentication: the form fields ``j_username`` and ``j_password`` give a
JSESSIONID cookie (a failed login answers with an HTML page); the XSRF token from
``client/token`` goes in ``X-XSRF-TOKEN``. The session is closed after each use
(the Manager allows 100). The account needs policy configuration write and, for
activation, policy deploy rights.
Limits: 100 requests a second; 429 is retried. The documentation checked names
no maximum number of entries in a data prefix list, so none is assumed; the
Manager's refusal is reported. It also names no rule for list names; 32
characters of letters, digits, ``_`` and ``-`` is an assumption.

Ownership: the list's description is ``ip-active-response``. A list of that name
without it is never changed. A list needs at least one entry, so an otherwise
empty one holds a documentation address. Blocking and unblocking keep entries an
administrator added, but reconciliation removes addresses that are not in the
blocklist, so the list should be left to the application.

Activate: saving changes only the Manager. Reactivating the active centralized
policy also pushes other people's saved, not yet activated policy changes, so it
runs only if an Admin turns on automatic activation; otherwise changes are
staged. It is confirmed only when the action is ``done``, every controller task
is ``success`` (``success_scheduled``, an offline controller, is not) and the
list still holds the change. An address is not reported as blocked if the active
centralized policy does not use its list. Device templates that also use a list
(localized policy) are not reattached.

Not confirmed by Cisco text: whether the Manager keeps an edit to a list of the
*active* policy that is not activated (a Cisco Community post says it is dropped
after some minutes; reconciliation reads the list and would see that); and that
reactivation alone, without reattaching the controller templates, pushes a list
edit on every release (Cisco's Terraform provider uses it as the fallback, Sastre
for in-place changes of an active policy).

Sources:
https://developer.cisco.com/docs/sdwan/authentication/
https://developer.cisco.com/docs/sdwan/browsing-returned-results-sorting-results-filtering-results-and-rate-limits/
https://developer.cisco.com/docs/sdwan/get-policy-lists-configuration-policy-data-prefix-list-builder-3203/
https://developer.cisco.com/docs/sdwan/create-policy-list-configuration-policy-data-prefix-list-builder-3204/
https://developer.cisco.com/docs/sdwan/get-lists-by-id-configuration-policy-data-prefix-list-builder-3703/
https://developer.cisco.com/docs/sdwan/edit-policy-list-configuration-policy-data-prefix-list-builder-3703/
https://developer.cisco.com/docs/sdwan/generate-v-smart-policy-template-list/
https://developer.cisco.com/docs/sdwan/activate-policy/
https://developer.cisco.com/docs/sdwan/find-status/
https://raw.githubusercontent.com/CiscoDevNet/terraform-provider-sdwan/main/internal/provider/model_sdwan_data_ipv4_prefix_list_policy_object.go
https://raw.githubusercontent.com/CiscoDevNet/terraform-provider-sdwan/main/internal/provider/model_sdwan_data_ipv6_prefix_list_policy_object.go
https://raw.githubusercontent.com/CiscoDevNet/terraform-provider-sdwan/main/internal/provider/model_sdwan_activate_centralized_policy.go
https://raw.githubusercontent.com/CiscoDevNet/sastre/master/cisco_sdwan/base/models_vmanage.py
https://raw.githubusercontent.com/CiscoDevNet/sastre/master/cisco_sdwan/tasks/common.py
Checked: 2027-01-02
Logo: simpleicons.org 16.42.0 Cisco mark (as for cisco_ios), CC0
"""

import ipaddress
import json
import time
from contextlib import contextmanager
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

OWNER = "ip-active-response"
V6_SUFFIX = "-v6"
POLL_SECONDS = 10
# 8 minutes, below the 10 after which a queued operation counts as stale
ACTIVATE_POLLS = 48
# IP version -> (list type in the path, ``type`` in the body, entry key, placeholder)
FAMILIES = {
    4: ("dataprefix", "dataPrefix", "ipPrefix", "192.0.2.255/32"),
    6: ("dataipv6prefix", "dataipv6prefix", "ipv6Prefix",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"),
}
NOT_USED = "The active centralized policy does not use the prefix list {name}."
NOT_CHANGED = "The prefix list was not changed."


def _incomplete(what: str) -> DeviceError:
    return DeviceError("rejected", f"SD-WAN Manager sent an incomplete {what}.")


def _version(entry: str) -> int:
    return ipaddress.ip_network(entry).version


def _entries(found, version: int) -> dict:
    """``network -> entry`` of the list, without the placeholder."""
    if found is None:
        return {}
    _, _, key, placeholder = FAMILIES[version]
    entries = {}
    for item in found["entries"]:
        try:
            entries[network(item[key])] = item
        except (KeyError, TypeError, ValueError):  # not a plain prefix: keep it
            entries[json.dumps(item, sort_keys=True)] = item
    if list(entries) == [network(placeholder)]:
        return {}
    return entries


class CiscoSdwanClient(VendorClient):

    # ── Session and transport ──

    @contextmanager
    def _signed_in(self):
        self.session.cookies.clear()
        self.session.headers.pop("X-XSRF-TOKEN", None)
        reply = self.request("POST", "/j_security_check", data={
            "j_username": self.connection.settings["username"],
            "j_password": self.connection.secrets["password"]})
        if "<html" in reply.text.lower():
            raise DeviceError("auth", "SD-WAN Manager refused the credentials.")
        try:
            token = self.request("GET", "/dataservice/client/token").text.strip()
            if not token or "<" in token or len(token.split()) != 1:
                raise _incomplete("XSRF token")
            self.session.headers["X-XSRF-TOKEN"] = token
            yield
        finally:
            try:
                self.request("POST", "/logout", expect=(200, 302),
                             params={"nocache": str(int(time.time()))})
            except DeviceError:
                pass  # the session expires by itself

    def _call(self, method: str, path: str, **kwargs) -> dict:
        return self.json(self.request(method, f"/dataservice/{path}", **kwargs))

    def _data(self, path: str) -> list:
        items = self._call("GET", path).get("data")
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            raise _incomplete("list")
        return items

    # ── The prefix lists ──

    def _name(self, version: int) -> str:
        return self.connection.object_name + (V6_SUFFIX if version == 6 else "")

    def _read_list(self, version: int, list_id: str) -> dict:
        found = self._call(
            "GET", f"template/policy/list/{FAMILIES[version][0]}/{quote(list_id, safe='')}")
        if found.get("listId") != list_id or found.get("name") != self._name(version):
            raise _incomplete("prefix list")
        if found.get("description") != OWNER:
            raise DeviceError(
                "config", f"Prefix list {self._name(version)} was not created by this "
                          "application; choose another name.")
        if not isinstance(found.get("entries"), list) or not found["entries"]:
            raise _incomplete("prefix list")  # the Manager has no empty lists
        return found

    def _find(self, version: int):
        """The application's list, or None. Raises if it cannot be changed safely."""
        items = self._data(f"template/policy/list/{FAMILIES[version][0]}")
        try:
            ids = [i["listId"] for i in items if i["name"] == self._name(version)]
        except KeyError:
            raise _incomplete("list of prefix lists") from None
        return self._read_list(version, ids[0]) if ids else None

    def _write_list(self, version: int, found, entries: dict) -> dict:
        """Create or replace the list; return it as the Manager then holds it."""
        kind, body_type, key, placeholder = FAMILIES[version]
        body = {"name": self._name(version), "description": OWNER, "type": body_type,
                "entries": list(entries.values()) or [{key: placeholder}]}
        if found is None:
            list_id = self._call("POST", f"template/policy/list/{kind}",
                                 json=body).get("listId")
            if not list_id or not isinstance(list_id, str):
                raise DeviceError("rejected", "SD-WAN Manager did not confirm the new list.")
        else:
            list_id = found["listId"]
            reply = self._call("PUT", f"template/policy/list/{kind}/{quote(list_id, safe='')}",
                               json={**body, "listId": list_id})
            if "error" in reply:
                raise DeviceError("rejected", "SD-WAN Manager refused the list change.")
        return self._read_list(version, list_id)

    def check(self):
        with self._signed_in():
            for version in FAMILIES:
                self._find(version)

    def list_entries(self):
        with self._signed_in():
            found = set()
            for version, (_, _, key, _) in FAMILIES.items():
                for item in _entries(self._find(version), version).values():
                    try:
                        found.add(network(item[key]))
                    except (KeyError, TypeError, ValueError):
                        pass  # not an address the application can have added
            return found

    # ── Blocking ──

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ip_addresses, adding: bool):
        results = {"success": [], "skipped": [], "failed": []}
        try:
            requested = [(ip, network(ip)) for ip in ip_addresses]
            versions = sorted({_version(entry) for _, entry in requested})
            with self._signed_in():
                # everything is read before anything is written
                lists = {version: self._find(version) for version in versions}
                for version in versions:
                    self._change(version, lists[version], [
                        pair for pair in requested if _version(pair[1]) == version],
                        adding, results)
                # Also when all were skipped: an earlier activation may have failed
                if self.connection.auto_deploy:
                    self._put_in_force(versions, adding, results)
        except DeviceError as error:
            if self.connection.auto_deploy:  # nothing is in force without activation
                results["success"], results["skipped"] = [], []
            raise http_error(error, "Change failed", results)
        return results

    def _change(self, version: int, found, requested: list, adding: bool, results: dict):
        entries = _entries(found, version)
        changes = {}  # network -> addresses as given
        for ip, entry in requested:
            if (entry in entries) == adding:
                results["skipped"].append(ip)
            else:
                changes.setdefault(entry, []).append(ip)
        if not changes:
            return
        key = FAMILIES[version][2]
        wanted = ({**entries, **{e: {key: e} for e in changes}} if adding else
                  {e: v for e, v in entries.items() if e not in changes})
        now = _entries(self._write_list(version, found, wanted), version)
        for entry, ips in changes.items():
            if (entry in now) == adding:
                results["success"] += ips
            else:
                results["failed"] += [{"ip": ip, "error": NOT_CHANGED} for ip in ips]

    # ── Activation ──

    @staticmethod
    def _fail(results: dict, ips: set, message: str):
        for outcome in ("success", "skipped"):
            results["failed"] += [{"ip": ip, "error": message}
                                  for ip in results[outcome] if ip in ips]
            results[outcome] = [ip for ip in results[outcome] if ip not in ips]

    def _put_in_force(self, versions: list, adding: bool, results: dict):
        """Reactivate the policy; move what it does not cover to ``failed``."""
        def confirmed(version):
            return {ip for ip in results["success"] + results["skipped"]
                    if _version(network(ip)) == version}

        used = []
        for version in versions:
            found = self._find(version)
            if found is None:
                continue  # nothing to remove, nothing to activate
            if not isinstance(found.get("isActivatedByVsmart"), bool):
                raise _incomplete("prefix list")
            if found["isActivatedByVsmart"]:
                used.append(version)
            elif adding:
                self._fail(results, confirmed(version),
                           NOT_USED.format(name=self._name(version)))
        if not used:
            return
        self._activate()
        for version in used:
            now = _entries(self._find(version), version)
            self._fail(results, {ip for ip in confirmed(version)
                                 if (network(ip) in now) != adding}, NOT_CHANGED)

    def _activate(self):
        active = [p.get("policyId") for p in self._data("template/policy/vsmart")
                  if p.get("isPolicyActivated") is True]
        if len(active) != 1 or not active[0]:
            raise DeviceError("config", "No single active centralized policy was found.")
        task = self._call(
            "POST", f"template/policy/vsmart/activate/{quote(active[0], safe='')}",
            params={"confirm": "true"}, json={"isEdited": True}).get("id")
        if not task or not isinstance(task, str):
            raise DeviceError("rejected", "SD-WAN Manager did not start the activation.")
        self._wait(task)

    def _wait(self, task: str):
        for attempt in range(ACTIVATE_POLLS):
            if attempt:
                time.sleep(POLL_SECONDS)
            reply = self._call("GET", f"device/action/status/{quote(task, safe='')}")
            try:
                status = reply["summary"]["status"]
                tasks = [item["statusId"] for item in reply.get("data") or []]
                validation = str((reply.get("validation") or {}).get("status", ""))
            except (KeyError, TypeError, AttributeError):
                raise _incomplete("activation status") from None
            if "failure" in validation.lower() or any("failure" in str(t) for t in tasks):
                raise DeviceError("rejected", "The policy activation failed.")
            if status != "done":
                continue
            if "success_scheduled" in tasks:
                raise DeviceError(
                    "timeout", "The activation is only scheduled: a controller is offline.")
            if not tasks or any(t != "success" for t in tasks):
                raise DeviceError("rejected", "The policy activation was not successful.")
            return
        raise DeviceError("timeout", "The policy activation did not finish in time.")


SPEC = VendorSpec(
    device_type="cisco_sdwan",
    label="Cisco Catalyst SD-WAN",
    summary="Data prefix list via Manager API",
    api_name="SD-WAN Manager API",
    doc_sources=(
        "https://developer.cisco.com/docs/sdwan/edit-policy-list-configuration-policy-"
        "data-prefix-list-builder-3703/",
        "https://developer.cisco.com/docs/sdwan/activate-policy/",
    ),
    block_methods=(BlockMethod("address_group", "Data prefix list"),),
    create_client=CiscoSdwanClient,
    fields=(
        Field("username", "Username", required=True,
              help="A local Manager account with policy write and deploy rights."),
        Field("password", "Password", "password", secret=True, required=True),
    ),
    host="SD-WAN Manager hostname / IP",
    object_name=ObjectName("Data prefix list", maximum=32, suffix=V6_SUFFIX,
                           derived=V6_SUFFIX,
                           reference="use it (and the -v6 list for IPv6) in a drop sequence "
                                     "of a data policy in the active centralized policy"),
    deploy=Deploy("Activate policy", affects_unrelated=True),
    supports_reconcile=True,
    icon="bi-diagram-3",
)
