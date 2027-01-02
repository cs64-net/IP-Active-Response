"""Cisco Secure Firewall Management Center (FMC) client: a network group via REST.

Endpoints, on ``https://<fmc>``, with ``<d>`` =
``/api/fmc_config/v1/domain/<domain UUID>``:
``POST /api/fmc_platform/v1/auth/generatetoken``; ``GET`` (``limit``,
``offset``) and ``POST <d>/object/networkgroups``; ``GET`` and ``PUT
<d>/object/networkgroups/<id>``; ``GET .../<id>/overrides``; and, only with
automatic deployment, ``GET <d>/deployment/deployabledevices?expanded=true``,
``POST <d>/deployment/deploymentrequests`` and
``GET <d>/job/taskstatuses/<id>``.
Authentication: HTTP Basic on ``generatetoken``, which answers 204 with
``X-auth-access-token``, ``DOMAIN_UUID`` and ``DOMAINS`` headers; the token
then goes in ``X-auth-access-token``. It lasts 30 minutes, longer than any call
here, so it is not refreshed. A second login of the same user ends the first
session, so use an account of its own (the Network Admin role was enough in the
last source).
Limits: 1,000 literals in a network group (FMC's error text, Cisco Community);
25 results per page by default, 1,000 at most; requests are limited per client
address (120 a minute before 7.6, 300 GET a minute later, one change at a time,
10 connections) and answered with 429, which is retried; payloads of about 2 MB
at most (a full group is far smaller); object names of 64 characters.

Ownership: the group's description is ``ip-active-response``. A group of that
name without it is never changed. FMC refuses a group with no member, so an
otherwise empty group holds the documentation address 192.0.2.255. Member
objects an administrator added are kept. Literals an
administrator added are not: reconciliation removes addresses that are not in
the blocklist. A group with overrides is refused:
devices with an override would not get the entries.

Deploy: saving changes only the FMC. A deployment applies every pending change
on a device, including other people's, so it runs only if an Admin turns on
automatic deployment; otherwise changes are staged. It then covers every device
FMC lists as deployable, with ``forceDeploy`` and ``ignoreWarning`` false, and
is confirmed only by the task status ``Deployed`` and the devices leaving the
deployable list at that version.

Not confirmed by FMC text: IPv4 and IPv6 literals in one group (documented for
Cisco ASA network groups); a refusal is reported as a failed change. The group
is read again after every write. cisco.com refused to serve the Quick Start
Guide, so its limits above come from search excerpts; calls and fields come
from the DevNet reference (FMC 10.0 API), Cisco's Terraform provider and a
recorded third-party run (last source).

Sources:
https://developer.cisco.com/docs/fmc-ansible/getallnetworkgroup/
https://developer.cisco.com/docs/fmc-ansible/createmultiplenetworkgroup/
https://developer.cisco.com/docs/fmc-ansible/updatenetworkgroup/
https://developer.cisco.com/docs/fmc-ansible/getallnetworkgroupoverride/
https://developer.cisco.com/docs/fmc-ansible/getdeployabledevice/
https://developer.cisco.com/docs/fmc-ansible/createdeploymentrequest/
https://developer.cisco.com/docs/fmc-ansible/gettaskstatus/
https://raw.githubusercontent.com/CiscoDevNet/terraform-provider-fmc/main/internal/provider/model_fmc_network_group.go
https://www.cisco.com/c/en/us/td/docs/security/firepower/760/api/REST/secure_firewall_management_center_rest_api_quick_start_guide_760/About_The_Firepower_Management_Center_REST_API.html
https://community.cisco.com/t5/network-security/fmc-7-3-1-1-api-networkobject-payload-gt-2097152-bytes/td-p/4939176
https://community.cisco.com/t5/network-security/rest-api-rate-limit/m-p/5324578
https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-management-center/223159-troubleshoot-object-creation-using-fmc.html
https://www.pinglabz.com/fmc-rest-api-python-deploy/
Checked: 2027-01-02
Logo: simpleicons.org 16.42.0 Cisco mark (as for cisco_ios), CC0
"""

import ipaddress
import json
import time
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

OWNER = "ip-active-response"
PLACEHOLDER = "192.0.2.255/32"  # keeps an otherwise empty group valid
MAX_LITERALS = 1000
PAGE = 1000
MAX_PAGES = 100
POLL_SECONDS = 10
# 8 minutes, below the 10 after which a queued operation counts as stale
DEPLOY_POLLS = 48


def _incomplete(what: str) -> DeviceError:
    return DeviceError("rejected", f"FMC sent an incomplete {what}.")


def _key(value: str) -> str:
    """The comparable spelling of a literal; one that is no network stays as is."""
    try:
        return network(value)
    except ValueError:
        return value


def _literal(entry: str) -> dict:
    value = ipaddress.ip_network(entry)
    if value.num_addresses == 1:
        return {"type": "Host", "value": str(value.network_address)}
    return {"type": "Network", "value": str(value)}


def _entries(group) -> dict:
    """``network -> literal`` of the group, without the placeholder."""
    if group is None:
        return {}
    try:
        found = {_key(item["value"]): {"type": item["type"], "value": item["value"]}
                 for item in group.get("literals") or []}
    except (KeyError, TypeError):
        raise _incomplete("network group") from None
    if list(found) == [PLACEHOLDER] and not group.get("objects"):
        return {}
    return found


class CiscoFmcClient(VendorClient):

    # ── Session and transport ──

    def _login(self):
        """Get a token and find the domain's UUID."""
        path = "/api/fmc_platform/v1/auth/generatetoken"
        headers = self.request("POST", path, expect=(204,), auth=(
            self.connection.settings["username"].encode(),
            self.connection.secrets["password"].encode())).headers
        token = headers.get("X-auth-access-token")
        domain = headers.get("DOMAIN_UUID")
        wanted = self.connection.settings.get("domain")
        if wanted:
            try:
                domains = {d["name"]: d["uuid"] for d in json.loads(headers["DOMAINS"])}
            except (KeyError, TypeError, ValueError):
                raise _incomplete("list of domains") from None
            if wanted not in domains:
                raise DeviceError("config", f"The account has no domain named {wanted}.")
            domain = domains[wanted]
        if not token or not domain:
            raise DeviceError("rejected", "FMC sent no access token or domain.")
        self.session.headers["X-auth-access-token"] = token
        self._domain = f"/api/fmc_config/v1/domain/{quote(domain, safe='')}"

    def _call(self, method: str, path: str, *, expect=(200,), **kwargs) -> dict:
        return self.json(self.request(method, self._domain + path, expect=expect, **kwargs))

    def _list(self, path: str, **params) -> list:
        """Every item of a paged list, or an error."""
        items = []
        for _ in range(MAX_PAGES):
            reply = self._call("GET", path,
                               params={**params, "limit": PAGE, "offset": len(items)})
            try:
                total, page = int(reply["paging"]["count"]), list(reply.get("items") or [])
            except (KeyError, TypeError, ValueError):
                raise _incomplete("list") from None
            items += page
            if len(items) >= total:
                return items
            if not page:
                break
        raise _incomplete("list")

    # ── The network group ──

    def _read_group(self, group_id: str) -> dict:
        group = self._call("GET", f"/object/networkgroups/{quote(group_id, safe='')}")
        if group.get("id") != group_id or group.get("name") != self.connection.object_name:
            raise _incomplete("network group")
        if group.get("description") != OWNER:
            raise DeviceError(
                "config", f"Network group {self.connection.object_name} was not created "
                          "by this application; choose another name.")
        if not (group.get("literals") or group.get("objects")):
            raise _incomplete("network group")  # FMC has no empty groups
        return group

    def _group(self):
        """The application's group, or None. Raises if it cannot be changed safely."""
        try:
            ids = [item["id"] for item in self._list("/object/networkgroups")
                   if item["name"] == self.connection.object_name]
        except (KeyError, TypeError):
            raise _incomplete("list of network groups") from None
        if not ids:
            return None
        group = self._read_group(ids[0])
        if group.get("overridable") and self._list(
                f"/object/networkgroups/{quote(ids[0], safe='')}/overrides"):
            raise DeviceError(
                "config", f"Network group {self.connection.object_name} has overrides; "
                          "devices with an override would not get the entries.")
        return group

    def _write_group(self, group, entries: dict) -> dict:
        """Create or replace the group; return it as FMC then holds it."""
        objects = (group or {}).get("objects") or []
        body = {"name": self.connection.object_name, "type": "NetworkGroup",
                "description": OWNER,
                "literals": list(entries.values())
                or ([] if objects else [_literal(PLACEHOLDER)])}
        if group is None:
            reply = self._call("POST", "/object/networkgroups", expect=(200, 201), json=body)
        else:
            body.update(id=group["id"], overridable=bool(group.get("overridable")))
            if objects:
                body["objects"] = [{k: o[k] for k in ("id", "name", "type") if k in o}
                                   for o in objects]
            reply = self._call("PUT", f"/object/networkgroups/{quote(group['id'], safe='')}",
                               json=body)
        if not reply.get("id") or reply.get("name") != self.connection.object_name:
            raise DeviceError("rejected", "FMC did not confirm the network group change.")
        return self._read_group(reply["id"])

    def check(self):
        self._login()
        self._group()

    def list_entries(self):
        self._login()
        entries = set()
        for literal in _entries(self._group()).values():
            try:
                entries.add(network(literal["value"]))
            except ValueError:
                pass  # not an address the application can have added
        return entries

    # ── Blocking ──

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ip_addresses, adding: bool):
        results = {"success": [], "skipped": [], "failed": []}
        try:
            self._login()
            group = self._group()  # everything is read before anything is written
            entries = _entries(group)
            changes = {}  # network -> addresses as given
            room = MAX_LITERALS - len(entries)
            for ip in ip_addresses:
                entry = network(ip)
                if (entry in entries) == adding:
                    results["skipped"].append(ip)
                elif adding and entry not in changes and len(changes) >= room:
                    results["failed"].append({"ip": ip, "error":
                        f"A network group holds at most {MAX_LITERALS} entries."})
                else:
                    changes.setdefault(entry, []).append(ip)
            if changes:
                wanted = ({**entries, **{e: _literal(e) for e in changes}} if adding else
                          {e: v for e, v in entries.items() if e not in changes})
                now = _entries(self._write_group(group, wanted))
                for entry, ips in changes.items():
                    if (entry in now) == adding:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": "The network group was not changed."}
                            for ip in ips]
            # Also when all were skipped: an earlier deployment may have failed
            if self.connection.auto_deploy:
                self._deploy(wrote=bool(changes))
        except DeviceError as error:
            if self.connection.auto_deploy:  # nothing is in force without a deployment
                results["success"], results["skipped"] = [], []
            raise http_error(error, "Change failed", results)
        return results

    # ── Deployment ──

    def _pending(self) -> list:
        """``(device id, pending version, deploying now)`` of each deployable device."""
        try:
            return [(item["device"]["id"], str(item["version"]), bool(item.get("isDeploying")))
                    for item in self._list("/deployment/deployabledevices", expanded="true")]
        except (KeyError, TypeError):
            raise _incomplete("list of deployable devices") from None

    def _deploy(self, wrote: bool):
        pending = self._pending()
        if not pending:
            if wrote:
                raise DeviceError(
                    "config", "FMC lists no device to deploy the change to. Check that "
                              "the group is used by a rule of a policy assigned to a device.")
            return
        if any(busy for _, _, busy in pending):
            raise DeviceError("rejected", "A deployment is already running; try again later.")
        versions = {}
        for device, version, _ in pending:
            versions.setdefault(version, []).append(device)
        for version, devices in versions.items():
            reply = self._call(
                "POST", "/deployment/deploymentrequests", expect=(202,),
                json={"type": "DeploymentRequest", "version": version, "deviceList": devices,
                      "forceDeploy": False, "ignoreWarning": False,
                      "deploymentNote": OWNER})
            try:
                task = str(reply["metadata"]["task"]["id"])
            except (KeyError, TypeError):
                raise DeviceError("rejected", "FMC did not start the deployment.") from None
            self._wait(task)
        targeted = {(device, version) for device, version, _ in pending}
        if targeted & {(device, version) for device, version, _ in self._pending()}:
            raise DeviceError("rejected", "Devices are still waiting for the deployment.")

    def _wait(self, task: str):
        for attempt in range(DEPLOY_POLLS):
            if attempt:
                time.sleep(POLL_SECONDS)
            reply = self._call("GET", f"/job/taskstatuses/{quote(task, safe='')}")
            status, message = str(reply.get("status", "")), str(reply.get("message", ""))
            if not status:
                raise _incomplete("deployment status")
            if "FAIL" in status.upper() or (status == "Deployed" and "FAILED" in message):
                raise DeviceError("rejected", f"Deployment failed: {message[:200]}")
            if status == "Deployed":
                return
        raise DeviceError("timeout", "The deployment did not finish in time.")


SPEC = VendorSpec(
    device_type="cisco_fmc",
    label="Cisco Secure Firewall Management Center",
    summary="Network group via FMC REST API",
    api_name="FMC REST API",
    doc_sources=(
        "https://developer.cisco.com/docs/fmc-ansible/updatenetworkgroup/",
        "https://developer.cisco.com/docs/fmc-ansible/createdeploymentrequest/",
    ),
    block_methods=(BlockMethod("address_group", "Network group", limit=MAX_LITERALS),),
    create_client=CiscoFmcClient,
    fields=(
        Field("username", "API user", required=True,
              help="Use an account of its own: a second login ends the first session."),
        Field("password", "Password", "password", secret=True, required=True),
        Field("domain", "Domain", fixed=True, placeholder="Global/Branch",
              help="Full domain name. Leave blank for the account's default domain."),
    ),
    object_name=ObjectName("Network group", maximum=64,
                           reference="reference it in a block rule of your access "
                                     "control policy"),
    deploy=Deploy("Deploy", affects_unrelated=True),
    supports_reconcile=True,
    icon="bi-shield-lock",
)
