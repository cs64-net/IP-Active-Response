"""Cradlepoint client: one IP identity of a router, through NetCloud Manager API v2.

An IP identity is a named address list of NCOS (``identities.ip``) that zone
firewall filter policy rules can name. The application creates and fills one
identity. It never reads or writes policies, forwardings, routes or any other
part of the configuration, so an administrator references the identity in a
deny rule.

Endpoints, below ``https://www.cradlepointecm.com/api/v2``:
GET ``/configuration_managers/?router.id={router}`` and PATCH
``/configuration_managers/{id}/`` (success: 202, without a body).
Authentication: the headers ``X-CP-API-ID``, ``X-CP-API-KEY``,
``X-ECM-API-ID`` and ``X-ECM-API-KEY``. The keys need a role that may change
configurations (Full Access User or above).
Write rules relied on: a PATCH leaves everything it does not mention alone, an
array in a PATCH replaces that whole array, and a new entry of an ``_id_``
array is keyed by its UUID and repeats it as ``_id_``. The client sends only
its own identity with the complete ``members`` array. It never uses PUT or the
removals list, whose effect on a device configuration the sources describe
differently.
Confirmation: 202 only means NetCloud Manager stored the change. An address is
reported once the router shows ``synched`` true and ``suspended`` false and the
identity reads back as sent. A suspended router is not written to, and its sync
is never resumed here.
Ownership: identities have no description field, so the ``_id_`` is a UUID
derived from the name. An identity of that name with another ``_id_`` is not
touched.
Removing: the identity keeps the documentation address 192.0.2.255, because
what a rule naming an empty identity matches is not documented.
Rate limits: 429; retried with back-off.
Limits: no maximum number of members is documented (the NCOS 7.25 schema sets
none); a refusal by NetCloud Manager is reported.
IPv6: not offered. The schema types a member address as a free string, and no
source shows an IPv6 member.

Sources:
https://developer.cradlepoint.com/documentation
https://cradlepoint.ericsson.com/developer/
https://github.com/cradlepoint/api-samples/blob/master/docs/common-patterns.md
https://github.com/cradlepoint/api-samples/blob/master/docs/known-issues.md
https://github.com/cradlepoint/api-samples/blob/master/web_apps/geo_ip_blocker/serve.py
https://github.com/cradlepoint/sdk-samples/blob/master/docs/ncos-api/config/dtd/E3000-NCOS-7.25.101.json
Checked: 2027-01-02
Logo: none; no source with a usable licence was found.
"""

import ipaddress
import re
import time
import uuid

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

API = "https://www.cradlepointecm.com/api/v2"
PLACEHOLDER = "192.0.2.255"
SYNC_CHECKS = 7  # reads while waiting for the router to apply a change
SYNC_WAIT = 5  # seconds between them
KEY_FIELDS = (("cp_api_id", "X-CP-API-ID"), ("cp_api_key", "X-CP-API-KEY"),
              ("ecm_api_id", "X-ECM-API-ID"), ("ecm_api_key", "X-ECM-API-KEY"))


def _identity_id(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"ip-active-response/identity/{name}"))


def _entry(value):
    """The network of a member, or None for a domain or other text."""
    try:
        return network(value)
    except ValueError:
        return None


def _values(array) -> list:
    """``(key, item)`` of a config array: a list, or a dict keyed by index or ``_id_``."""
    if array is None:
        return []
    if isinstance(array, list):
        return [(str(i), v) for i, v in enumerate(array)]
    if isinstance(array, dict):
        return sorted(array.items(), key=lambda kv: (0, int(kv[0]), "") if kv[0].isdecimal()
                      else (1, 0, kv[0]))
    raise DeviceError("rejected", "NetCloud Manager sent an unexpected configuration.")


def _identities(diff) -> list:
    """``(_id_, identity)`` of ``identities.ip`` in a ``[updates, removals]`` diff."""
    if not (isinstance(diff, list) and len(diff) == 2 and isinstance(diff[0], dict)):
        raise DeviceError("rejected", "NetCloud Manager sent an incomplete configuration.")
    node = diff[0]
    for key in ("identities", "ip"):
        node = node.get(key, {})
        if not isinstance(node, (dict, list)):
            raise DeviceError("rejected", "NetCloud Manager sent an unexpected configuration.")
        if key == "identities" and not isinstance(node, dict):
            raise DeviceError("rejected", "NetCloud Manager sent an unexpected configuration.")
    found = []
    for key, item in _values(node):
        if not isinstance(item, dict):
            raise DeviceError("rejected", "NetCloud Manager sent an unexpected identity.")
        found.append((str(item.get("_id_") or key), item))
    return found


def _members(identity) -> list:
    addresses = []
    for _, member in _values(identity.get("members")):
        address = member.get("address") if isinstance(member, dict) else None
        if not isinstance(address, str) or not address:
            raise DeviceError("rejected", "NetCloud Manager sent an incomplete address list.")
        addresses.append(address)
    return addresses


class CradlepointClient(VendorClient):

    # ── Transport and reading ──

    def _headers(self) -> dict:
        return {header: self.connection.secrets[key] for key, header in KEY_FIELDS}

    def _read(self) -> dict:
        """The configuration manager of the router, and of no other."""
        router = str(self.connection.settings.get("router_id") or "")
        if not re.fullmatch(r"[0-9]{1,20}", router):
            raise DeviceError("config", "The router ID must be a number.")
        body = self.json(self.request(
            "GET", f"{API}/configuration_managers/", headers=self._headers(),
            params={"router.id": router,
                    "fields": "id,router,configuration,target,synched,suspended"}))
        data, meta = body.get("data"), body.get("meta")
        if data == []:
            raise DeviceError("config", "NetCloud Manager has no configuration for this "
                                        "router ID, or these keys cannot see it.")
        record = data[0] if isinstance(data, list) and len(data) == 1 else None
        if (not isinstance(record, dict) or not isinstance(meta, dict) or meta.get("next")
                or not re.fullmatch(r"[0-9]{1,20}", str(record.get("id")))
                or not str(record.get("router")).rstrip("/").endswith(f"/routers/{router}")
                or not isinstance(record.get("synched"), bool)
                or not isinstance(record.get("suspended"), bool)):
            raise DeviceError("rejected", "NetCloud Manager sent an unexpected reply.")
        return record

    def _state(self):
        """``(record, members)``; *members* is None while the identity does not exist."""
        record = self._read()
        name = self.connection.object_name
        ours = _identity_id(name)
        target = _identities(record.get("target"))
        individual = _identities(record.get("configuration"))
        for identity_id, identity in target + individual:
            if identity_id != ours and identity.get("name") == name:
                raise DeviceError("config", f"IP identity {name} exists and was not created "
                                            "by this application; choose another name.")
            if identity_id == ours and identity.get("name", name) != name:
                raise DeviceError("config", "The application's IP identity was renamed in "
                                            "NetCloud Manager.")
        identity = next((item for key, item in target if key == ours), None)
        if identity is None:
            if any(key == ours for key, _ in individual):
                raise DeviceError("rejected", "NetCloud Manager's target configuration "
                                              "lacks the application's IP identity.")
            return record, None
        return record, _members(identity)

    def check(self):
        self._state()

    def list_entries(self):
        record, members = self._state()
        if members is not None and (record["suspended"] or not record["synched"]):
            raise DeviceError("rejected", "The router has not applied its configuration, "
                                          "so its entries are unknown.")
        return {_entry(m) for m in members or [] if _entry(m)} - {network(PLACEHOLDER)}

    # ── Writing ──

    def _patch(self, record, members: list):
        name = self.connection.object_name
        identity_id = _identity_id(name)
        identity = {"_id_": identity_id, "name": name,
                    "members": [{"address": address} for address in members]}
        self.request("PATCH", f"{API}/configuration_managers/{record['id']}/",
                     headers=self._headers(), expect=(202,),
                     json={"configuration": [{"identities": {"ip": {identity_id: identity}}}, []]})

    def _confirm(self, record, members, expected):
        """Wait until the router has applied *expected*; raise if it does not."""
        for check in range(SYNC_CHECKS):
            if check:
                time.sleep(SYNC_WAIT)
                record, members = self._state()
            if record["suspended"]:
                raise DeviceError("config", "Config sync of the router is suspended; see its "
                                            "'Configuration Rejected' alert in NetCloud Manager.")
            if members != expected:
                raise DeviceError("rejected", "NetCloud Manager does not hold the address list "
                                              "as it was sent.")
            if record["synched"]:
                return
        raise DeviceError("timeout", "NetCloud Manager holds the change, but the router has "
                                     "not applied it yet (is it online?).")

    def _apply(self, ip_addresses, adding: bool):
        results = {"success": [], "skipped": [], "failed": []}
        pending, unchanged = [], []
        try:
            record, members = self._state()  # before anything is written
            present = {_entry(m) for m in members or []}
            wanted = {}  # network -> the member to add
            for ip in ip_addresses:
                entry = network(ip)
                address = ipaddress.ip_network(entry)
                if address.version != 4:
                    results["failed"].append({"ip": ip, "error": "IPv6 is not supported."})
                elif entry == network(PLACEHOLDER):
                    results["failed"].append({"ip": ip, "error":
                        f"{PLACEHOLDER} is reserved by the application."})
                elif (entry in present) == adding:
                    unchanged.append(ip)
                else:
                    pending.append(ip)
                    wanted[entry] = (str(address.network_address)
                                     if address.prefixlen == 32 else entry)
            if not pending and not unchanged:
                return results
            expected = members
            if wanted:
                if record["suspended"]:
                    raise DeviceError("config", "Config sync of the router is suspended; "
                                                "resume it in NetCloud Manager first.")
                if adding:
                    expected = (members or [PLACEHOLDER]) + list(wanted.values())
                else:
                    expected = [m for m in members if _entry(m) not in wanted]
                    if network(PLACEHOLDER) not in map(_entry, expected):
                        expected.insert(0, PLACEHOLDER)
                self._patch(record, expected)
                record, members = self._state()
            # Without an identity nothing of ours can still be on the router
            if expected is not None or not record["synched"] or record["suspended"]:
                self._confirm(record, members, expected)
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        results["success"] += pending
        results["skipped"] += unchanged
        return results

    def add_rules_bulk(self, ip_addresses):
        return self._apply(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._apply(ip_addresses, adding=False)


SPEC = VendorSpec(
    device_type="cradlepoint",
    label="Cradlepoint",
    summary="IP identity via NetCloud Manager API",
    api_name="NetCloud Manager API v2",
    doc_sources=(
        "https://developer.cradlepoint.com/documentation",
        "https://github.com/cradlepoint/api-samples/blob/master/docs/common-patterns.md",
        "https://github.com/cradlepoint/sdk-samples/blob/master/docs/ncos-api/config/dtd/"
        "E3000-NCOS-7.25.101.json",
    ),
    block_methods=(BlockMethod("address_group", "IP identity"),),
    create_client=CradlepointClient,
    fields=(
        Field("router_id", "Router ID", required=True, fixed=True,
              pattern=r"[0-9]{1,20}", max_length=20,
              help="The number of the router in NetCloud Manager."),
        Field("cp_api_id", "X-CP-API-ID", "password", secret=True, required=True),
        Field("cp_api_key", "X-CP-API-KEY", "password", secret=True, required=True),
        Field("ecm_api_id", "X-ECM-API-ID", "password", secret=True, required=True),
        Field("ecm_api_key", "X-ECM-API-KEY", "password", secret=True, required=True,
              help="The four v2 keys, from Tools > NetCloud API."),
    ),
    object_name=ObjectName("IP identity", maximum=63,
                           reference="select it as the IP identity in a deny rule of a zone "
                                     "firewall filter policy that a forwarding uses"),
    host=None,
    port=None,
    cloud=True,
    tls_optional=False,
    ipv6=False,
    supports_reconcile=True,
    icon="bi-router",
)
