"""Reference vendor module for tests only; it is not shipped.

A real module looks like this one and lives in ``clients/vendors/<type>.py``.
The API is invented, so the source is a placeholder.

Endpoints: GET /api/system; GET, POST /api/groups; POST, DELETE
/api/groups/{name}/members; GET, POST, DELETE /api/routes; POST /api/commit.
Authentication: the ``X-Token`` header, with the user name in ``X-User``.
Limits: 1000 members per group.
Sources: https://docs.invalid/reference-api
Checked: 2027-01-01
"""

from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network
from vendor_conformance import HttpDevice

OWNER = "ip-active-response"  # marks what the application created


class ReferenceClient(VendorClient):

    def _call(self, method, path, **kwargs):
        headers = {"X-User": self.connection.settings["username"],
                   "X-Token": self.connection.secrets["token"]}
        return self.json(self.request(method, path, headers=headers, **kwargs))

    def _change(self, method, path, **kwargs):
        if self._call(method, path, **kwargs).get("ok") is not True:
            raise DeviceError("rejected", f"{method} {path} was not confirmed")

    def _read(self, path, key):
        reply = self._call("GET", path)
        if reply.get("complete") is not True or not isinstance(reply.get(key), list):
            raise DeviceError("rejected", "The device sent an incomplete list.")
        return reply[key]

    def check(self):
        if not self._call("GET", "/api/system").get("version"):
            raise DeviceError("rejected", "Not the expected device.")

    @property
    def _routes(self):
        return self.connection.block_method == "null_route"

    def _entries(self):
        """``(managed addresses, whether the group exists)``."""
        if self._routes:
            return {network(r["destination"]) for r in self._read("/api/routes", "routes")
                    if r["tag"] == OWNER}, True
        for group in self._read("/api/groups", "groups"):
            if group["name"] == self.connection.object_name:
                if group["description"] != OWNER:
                    raise DeviceError("config", "The group was not created by this "
                                                "application; choose another name.")
                return {network(m) for m in group["members"]}, True
        return set(), False

    def list_entries(self):
        return self._entries()[0]

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ips, adding):
        present, exists = self._entries()  # raises before anything is written
        results = {"success": [], "skipped": [], "failed": []}
        group = f"/api/groups/{quote(self.connection.object_name, safe='')}"
        try:
            if adding and not exists:
                self._change("POST", "/api/groups", json={
                    "name": self.connection.object_name, "description": OWNER})
            for ip in ips:
                entry = network(ip)
                if (entry in present) == adding:
                    results["skipped"].append(ip)
                    continue
                try:
                    verb = "POST" if adding else "DELETE"
                    if self._routes:
                        self._change(verb, "/api/routes",
                                     json={"destination": entry, "tag": OWNER})
                    else:
                        self._change(verb, f"{group}/members", json={"address": entry})
                    results["success"].append(ip)
                except DeviceError as error:
                    if error.kind != "rejected":
                        raise
                    results["failed"].append({"ip": ip, "error": str(error)})
            # Also when all were skipped: an earlier commit may have failed
            if self.connection.auto_deploy:
                self._change("POST", "/api/commit")
        except DeviceError as error:
            if self.connection.auto_deploy:  # nothing is in force without a commit
                results["success"], results["skipped"] = [], []
            raise http_error(error, "Change failed", results)
        return results


SPEC = VendorSpec(
    device_type="reference_vendor",
    label="Reference Vendor",
    summary="Test device",
    api_name="Reference REST API",
    doc_sources=("https://docs.invalid/reference-api",),
    block_methods=(
        BlockMethod("address_group", "Address group", limit=1000),
        BlockMethod("null_route", "Null routes", uses_object=False),
    ),
    create_client=ReferenceClient,
    fields=(
        Field("username", "API user", required=True),
        Field("token", "API token", "password", secret=True, required=True),
        Field("vdom", "Virtual domain", default="root", fixed=True, pattern=r"[a-z0-9]+"),
    ),
    object_name=ObjectName("Address group", maximum=32),
    deploy=Deploy("Commit", affects_unrelated=True),
    supports_reconcile=True,
)


class ReferenceDevice(HttpDevice):

    def __init__(self, token="sim-token-123"):
        self.token = token
        foreign = {"web_servers": ("someone else", {"192.0.2.1/32", "203.0.113.7/32"})}
        self.candidate = {"groups": foreign, "routes": {("192.0.2.10/32", "")}}
        self.running = self._copy()

    def _copy(self):
        return {"groups": {n: (d, set(m)) for n, (d, m) in self.candidate["groups"].items()},
                "routes": set(self.candidate["routes"])}

    @staticmethod
    def _ours(config):
        found = {m for d, members in config["groups"].values() if d == OWNER for m in members}
        return found | {dest for dest, tag in config["routes"] if tag == OWNER}

    def managed(self):
        return self._ours(self.running)

    def staged(self):
        return self._ours(self.candidate)

    def unrelated(self):
        return [({n: (d, sorted(m)) for n, (d, m) in c["groups"].items() if d != OWNER},
                 sorted(r for r in c["routes"] if r[1] != OWNER))
                for c in (self.running, self.candidate)]

    def is_deploy(self, request):
        return request.path == "/api/commit"

    def handle(self, request):
        if request.headers.get("X-Token") != self.token:
            return 401, {"error": "bad token"}
        method, path, data = request.method, request.path, request.json
        groups, routes = self.candidate["groups"], self.candidate["routes"]
        if path == "/api/system":
            return 200, {"version": "1.0"}
        if path == "/api/commit":
            self.running = self._copy()
        elif path == "/api/groups" and method == "GET":
            return 200, {"complete": True, "groups": [
                {"name": n, "description": d, "members": sorted(m)}
                for n, (d, m) in groups.items()]}
        elif path == "/api/groups":
            groups[data["name"]] = (data["description"], set())
        elif path.endswith("/members"):
            members = groups[path.split("/")[3]][1]
            (members.add if method == "POST" else members.discard)(data["address"])
        elif method == "GET":
            return 200, {"complete": True, "routes": [
                {"destination": d, "tag": t} for d, t in routes]}
        else:
            entry = (data["destination"], data["tag"])
            (routes.add if method == "POST" else routes.discard)(entry)
        return 200, {"ok": True}
