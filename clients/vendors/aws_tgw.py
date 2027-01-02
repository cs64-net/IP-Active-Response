"""AWS Transit Gateway client: blackhole routes in one transit gateway route table.

Endpoints (EC2 API, through boto3):

- ``DescribeTransitGatewayRouteTables`` for the connection check.
- ``SearchTransitGatewayRoutes`` with the required ``Filters`` (type static and
  propagated). ``MaxResults`` is 5 to 1000 (default 1000). All ``NextToken``
  pages are read; ``additionalRoutesAvailable`` without a token means the table
  cannot be read completely, and nothing is written.
- ``CreateTransitGatewayRoute`` with ``Blackhole=True``, and
  ``DeleteTransitGatewayRoute`` by exact CIDR. ``ReplaceTransitGatewayRoute``
  is never called.
- ``DescribeManagedPrefixLists`` (no tag filter exists, so tags are compared
  here), ``GetManagedPrefixListEntries`` (100 per page),
  ``CreateManagedPrefixList`` and ``ModifyManagedPrefixList`` (at most 100
  entries added or removed per request, optimistic ``CurrentVersion``,
  asynchronous).

Authentication: an IAM access key (Signature Version 4). Permissions:
``ec2:`` DescribeTransitGatewayRouteTables, SearchTransitGatewayRoutes,
CreateTransitGatewayRoute, DeleteTransitGatewayRoute,
DescribeManagedPrefixLists, GetManagedPrefixListEntries,
CreateManagedPrefixList, ModifyManagedPrefixList, CreateTags.
Limits: 10,000 routes (static and dynamic) across all route tables of one
transit gateway; 1,000 entries per prefix list and 100 prefix lists per Region
(both adjustable).

Ownership. A transit gateway route has no tags or description, so the route
itself cannot say who created it. The application therefore keeps a ledger on
AWS: customer-managed prefix lists tagged ``ip-active-response`` with the route
table ID. No route table references them, so they have no effect on traffic. A
ledger in AWS survives the loss of the application's database, and a vendor
client has no access to that database.

- A route is deleted only if its CIDR is in the ledger and it is a static
  blackhole route without any attachment. A static route whose attachment has
  gone also shows the state ``blackhole`` and is left alone.
- An existing route is never replaced. A forwarding or propagated route for the
  same CIDR is a failure (a static blackhole would take priority over the
  propagated one). Somebody else's blackhole counts as already blocked.
- The ledger entry is written before the route, and taken back if AWS refuses
  the route. After a lost reply the entry stays, so a retry recognises the
  route. One case cannot be told apart: a ledger entry whose route is missing,
  followed by someone creating the same blackhole by hand before the next
  operation on that address.

A blackhole route drops traffic only for attachments associated with this route
table. A more specific route inside a blocked range still applies.

Sources:
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_SearchTransitGatewayRoutes.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTransitGatewayRoute.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTransitGatewayRoute.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TransitGatewayRoute.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeManagedPrefixLists.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetManagedPrefixListEntries.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyManagedPrefixList.html
https://docs.aws.amazon.com/vpc/latest/tgw/transit-gateway-quotas.html
https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html
Checked: 2027-01-02
Logo: the AWS logo of the aws_waf type (github.com/gilbarbara/logos, CC0);
AWS trademark.
"""

import ipaddress
import time

from clients.cloud_errors import CALL_LEVEL, device_error, probe_cloud
from clients.errors import DeviceError
from clients.null_routes import (ADD, CONFLICT, Route, RouteTable, classify_add,
                                 classify_remove)
from clients.vendors import BlockMethod, Field, VendorSpec
from clients.vendors._client import VendorClient, network

OWNER_TAG = "ip-active-response"  # tag key of the ledger; the value is the route table
PAGE = 1000  # routes per search request
MAX_PAGES = 1000
LEDGER_SIZE = 1000  # MaxEntries of a ledger list the application creates
MODIFY_BATCH = 100  # entries per prefix list change
POLLS = 30  # one-second waits for a prefix list change
THROTTLE_DELAYS = (1, 2, 4)
FOREIGN_NOTE = "a blackhole route that this application did not create drops this address"
CHANGING = ("pending", "deleting")
_FAMILIES = {4: "IPv4", 6: "IPv6"}
_AUTH_CODES = {
    "AccessDenied", "AccessDeniedException", "AuthFailure", "ExpiredToken",
    "IncompleteSignature", "InvalidClientTokenId", "InvalidSignatureException",
    "MissingAuthenticationToken", "OptInRequired", "SignatureDoesNotMatch",
    "UnauthorizedOperation", "UnrecognizedClientException",
}
_THROTTLE_CODES = {"RequestLimitExceeded", "Throttling", "ThrottlingException"}


def _incomplete(what):
    return DeviceError("rejected", f"AWS sent an incomplete {what}.")


def _items(reply, key, what):
    value = reply.get(key) if isinstance(reply, dict) else None
    if not isinstance(value, list):
        raise _incomplete(what)
    return value


def _network(value, what):
    try:
        return network(value)
    except ValueError:
        raise _incomplete(what) from None


def _kind(exc) -> str:
    """The failure kind of a boto3 error."""
    from botocore import exceptions as boto

    if isinstance(exc, DeviceError):
        return exc.kind
    if isinstance(exc, boto.ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if code in _AUTH_CODES or status in (401, 403):
            return "auth"
        if code.startswith("InvalidRouteTableI"):  # ...ID.NotFound, ...Id.Malformed
            return "config"
        if "LimitExceeded" in code and code not in _THROTTLE_CODES:
            return "capacity"
        return "rejected"
    # botocore's SSLError is a ConnectionError, so it is tested first
    if isinstance(exc, (boto.SSLError, boto.InvalidRegionError, boto.NoRegionError)):
        return "config"
    if isinstance(exc, (boto.NoCredentialsError, boto.PartialCredentialsError)):
        return "auth"
    if isinstance(exc, boto.ReadTimeoutError):
        return "timeout"
    if isinstance(exc, (boto.ConnectionError, boto.ConnectionClosedError,
                        boto.HTTPClientError)):
        return "unreachable"
    return "rejected"


class AwsTgwClient(VendorClient):

    _client = None

    @property
    def _route_table(self):
        return self.connection.settings["route_table_id"]

    def _ec2(self):
        if self._client is None:
            import boto3
            from botocore.config import Config

            secrets = self.connection.secrets
            try:
                self._client = boto3.client(
                    "ec2",
                    region_name=self.connection.settings["region"],
                    aws_access_key_id=secrets["access_key_id"],
                    aws_secret_access_key=secrets["secret_access_key"],
                    verify=self.verify_tls,
                    # No automatic resend: a change whose reply was lost would then
                    # come back as "already exists"
                    config=Config(connect_timeout=10, read_timeout=20,
                                  retries={"total_max_attempts": 1, "mode": "standard"}))
            except Exception as exc:
                raise DeviceError("config", "Invalid AWS credentials or region: "
                                            f"{type(exc).__name__}") from exc
        return self._client

    def _call(self, operation, **kwargs):
        """One API call; only throttled requests, which AWS did not run, are repeated.

        A ``DeviceError`` it raises has ``refused`` set when AWS answered that it
        did not make the change.
        """
        method = getattr(self._ec2(), operation)
        for attempt in range(len(THROTTLE_DELAYS) + 1):
            try:
                return method(**kwargs)
            except Exception as exc:
                response = getattr(exc, "response", None) or {}
                code = response.get("Error", {}).get("Code", "")
                if code in _THROTTLE_CODES and attempt < len(THROTTLE_DELAYS):
                    time.sleep(THROTTLE_DELAYS[attempt])
                    continue
                message = f"{code}: {response.get('Error', {}).get('Message', '')}" \
                    if code else type(exc).__name__
                for secret in self.connection.secrets.values():
                    message = message.replace(str(secret), "***")
                error = DeviceError(_kind(exc), f"{operation}: {message[:300]}")
                status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                error.refused = bool(code) and (status or 400) < 500
                raise error from exc

    def _pages(self, operation, key, **kwargs):
        """Every item of a ``NextToken`` listing."""
        items, seen = [], set()
        for _ in range(MAX_PAGES):
            reply = self._call(operation, **kwargs)
            items += _items(reply, key, "list")
            token = reply.get("NextToken")
            if not token:
                return items, reply
            if token in seen:
                raise _incomplete("list: the same page token was repeated")
            seen.add(token)
            kwargs["NextToken"] = token
        raise _incomplete("list: too many pages")

    def check(self):
        tables = _items(self._call("describe_transit_gateway_route_tables",
                                   TransitGatewayRouteTableIds=[self._route_table]),
                        "TransitGatewayRouteTables", "route table")
        if [t.get("TransitGatewayRouteTableId") for t in tables] != [self._route_table] \
                or tables[0].get("State") != "available":
            raise DeviceError("config", "The transit gateway route table is not available.")

    def probe(self):
        return probe_cloud(self.check, _kind)

    # ── Routes ──

    def _routes(self):
        """``{network string: route}`` of the whole table, deleted routes left out."""
        items, last = self._pages(
            "search_transit_gateway_routes", "Routes",
            TransitGatewayRouteTableId=self._route_table, MaxResults=PAGE,
            Filters=[{"Name": "type", "Values": ["static", "propagated"]}])
        if last.get("AdditionalRoutesAvailable") is not False:
            raise _incomplete("route table: not every route was returned")
        routes = {}
        for item in items:
            if "State" not in item or "Type" not in item:
                raise _incomplete("route")
            cidr = item.get("DestinationCidrBlock")
            if not cidr:
                if item.get("PrefixListId"):
                    continue  # a prefix list reference has no CIDR of its own
                raise _incomplete("route")
            if item["State"] != "deleted":
                routes.setdefault(_network(cidr, "route"), []).append(item)
        return routes

    @staticmethod
    def _is_blackhole(item):
        return (item.get("Type") == "static" and item.get("State") == "blackhole"
                and not item.get("TransitGatewayAttachments"))

    def _table(self, routes, ledger):
        result = []
        for cidr, items in routes.items():
            for item in items:
                null = self._is_blackhole(item)
                result.append(Route(ipaddress.ip_network(cidr), null,
                                    null and cidr in ledger,
                                    FOREIGN_NOTE if null else f"{item['Type']} route"))
        return RouteTable(result)

    # ── Ledger ──

    def _wait(self, list_id, after=0):
        """The prefix list once its change has finished, with a version above *after*."""
        for _ in range(POLLS):
            lists = _items(self._call("describe_managed_prefix_lists",
                                      PrefixListIds=[list_id]), "PrefixLists", "prefix list")
            if len(lists) != 1 or "State" not in lists[0]:
                raise _incomplete("prefix list")
            state = lists[0]["State"]
            if state.endswith("-failed"):
                raise DeviceError("rejected", f"The ledger change failed: "
                                              f"{str(lists[0].get('StateMessage'))[:200]}")
            if state.endswith("-complete") and lists[0].get("Version", 0) > after:
                return lists[0]
            time.sleep(1)
        raise DeviceError("timeout", "The ledger prefix list change did not finish.")

    def _ledger(self):
        """The application's prefix lists for this route table, with their entries."""
        found, _ = self._pages("describe_managed_prefix_lists", "PrefixLists", MaxResults=100)
        ledger = []
        for item in found:
            tags = {t.get("Key"): t.get("Value") for t in item.get("Tags") or []}
            if tags.get(OWNER_TAG) != self._route_table:
                continue
            state = str(item.get("State"))
            if state.startswith("delete-") or state == "create-failed":
                continue
            if state.endswith("-in-progress"):
                item = self._wait(item["PrefixListId"])
            entries, _ = self._pages("get_managed_prefix_list_entries", "Entries",
                                     PrefixListId=item["PrefixListId"], MaxResults=100)
            if any(not e.get("Cidr") for e in entries):
                raise _incomplete("prefix list entry")
            ledger.append({
                "id": item["PrefixListId"], "family": item["AddressFamily"],
                "version": item["Version"], "room": item["MaxEntries"] - len(entries),
                "entries": {_network(e["Cidr"], "prefix list entry") for e in entries}})
        return sorted(ledger, key=lambda pl: pl["id"])

    def _modify(self, pl, **change):
        self._call("modify_managed_prefix_list", PrefixListId=pl["id"],
                   CurrentVersion=pl["version"], **change)
        pl["version"] = self._wait(pl["id"], pl["version"])["Version"]

    def _create_list(self, family, entries):
        reply = self._call(
            "create_managed_prefix_list", AddressFamily=family, MaxEntries=LEDGER_SIZE,
            PrefixListName=f"{OWNER_TAG} {self._route_table} {family}",
            Entries=[{"Cidr": e, "Description": OWNER_TAG} for e in entries],
            TagSpecifications=[{"ResourceType": "prefix-list", "Tags": [
                {"Key": OWNER_TAG, "Value": self._route_table}]}])
        list_id = (reply.get("PrefixList") or {}).get("PrefixListId")
        if not list_id:
            raise _incomplete("reply to the new prefix list")
        item = self._wait(list_id)
        return {"id": list_id, "family": family, "version": item["Version"],
                "room": LEDGER_SIZE - len(entries), "entries": set(entries)}

    def _record(self, ledger, entries, recorded):
        """Add *entries* to the ledger, putting each confirmed one in *recorded*."""
        for version, family in _FAMILIES.items():
            pending = [e for e in entries if (":" in e) == (version == 6)]
            while pending:
                pl = next((p for p in ledger if p["family"] == family and p["room"] > 0), None)
                batch = pending[:min(MODIFY_BATCH, pl["room"] if pl else MODIFY_BATCH)]
                if pl:
                    self._modify(pl, AddEntries=[
                        {"Cidr": e, "Description": OWNER_TAG} for e in batch])
                    pl["entries"].update(batch)
                    pl["room"] -= len(batch)
                else:
                    ledger.append(self._create_list(family, batch))
                recorded.update(batch)
                del pending[:len(batch)]

    def _unrecord(self, ledger, entries):
        for pl in ledger:
            held = sorted(pl["entries"] & set(entries))
            for start in range(0, len(held), MODIFY_BATCH):
                batch = held[start:start + MODIFY_BATCH]
                self._modify(pl, RemoveEntries=[{"Cidr": e} for e in batch])
                pl["entries"].difference_update(batch)
                pl["room"] += len(batch)

    def _try_unrecord(self, ledger, entries):
        """Tidy up; a left-over ledger entry is dealt with by a later call."""
        try:
            self._unrecord(ledger, entries)
        except DeviceError:
            pass

    @staticmethod
    def _recorded(ledger):
        return set().union(*(pl["entries"] for pl in ledger))

    def list_entries(self):
        recorded = self._recorded(self._ledger())
        return {cidr for cidr, items in self._routes().items()
                if cidr in recorded and any(map(self._is_blackhole, items))}

    # ── Changes ──

    def _read(self):
        """``(ledger, recorded CIDRs, routes, route table)``; raises before any write."""
        ledger = self._ledger()
        recorded = self._recorded(ledger)
        routes = self._routes()
        return ledger, recorded, routes, self._table(routes, recorded)

    @staticmethod
    def _changing(routes, entry):
        return any(item["State"] in CHANGING for item in routes.get(entry, []))

    def add_rules_bulk(self, ip_addresses):
        ledger, recorded, routes, table = self._read()
        results = {"success": [], "skipped": [], "failed": [], "notes": {}}
        create, stale = {}, set()  # create: CIDR -> the addresses that name it
        for ip in ip_addresses:
            entry = network(ip)
            if self._changing(routes, entry):
                results["failed"].append({"ip": ip, "error": (
                    "The route for this destination is still changing; try again.")})
                continue
            decision = classify_add(ipaddress.ip_network(entry), table)
            if decision.action == ADD:
                create.setdefault(entry, []).append(ip)
                continue
            if entry in recorded and not any(map(self._is_blackhole, routes.get(entry, []))):
                stale.add(entry)
            if decision.action == CONFLICT:
                results["failed"].append({"ip": ip, "error": (
                    f"A {decision.route.text} for this destination exists; it is not "
                    "replaced.")})
            else:
                results["skipped"].append(ip)
                if decision.route:
                    results["notes"][ip] = decision.route.text
        self._try_unrecord(ledger, stale)

        def fail(entry, error):
            results["failed"] += [{"ip": ip, "error": str(error)} for ip in create[entry]]

        added = set()  # ledger entries written by this call
        try:
            self._record(ledger, [e for e in create if e not in recorded], added)
        except DeviceError as error:
            if error.kind not in ("rejected", "capacity"):
                raise device_error(error.kind, str(error), results) from error
            for entry in [e for e in create if e not in recorded | added]:
                fail(entry, error)
                del create[entry]

        unused = set()  # entries of this call for which no route was made
        pending = list(create)
        while pending:
            entry = pending.pop(0)
            try:
                self._create_route(entry)
                results["success"] += create[entry]
            except DeviceError as error:
                if getattr(error, "refused", False):
                    unused.add(entry)
                if error.kind == "capacity":  # the rest would not fit either
                    for left in [entry, *pending]:
                        fail(left, error)
                    unused.update(pending)
                    break
                if error.kind in CALL_LEVEL:
                    self._try_unrecord(ledger, (unused | set(pending)) & added)
                    raise device_error(error.kind, str(error), results) from error
                fail(entry, error)
        self._try_unrecord(ledger, unused & added)
        return results

    def _create_route(self, entry):
        reply = self._call("create_transit_gateway_route", DestinationCidrBlock=entry,
                           TransitGatewayRouteTableId=self._route_table, Blackhole=True)
        route = reply.get("Route") or {}
        if not self._is_blackhole(route) \
                or _network(route.get("DestinationCidrBlock"), "route") != entry:
            raise DeviceError("rejected", "AWS did not confirm the blackhole route.")

    def _delete_route(self, entry):
        reply = self._call("delete_transit_gateway_route", DestinationCidrBlock=entry,
                           TransitGatewayRouteTableId=self._route_table)
        route = reply.get("Route") or {}
        if route.get("State") not in ("deleting", "deleted") \
                or _network(route.get("DestinationCidrBlock"), "route") != entry:
            raise DeviceError("rejected", "AWS did not confirm the route removal.")

    def remove_rules_bulk(self, ip_addresses):
        ledger, recorded, routes, table = self._read()
        results = {"success": [], "skipped": [], "failed": [], "notes": {}}
        delete, stale = {}, {}  # CIDR -> the addresses that name it
        for ip in ip_addresses:
            entry = network(ip)
            if self._changing(routes, entry):
                results["failed"].append({"ip": ip, "error": (
                    "The route for this destination is still changing; try again.")})
                continue
            decision = classify_remove(ipaddress.ip_network(entry), table)
            if decision.note:
                results["notes"][ip] = decision.note.text
            if decision.owned:
                delete.setdefault(entry, []).append(ip)
            elif entry in recorded:  # our route is gone or has been replaced
                stale.setdefault(entry, []).append(ip)
            else:
                results["skipped"].append(ip)

        deleted = []
        for entry, ips in delete.items():
            try:
                self._delete_route(entry)
                deleted.append(entry)
            except DeviceError as error:
                if error.kind in CALL_LEVEL:
                    raise device_error(error.kind, str(error), results) from error
                results["failed"] += [{"ip": ip, "error": str(error)} for ip in ips]

        # Confirmed only once the ledger no longer claims the CIDR: otherwise a
        # blackhole someone creates later would be taken for ours
        try:
            self._unrecord(ledger, [*deleted, *stale])
        except DeviceError as error:
            if error.kind in CALL_LEVEL:
                raise device_error(error.kind, str(error), results) from error
            results["failed"] += [{"ip": ip, "error": str(error)}
                                  for ips in [*(delete[e] for e in deleted), *stale.values()]
                                  for ip in ips]
        else:
            results["success"] += [ip for entry in deleted for ip in delete[entry]]
            results["skipped"] += [ip for ips in stale.values() for ip in ips]
        return results


SPEC = VendorSpec(
    device_type="aws_tgw",
    label="AWS Transit Gateway",
    summary="Blackhole routes in a transit gateway route table",
    api_name="Amazon EC2 API",
    doc_sources=(
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_SearchTransitGatewayRoutes.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTransitGatewayRoute.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTransitGatewayRoute.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyManagedPrefixList.html",
        "https://docs.aws.amazon.com/vpc/latest/tgw/transit-gateway-quotas.html",
        "https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html",
    ),
    block_methods=(
        # The quota is shared by all route tables of the transit gateway
        BlockMethod("null_route", "Blackhole routes", uses_object=False, limit=10000),
    ),
    create_client=AwsTgwClient,
    fields=(
        Field("region", "AWS region", required=True, fixed=True, placeholder="eu-west-1",
              pattern=r"[a-z]{2}(-[a-z]+)+-\d{1,2}"),
        Field("route_table_id", "Transit gateway route table ID", required=True, fixed=True,
              placeholder="tgw-rtb-0123456789abcdef0", pattern=r"tgw-rtb-[0-9a-f]{8,32}",
              help="The route table associated with the attachments to protect."),
        Field("access_key_id", "Access key ID", "password", secret=True, required=True,
              help="Needs the EC2 actions to search, create and delete transit gateway "
                   "routes, and to describe, create, tag and modify managed prefix lists."),
        Field("secret_access_key", "Secret access key", "password", secret=True,
              required=True),
    ),
    host=None,
    port=None,
    cloud=True,
    tls_optional=False,
    batch_size=100,
    supports_reconcile=True,
    icon="bi-cloud",
)
