"""AWS VPC route table client: null routes to a network interface nothing is attached to.

VPC route tables have no blackhole target: ``CreateRoute`` has no such parameter
(unlike ``CreateTransitGatewayRoute``). The drop target is therefore a **sink
interface**, a network interface that is attached to nothing. ``CreateRoute``
accepts it as ``NetworkInterfaceId`` and the route then has the state
``blackhole``, which AWS defines as "the route's target isn't available":

- The AWS Terraform provider's acceptance tests create IPv4, IPv6 and prefix
  list routes to an unattached interface on real AWS and assert the state
  ``blackhole`` (``TestAccVPCRoute_IPv4ToNetworkInterface_unattached``,
  ``..._IPv6ToNetworkInterface_unattached``).
- AWS documents for network interface routes (Outposts local gateway tables)
  that the route is ``active`` only while the interface is attached to a running
  instance, and ``blackhole`` otherwise.

No VPC page found says in those words that packets are discarded, and this
module has not been run against AWS. After the first block, test one address
(VPC Flow Logs or a connection attempt).

Setup by the administrator, once per device entry:

1. Create a network interface in any subnet of the VPC (for IPv6 blocks, a
   subnet that has an IPv6 CIDR block, as in the tests above), tagged with the
   key ``ip-active-response``::

       aws ec2 create-network-interface --subnet-id subnet-... \\
         --description "IP Active Response null route sink" \\
         --tag-specifications "ResourceType=network-interface,Tags=[{Key=ip-active-response,Value=sink}]"

2. Never attach it to anything, and use it for nothing else: every route created
   with ``CreateRoute`` that targets it is taken to be the application's.
3. Enter the route table IDs, the interface ID and an IAM access key.

Before any add, the application reads the interface and refuses to work unless
it is tagged, ``available`` (not attached), of type ``interface``, not
requester managed, has source/destination checking on (an instance it is wrongly
attached to then discards other addresses' packets) and is in the VPC of every
route table. A removal needs only the tag and the VPC.

Endpoints (EC2 API, through boto3):

- ``DescribeRouteTables`` with ``RouteTableIds``; each table lists its routes.
- ``DescribeNetworkInterfaces`` with ``NetworkInterfaceIds``.
- ``CreateRoute`` with ``DestinationCidrBlock`` or
  ``DestinationIpv6CidrBlock`` and ``NetworkInterfaceId``. The tables are read
  again afterwards: a block is confirmed only if the route shows ``blackhole``.
- ``DeleteRoute`` by exact destination. ``ReplaceRoute`` is never called.

Authentication: an IAM access key (Signature Version 4). Permissions:
``ec2:DescribeRouteTables``, ``ec2:DescribeNetworkInterfaces``,
``ec2:CreateRoute`` and ``ec2:DeleteRoute``. It needs no permission to create,
attach or tag interfaces.

Limits: 500 non-propagated routes per route table (adjustable to 1,000),
counted separately for IPv4 and IPv6 and shared with the table's other routes.
Addresses AWS refuses with ``RouteLimitExceeded`` are reported as failed.

What cannot be blocked:

- An address inside one of the VPC's own CIDR blocks. AWS accepts a route more
  specific than the local route only for the exact CIDR of a subnet, and that
  would cut the whole subnet off, so the application refuses all of them. Use a
  network ACL or security group there.
- 169.254.168.0/22 and fd00:ec2::/32, which AWS reserves.
- Gateway (edge associated) route tables are refused.

A route drops traffic *leaving* the subnets associated with the table towards
the address. Packets from the address still arrive; the replies are dropped.
A more specific route inside a blocked range still applies (including entries of
a prefix list route, which are not read). An existing route for the same
destination, static or propagated, is never replaced: that address is reported
as failed and no table is changed for it.

Ownership: ``Origin`` is ``CreateRoute`` and the target is the sink interface.
Nothing else is deleted. ``DeleteRoute`` takes no condition, so a route that
somebody swaps in between the read and the delete would be removed.

With several route tables an address counts as blocked only when every table
has the route.

Sources:
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateRoute.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteRoute.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateNetworkInterface.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Route.html
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html
https://docs.aws.amazon.com/vpc/latest/userguide/route-tables-priority.html
https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html
https://docs.aws.amazon.com/outposts/latest/network-userguide/manage-lgw-routes.html
https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/ec2/vpc_route_test.go
Checked: 2027-01-02
Logo: the AWS logo of the aws_waf type (github.com/gilbarbara/logos, CC0);
AWS trademark.
"""

import ipaddress
import re
import time

from clients.cloud_errors import CALL_LEVEL, device_error
from clients.errors import DeviceError
from clients.vendors import BlockMethod, Field, VendorSpec
from clients.vendors._client import network
from clients.vendors.aws_tgw import AwsTgwClient  # boto3 session, error kinds, probe

SINK_TAG = "ip-active-response"  # tag key the administrator puts on the sink interface
ROUTE_LIMIT = 500  # default quota per route table and IP family
CONFIRM_READS = 3  # reads of the tables before a new route counts as unconfirmed
RESERVED = tuple(map(ipaddress.ip_network, ("169.254.168.0/22", "fd00:ec2::/32")))
_TABLE_ID = r"rtb-[0-9a-f]{8,32}"


def _incomplete(what):
    return DeviceError("rejected", f"AWS sent an incomplete {what}.")


def _within(inner, outer):
    return inner.version == outer.version and inner.subnet_of(outer)


def _family(entry):
    return 6 if ":" in entry else 4


class AwsVpcClient(AwsTgwClient):

    @property
    def _sink_id(self):
        return self.connection.settings["network_interface_id"]

    @property
    def _table_ids(self):
        return list(dict.fromkeys(
            re.findall(_TABLE_ID, self.connection.settings["route_table_ids"])))

    # ── Reads ──

    def _sink(self, unattached=True):
        """The VPC of the sink interface; ``config`` if it is unfit as a drop target."""
        try:
            reply = self._call("describe_network_interfaces",
                               NetworkInterfaceIds=[self._sink_id])
        except DeviceError as error:
            if "InvalidNetworkInterface" in str(error):
                raise DeviceError("config", str(error)) from error
            raise
        found = reply.get("NetworkInterfaces")
        if not isinstance(found, list) or len(found) != 1 \
                or found[0].get("NetworkInterfaceId") != self._sink_id:
            raise _incomplete("network interface")
        item = found[0]
        if any(key not in item for key in
               ("Status", "VpcId", "InterfaceType", "RequesterManaged", "SourceDestCheck")):
            raise _incomplete("network interface")
        if SINK_TAG not in {t.get("Key") for t in item.get("TagSet") or []}:
            raise DeviceError("config", f"The network interface has no '{SINK_TAG}' tag, "
                                        "so it is not dedicated to this application.")
        if unattached:
            if item["Status"] != "available" or item.get("Attachment"):
                raise DeviceError("config", (
                    "The sink network interface is attached or not available, so routes "
                    "to it may forward traffic instead of dropping it. Detach it."))
            if item["InterfaceType"] != "interface" or item["RequesterManaged"] is not False \
                    or item["SourceDestCheck"] is not True:
                raise DeviceError("config", (
                    "The sink must be an ordinary network interface of your own with "
                    "source/destination checking on."))
        return item["VpcId"]

    def _tables(self, vpc):
        """``{table ID: (local networks, {destination: [routes]})}`` for every table."""
        wanted = self._table_ids
        items, _ = self._pages("describe_route_tables", "RouteTables",
                               RouteTableIds=wanted)
        if sorted(str(t.get("RouteTableId")) for t in items) != sorted(wanted):
            raise _incomplete("list of route tables")
        tables = {}
        for table in items:
            name = table["RouteTableId"]
            if table.get("VpcId") != vpc:
                raise DeviceError("config", f"{name} is not in the VPC of the sink interface.")
            if any(a.get("GatewayId") for a in table.get("Associations") or []):
                raise DeviceError("config", f"{name} is a gateway route table, which is "
                                            "not supported.")
            local, routes = [], {}
            for item in table.get("Routes") or []:
                cidr = item.get("DestinationCidrBlock") or item.get("DestinationIpv6CidrBlock")
                if "State" not in item or "Origin" not in item:
                    raise _incomplete("route")
                if not cidr:
                    if item.get("DestinationPrefixListId"):
                        continue
                    raise _incomplete("route")
                try:
                    cidr = network(cidr)
                except ValueError:
                    raise _incomplete("route") from None
                if item["Origin"] == "CreateRouteTable" or item.get("GatewayId") == "local":
                    local.append(ipaddress.ip_network(cidr))
                routes.setdefault(cidr, []).append(item)
            if not local:  # every VPC route table has a local route
                raise _incomplete(f"route list of {name}")
            tables[name] = (local, routes)
        return tables

    def check(self):
        self._tables(self._sink())

    def _ours(self, item):
        return (item.get("Origin") == "CreateRoute"
                and item.get("NetworkInterfaceId") == self._sink_id)

    def _in_force(self, routes, entry):
        held = routes.get(entry, [])
        return bool(held) and all(self._ours(r) and r["State"] == "blackhole" for r in held)

    def list_entries(self):
        tables = self._tables(self._sink())
        return set.intersection(*(
            {entry for entry in routes if self._in_force(routes, entry)}
            for _, routes in tables.values()))

    # ── Changes ──

    def _refusal(self, entry, tables):
        """Why *entry* cannot be blocked in all tables, or None."""
        target = ipaddress.ip_network(entry)
        if any(_within(target, reserved) for reserved in RESERVED):
            return "AWS reserves this range; it cannot be routed."
        for name, (local, routes) in tables.items():
            if any(_within(target, block) for block in local):
                return ("The address is inside the VPC's own CIDR block, where a route "
                        "cannot block it safely; use a network ACL or security group.")
            for item in routes.get(entry, []):
                if not self._ours(item):
                    return (f"{name} already has a route for this destination; it is not "
                            "replaced.")
                if item["State"] != "blackhole":
                    return f"The route in {name} does not drop traffic (state {item['State']})."
        return None

    def _note(self, entry, tables):
        target = ipaddress.ip_network(entry)
        for name, (_, routes) in tables.items():
            for cidr, items in routes.items():
                other = ipaddress.ip_network(cidr)
                if other != target and _within(other, target) \
                        and not all(map(self._ours, items)):
                    return (f"the more specific route {cidr} in {name} still carries part "
                            "of this range")
        return None

    def _create_route(self, table_id, entry):
        key = "DestinationIpv6CidrBlock" if _family(entry) == 6 else "DestinationCidrBlock"
        reply = self._call("create_route", RouteTableId=table_id,
                           NetworkInterfaceId=self._sink_id, **{key: entry})
        if reply.get("Return") is not True:
            raise DeviceError("rejected", "AWS did not confirm the route.")

    def _delete_route(self, table_id, entry):
        key = "DestinationIpv6CidrBlock" if _family(entry) == 6 else "DestinationCidrBlock"
        try:
            reply = self._call("delete_route", RouteTableId=table_id, **{key: entry})
        except DeviceError as error:
            if "InvalidRoute.NotFound" in str(error):
                return
            raise
        if (reply.get("ResponseMetadata") or {}).get("HTTPStatusCode") != 200:
            raise DeviceError("rejected", "AWS did not confirm the route removal.")

    def add_rules_bulk(self, ip_addresses):
        vpc = self._sink()
        tables = self._tables(vpc)
        results = {"success": [], "skipped": [], "failed": [], "notes": {}}

        def fail(ips, error):
            results["failed"] += [{"ip": ip, "error": str(error)} for ip in ips]

        wanted = {}  # destination -> the addresses that name it
        for ip in ip_addresses:
            wanted.setdefault(network(ip), []).append(ip)
        create = {}  # destination -> the tables that lack the route
        for entry, ips in wanted.items():
            refusal = self._refusal(entry, tables)
            if refusal:
                fail(ips, refusal)
                continue
            note = self._note(entry, tables)
            if note:
                results["notes"].update(dict.fromkeys(ips, note))
            missing = [t for t, (_, routes) in tables.items() if entry not in routes]
            if missing:
                create[entry] = missing
            else:
                results["skipped"] += ips

        full = {}  # (table, IP family) -> the quota error AWS gave
        errors, written = {}, []
        for entry, missing in create.items():
            for table_id in missing:
                slot = (table_id, _family(entry))
                if slot in full:
                    errors[entry] = full[slot]
                    continue
                try:
                    self._create_route(table_id, entry)
                    written.append(entry)
                except DeviceError as error:
                    if error.kind in CALL_LEVEL:
                        raise device_error(error.kind, str(error), results) from error
                    errors[entry] = f"{table_id}: {error}"
                    if error.kind == "capacity":  # the rest of this family does not fit
                        full[slot] = errors[entry]

        # Confirmed only once every table shows the route as blackhole
        pending = {e for e in written if e not in errors}
        for attempt in range(CONFIRM_READS):
            if not pending:
                break
            if attempt:
                time.sleep(1)
            try:
                tables = self._tables(vpc)
            except DeviceError as error:
                raise device_error(error.kind, str(error), results) from error
            pending = {e for e in pending if not all(
                self._in_force(routes, e) for _, routes in tables.values())}
        for entry in create:
            if entry in errors:
                fail(wanted[entry], errors[entry])
            elif entry in pending:
                fail(wanted[entry], "AWS does not show the route as blackhole yet; try again.")
            else:
                results["success"] += wanted[entry]
        return results

    def remove_rules_bulk(self, ip_addresses):
        # An attached sink does not stop a removal
        tables = self._tables(self._sink(unattached=False))
        results = {"success": [], "skipped": [], "failed": [], "notes": {}}
        wanted = {}
        for ip in ip_addresses:
            wanted.setdefault(network(ip), []).append(ip)
        for entry, ips in wanted.items():
            held = {t: routes[entry] for t, (_, routes) in tables.items() if entry in routes}
            if any(not self._ours(r) for items in held.values() for r in items):
                results["notes"].update(dict.fromkeys(
                    ips, "a route this application did not create remains for this address"))
            owned = [t for t, items in held.items() if any(map(self._ours, items))]
            errors = []
            for table_id in owned:
                try:
                    self._delete_route(table_id, entry)
                except DeviceError as error:
                    if error.kind in CALL_LEVEL:
                        raise device_error(error.kind, str(error), results) from error
                    errors.append(f"{table_id}: {error}")
            if errors:
                results["failed"] += [{"ip": ip, "error": errors[0]} for ip in ips]
            else:
                results["success" if owned else "skipped"] += ips
        return results


SPEC = VendorSpec(
    device_type="aws_vpc",
    label="AWS VPC Route Table",
    summary="Null routes in VPC route tables, to an unattached network interface",
    api_name="Amazon EC2 API",
    doc_sources=(
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateRoute.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteRoute.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html",
        "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Route.html",
        "https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html",
        "https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html",
    ),
    block_methods=(
        BlockMethod("null_route", "Null routes", uses_object=False, limit=ROUTE_LIMIT),
    ),
    create_client=AwsVpcClient,
    fields=(
        Field("region", "AWS region", required=True, fixed=True, placeholder="eu-west-1",
              pattern=r"[a-z]{2}(-[a-z]+)+-\d{1,2}"),
        Field("route_table_ids", "Route table IDs", required=True, fixed=True, many=True,
              placeholder="rtb-0123456789abcdef0, rtb-...",
              pattern=rf"{_TABLE_ID}([ ,]+{_TABLE_ID})*",
              help="Route tables of one VPC, separated by commas."),
        Field("network_interface_id", "Sink network interface ID", required=True,
              fixed=True, placeholder="eni-0123456789abcdef0",
              pattern=r"eni-[0-9a-f]{8,32}",
              help="An interface you create in the same VPC, tag with the key "
                   "ip-active-response and never attach. Routes to it drop the traffic."),
        Field("access_key_id", "Access key ID", "password", secret=True, required=True,
              help="Needs ec2:DescribeRouteTables, ec2:DescribeNetworkInterfaces, "
                   "ec2:CreateRoute and ec2:DeleteRoute."),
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
