"""AWS VPC route tables against a simulated EC2 API. No request leaves the process.

**Validates: Requirements 1.1, 1.3, 2.1, 2.2, 2.3, 2.4, 2.5**
"""

import boto3
import pytest
from botocore.exceptions import ClientError, ConnectionClosedError, ReadTimeoutError

from clients import vendors
from clients.errors import DeviceError
from clients.vendors import aws_vpc
from clients.vendors._client import Connection
from vendor_conformance import SimulatedDevice, VendorConformance

RTB, RTB2 = "rtb-0123456789abcdef0", "rtb-0fedcba9876543210"
ENI = "eni-0123456789abcdef0"
VPC = "vpc-0aaaaaaaaaaaaaaaa"
KEY = "AKIASIMULATEDKEY0001"
SECRET = "sim-secret-access-key-value"


def _error(code, status=400):
    return ClientError({"Error": {"Code": code, "Message": "refused"},
                        "ResponseMetadata": {"HTTPStatusCode": status}}, "Simulated")


def _route(cidr, origin="CreateRoute", state="active", **target):
    key = "DestinationIpv6CidrBlock" if ":" in cidr else "DestinationCidrBlock"
    return {key: cidr, "Origin": origin, "State": state, **target}


class VpcDevice(SimulatedDevice):
    """The EC2 calls the client makes, with the documented request rules."""

    route_limit = 500

    def __init__(self, tables=(RTB,)):
        self.eni = {"NetworkInterfaceId": ENI, "VpcId": VPC, "Status": "available",
                    "InterfaceType": "interface", "RequesterManaged": False,
                    "SourceDestCheck": True, "TagSet": [{"Key": aws_vpc.SINK_TAG}]}
        self.tables = {name: {r.get("DestinationCidrBlock") or r["DestinationIpv6CidrBlock"]: r
                              for r in (
            _route("10.0.0.0/16", "CreateRouteTable", GatewayId="local"),
            _route("2001:db8:ffff::/56", "CreateRouteTable", GatewayId="local"),
            _route("0.0.0.0/0", GatewayId="igw-1"),
            # Someone else's blackhole: a NAT gateway that was deleted
            _route("192.0.2.128/25", state="blackhole", NatGatewayId="nat-gone"))}
            for name in tables}
        self._foreign = {name: dict(routes) for name, routes in self.tables.items()}

    def install(self, monkeypatch):
        monkeypatch.setattr(boto3, "client", self._connect)

    def _connect(self, service, **kwargs):
        assert service == "ec2" and kwargs["verify"] is True
        assert kwargs["config"].retries["total_max_attempts"] == 1
        self.credentials = (kwargs["aws_access_key_id"], kwargs["aws_secret_access_key"])
        return self

    def __getattr__(self, name):
        handler = getattr(type(self), f"_{name}", None)
        if handler is None:
            raise AttributeError(name)

        def call(**kwargs):
            write = name.startswith(("create_", "delete_"))
            self.writes += write
            mode = self.fault_for("write" if write else "read")
            if mode == "unauthorized" or self.credentials != (KEY, SECRET):
                raise _error("AuthFailure", 401)
            if mode == "rejected":
                raise _error("InvalidParameterValue")
            if mode == "silent":
                raise ReadTimeoutError(endpoint_url="https://ec2.invalid")
            if mode == "dropped":
                raise ConnectionClosedError(endpoint_url="https://ec2.invalid")
            if mode == "garbled":
                return {}
            reply = handler(self, **kwargs)
            if mode == "lost":
                raise ConnectionClosedError(endpoint_url="https://ec2.invalid")
            return {**reply, "ResponseMetadata": {"HTTPStatusCode": 200}}

        return call

    def _describe_network_interfaces(self, NetworkInterfaceIds):
        if NetworkInterfaceIds != [self.eni["NetworkInterfaceId"]]:
            raise _error("InvalidNetworkInterfaceID.NotFound")
        return {"NetworkInterfaces": [dict(self.eni)]}

    def _describe_route_tables(self, RouteTableIds):
        if not set(RouteTableIds) <= set(self.tables):
            raise _error("InvalidRouteTableID.NotFound")
        return {"RouteTables": [
            {"RouteTableId": name, "VpcId": VPC, "Associations": [{"SubnetId": "subnet-1"}],
             "Routes": [dict(r) for r in self.tables[name].values()]}
            for name in RouteTableIds]}

    def _create_route(self, RouteTableId, NetworkInterfaceId, DestinationCidrBlock=None,
                      DestinationIpv6CidrBlock=None):
        cidr = DestinationCidrBlock or DestinationIpv6CidrBlock
        assert NetworkInterfaceId == ENI and (":" in cidr) == bool(DestinationIpv6CidrBlock)
        routes = self.tables[RouteTableId]
        if cidr in routes:
            raise _error("RouteAlreadyExists")
        static = [c for c, r in routes.items()
                  if r["Origin"] == "CreateRoute" and (":" in c) == (":" in cidr)]
        if len(static) >= self.route_limit:
            raise _error("RouteLimitExceeded")
        attached = self.eni["Status"] != "available"
        routes[cidr] = _route(cidr, state="active" if attached else "blackhole",
                              NetworkInterfaceId=ENI)
        return {"Return": True}

    def _delete_route(self, RouteTableId, DestinationCidrBlock=None,
                      DestinationIpv6CidrBlock=None):
        cidr = DestinationCidrBlock or DestinationIpv6CidrBlock
        if cidr not in self.tables[RouteTableId]:
            raise _error("InvalidRoute.NotFound")
        del self.tables[RouteTableId][cidr]
        return {}

    def _added(self, name):
        return {c for c, r in self.tables[name].items() if self._foreign[name].get(c) != r}

    def managed(self):
        return set.intersection(*map(self._added, self.tables))

    def unrelated(self):
        return {name: {c: self.tables[name].get(c) for c in routes}
                for name, routes in self._foreign.items()}


class TestAwsVpc(VendorConformance):
    device_type = "aws_vpc"
    settings = {"region": "eu-west-1", "route_table_ids": RTB,
                "network_interface_id": ENI}
    secrets = {"access_key_id": KEY, "secret_access_key": SECRET}

    def make_device(self, spec, block_method):
        return VpcDevice()


def _sim(monkeypatch, *tables):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    device = VpcDevice(tables or (RTB,))
    device.install(monkeypatch)
    return device


def _client(tables=RTB):
    return aws_vpc.SPEC.create_client(Connection(
        hostname="vpc", block_method="null_route",
        settings={**TestAwsVpc.settings, "route_table_ids": tables},
        secrets=dict(TestAwsVpc.secrets)))


def test_local_reserved_and_other_routes_are_left_alone(monkeypatch):
    sim = _sim(monkeypatch)
    sim.tables[RTB]["203.0.113.5/32"] = sim._foreign[RTB]["203.0.113.5/32"] = _route(
        "203.0.113.5/32", "EnableVgwRoutePropagation", GatewayId="vgw-1")
    before = dict(sim.tables[RTB])
    refused = ["10.0.5.5", "10.0.0.0/16", "2001:db8:ffff::1", "169.254.169.254",
               "192.0.2.128/25", "0.0.0.0/0", "203.0.113.5"]
    result = _client().add_rules_bulk(refused)
    assert [f["ip"] for f in result["failed"]] == refused and sim.writes == 0
    result = _client().remove_rules_bulk(refused)
    assert result["success"] == [] and result["skipped"] == refused
    assert sim.tables[RTB] == before and sim.writes == 0
    result = _client().add_rules_bulk(["203.0.113.0/24"])
    assert result["success"] and "203.0.113.5/32" in result["notes"]["203.0.113.0/24"]


@pytest.mark.parametrize("change", [
    {"Status": "in-use", "Attachment": {"InstanceId": "i-1"}},
    {"TagSet": []},
    {"SourceDestCheck": False},
    {"RequesterManaged": True},
    {"VpcId": "vpc-other"},
])
def test_an_unfit_sink_interface_stops_every_add(monkeypatch, change):
    sim = _sim(monkeypatch)
    sim.eni.update(change)
    with pytest.raises(DeviceError) as raised:
        _client().add_rules_bulk(["203.0.113.9"])
    assert raised.value.kind == "config" and sim.writes == 0
    assert _client().probe().kind == "config"


def test_routes_can_be_removed_while_the_sink_is_attached(monkeypatch):
    sim = _sim(monkeypatch)
    _client().add_rules_bulk(["203.0.113.9"])
    sim.eni.update(Status="in-use", Attachment={"InstanceId": "i-1"})
    with pytest.raises(DeviceError):
        _client().list_entries()
    assert _client().remove_rules_bulk(["203.0.113.9"])["success"] == ["203.0.113.9"]
    assert sim.managed() == set()


def test_a_route_that_does_not_show_blackhole_is_not_confirmed(monkeypatch):
    sim = _sim(monkeypatch)

    def create_active(self, RouteTableId, NetworkInterfaceId, DestinationCidrBlock):
        self.tables[RouteTableId][DestinationCidrBlock] = _route(
            DestinationCidrBlock, NetworkInterfaceId=ENI)
        return {"Return": True}

    monkeypatch.setattr(VpcDevice, "_create_route", create_active)
    result = _client().add_rules_bulk(["203.0.113.9"])
    assert not result["success"] and result["failed"][0]["ip"] == "203.0.113.9"


def test_every_route_table_gets_the_route(monkeypatch):
    sim = _sim(monkeypatch, RTB, RTB2)
    both = f"{RTB}, {RTB2}"
    sim.route_limit = 3  # the default route and the stale NAT route already use two
    sim.tables[RTB2]["198.18.0.1/32"] = sim._foreign[RTB2]["198.18.0.1/32"] = _route(
        "198.18.0.1/32", GatewayId="igw-1")
    result = _client(both).add_rules_bulk(["203.0.113.1", "203.0.113.2", "2001:db8::1"])
    # the second table is full for IPv4 only, so nothing counts as blocked there
    assert result["success"] == ["2001:db8::1"]
    assert [f["ip"] for f in result["failed"]] == ["203.0.113.1", "203.0.113.2"]
    assert _client(both).list_entries() == {"2001:db8::1/128"}
    sim.route_limit = 500
    assert _client(both).add_rules_bulk(["203.0.113.1"])["success"] == ["203.0.113.1"]
    ips = ["203.0.113.1", "203.0.113.2", "2001:db8::1"]
    result = _client(both).remove_rules_bulk(ips)
    assert result["success"] == [ips[0], ips[2]] and result["skipped"] == [ips[1]]
    assert all(not sim._added(name) for name in sim.tables)


def test_spec():
    spec = vendors.get("aws_vpc")
    assert spec.label == "AWS VPC Route Table" and spec.cloud and spec.host is None
    assert spec.limit_for("null_route") == 500
    assert spec.logo_files() == ("aws_vpc.svg", "aws_vpc-dark.svg")
