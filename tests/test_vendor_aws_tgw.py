"""AWS Transit Gateway against a simulated EC2 API. No request leaves the process.

**Validates: Requirements 1.1, 2.1, 2.2, 2.3, 2.4, 2.5**
"""

import boto3
import pytest
from botocore.exceptions import ClientError, ConnectionClosedError, ReadTimeoutError

from clients import vendors
from clients.errors import DeviceError
from clients.vendors import aws_tgw
from clients.vendors._client import Connection
from vendor_conformance import SimulatedDevice, VendorConformance

RTB = "tgw-rtb-0123456789abcdef0"
KEY = "AKIASIMULATEDKEY0001"
SECRET = "sim-secret-access-key-value"


def _error(code, status=400):
    return ClientError({"Error": {"Code": code, "Message": "refused"},
                        "ResponseMetadata": {"HTTPStatusCode": status}}, "Simulated")


def _page(items, kwargs, key, size):
    start = int(kwargs.get("NextToken") or 0)
    end = start + min(size, kwargs.get("MaxResults", size))
    reply = {key: items[start:end]}
    if end < len(items):
        reply["NextToken"] = str(end)
    return reply


def _route(cidr, kind="static", state="blackhole", attachment=None):
    route = {"DestinationCidrBlock": cidr, "Type": kind, "State": state}
    if attachment:
        route["TransitGatewayAttachments"] = [{"TransitGatewayAttachmentId": attachment}]
    return route


class TgwDevice(SimulatedDevice):
    """The EC2 calls the client makes, with the documented request rules."""

    route_limit = 10_000
    more_without_token = False

    def __init__(self):
        self.routes = {r["DestinationCidrBlock"]: r for r in (
            _route("10.0.0.0/16", "propagated", "active", "tgw-attach-vpc"),
            _route("192.0.2.0/24", state="active", attachment="tgw-attach-vpn"),
            _route("192.0.2.128/25"),  # someone else's blackhole
            _route("172.16.0.0/12", attachment="tgw-attach-gone"))}
        # Someone else's list that names one of the addresses used in the tests
        self.lists = {"pl-0": self._list({"Team": "network"}, ["192.0.2.1/32"], "IPv4", 10)}
        self._foreign = dict(self.routes)

    @staticmethod
    def _list(tags, entries, family, maximum):
        return {"tags": tags, "entries": set(entries), "family": family,
                "max": maximum, "version": 1, "state": "create-complete", "polls": 0}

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
            write = name.startswith(("create_", "modify_", "delete_"))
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
            return reply

        return call

    def _describe_transit_gateway_route_tables(self, TransitGatewayRouteTableIds):
        assert TransitGatewayRouteTableIds == [RTB]
        return {"TransitGatewayRouteTables": [
            {"TransitGatewayRouteTableId": RTB, "State": "available"}]}

    def _search_transit_gateway_routes(self, TransitGatewayRouteTableId, Filters,
                                       MaxResults, NextToken=None):
        assert TransitGatewayRouteTableId == RTB and Filters and 5 <= MaxResults <= 1000
        reply = _page(list(self.routes.values()),
                      {"NextToken": NextToken, "MaxResults": MaxResults}, "Routes", 1000)
        reply["AdditionalRoutesAvailable"] = "NextToken" in reply or self.more_without_token
        return reply

    def _create_transit_gateway_route(self, DestinationCidrBlock, TransitGatewayRouteTableId,
                                      Blackhole):
        assert TransitGatewayRouteTableId == RTB and Blackhole is True
        held = self.routes.get(DestinationCidrBlock)
        if held and held["Type"] == "static":
            raise _error("RouteAlreadyExists")
        if len(self.routes) >= self.route_limit:
            raise _error("RouteLimitExceeded")
        self.routes[DestinationCidrBlock] = _route(DestinationCidrBlock)
        return {"Route": dict(self.routes[DestinationCidrBlock])}

    def _delete_transit_gateway_route(self, DestinationCidrBlock, TransitGatewayRouteTableId):
        assert TransitGatewayRouteTableId == RTB
        if DestinationCidrBlock not in self.routes:
            raise _error("InvalidRoute.NotFound")
        route = self.routes.pop(DestinationCidrBlock)
        return {"Route": {**route, "State": "deleted"}}

    def _described(self, list_id):
        item = self.lists[list_id]
        return {"PrefixListId": list_id, "AddressFamily": item["family"],
                "State": item["state"], "Version": item["version"], "MaxEntries": item["max"],
                "Tags": [{"Key": k, "Value": v} for k, v in item["tags"].items()]}

    def _describe_managed_prefix_lists(self, PrefixListIds=None, **page):
        if PrefixListIds:
            for list_id in PrefixListIds:  # an asynchronous change finishes on the 2nd look
                item = self.lists[list_id]
                item["polls"] += 1
                if item["polls"] > 1:
                    item["state"] = item["state"].replace("in-progress", "complete")
            return {"PrefixLists": [self._described(i) for i in PrefixListIds]}
        return _page([self._described(i) for i in self.lists], page, "PrefixLists", 2)

    def _get_managed_prefix_list_entries(self, PrefixListId, **page):
        entries = [{"Cidr": c} for c in sorted(self.lists[PrefixListId]["entries"])]
        return _page(entries, page, "Entries", 100)

    def _create_managed_prefix_list(self, AddressFamily, MaxEntries, PrefixListName,
                                    Entries, TagSpecifications):
        assert len(Entries) <= 100 and len(Entries) <= MaxEntries
        list_id = f"pl-{len(self.lists)}"
        tags = {t["Key"]: t["Value"] for t in TagSpecifications[0]["Tags"]}
        self.lists[list_id] = self._list(tags, [e["Cidr"] for e in Entries],
                                         AddressFamily, MaxEntries)
        self.lists[list_id]["state"] = "create-in-progress"
        return {"PrefixList": self._described(list_id)}

    def _modify_managed_prefix_list(self, PrefixListId, CurrentVersion,
                                    AddEntries=(), RemoveEntries=()):
        item = self.lists[PrefixListId]
        assert item["tags"].get(aws_tgw.OWNER_TAG) == RTB, "changed someone else's list"
        assert len(AddEntries) <= 100 and len(RemoveEntries) <= 100
        if item["state"].endswith("in-progress"):
            raise _error("IncorrectState")
        if CurrentVersion != item["version"]:
            raise _error("PrefixListVersionMismatch")
        entries = (item["entries"] | {e["Cidr"] for e in AddEntries}) \
            - {e["Cidr"] for e in RemoveEntries}
        if len(entries) > item["max"]:
            raise _error("PrefixListMaxEntriesExceeded")
        item.update(entries=entries, version=item["version"] + 1,
                    state="modify-in-progress", polls=0)
        return {"PrefixList": self._described(PrefixListId)}

    def ledger(self):
        return set().union(*(p["entries"] for p in self.lists.values()
                             if p["tags"].get(aws_tgw.OWNER_TAG) == RTB))

    def managed(self):
        return {c for c, r in self.routes.items() if self._foreign.get(c) != r}

    def unrelated(self):
        return ({c: self.routes.get(c) for c in self._foreign},
                sorted(self.lists["pl-0"]["entries"]))


class TestAwsTgw(VendorConformance):
    device_type = "aws_tgw"
    settings = {"region": "eu-west-1", "route_table_id": RTB}
    secrets = {"access_key_id": KEY, "secret_access_key": SECRET}

    def make_device(self, spec, block_method):
        return TgwDevice()


@pytest.fixture
def sim(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    device = TgwDevice()
    device.install(monkeypatch)
    return device


def _client():
    return aws_tgw.SPEC.create_client(Connection(
        hostname="tgw", block_method="null_route",
        settings=dict(TestAwsTgw.settings), secrets=dict(TestAwsTgw.secrets)))


def test_routes_of_other_people_are_never_deleted_or_replaced(sim):
    sim.routes["198.51.100.7/32"] = _route("198.51.100.7/32", "propagated", "active", "a")
    before = dict(sim.routes)
    forwarding = ["192.0.2.0/24", "172.16.0.0/12", "198.51.100.7"]
    result = _client().add_rules_bulk(forwarding + ["192.0.2.128/25", "192.0.2.200"])
    assert [f["ip"] for f in result["failed"]] == forwarding
    assert result["skipped"] == ["192.0.2.128/25", "192.0.2.200"]  # already dropped
    assert set(result["notes"]) == {"192.0.2.128/25", "192.0.2.200"}
    result = _client().remove_rules_bulk(forwarding + ["192.0.2.128/25"])
    assert result["success"] == [] and len(result["skipped"]) == 4
    assert sim.routes == before and sim.ledger() == set()


def test_a_route_that_replaced_ours_is_left_alone(sim):
    _client().add_rules_bulk(["203.0.113.9"])
    theirs = _route("203.0.113.9/32", state="active", attachment="tgw-attach-vpn")
    sim.routes["203.0.113.9/32"] = theirs
    assert _client().list_entries() == set()
    assert _client().remove_rules_bulk(["203.0.113.9"])["skipped"] == ["203.0.113.9"]
    assert sim.routes["203.0.113.9/32"] == theirs and sim.ledger() == set()


def test_every_page_is_read_and_ledger_lists_are_added_when_full(sim, monkeypatch):
    monkeypatch.setattr(aws_tgw, "LEDGER_SIZE", 150)
    for n in range(1100):  # pushes the application's routes to the second page
        cidr = f"10.{n // 256 + 1}.{n % 256}.1/32"
        sim.routes[cidr] = sim._foreign[cidr] = _route(cidr, "propagated", "active", "a")
    ips = [f"100.64.{n // 256}.{n % 256}" for n in range(320)]
    assert _client().add_rules_bulk(ips)["success"] == ips
    assert sorted(len(p["entries"]) for i, p in sim.lists.items() if i != "pl-0") == [20, 150, 150]
    assert len(_client().list_entries()) == 320
    assert _client().remove_rules_bulk(ips)["success"] == ips
    assert sim.managed() == set() and sim.ledger() == set()


def test_a_table_that_cannot_be_read_completely_is_not_changed(sim):
    sim.more_without_token = True
    with pytest.raises(DeviceError, match="not every route"):
        _client().add_rules_bulk(["203.0.113.9"])
    assert sim.writes == 0


def test_addresses_over_the_route_quota_are_reported(sim):
    sim.route_limit = len(sim.routes) + 1
    result = _client().add_rules_bulk(["203.0.113.1", "203.0.113.2", "203.0.113.3"])
    assert result["success"] == ["203.0.113.1"]
    assert [f["ip"] for f in result["failed"]] == ["203.0.113.2", "203.0.113.3"]
    assert sim.ledger() == {"203.0.113.1/32"}


def test_a_route_whose_reply_was_lost_stays_ours(sim):
    sim.fail("lost", "write", after=1)  # the ledger write works, the route reply is lost
    with pytest.raises(DeviceError) as raised:
        _client().add_rules_bulk(["203.0.113.9"])
    assert raised.value.kind == "unreachable"
    sim.heal()
    assert _client().add_rules_bulk(["203.0.113.9"])["skipped"] == ["203.0.113.9"]
    assert _client().remove_rules_bulk(["203.0.113.9"])["success"] == ["203.0.113.9"]
    assert sim.managed() == set()


def test_spec():
    spec = vendors.get("aws_tgw")
    assert spec.cloud and spec.host is None and spec.limit_for("null_route") == 10000
    assert spec.logo_files() == ("aws_tgw.svg", "aws_tgw-dark.svg")
