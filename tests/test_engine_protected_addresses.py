"""Protected_Addresses of a device (task 22.1, Requirement 22.6)."""
import logging

from hypothesis import given, settings, strategies as st

from clients import linux_client
from clients.errors import DeviceError
from services import lockout
from tests.engine_fakes import add_device, make_db, query


def test_split_skips_entries_covering_a_protected_address():
    protected = [{"kind": "gateway", "address": "172.22.64.1"}, "2001:db8::1"]
    ips = ["172.22.64.0/24", "203.0.113.5", "2001:db8::/64", "172.22.64.1/32", "junk"]
    allowed, skipped = lockout.split(ips, protected)
    assert allowed == ["203.0.113.5", "junk"]
    assert skipped == [("172.22.64.0/24", "172.22.64.1"),
                       ("2001:db8::/64", "2001:db8::1"),
                       ("172.22.64.1/32", "172.22.64.1")]


@settings(max_examples=50, deadline=None)
@given(st.ip_addresses(), st.data())
def test_split_skips_every_network_holding_the_address(address, data):
    prefix = data.draw(st.integers(0, address.max_prefixlen))
    entry = f"{address}/{prefix}"
    assert lockout.split([entry], [str(address)]) == ([], [(entry, str(lockout._address(address)))]) \
        or getattr(address, "ipv4_mapped", None) is not None


def test_parse_gateways():
    assert linux_client._parse_gateways(
        "default via 172.22.64.1 dev eth0 proto dhcp\n"
        "default \n\tnexthop via fe80::1 dev eth1 weight 1\n"
        "default dev wg0 scope link\n") == ["172.22.64.1", "fe80::1"]
    assert linux_client._parse_gateways("") == []
    assert linux_client._parse_gateways("Kernel IP routing table") is None


def test_unrecognized_output_warns_once(monkeypatch, caplog):
    client = linux_client.LinuxClient("warn.invalid", 22, "root")
    monkeypatch.setattr(linux_client, "_warned", set())
    with caplog.at_level(logging.WARNING, logger=linux_client.__name__):
        client._warn_unrecognized("ip route show default")
        client._warn_unrecognized("ip route show default")
    assert len(caplog.records) == 1


class Reader:
    """A client whose reads return or raise what the test sets."""

    def __init__(self, source, gateway):
        self.source, self.gateway = source, gateway

    def __call__(self, device):
        return self

    def source_addresses(self):
        return self.source

    def default_gateway(self):
        if isinstance(self.gateway, Exception):
            raise self.gateway
        return self.gateway


def stored(db_path, device_id):
    row = query(db_path, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]
    return row, [(r["kind"], r["address"]) for r in lockout.cached(row)]


def test_refresh_caches_what_can_be_determined(tmp_path, monkeypatch):
    db_path = make_db(tmp_path, monkeypatch)
    device_id = add_device(db_path, hostname="192.0.2.10")
    device, _ = stored(db_path, device_id)

    lockout.refresh(db_path, device, Reader(["198.51.100.2"], ["192.0.2.1"]))
    assert stored(db_path, device_id)[1] == [
        ("management", "192.0.2.10"), ("source", "198.51.100.2"), ("gateway", "192.0.2.1")]

    # A failed gateway read keeps the known gateway and reports the failure
    failure = lockout.refresh(db_path, device, Reader(
        ["198.51.100.3"], DeviceError("unreachable", "gone")))
    assert failure.kind == "unreachable"
    assert stored(db_path, device_id)[1] == [
        ("management", "192.0.2.10"), ("source", "198.51.100.3"), ("gateway", "192.0.2.1")]


def test_refresh_uses_local_source_without_a_login(tmp_path, monkeypatch):
    db_path = make_db(tmp_path, monkeypatch)
    device_id = add_device(db_path, device_type="cisco_ios", hostname="127.0.0.1")
    lockout.refresh(db_path, stored(db_path, device_id)[0], None)
    assert stored(db_path, device_id)[1] == [
        ("management", "127.0.0.1"), ("source", "127.0.0.1")]


def test_cloud_devices_have_no_protected_address(tmp_path, monkeypatch):
    db_path = make_db(tmp_path, monkeypatch)
    device_id = add_device(db_path, device_type="aws_waf", hostname="192.0.2.10")
    lockout.refresh(db_path, stored(db_path, device_id)[0], None)
    assert stored(db_path, device_id)[1] == []


def test_device_page_lists_the_addresses(client, tmp_path, monkeypatch):
    from conftest import login
    from config import Config
    from database import get_db
    login(client)
    with get_db(Config.DATABASE_PATH) as conn:
        device_id = conn.execute(
            """INSERT INTO managed_devices (hostname, device_type, block_method, protected_addresses)
               VALUES ('page.invalid', 'linux', 'null_route',
                       '[{"kind": "gateway", "address": "172.22.64.1"}]')""").lastrowid
    try:
        page = client.get("/devices").get_data(as_text=True)
        assert "Gateway: <code>172.22.64.1</code>" in page
    finally:
        with get_db(Config.DATABASE_PATH) as conn:
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
