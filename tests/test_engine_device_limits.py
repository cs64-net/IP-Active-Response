"""Unit tests for services/device_limits.py (Requirements 23.5, 23.6)."""

import pytest

from services.device_limits import configured_limits, device_limit, devices_over


def _device(device_type, block_method="address_group", id=1, name=""):
    return {"id": id, "hostname": f"host{id}", "friendly_name": name,
            "device_type": device_type, "block_method": block_method}


@pytest.mark.parametrize("device_type, block_method, limit", [
    ("pfsense", "floating_rule", 5000),
    ("pfsense", "null_route", None),
    ("aws_waf", "cloud_api", 10000),
    ("azure_nsg", "cloud_api", 1000),
    ("gcp_firewall", "cloud_api", 500),
    ("cisco_ios", "null_route", 1000),
    ("cisco_asa", "null_route", 1000),
    ("juniper_srx", "address_group", 7500),
    ("checkpoint", "address_group", 10000),
    ("juniper_mx", "address_group", 85325),
    ("linux", "null_route", None),
    ("fortinet", "address_group", None),
    ("palo_alto", "address_group", None),
    ("unifi", "null_route", None),
    ("oci_nsg", "cloud_api", None),
])
def test_device_limit_follows_the_table(device_type, block_method, limit):
    assert device_limit(_device(device_type, block_method)) == limit


def test_configured_limits_names_each_limited_type_once():
    devices = [_device("cisco_ios", id=1), _device("cisco_ios", id=2),
               _device("linux", "null_route", id=3),
               _device("pfsense", "null_route", id=4)]
    assert configured_limits(devices) == [
        {"device_type": "cisco_ios", "label": "Cisco IOS", "limit": 1000}]


def test_devices_over_identifies_only_devices_below_the_total():
    devices = [_device("gcp_firewall", id=1, name="edge"),
               _device("cisco_asa", id=2),
               _device("linux", id=3)]
    # A total equal to the limit still fits.
    assert devices_over(devices, 500) == []
    assert devices_over(devices, 1000) == [
        {"id": 1, "name": "edge", "device_type": "gcp_firewall", "limit": 500}]
    assert [d["name"] for d in devices_over(devices, 1001)] == ["edge", "host2"]


def test_no_devices():
    assert configured_limits([]) == []
    assert devices_over([], 10**6) == []
