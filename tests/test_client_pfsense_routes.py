"""pfSense null route ownership: parser and regression tests (E-15, E-27, E-52)."""

import pytest
import requests

from clients.errors import DeviceError
from clients.pfsense_client import PfSenseError, _parse_routes_page
from fake_routes import FakePfSense, PfRoute

# destination, broader range, look-alike that contains the destination's text
FAMILIES = [
    ("1.1.1.1/32", "1.1.1.0/24", "11.1.1.1/32"),
    ("2001:db8::1/128", "2001:db8::/64", "1:2001:db8::1/128"),
]
TAG = "SOC IP Blocker - blocked "


@pytest.fixture
def make(monkeypatch):
    def _make(*routes):
        device = FakePfSense(*routes)
        return device, device.install(monkeypatch)
    return _make


@pytest.mark.parametrize("ip, broader, alike", FAMILIES)
def test_e27_look_alike_route_does_not_block_the_add_or_get_deleted(make, ip, broader, alike):
    device, client = make(PfRoute(alike, descr=TAG + alike))

    assert client.add_null_routes_bulk([ip])["success"] == [ip]
    assert device.destinations() == [alike, ip]

    assert client.remove_null_routes_bulk([ip])["success"] == [ip]
    assert device.destinations() == [alike]


@pytest.mark.parametrize("ip, broader, alike", FAMILIES)
def test_e52_manual_null_route_is_never_deleted_and_is_noted(make, ip, broader, alike):
    manual = PfRoute(broader, descr="lab sinkhole <keep> & " + TAG)
    device, client = make(manual)

    added = client.add_null_routes_bulk([ip])
    assert added["skipped"] == [ip] and broader in added["notes"][ip]
    removed = client.remove_null_routes_bulk([ip, broader])

    assert removed["skipped"] == [ip, broader] and "<keep>" in removed["notes"][ip]
    assert device.routes == [manual] and device.posts == []


@pytest.mark.parametrize("ip, broader, alike", FAMILIES)
def test_e52_manual_non_null_route_is_a_conflict(make, ip, broader, alike):
    device, client = make(PfRoute(ip, gateway="WAN_GW", descr=TAG + ip))

    result = client.add_null_routes_bulk([ip])

    assert result["failed"][0]["ip"] == ip and "WAN_GW" in result["failed"][0]["error"]
    assert client.remove_null_routes_bulk([ip])["skipped"] == [ip]
    assert device.posts == []


def test_e15_deletes_use_ids_from_the_returned_page_without_extra_reads(make):
    ips = ["1.1.1.1/32", "2001:db8::1/128", "3.3.3.3/32"]
    keep = PfRoute("2.2.2.2/32", descr="manual")
    device, client = make(PfRoute(ips[0], descr=TAG), keep,
                          *[PfRoute(ip, descr=TAG) for ip in ips[1:]])

    result = client.remove_null_routes_bulk(ips)

    assert result["success"] == ips and device.routes == [keep]
    assert device.route_page_gets == 1 and device.applies == 1


def test_add_creates_tagged_routes_applies_once_and_repeats_as_skipped(make):
    device, client = make()
    ips = ["1.2.3.4", "2001:DB8:0::5", "10.0.0.0/24"]

    assert client.add_null_routes_bulk(ips)["success"] == ips
    assert [(r.network, r.gateway, r.descr) for r in device.routes] == [
        ("1.2.3.4/32", "Null4", TAG + "1.2.3.4/32"),
        ("2001:db8::5/128", "Null6", TAG + "2001:db8::5/128"),
        ("10.0.0.0/24", "Null4", TAG + "10.0.0.0/24"),
    ]
    again = client.add_null_routes_bulk(ips)

    assert again["skipped"] == ips and "notes" not in again
    assert device.applies == 1 and len(device.routes) == 3


def test_disabled_owned_route_is_replaced(make):
    device, client = make(PfRoute("1.1.1.1/32", descr=TAG, disabled=True))

    assert client.add_null_routes_bulk(["1.1.1.1"])["success"] == ["1.1.1.1"]
    assert [(r.network, r.disabled) for r in device.routes] == [("1.1.1.1/32", False)]


def test_disabled_manual_route_does_not_cover_and_rejection_names_it(make):
    manual = PfRoute("1.1.1.1/32", descr="paused by admin", disabled=True)
    device, client = make(manual, PfRoute("2.2.2.0/24", descr="paused", disabled=True))

    result = client.add_null_routes_bulk(["1.1.1.1", "2.2.2.2"])

    assert result["success"] == ["2.2.2.2"]
    assert "already exists" in result["failed"][0]["error"]
    assert "paused by admin" in result["failed"][0]["error"]
    assert manual in device.routes


def test_e27_failed_apply_is_a_failure_and_the_retry_applies(make):
    device, client = make()
    device.apply_fails = True

    result = client.add_null_routes_bulk(["1.1.1.1"])
    assert result["success"] == [] and result["failed"][0]["ip"] == "1.1.1.1"
    # The route is saved but not applied: a retry must not call it done
    assert client.add_null_routes_bulk(["1.1.1.1"])["failed"]

    device.apply_fails = False
    assert client.add_null_routes_bulk(["1.1.1.1"])["skipped"] == ["1.1.1.1"]
    assert not device.dirty


@pytest.mark.parametrize("page", [
    "<html><body>Dashboard</body></html>",
    '<form><input name="usernamefld"><input name="passwordfld"></form>',
    "<table><thead><tr><th></th><th>Network</th><th>Gateway</th><th>Description</th></tr>",
])
def test_page_without_route_table_raises_and_changes_nothing(make, page):
    device, client = make()
    device.routes_page = page

    with pytest.raises(DeviceError):
        client.add_null_routes_bulk(["1.1.1.1"])
    with pytest.raises(PfSenseError):
        client.get_static_routes()
    assert device.posts == []


def test_lost_connection_reports_only_confirmed_ips(make):
    device, client = make(PfRoute("1.1.1.1/32", descr=TAG), PfRoute("2.2.2.2/32", descr=TAG))
    device.fail_delete_of = "2.2.2.2/32"

    with pytest.raises(DeviceError) as caught:
        client.remove_null_routes_bulk(["1.1.1.1", "2.2.2.2"])

    assert caught.value.kind == "unreachable" and caught.value.success == ["1.1.1.1"]


def test_login_failure_is_auth(make):
    device, client = make()
    device.password = "other-placeholder"

    with pytest.raises(DeviceError) as caught:
        client.add_null_routes_bulk(["1.1.1.1"])
    assert caught.value.kind == "auth"


def test_reader_returns_enabled_null_routes_of_both_families(make):
    device, client = make(
        PfRoute("1.1.1.1/32", descr=TAG), PfRoute("2001:db8::/64", descr="manual"),
        PfRoute("3.3.3.3/32", disabled=True), PfRoute("4.4.4.4/32", gateway="WAN_GW"),
        PfRoute("my_alias", descr="alias route"))

    assert client.get_static_routes() == {"1.1.1.1/32", "2001:db8::/64"}


def test_parser_reads_older_disabled_markup():
    html = (
        '<table><thead><tr><th></th><th>Network</th><th>Gateway</th><th>Interface</th>'
        '<th>Description</th><th>Actions</th></tr></thead><tbody>'
        '<tr class="disabled"><td></td><td> 1.1.1.1/32 </td><td>Null4 - 127.0.0.1</td><td></td>'
        '<td>x</td><td><a href="?act=toggle&amp;id=0" class="fa fa-check-square-o"></a>'
        '<a href="system_routes.php?act=del&amp;id=0"></a></td></tr></table>')

    table, page = _parse_routes_page(html)

    assert [(r.disabled, r.ref, r.null) for r in table.routes()] == [(True, "0", True)]
    assert not page.pending
