"""A bare address becomes a single host: /32 for IPv4, /128 for IPv6."""

import pytest

from clients.fortinet_client import FortinetClient
from clients.juniper_mx_client import JuniperMxClient
from clients.juniper_srx_client import JuniperSrxClient
from clients.palo_alto_client import PaloAltoClient

CONVERTERS = [
    JuniperMxClient._ip_to_cidr,
    JuniperSrxClient._ip_to_cidr,
    FortinetClient._ip_to_subnet,
    PaloAltoClient._ip_to_netmask,
]


@pytest.mark.parametrize("convert", CONVERTERS, ids=["mx", "srx", "fortinet", "palo_alto"])
@pytest.mark.parametrize("value, expected", [
    ("192.0.2.1", "192.0.2.1/32"),
    ("2001:db8::1", "2001:db8::1/128"),
    ("::ffff:192.0.2.1", "::ffff:192.0.2.1/128"),
    ("192.0.2.0/24", "192.0.2.0/24"),
    ("2001:db8::/48", "2001:db8::/48"),
])
def test_bare_address_is_a_single_host(convert, value, expected):
    assert convert(value) == expected
