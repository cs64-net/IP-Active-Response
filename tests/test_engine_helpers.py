"""Unit tests for the engine helper functions."""

import pytest

from services.ip_validation import ip_variants


@pytest.mark.parametrize(
    "value, expected",
    [
        # IPv4 host, both spellings
        ("1.2.3.4", ["1.2.3.4/32", "1.2.3.4"]),
        ("1.2.3.4/32", ["1.2.3.4/32", "1.2.3.4"]),
        # IPv4 network has no bare variant; host bits are kept only as given
        ("10.0.0.0/24", ["10.0.0.0/24"]),
        ("10.0.0.7/24", ["10.0.0.0/24", "10.0.0.7/24"]),
        # IPv6 host, both spellings
        ("::1", ["::1/128", "::1"]),
        ("::1/128", ["::1/128", "::1"]),
        # IPv6 network and non-canonical spelling
        ("2001:db8::/64", ["2001:db8::/64"]),
        ("2001:DB8:0::1", ["2001:db8::1/128", "2001:db8::1", "2001:DB8:0::1"]),
    ],
)
def test_ip_variants(value, expected):
    assert ip_variants(value) == expected


@pytest.mark.parametrize("value", ["not-an-ip", "", "fe80::1%eth0", "0.0.0.0/0"])
def test_ip_variants_leaves_rejected_input_unchanged(value):
    assert ip_variants(value) == [value]
