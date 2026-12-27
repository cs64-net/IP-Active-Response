"""Strict validation for IP addresses that end up in device commands."""

import ipaddress


def parse_network(value):
    """Parse an address or CIDR string into an ip_network.

    Rejects IPv6 zone IDs (``fe80::1%anything``), which ``ipaddress`` accepts
    with arbitrary text that would reach device shells, and /0 networks, which
    would block all traffic.

    Raises:
        ValueError: If the value is not a safe address or network.
    """
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    text = value.strip()
    if "%" in text:
        raise ValueError("IPv6 zone IDs are not allowed")
    network = ipaddress.ip_network(text, strict=False)
    if network.prefixlen == 0:
        raise ValueError("A /0 network would block all traffic")
    return network


def canonical_ip(value):
    """Return ``value`` in ``address/prefix`` form, for comparing spellings.

    Anything ``parse_network`` rejects is returned unchanged, so it only
    equals an identical value.
    """
    try:
        return str(parse_network(value))
    except ValueError:
        return value
