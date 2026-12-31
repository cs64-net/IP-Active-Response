"""Strict validation for IP addresses that end up in device commands."""

import ipaddress
import re

# An IPv4 host already in canonical form, as the blocklist stores it. Parsing
# these again is most of the Python time of a large dispatch
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_HOST4 = re.compile(rf"(?:{_OCTET}\.){{3}}{_OCTET}/32")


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
    if isinstance(value, str) and _HOST4.fullmatch(value):
        return value
    try:
        return str(parse_network(value))
    except ValueError:
        return value


def ip_variants(value):
    """Return the spellings under which ``value`` may be stored, for lookups.

    The canonical form comes first, then the bare address for a host prefix
    (``1.2.3.4/32`` or ``::1/128``), then ``value`` itself if it differs from
    both. Anything ``parse_network`` rejects is returned alone.
    """
    if isinstance(value, str) and _HOST4.fullmatch(value):
        return [value, value[:-3]]
    canonical = canonical_ip(value)
    variants = [canonical]
    try:
        network = parse_network(canonical)
    except ValueError:
        return variants
    if network.prefixlen == network.max_prefixlen:
        variants.append(str(network.network_address))
    if value not in variants:
        variants.append(value)
    return variants
