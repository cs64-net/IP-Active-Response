"""Rule names for clients that keep one firewall rule per blocked entry.

A host entry is named by a hash of its address alone, which is what existing
deployments already use. A non-host entry includes the prefix, so ``/24`` and
``/32`` of one address get different names (E-29). The other of the two forms
is the second candidate: it finds non-host rules created under the old name,
and gives a host entry a free name when such a rule holds its usual one.
Because a name can therefore belong to another entry, a rule only counts as
an entry's rule if its source matches as well.
"""

import hashlib
import ipaddress
from typing import Iterable, Tuple

SOC_RULE_PREFIX = "soc-block-"


def _canonical(value: str) -> str:
    """One spelling per network: ``1.2.3.4`` and ``1.2.3.4/32`` are equal."""
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        return value.strip().lower()


def _name(text: str) -> str:
    return SOC_RULE_PREFIX + hashlib.sha256(text.encode()).hexdigest()[:8]


def rule_names(entry: str) -> Tuple[str, str]:
    """The names *entry*'s rule can have, the preferred one first."""
    bare = _name(entry.split("/")[0].strip().lower())
    network = _canonical(entry)
    full = _name(network)
    address, _, prefix = network.partition("/")
    host = not prefix or int(prefix) == (128 if ":" in address else 32)
    return (bare, full) if host else (full, bare)


def same_source(sources: Iterable[str], entry: str) -> bool:
    """True if a rule with these source prefixes blocks exactly *entry*."""
    return {_canonical(s) for s in sources if s} == {_canonical(entry)}
