"""Null route ownership rules shared by the Linux and pfSense clients.

The application removes only routes it added. A client reads the device's route
table into ``Route`` records and asks this module what an add or remove may do.
"""

import ipaddress
from typing import NamedTuple, Optional

ADD = "add"
SKIP = "skip"
CONFLICT = "conflict"


class Route(NamedTuple):
    """One static route as read from a device."""

    network: object           # ipaddress network
    null: bool                # blackhole, Null4 or Null6
    owned: bool               # carries the application's tag (implies null)
    text: str                 # as shown to the user
    disabled: bool = False
    ref: object = None        # client-specific detail needed to change the route


def parse_destination(value: str):
    """Return *value* as a network; a bare address is a host route.

    Raises:
        ValueError: If *value* is not an address or range.
    """
    value = str(value).strip()
    if "%" in value:
        raise ValueError(f"zone identifiers are not supported: {value!r}")
    return ipaddress.ip_network(value, strict=False)


class RouteTable:
    """Routes indexed by destination."""

    def __init__(self, routes=()):
        self._routes = {}
        for route in routes:
            self._routes.setdefault(route.network, []).append(route)

    def routes(self):
        """Every route in the table."""
        return [r for group in self._routes.values() for r in group]

    def at(self, network) -> list:
        """Routes with exactly this destination."""
        return self._routes.get(network, [])

    def covering(self, network) -> list:
        """Enabled null routes with an equal or broader prefix, narrowest first."""
        found = []
        for length in range(network.prefixlen, -1, -1):
            found.extend(r for r in self.at(network.supernet(new_prefix=length))
                         if r.null and not r.disabled)
        return found

    def overlaps(self, network) -> bool:
        """True if any route other than a default route overlaps *network*."""
        return any(other.version == network.version and other.prefixlen > 0
                   and other.overlaps(network) for other in self._routes)


class AddDecision(NamedTuple):
    action: str               # ADD, SKIP or CONFLICT
    route: Optional[Route]    # the manual route behind a SKIP with note or a CONFLICT


class RemoveDecision(NamedTuple):
    owned: list               # routes to delete; empty means skip
    note: Optional[Route]     # manual null route that still covers the destination


def classify_add(network, table: RouteTable) -> AddDecision:
    """Decide what an add of *network* may do. The rules apply in order."""
    exact = [r for r in table.at(network) if not r.disabled]
    for route in exact:
        if not route.null and not route.owned:
            return AddDecision(CONFLICT, route)
    for route in table.covering(network):
        if not route.owned:
            return AddDecision(SKIP, route)
    if any(r.owned for r in exact):
        return AddDecision(SKIP, None)
    return AddDecision(ADD, None)


def classify_remove(network, table: RouteTable) -> RemoveDecision:
    """Decide what a remove of *network* may do. Only owned routes are listed."""
    owned = [r for r in table.at(network) if r.owned]
    note = next((r for r in table.covering(network) if not r.owned), None)
    return RemoveDecision(owned, note)
