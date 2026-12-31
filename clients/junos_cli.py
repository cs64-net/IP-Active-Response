"""Block sending and reply checks shared by the Juniper SRX and MX clients."""

import ipaddress
import logging
import re
from typing import NamedTuple

from clients.cli_batch import run_block
from clients.errors import DeviceError

logger = logging.getLogger(__name__)

# Marks a discard route as added by this application ("SOC" in ASCII)
ROUTE_TAG = 5459779
_ROUTE = re.compile(
    r"(set|deactivate) routing-options (?:rib inet6\.0 )?static route (\S+)(?: (.+))?")

# No pager or line wrapping, and no completion on space: it rewrites sent lines
_SESSION_SETUP = ["set cli screen-length 0", "set cli screen-width 0",
                  "set cli complete-on-space off", "configure"]
# "[edit]" and the cluster node line that Junos prints before a prompt
_BANNER = re.compile(r"(?:\{[^}]*\})?(?:\[edit[^\]]*\])?")
_ERROR = re.compile(
    r"^\s*error:|syntax error|unknown command|permission denied", re.I | re.M)
_COMMITTED = re.compile(r"^\s*commit complete\b", re.I | re.M)


def send(shell, lines: list, timeout: float) -> list:
    """Send *lines* at once and return each reply without the banner."""
    return ["\n".join(line for line in reply.splitlines()
                      if not _BANNER.fullmatch(line.strip()))
            for reply in run_block(shell, lines, timeout)]


def open_config(shell, timeout: float) -> None:
    """Prepare an operational mode session and enter configuration mode.

    Raises:
        DeviceError: ``rejected`` if configuration mode is refused.
    """
    reply = send(shell, _SESSION_SETUP, timeout)[-1]
    if _ERROR.search(reply):
        raise DeviceError("rejected", f"Configuration mode refused: {reply.strip()[:200]}")


def refusal(reply: str):
    """The reply if it rejects a ``set`` or ``delete``, else None.

    An accepted command prints nothing, apart from warnings.
    """
    return "\n".join(line for line in reply.splitlines()
                     if not line.strip().lower().startswith("warning:")).strip() or None


def _rejection(reply: str):
    """Like ``refusal``, but "not found" is not one."""
    error = refusal(reply)
    return None if error and "not found" in error.lower() else error


def run_each(shell, items: list, timeout: float) -> list:
    """Send the commands of all IPs as one block.

    Args:
        items: ``(ip, commands)`` pairs.

    Returns:
        ``(ip, replies)`` pairs in the same order.
    """
    replies = iter(send(shell, [c for _, commands in items for c in commands], timeout))
    return [(ip, [next(replies) for _ in commands]) for ip, commands in items]


def sort_additions(outcomes: list, staged: list, results: dict) -> None:
    """Split ``run_each`` outcomes of ``set`` commands into staged and failed."""
    for ip, replies in outcomes:
        error = next(filter(None, map(refusal, replies)), None)
        if error:
            results["failed"].append({"ip": ip, "error": error})
        else:
            staged.append(ip)


def sort_removals(outcomes: list, staged: list, absent: list, results: dict) -> None:
    """Split ``run_each`` outcomes of ``delete`` commands.

    An IP is absent if no command was needed or each one said "not found".
    """
    for ip, replies in outcomes:
        error = next(filter(None, map(_rejection, replies)), None)
        if error:
            results["failed"].append({"ip": ip, "error": error})
        elif all("not found" in reply.lower() for reply in replies):
            absent.append(ip)
        else:
            staged.append(ip)


def configure(shell, commands: list, timeout: float) -> None:
    """Run *commands*; raise ``rejected`` on an error other than "not found"."""
    for reply in send(shell, commands, timeout):
        error = _rejection(reply)
        if error:
            raise DeviceError("rejected", error)


def show(shell, command: str, timeout: float) -> str:
    """Return the output of a show command; raise ``rejected`` if it failed."""
    reply = send(shell, [command], timeout)[0]
    if _ERROR.search(reply):
        raise DeviceError("rejected", reply.strip()[:200])
    return reply


def static_route(cidr: str) -> str:
    """The configuration path of a static route; IPv6 lives in ``inet6.0``."""
    rib = "rib inet6.0 " if ":" in cidr else ""
    return f"routing-options {rib}static route {cidr}"


class StaticRoute(NamedTuple):
    cidr: str           # as the device writes it
    attributes: set     # e.g. {"discard", "tag 5459779"}
    active: bool = True

    @property
    def owned(self) -> bool:
        return {"discard", f"tag {ROUTE_TAG}"} <= self.attributes


def _network(cidr: str):
    return ipaddress.ip_network(cidr, strict=False)


def static_routes(shell, show_timeout: float) -> dict:
    """Read the IPv4 and IPv6 static routes as ``{network: StaticRoute}``.

    Raises:
        DeviceError: If the read fails or cannot be parsed.
    """
    routes: dict = {}
    output = show(shell, "show routing-options | display set | match static", show_timeout)
    for line in map(str.strip, output.splitlines()):
        if line and not line.startswith(
                ("set ", "deactivate ", "activate ", "protect ", "warning:")):
            raise DeviceError("rejected", f"Cannot read the static routes: {line[:200]}")
        found = _ROUTE.fullmatch(line)
        if not found:
            continue
        verb, cidr, attribute = found.groups()
        network = _network(cidr)
        route = routes.get(network) or StaticRoute(cidr, set())
        if verb == "deactivate":
            route = route._replace(active=False)
        elif attribute:
            route.attributes.add(attribute)
        routes[network] = route
    return routes


def add_discard_routes(shell, items: list, routes: dict, timeout: float,
                       staged: list, results: dict) -> None:
    """Stage a tagged ``discard`` route for each ``(ip, cidr)`` of *items*.

    A route that is not the application's is never changed, so that it cannot
    become tagged: an active ``discard`` route already blocks the IP, which is
    skipped, and any other route fails it.
    """
    commands, new = [], {}
    for ip, cidr in items:
        network = _network(cidr)
        route = routes.get(network)
        if route and not route.owned:
            if route.active and "discard" in route.attributes:
                results["skipped"].append(ip)
            else:
                results["failed"].append({"ip": ip, "error": (
                    f"A static route to {route.cidr} that this application did not "
                    "add is configured; it was left unchanged")})
            continue
        path = static_route(route.cidr if route else cidr)
        if not route:
            new[ip] = path
            routes[network] = StaticRoute(cidr, {"discard", f"tag {ROUTE_TAG}"})
        commands.append((ip, [f"set {path} discard", f"set {path} tag {ROUTE_TAG}"]))
    outcomes = run_each(shell, commands, timeout)
    # Half a route (a tag without a next hop) would fail the whole commit
    configure(shell, [f"delete {new[ip]}" for ip, replies in outcomes
                      if ip in new and any(map(refusal, replies))], timeout)
    sort_additions(outcomes, staged, results)


def remove_discard_routes(shell, items: list, routes: dict, timeout: float,
                          staged: list, absent: list, results: dict) -> None:
    """Stage the removal of the route of each ``(ip, cidr)`` of *items*.

    The IPs are ones the application applied. Besides tagged routes, this takes
    a route holding nothing but ``discard``, which is what earlier versions
    added. Any other route is left in place and the IP counts as absent.
    """
    commands = []
    for ip, cidr in items:
        network = _network(cidr)
        route = routes.get(network)
        if route and (route.owned or (route.active and route.attributes == {"discard"})):
            del routes[network]
            commands.append((ip, [f"delete {static_route(route.cidr)}"]))
        else:
            if route:
                logger.warning("Left the static route to %s: not added by this application",
                               route.cidr)
            commands.append((ip, []))
    sort_removals(run_each(shell, commands, timeout), staged, absent, results)


def delete_owned_routes(shell, show_timeout: float, timeout: float) -> None:
    """Delete the tagged ``discard`` routes and report the untagged ones left.

    An untagged route may be the administrator's, so it is never deleted here.
    """
    routes = static_routes(shell, show_timeout).values()
    configure(shell, [f"delete {static_route(r.cidr)}" for r in routes if r.owned], timeout)
    left = [r.cidr for r in routes if not r.owned and "discard" in r.attributes]
    if left:
        logger.warning(
            "Left %d untagged discard route(s) on the device, remove by hand if "
            "they are not wanted: %s", len(left), ", ".join(left))


def commit(shell, timeout: float):
    """Commit. Return None only if the device confirms it, else its reply."""
    reply = send(shell, ["commit"], timeout)[0]
    if _COMMITTED.search(reply):
        return None
    return reply.strip() or "no commit confirmation"
