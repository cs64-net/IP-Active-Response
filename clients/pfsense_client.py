"""pfSense client for managing firewall rules via the web interface.

Interacts with pfSense by submitting forms and parsing HTML responses,
since the REST API package may not be installed.
"""

import ipaddress
import logging
import re
from html.parser import HTMLParser
from typing import List, Optional

import requests

from clients.base_client import ProbeResult
from services.object_names import INITIAL_DEFAULT
from clients.errors import DeviceError
from clients.http_errors import error_kind, probe_call
from clients.null_routes import (
    CONFLICT, SKIP, Route, RouteTable, classify_add, classify_remove, parse_destination,
)

logger = logging.getLogger(__name__)


class PfSenseError(Exception):
    """Custom exception for pfSense client operations."""
    pass


class _SessionLost(PfSenseError):
    """pfSense answered with its login page to a request of a logged-in session."""


# Description that marks a null route as added by this application
ROUTE_TAG = "SOC IP Blocker - blocked"
NULL_GATEWAYS = ("Null4", "Null6")


class _RoutesPage(HTMLParser):
    """Reads system_routes.php.

    The route table is the one with Network, Gateway and Description headers.
    pfSense does not close its <tbody>. Each route row links to
    ``?act=del&id=N``, and a disabled route offers to enable itself.
    """

    def __init__(self):
        super().__init__()
        self.rows = []          # {cells, id, disabled}
        self.columns = None     # header name -> cell index
        self.complete = False   # the route table was read to its end
        self.pending = False    # an "Apply Changes" box is shown
        self.applied = False    # a success box is shown
        self._in_table = False
        self._headers = []
        self._row = None
        self._cell = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = (attrs.get("class") or "").split()
        if tag in ("button", "input") and attrs.get("name") == "apply":
            self.pending = True
        if tag == "div" and "alert-success" in classes:
            self.applied = True
        if tag == "table" and not self.complete:
            self._in_table, self._headers = True, []
        elif not self._in_table:
            return
        elif tag == "tr":
            self._row = {"cells": [], "id": None, "disabled": False}
        elif tag in ("td", "th"):
            self._cell = []
        elif tag == "a" and self._row is not None:
            href = attrs.get("href") or ""
            match = re.search(r"[?&]act=del&id=(\d+)", href)
            if match:
                self._row["id"] = match.group(1)
            if "act=toggle" in href and (
                    attrs.get("title") == "Enable route"
                    or {"fa-square-check", "fa-check-square-o"} & set(classes)):
                self._row["disabled"] = True

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)

    def handle_endtag(self, tag):
        if not self._in_table:
            return
        if tag in ("td", "th") and self._cell is not None:
            text = "".join(self._cell).strip()
            self._cell = None
            if tag == "th":
                self._headers.append(text)
            elif self._row is not None:
                self._row["cells"].append(text)
        elif tag == "tr" and self._row is not None:
            if self._row["cells"]:
                self.rows.append(self._row)
            self._row = None
        elif tag == "table":
            self._in_table = False
            if {"Network", "Gateway", "Description"} <= set(self._headers):
                self.columns = {name: i for i, name in enumerate(self._headers)}
                self.complete = True
            else:
                self.rows = []

    def table(self) -> RouteTable:
        """Return the routes; raise PfSenseError if the page is not understood."""
        if not self.complete:
            raise PfSenseError("The page has no static route table")
        routes = []
        for row in self.rows:
            cells = row["cells"]
            if len(cells) != len(self._headers) or row["id"] is None:
                raise PfSenseError("Unrecognised row in the static route table")
            destination = cells[self.columns["Network"]]
            try:
                network = parse_destination(destination)
            except ValueError:
                # An alias name is not expanded; anything else is a parse failure
                if re.fullmatch(r"[A-Za-z0-9_]+", destination):
                    continue
                raise PfSenseError(f"Unrecognised route destination: {destination!r}")
            gateway = cells[self.columns["Gateway"]].split(" - ")[0].strip()
            description = cells[self.columns["Description"]]
            null = gateway in NULL_GATEWAYS
            routes.append(Route(
                network=network,
                null=null,
                owned=null and description.startswith(ROUTE_TAG),
                text=f"{network} via {gateway}" + (f" ({description})" if description else ""),
                disabled=row["disabled"],
                ref=row["id"],
            ))
        return RouteTable(routes)


def _parse_routes_page(html: str) -> tuple:
    """Return (RouteTable, page) for the static routes page."""
    page = _RoutesPage()
    page.feed(html)
    page.close()
    return page.table(), page


class _FormErrors(HTMLParser):
    """Collects the messages of a rejected pfSense form."""

    def __init__(self):
        super().__init__()
        self.rejected = False
        self.messages = []
        self._depth = 0     # <div> depth inside the error box
        self._item = None

    def handle_starttag(self, tag, attrs):
        classes = (dict(attrs).get("class") or "").split()
        if tag == "div" and (self._depth or "input-errors" in classes):
            self.rejected = True
            self._depth += 1
        elif tag == "li" and self._depth:
            self._item = []

    def handle_data(self, data):
        if self._item is not None:
            self._item.append(data)

    def handle_endtag(self, tag):
        if tag == "div" and self._depth:
            self._depth -= 1
        elif tag == "li" and self._item is not None:
            self.messages.append("".join(self._item).strip())
            self._item = None


class _RuleRows(HTMLParser):
    """The rows of a rules page: the texts of their cells and their delete id."""

    def __init__(self):
        super().__init__()
        self.rows = []      # {cells, id}
        self.complete = False  # a table was read to its end
        self._cell = None

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.rows.append({"cells": [], "id": None})
        elif tag == "td" and self.rows:
            self._cell = []
        elif tag == "a" and self.rows:
            match = re.search(r"act=del\b.*?\bid=(\d+)", dict(attrs).get("href") or "")
            if match:
                self.rows[-1]["id"] = match.group(1)

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)

    def handle_endtag(self, tag):
        if tag == "td" and self._cell is not None:
            # pfSense puts <wbr> after each "_" of a name, so join without spaces
            self.rows[-1]["cells"].append("".join(self._cell).strip())
            self._cell = None
        elif tag == "table":
            self.complete = True


class _RuleForm(HTMLParser):
    """The values the rule edit page would submit."""

    def __init__(self):
        super().__init__()
        self.fields = {}
        self._select = None  # (name, multiple, first value, selected values)
        self._text = None  # name of the open textarea

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        name = attrs.get("name")
        if tag == "option" and self._select:
            value = attrs.get("value") or ""
            if self._select[2] is None:
                self._select[2] = value
            if "selected" in attrs:
                self._select[3].append(value)
        elif not name or name == "__csrf_magic" or "disabled" in attrs:
            return
        elif tag == "select":
            self._select = [name, "multiple" in attrs, None, []]
        elif tag == "textarea":
            self._text, self.fields[name] = name, ""
        elif tag == "input":
            kind = (attrs.get("type") or "text").lower()
            if kind in ("submit", "button", "reset", "image", "file"):
                return
            if kind in ("checkbox", "radio") and "checked" not in attrs:
                return
            self.fields[name] = attrs.get("value", "on" if kind == "checkbox" else "")

    def handle_data(self, data):
        if self._text:
            self.fields[self._text] += data

    def handle_endtag(self, tag):
        if tag == "textarea":
            self._text = None
        elif tag == "select" and self._select:
            name, multiple, first, selected = self._select
            if multiple:
                self.fields[name] = selected
            elif first is not None:
                self.fields[name] = selected[0] if selected else first
            self._select = None


def _own_rules(html: str, alias_name: str) -> list:
    """The application's rules on a rules page that reference *alias_name*.

    A rule references the alias if its source or destination cell is the name;
    the description only says whose rule it is and which direction.

    Returns:
        ``[(row text, rule id or None)]``.

    Raises:
        PfSenseError: If the page has no complete table, so it cannot say that
            there is no rule.
    """
    # The whole page is parsed: the alias popover of a cell holds "<table><tr>"
    # inside an attribute, so the markup cannot be split on "<tr" as text.
    parser = _RuleRows()
    parser.feed(html)
    if not parser.complete:
        raise PfSenseError("Unrecognised floating rules page")
    found = []
    for row in parser.rows:
        text = " ".join(row["cells"])
        if "SOC IP Blocker" in text and alias_name in row["cells"]:
            found.append((text, row["id"]))
    return found


class _AliasList(HTMLParser):
    """Reads firewall_aliases.php: the table with Name, Type and Values headers."""

    def __init__(self):
        super().__init__()
        self.aliases = {}       # name -> id, None if the row has no edit link
        self.complete = False   # the alias table was read to its end
        self._headers = None    # set while inside a table
        self._row = None
        self._cell = None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self._headers, self._rows = [], []
        elif self._headers is None:
            return
        elif tag == "tr":
            self._row = {"cells": [], "id": None}
        elif tag in ("td", "th"):
            self._cell = []
        elif tag == "a" and self._row is not None:
            match = re.search(r"firewall_aliases_edit\.php\?id=(\d+)", dict(attrs).get("href") or "")
            if match:
                self._row["id"] = match.group(1)

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)

    def handle_endtag(self, tag):
        if self._headers is None:
            return
        if tag in ("td", "th") and self._cell is not None:
            text = "".join(self._cell).strip()
            self._cell = None
            if tag == "th":
                self._headers.append(text)
            elif self._row is not None:
                self._row["cells"].append(text)
        elif tag == "tr" and self._row is not None:
            if self._row["cells"]:
                self._rows.append(self._row)
            self._row = None
        elif tag == "table":
            if {"Name", "Type", "Values"} <= set(self._headers):
                self.aliases = {r["cells"][0]: r["id"] for r in self._rows}
                self.complete = True
            self._headers = None


class _AliasForm(HTMLParser):
    """Reads the form of firewall_aliases_edit.php."""

    def __init__(self):
        super().__init__()
        self.fields = {}        # input or select name -> value
        self.complete = False   # the form holding the alias was read to its end
        self._select = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value") or ""
        elif tag == "select":
            self._select = attrs.get("name")
        elif tag == "option" and self._select and "selected" in attrs:
            self.fields[self._select] = attrs.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None
        elif tag == "form" and "name" in self.fields and "address0" in self.fields:
            self.complete = True

    def entries(self) -> list:
        """Return [(entry, description)]; addresses carry their mask."""
        indexes = sorted(int(m.group(1)) for m in
                         (re.fullmatch(r"address(\d+)", name) for name in self.fields) if m)
        found = []
        for i in indexes:
            value = self.fields[f"address{i}"].strip()
            if not value:
                continue
            mask = self.fields.get(f"address_subnet{i}")
            if "/" not in value:
                try:
                    host = ipaddress.ip_address(value).max_prefixlen
                    value = f"{value}/{mask or host}"
                except ValueError:
                    pass  # a host name or nested alias has no mask
            found.append((value, self.fields.get(f"detail{i}", "")))
        return found


def _entry_key(entry: str):
    """Identity of an alias entry: the network with its mask, else the text."""
    try:
        return parse_destination(entry)
    except ValueError:
        return entry.strip().lower()


def _page_flags(html: str):
    """Return a parser telling whether a page offers or confirms "Apply Changes"."""
    page = _RoutesPage()
    page.feed(html)
    return page


def _device_error(error: Exception, context: str) -> DeviceError:
    """Turn a call-level failure into a DeviceError with its kind."""
    kind = error_kind(error)
    if kind == "rejected" and "Login failed" in str(error):
        kind = "auth"
    return DeviceError(kind, f"{context}: {error}")


class PfSenseClient:
    """Client for interacting with pfSense web interface via HTTP."""

    def __init__(self, host: str, username: str, password: str, verify_ssl: bool = False, block_method: str = "null_route",
                 alias_name: str = INITIAL_DEFAULT):
        """Initialize with pfSense web interface credentials.

        Args:
            host: Hostname or IP of the pfSense device (e.g. '192.168.1.1').
            username: Web interface username.
            password: Web interface password.
            verify_ssl: Whether to verify SSL certificates.
            block_method: 'null_route' or 'floating_rule' — determines which
                          methods add_rules_bulk/remove_rules_bulk delegate to.
            alias_name: The device's Object_Name, used for the alias.
        """
        self.host = host.rstrip("/")
        if not self.host.startswith(("http://", "https://")):
            self.host = f"https://{self.host}"
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.block_method = block_method
        self.alias_name = alias_name or INITIAL_DEFAULT
        self.session: Optional[requests.Session] = None
        self.csrf_token: Optional[str] = None

    def _get_url(self, path: str) -> str:
        """Build full URL from a path."""
        return f"{self.host}/{path.lstrip('/')}"

    def _parse_csrf_token(self, html: str) -> str:
        """Extract __csrf_magic token from HTML response.

        Args:
            html: HTML content from a pfSense page.

        Returns:
            The CSRF token value.

        Raises:
            PfSenseError: If CSRF token cannot be found.
        """
        match = re.search(
            r'name=["\']__csrf_magic["\']\s+value=["\']([^"\']+)["\']',
            html,
        )
        if not match:
            match = re.search(
                r'value=["\']([^"\']+)["\']\s+name=["\']__csrf_magic["\']',
                html,
            )
        if not match:
            raise PfSenseError("Failed to parse CSRF token from pfSense response")
        return match.group(1)

    def login(self, timeout: int = 30) -> requests.Session:
        """Authenticate to pfSense web interface.

        POSTs credentials to the login page, extracts the CSRF token,
        and maintains the authenticated session.

        Args:
            timeout: Timeout in seconds for each HTTP request (default 30).

        Returns:
            The authenticated requests.Session.

        Raises:
            PfSenseError: If login fails.
        """
        try:
            self.session = requests.Session()
            self.session.verify = self.verify_ssl

            # GET login page to obtain initial CSRF token
            login_url = self._get_url("/index.php")
            resp = self.session.get(login_url, timeout=timeout)
            resp.raise_for_status()

            csrf_token = self._parse_csrf_token(resp.text)

            # POST login credentials
            login_data = {
                "__csrf_magic": csrf_token,
                "usernamefld": self.username,
                "passwordfld": self.password,
                "login": "Sign In",
            }
            resp = self.session.post(login_url, data=login_data, timeout=timeout)
            resp.raise_for_status()

            # Detect failed login: pfSense re-renders the login form on failure.
            # Check for the actual login form fields, not generic words.
            if 'usernamefld' in resp.text and 'passwordfld' in resp.text:
                raise PfSenseError(f"Login failed for {self.host}: invalid credentials")

            # Update CSRF token from the post-login page
            self.csrf_token = self._parse_csrf_token(resp.text)

            logger.info("Successfully logged in to pfSense at %s", self.host)
            return self.session

        except requests.RequestException as e:
            raise PfSenseError(f"Failed to connect to pfSense at {self.host}: {e}") from e

    def _ensure_session(self) -> None:
        """Ensure we have an active authenticated session."""
        if self.session is None:
            self.login()

    def _relogin_once(self, work):
        """Run *work*, logging in again once if pfSense ends the session.

        *work* must read the device before it changes anything, so that a second
        run only does what is left. The one new login is never repeated: a
        refused password raises, and so does a session that ends again.
        """
        try:
            return work()
        except _SessionLost as e:
            logger.warning("%s; logging in again once", e)
            self.session = None
            self._start_session()
            return work()

    def _session_lost(self):
        self.session = None
        return _SessionLost(f"pfSense ended the session on {self.host}")

    def _refresh_csrf(self, html: str) -> None:
        """Update the CSRF token from a page response."""
        try:
            self.csrf_token = self._parse_csrf_token(html)
        except PfSenseError:
            pass  # Keep existing token if parsing fails

    @staticmethod
    def _get_gateway(ip_or_cidr: str) -> str:
        """Return the correct null-route gateway for the given IP address.

        Args:
            ip_or_cidr: IP address or CIDR notation.

        Returns:
            ``"Null6"`` for IPv6 addresses, ``"Null4"`` for IPv4.
        """
        addr = ip_or_cidr.split("/")[0]
        return "Null6" if isinstance(ipaddress.ip_address(addr), ipaddress.IPv6Address) else "Null4"

    @staticmethod
    def _split_ip_mask(ip_or_cidr: str) -> tuple:
        """Split an IP or CIDR into (address, subnet_mask) for pfSense forms.

        Args:
            ip_or_cidr: IP address or CIDR notation (e.g. '10.0.0.1' or '10.0.0.0/24').

        Returns:
            Tuple of (address_str, mask_str). Single IPv4 IPs get mask '32',
            single IPv6 IPs get mask '128'.
        """
        if "/" in ip_or_cidr:
            parts = ip_or_cidr.split("/", 1)
            return (parts[0], parts[1])
        addr = ip_or_cidr.split("/")[0]
        if isinstance(ipaddress.ip_address(addr), ipaddress.IPv6Address):
            return (ip_or_cidr, "128")
        return (ip_or_cidr, "32")

    # Each entry is three form fields and PHP drops fields past max_input_vars
    # (5000) without an error, so longer lists are sent in one address box.
    MAX_ENTRY_ROWS = 1600
    MAX_ALIAS_ENTRIES = 5000  # pfSense's own limit
    ENTRY_DETAIL = "SOC blocked entry"

    def _build_alias_form_data(self, alias_name: str, ips: list, alias_id: str = None,
                               details: dict = None, descr: str = None) -> dict:
        """Build POST form data for saving a pfSense alias.

        Args:
            alias_name: Name of the alias.
            ips: List of IP/CIDR strings; a bare address is a host entry.
            alias_id: Existing alias ID for updates, or None for new aliases.
            details: Entry descriptions to keep, by ``_entry_key``.
            descr: Alias description to keep.

        Returns:
            Dict of form data ready to POST.

        Raises:
            DeviceError: If pfSense cannot hold that many entries.
        """
        if len(ips) > self.MAX_ALIAS_ENTRIES:
            raise DeviceError("capacity", f"A pfSense alias holds at most "
                              f"{self.MAX_ALIAS_ENTRIES} entries; {len(ips)} are needed")
        data = {
            "__csrf_magic": self.csrf_token,
            "name": alias_name,
            "origname": alias_name,
            "descr": descr or "SOC IP Blocker managed alias",
            "type": "network",
            "tab": "network",
            "save": "Save",
        }
        if alias_id is not None:
            data["id"] = alias_id

        pairs = []
        for ip in ips:
            try:
                addr, mask = self._split_ip_mask(ip)
            except ValueError:
                addr, mask = ip, ""  # host name or nested alias
            pairs.append((addr, mask))

        if len(pairs) > self.MAX_ENTRY_ROWS:
            # pfSense splits an address box on spaces and reads each mask
            data["address0"] = " ".join(f"{a}/{m}" if m else a for a, m in pairs)
            data["detail0"] = self.ENTRY_DETAIL
            return data

        for i, (ip, (addr, mask)) in enumerate(zip(ips, pairs)):
            data[f"address{i}"] = addr
            data[f"address_subnet{i}"] = mask
            data[f"detail{i}"] = (details or {}).get(_entry_key(ip)) or self.ENTRY_DETAIL

        return data

    def add_null_route(self, ip_address: str) -> bool:
        """Add a null route for one IP.

        Args:
            ip_address: IPv4 or IPv6 address or range to null-route.

        Returns:
            True if the IP is blocked, by a new route or one already there.

        Raises:
            PfSenseError: If the route could not be added.
        """
        return self._change_one(ip_address, self.add_null_routes_bulk)

    def remove_null_route(self, ip_address: str) -> bool:
        """Remove the application's null route for one IP.

        Args:
            ip_address: IPv4 or IPv6 address or range.

        Returns:
            True if no owned route is left. Manual routes are not touched.

        Raises:
            PfSenseError: If the route could not be removed.
        """
        return self._change_one(ip_address, self.remove_null_routes_bulk)

    def _change_one(self, ip_address: str, bulk) -> bool:
        try:
            result = bulk([ip_address])
        except DeviceError as e:
            raise PfSenseError(str(e)) from e
        if result["failed"]:
            raise PfSenseError(
                f"Null route change for {ip_address} failed on {self.host}: "
                f"{result['failed'][0]['error']}")
        return True

    def add_null_routes_bulk(self, ip_addresses: list) -> dict:
        """Add owned null routes. See ``_change_routes`` for the result."""
        return self._change_routes(ip_addresses, "add")

    def remove_null_routes_bulk(self, ip_addresses: list) -> dict:
        """Remove owned null routes. See ``_change_routes`` for the result."""
        return self._change_routes(ip_addresses, "remove")

    def _change_routes(self, ip_addresses: list, action: str) -> dict:
        """Classify and apply an add or remove for a list of IPs in one session.

        Returns:
            Dict with 'success', 'skipped', 'failed' ({ip, error}) and, when a
            manual route blocks an IP, 'notes' ({ip: route text}).

        Raises:
            DeviceError: If the routes page cannot be read or parsed, or the
                session fails part way. It carries the confirmed IPs.
        """
        results = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        wanted = {}  # network -> requested spellings
        for ip in ip_addresses:
            try:
                wanted.setdefault(parse_destination(ip), []).append(ip)
            except ValueError:
                results["failed"].append({"ip": ip, "error": "Not an IP address or range"})

        unapplied = []  # IPs whose result only holds once changes are applied
        pending = None  # changes already waited for "apply" before this call
        changed = False
        done = set()  # networks with a result
        current = interrupted = None

        def report(network, outcome, note=None, error=None, needs_apply=False):
            # Skipped after a lost session: this call's own request took effect
            if (network == interrupted and outcome == "skipped"
                    and (action == "remove" or note is None)):
                outcome, needs_apply = "success", True
            done.add(network)
            for ip in wanted[network]:
                if outcome == "failed":
                    results["failed"].append({"ip": ip, "error": error})
                else:
                    results[outcome].append(ip)
                if needs_apply:
                    unapplied.append(ip)
                if note is not None:
                    results.setdefault("notes", {})[ip] = note.text

        def run():
            nonlocal pending, changed, current, interrupted
            interrupted = current
            table, page = self._read_routes()
            # A change saved by an earlier, failed run may still wait for "apply"
            if pending is None:
                pending = page.pending
            for network in wanted:
                if network in done:
                    continue
                current = network
                step = self._add_route if action == "add" else self._remove_route
                changed |= step(network, table, report, pending)
                table = self._latest_table
            current = None
            if changed or pending or unapplied:
                try:
                    error = self._apply_route_changes()
                except DeviceError as e:  # nothing unapplied is confirmed
                    for outcome in ("success", "skipped"):
                        setattr(e, outcome, [i for i in results[outcome] if i not in unapplied])
                    e.failed = results["failed"]
                    raise
                if error:
                    for outcome in ("success", "skipped"):
                        results[outcome] = [i for i in results[outcome] if i not in unapplied]
                    results["failed"].extend({"ip": i, "error": error} for i in unapplied)

        try:
            self._relogin_once(run)
        except (requests.RequestException, PfSenseError) as e:
            failure = _device_error(e, f"Route {action} failed on {self.host}")
            # pfSense removes a deleted route at once; a saved add waits for "apply"
            held = unapplied if action == "add" or pending else []
            failure.success = [i for i in results["success"] if i not in held]
            failure.skipped = [i for i in results["skipped"] if i not in held]
            failure.failed = results["failed"]
            raise failure from e

        logger.info("Bulk %s on %s: %d changed, %d skipped, %d failed", action, self.host,
                    len(results["success"]), len(results["skipped"]), len(results["failed"]))
        return results

    def _read_routes(self) -> tuple:
        """Fetch and parse the static routes page."""
        try:
            self._ensure_session()
        except PfSenseError:
            self.session = None  # do not reuse a session that never logged in
            raise
        resp = self.session.get(self._get_url("/system_routes.php"), timeout=30)
        return self._read_response(resp)

    def _read_response(self, resp) -> tuple:
        """Parse a response that must be the routes page, and keep its row ids."""
        resp.raise_for_status()
        self._refresh_csrf(resp.text)
        if "usernamefld" in resp.text and "passwordfld" in resp.text:
            raise self._session_lost()
        table, page = _parse_routes_page(resp.text)
        self._latest_table = table
        return table, page

    def _add_route(self, network, table: RouteTable, report, pending: bool) -> bool:
        """Add one destination. Returns True if the configuration changed."""
        self._latest_table = table
        decision = classify_add(network, table)
        if decision.action == CONFLICT:
            report(network, "failed", error=self._conflict_error(decision.route))
            return False
        if decision.action == SKIP:
            # An owned route saved earlier may not be in effect yet
            report(network, "skipped", decision.route,
                   needs_apply=pending and decision.route is None)
            return False

        changed = False
        if any(r.owned for r in table.at(network)):  # disabled owned route: replace it
            error = self._delete_owned(network)
            if error:
                report(network, "failed", error=error)
                return False
            changed = True

        edit_url = self._get_url("/system_routes_edit.php")
        self._check_page(self.session.get(edit_url, timeout=30))
        destination = str(network)
        resp = self.session.post(edit_url, data={
            "__csrf_magic": self.csrf_token,
            "network": str(network.network_address),
            "network_subnet": str(network.prefixlen),
            "gateway": self._get_gateway(destination),
            "descr": f"{ROUTE_TAG} {destination}",
            "save": "Save",
        }, timeout=30)
        resp.raise_for_status()

        form = _FormErrors()
        form.feed(resp.text)
        if form.rejected:
            self._refresh_csrf(resp.text)
            error = "pfSense rejected the route: " + ("; ".join(form.messages) or "unknown error")
            conflicts = [r for r in self._latest_table.at(network) if not r.owned]
            if conflicts:
                error += f" (conflicting route: {conflicts[0].text})"
            report(network, "failed", error=error)
            return changed

        saved, _ = self._read_response(resp)
        if not any(r.owned and not r.disabled for r in saved.at(network)):
            report(network, "failed", error="pfSense did not save the route")
            return changed
        report(network, "success", needs_apply=True)
        return True

    def _remove_route(self, network, table: RouteTable, report, pending: bool) -> bool:
        """Remove one destination. Returns True if the configuration changed."""
        self._latest_table = table
        decision = classify_remove(network, table)
        if not decision.owned:
            report(network, "skipped", decision.note,
                   needs_apply=pending and decision.note is None)
            return False
        error = self._delete_owned(network)
        if error:
            report(network, "failed", error=error)
            return False
        report(network, "success", decision.note, needs_apply=True)
        return True

    def _delete_owned(self, network) -> Optional[str]:
        """Delete the owned routes of *network*, using ids from the latest page.

        Returns:
            None once no owned route is left, otherwise an error message.
        """
        owned = [r for r in self._latest_table.at(network) if r.owned]
        while owned:
            resp = self.session.post(self._get_url("/system_routes.php"), data={
                "__csrf_magic": self.csrf_token,
                "act": "del",
                "id": owned[0].ref,
            }, timeout=30)
            table, _ = self._read_response(resp)  # the returned page has the new ids
            left = [r for r in table.at(network) if r.owned]
            if len(left) >= len(owned):
                return "pfSense did not delete the route"
            owned = left
        return None

    def _apply_route_changes(self) -> Optional[str]:
        """Apply saved route changes.

        Returns:
            None on success, else why pfSense did not apply them.

        Raises:
            DeviceError: If the call failed (unreachable, timeout, auth, TLS).
        """
        try:
            resp = self.session.post(self._get_url("/system_routes.php"), data={
                "__csrf_magic": self.csrf_token,
                "apply": "Apply Changes",
            }, timeout=30)
            _, page = self._read_response(resp)
            if page.applied:
                return None
            error = "pfSense reported a problem applying the route changes"
        except _SessionLost:
            raise
        except (requests.RequestException, PfSenseError) as e:
            failure = _device_error(e, f"Applying the route changes failed on {self.host}")
            if failure.kind != "rejected":
                raise failure from e
            error = f"Applying the route changes failed: {e}"
        logger.error("%s on %s", error, self.host)
        return error

    @staticmethod
    def _conflict_error(route: Route) -> str:
        return f"A manual route already exists for this destination: {route.text}"


    def _get_page(self, path: str) -> str:
        """GET a page of the logged-in web interface."""
        return self._check_page(self.session.get(self._get_url(path), timeout=30))

    def _post_page(self, path: str, data: dict) -> str:
        """POST a form, adding the CSRF token."""
        return self._check_page(self.session.post(
            self._get_url(path), data={**data, "__csrf_magic": self.csrf_token}, timeout=30))

    def _check_page(self, resp) -> str:
        resp.raise_for_status()
        self._refresh_csrf(resp.text)
        if "usernamefld" in resp.text and "passwordfld" in resp.text:
            raise self._session_lost()
        return resp.text

    def _start_session(self) -> None:
        try:
            self._ensure_session()
        except PfSenseError:
            self.session = None  # do not reuse a session that never logged in
            raise

    def _apply(self, path: str) -> None:
        """Apply saved changes; raise PfSenseError unless pfSense confirms it."""
        html = self._post_page(path, {"apply": "Apply Changes"})
        if not _page_flags(html).applied:
            raise PfSenseError(f"pfSense did not confirm applying the changes on {self.host}")

    def _find_alias(self, alias_name: str) -> tuple:
        """Return (alias id or None, whether changes wait for "apply").

        None means the alias list was read and has no alias of that name.
        """
        html = self._get_page("/firewall_aliases.php")
        listing = _AliasList()
        listing.feed(html)
        if not listing.complete:
            raise PfSenseError(f"Unrecognised alias list page on {self.host}")
        alias_id = listing.aliases.get(alias_name)
        if alias_id is None and alias_name in listing.aliases:
            raise PfSenseError(f"Alias '{alias_name}' has no edit link on {self.host}")
        return alias_id, _page_flags(html).pending

    def _read_alias(self, alias_name: str, alias_id: str) -> tuple:
        """Return (entries as [(entry, description)], alias description)."""
        form = _AliasForm()
        form.feed(self._get_page(f"/firewall_aliases_edit.php?id={alias_id}"))
        if not form.complete or form.fields["name"] != alias_name:
            raise PfSenseError(f"Unrecognised edit page for alias '{alias_name}' on {self.host}")
        if form.fields.get("type") not in ("host", "network"):
            raise DeviceError("config", f"Alias '{alias_name}' on {self.host} "
                              "is not a host or network alias")
        return form.entries(), form.fields.get("descr")

    def _save_alias(self, alias_name: str, ips: list, alias_id: str = None,
                    details: dict = None, descr: str = None) -> None:
        """Save the alias and read it back. Does not apply."""
        path = "/firewall_aliases_edit.php" + (f"?id={alias_id}" if alias_id is not None else "")
        self._get_page(path)  # fresh CSRF token
        html = self._post_page(path, self._build_alias_form_data(
            alias_name, ips, alias_id, details, descr))
        form = _FormErrors()
        form.feed(html)
        if form.rejected:
            raise PfSenseError("pfSense rejected the alias: "
                               + ("; ".join(form.messages) or "unknown error"))
        saved_id, _ = self._find_alias(alias_name)
        saved = self._read_alias(alias_name, saved_id)[0] if saved_id is not None else None
        if saved is None or {_entry_key(e) for e, _ in saved} != {_entry_key(i) for i in ips}:
            raise PfSenseError(f"pfSense did not save alias '{alias_name}' as sent")

    def ensure_alias_exists(self, alias_name: str, ips: List[str]) -> bool:
        """Create a pfSense alias, or replace its entries with the given list.

        Args:
            alias_name: Name of the alias (e.g. 'soc_blocklist').
            ips: Every IP address the alias must hold.

        Returns:
            True once the alias is saved and applied.

        Raises:
            PfSenseError: If the alias cannot be read, saved or applied.
                Nothing is written after a failed read.
        """
        return self._relogin_once(lambda: self._ensure_alias_exists(alias_name, ips))

    def _ensure_alias_exists(self, alias_name: str, ips: List[str]) -> bool:
        try:
            self._start_session()
            alias_id, _ = self._find_alias(alias_name)
            details, descr = {}, None
            if alias_id is not None:
                entries, descr = self._read_alias(alias_name, alias_id)
                details = {_entry_key(e): d for e, d in entries}
            self._save_alias(alias_name, ips, alias_id, details, descr)
            self._apply("/firewall_aliases.php")
        except (requests.RequestException, DeviceError) as e:
            raise PfSenseError(
                f"Failed to ensure alias '{alias_name}' on {self.host}: {e}"
            ) from e
        logger.info("Alias '%s' ensured with %d IPs on %s", alias_name, len(ips), self.host)
        return True

    def _merge_alias(self, alias_name: str, ip_addresses: list, action: str,
                     must_exist: bool = False) -> dict:
        """Add or remove entries, keeping every other entry of the alias.

        Entries are compared with their masks. Only an alias missing from a
        readable alias list counts as empty.

        Returns:
            Dict with 'success', 'skipped' and 'failed' ({ip, error}).
        """
        sent = set()  # IPs a save was attempted for
        return self._relogin_once(lambda: self._merge_alias_once(
            alias_name, ip_addresses, action, must_exist, sent))

    def _merge_alias_once(self, alias_name: str, ip_addresses: list, action: str,
                          must_exist: bool, sent: set) -> dict:
        results = {"success": [], "failed": [], "skipped": []}
        wanted = {}  # network -> requested spellings
        for ip in ip_addresses:
            try:
                wanted.setdefault(parse_destination(ip), []).append(ip)
            except ValueError:
                results["failed"].append({"ip": ip, "error": "Not an IP address or range"})

        self._start_session()
        alias_id, pending = self._find_alias(alias_name)
        entries, descr = [], None
        if alias_id is not None:
            entries, descr = self._read_alias(alias_name, alias_id)
        elif must_exist:
            raise PfSenseError(f"Alias '{alias_name}' not found on {self.host}")

        present = {_entry_key(e) for e, _ in entries}
        for network, ips in wanted.items():
            changes = (network not in present) == (action == "add")
            results["success" if changes else "skipped"].extend(ips)

        if results["success"]:
            if action == "add":
                merged = [e for e, _ in entries] + [
                    ips[0] for network, ips in wanted.items() if network not in present]
            else:
                merged = [e for e, _ in entries if _entry_key(e) not in wanted]
            sent.update(results["success"])
            self._save_alias(alias_name, merged, alias_id,
                             {_entry_key(e): d for e, d in entries}, descr)
        # A change saved by an earlier, failed run may still wait for "apply"
        if results["success"] or pending:
            self._apply("/firewall_aliases.php")
        # Saved before the session ended: this call made the change
        results["success"] += [i for i in results["skipped"] if i in sent]
        results["skipped"] = [i for i in results["skipped"] if i not in sent]
        return results

    def add_ip_to_alias(self, alias_name: str, ip_address: str) -> bool:
        """Add a single IP to an existing pfSense alias.

        Returns:
            True if the alias holds the IP.

        Raises:
            PfSenseError: If the operation fails or alias not found.
        """
        return self._change_alias_entry(alias_name, ip_address, "add")

    def remove_ip_from_alias(self, alias_name: str, ip_address: str) -> bool:
        """Remove a single IP from a pfSense alias.

        Returns:
            True if the IP was removed successfully.

        Raises:
            PfSenseError: If the operation fails or alias/IP not found.
        """
        return self._change_alias_entry(alias_name, ip_address, "remove")

    def _change_alias_entry(self, alias_name: str, ip_address: str, action: str) -> bool:
        context = f"Failed to {action} {ip_address} in alias '{alias_name}' on {self.host}"
        try:
            result = self._merge_alias(alias_name, [ip_address], action, must_exist=True)
        except (requests.RequestException, DeviceError) as e:
            raise PfSenseError(f"{context}: {e}") from e
        if result["failed"]:
            raise PfSenseError(f"{context}: {result['failed'][0]['error']}")
        if action == "remove" and result["skipped"]:
            raise PfSenseError(f"IP {ip_address} not found in alias '{alias_name}' on {self.host}")
        return True

    def object_exists(self) -> bool:
        """True if the alias of this client's name is on the device."""
        self._start_session()
        return self._relogin_once(lambda: self._find_alias(self.alias_name))[0] is not None

    def remove_object(self) -> None:
        """Delete the alias. pfSense refuses while something refers to it."""
        self.remove_alias(self.alias_name)

    def repoint_floating_rules(self, old: str, new: str) -> None:
        """Edit the application's floating rules that reference *old* in place.

        Every other setting of each rule is submitted as the edit page holds it.

        Raises:
            PfSenseError: If a rule cannot be read or saved, or still refers to *old*.
        """
        self._start_session()
        self._relogin_once(lambda: self._repoint_floating_rules(old, new))

    def _repoint_floating_rules(self, old: str, new: str) -> None:
        rules_path = "/firewall_rules.php?if=FloatingRules"
        html = self._get_page(rules_path)
        for _, rule_id in _own_rules(html, old):
            if not rule_id:
                raise PfSenseError(f"A floating rule on {self.host} has no edit link")
            path = f"/firewall_rules_edit.php?id={rule_id}"
            form = _RuleForm()
            form.feed(self._get_page(path))
            data = form.fields
            targets = [key for key in ("src", "dst") if data.get(key) == old]
            if not targets:
                raise PfSenseError(f"Unrecognised rule edit page on {self.host}")
            data.update(dict.fromkeys(targets, new))
            if "descr" in data:
                data["descr"] = data["descr"].replace(f"({old})", f"({new})")
            data.update(id=rule_id, save="Save")
            self._create_single_floating_rule(data, path)
        self._apply(rules_path)
        if _own_rules(self._get_page(rules_path), old):
            raise PfSenseError(f"A floating rule on {self.host} still refers to '{old}'")

    def _include_ipv6(self, rules: list) -> bool:
        """Change IPv4-only rules of the application to IPv4+IPv6, in place.

        An IPv4 rule ignores the IPv6 entries of the alias. Returns True if a
        rule was saved, so that the change still has to be applied.
        """
        ipv4_only = [i for text, i in rules if re.search(r"\bIPv4(?![+\w])", text)]
        for rule_id in ipv4_only:
            if not rule_id:
                raise PfSenseError(f"A floating rule on {self.host} has no edit link")
            path = f"/firewall_rules_edit.php?id={rule_id}"
            form = _RuleForm()
            form.feed(self._get_page(path))
            if form.fields.get("ipprotocol") != "inet":
                raise PfSenseError(f"Unrecognised rule edit page on {self.host}")
            self._create_single_floating_rule(
                {**form.fields, "ipprotocol": "inet46", "id": rule_id, "save": "Save"}, path)
        return bool(ipv4_only)

    def _create_single_floating_rule(self, rule_data: dict,
                                     path: str = "/firewall_rules_edit.php") -> None:
        """Submit a single floating rule form to pfSense.

        Args:
            rule_data: Form data dict for the rule (without CSRF token).

        Raises:
            PfSenseError: If the form submission fails or pfSense returns errors.
        """
        # GET the rule edit page for a fresh CSRF token
        rule_url = self._get_url(path)
        self._check_page(self.session.get(rule_url, timeout=30))

        # Merge CSRF token into the form data
        form_data = {"__csrf_magic": self.csrf_token}
        form_data.update(rule_data)

        resp = self.session.post(rule_url, data=form_data, timeout=30, allow_redirects=True)
        if resp.status_code >= 400:
            logger.error("pfSense returned %d for rule creation on %s. Body (first 500 chars): %s",
                         resp.status_code, self.host, resp.text[:500])
            resp.raise_for_status()
        self._check_page(resp)

        # Check for pfSense input validation errors in the response.
        # On success, pfSense redirects to the rules list (302) or shows
        # the rules page without error divs. On failure, it re-renders
        # the edit form with class="input-errors" or "alert-danger".
        body_lower = resp.text.lower()
        if "input-errors" in body_lower or "alert-danger" in body_lower:
            # Try to extract the error message
            import re as _re
            err_match = _re.search(
                r'class="[^"]*(?:input-errors|alert-danger)[^"]*"[^>]*>(.*?)</div>',
                resp.text,
                _re.DOTALL | _re.IGNORECASE,
            )
            err_detail = err_match.group(1).strip() if err_match else "unknown validation error"
            # Strip HTML tags for a cleaner message
            err_detail = _re.sub(r'<[^>]+>', ' ', err_detail).strip()
            logger.error("pfSense rejected the rule: %s", err_detail)
            raise PfSenseError(f"pfSense rejected the rule: {err_detail}")

        logger.debug("Floating rule submitted successfully on %s", self.host)

    def create_floating_rule(self, alias_name: str) -> bool:
        """Create floating block rules referencing the given alias.

        Creates TWO floating firewall rules on pfSense:
          1. Inbound  — block traffic FROM the alias (source) TO any destination
          2. Outbound — block traffic FROM any source TO the alias (destination)

        This ensures blocked IPs cannot send or receive traffic through
        the firewall.

        Args:
            alias_name: Name of the pfSense alias to reference.

        Returns:
            True if both rules were created and applied successfully.

        Raises:
            PfSenseError: If the operation fails.
        """
        return self._relogin_once(lambda: self._create_floating_rule(alias_name))

    def _create_floating_rule(self, alias_name: str) -> bool:
        try:
            self._start_session()

            # Check if floating rules already exist
            rules_path = "/firewall_rules.php?if=FloatingRules"
            html = self._get_page(rules_path)

            own = _own_rules(html, alias_name)
            has_inbound = any("Inbound block" in text for text, _ in own)
            has_outbound = any("Outbound block" in text for text, _ in own)

            if has_inbound and has_outbound:
                # An earlier apply may have failed
                if self._include_ipv6(own) or _page_flags(html).pending:
                    self._apply(rules_path)
                logger.info("Floating rules already exist for alias '%s' on %s, skipping", alias_name, self.host)
                return True

            # --- Rule 1: Inbound — source = alias, destination = any ---
            if not has_inbound:
                inbound_data = {
                    "type": "block",
                    "interface[]": ["any"],
                    "ipprotocol": "inet46",
                    "proto": "any",
                    "srctype": "single",
                    "src": alias_name,
                    "dsttype": "any",
                    "descr": f"SOC IP Blocker — Inbound block ({alias_name})",
                    "floating": "yes",
                    "quick": "yes",
                    "direction": "any",
                    "save": "Save",
                }
                logger.info("Creating inbound floating rule for alias '%s' on %s", alias_name, self.host)
                self._create_single_floating_rule(inbound_data)

            # --- Rule 2: Outbound — source = any, destination = alias ---
            if not has_outbound:
                outbound_data = {
                    "type": "block",
                    "interface[]": ["any"],
                    "ipprotocol": "inet46",
                    "proto": "any",
                    "srctype": "any",
                    "dsttype": "single",
                    "dst": alias_name,
                    "descr": f"SOC IP Blocker — Outbound block ({alias_name})",
                    "floating": "yes",
                    "quick": "yes",
                    "direction": "any",
                    "save": "Save",
                }
                logger.info("Creating outbound floating rule for alias '%s' on %s", alias_name, self.host)
                self._create_single_floating_rule(outbound_data)

            # --- Apply changes on the floating rules page ---
            self._get_page(rules_path)
            self._apply(rules_path)

            saved = [text for text, _ in _own_rules(self._get_page(rules_path), alias_name)]
            if not all(any(kind in text for text in saved)
                       for kind in ("Inbound block", "Outbound block")):
                raise PfSenseError(
                    f"pfSense did not save the floating rules for '{alias_name}' on {self.host}")

            logger.info(
                "Created inbound + outbound floating block rules for alias '%s' on %s",
                alias_name, self.host,
            )
            return True

        except requests.RequestException as e:
            raise PfSenseError(
                f"Failed to create floating rule for alias '{alias_name}' on {self.host}: {e}"
            ) from e

    def remove_floating_rules(self, alias_name: str) -> bool:
        """Remove SOC IP Blocker floating rules from pfSense.

        Finds and deletes the floating rules marked 'SOC IP Blocker' that
        reference the alias.

        Args:
            alias_name: Name of the alias referenced by the rules.

        Returns:
            True if rules were removed successfully.

        Raises:
            PfSenseError: If the operation fails.
        """
        return self._relogin_once(lambda: self._remove_floating_rules(alias_name))

    def _remove_floating_rules(self, alias_name: str) -> bool:
        try:
            self._start_session()

            rules_path = "/firewall_rules.php?if=FloatingRules"
            floating_url = self._get_url(rules_path)
            resp = self.session.get(floating_url, timeout=30)
            self._check_page(resp)  # a login page must not read as "no rules"

            own = _own_rules(resp.text, alias_name)
            if any(not i for _, i in own):
                raise PfSenseError(f"A floating rule on {self.host} has no delete link")
            rule_ids = [i for _, i in own]

            if not rule_ids:
                if _page_flags(resp.text).pending:  # deleted earlier, not yet in effect
                    self._apply(rules_path)
                logger.info("No SOC IP Blocker floating rules found on %s", self.host)
                return True

            logger.info("Found %d SOC IP Blocker floating rule(s) to remove on %s: %s",
                        len(rule_ids), self.host, rule_ids)

            # Delete rules in reverse order (highest ID first) to avoid index shifting
            for rule_id in sorted(rule_ids, key=int, reverse=True):
                # pfSense 16.0+ requires POST for deletions (usepost attribute)
                delete_data = {
                    "__csrf_magic": self.csrf_token,
                    "act": "del",
                    "if": "FloatingRules",
                    "id": rule_id,
                }
                resp = self.session.post(
                    self._get_url("/firewall_rules.php"),
                    data=delete_data, timeout=30
                )
                self._check_page(resp)
                logger.debug("Deleted floating rule ID %s on %s", rule_id, self.host)

            # Apply changes
            self._get_page(rules_path)
            self._apply(rules_path)

            # Verify rules were actually removed
            if _own_rules(self._get_page(rules_path), alias_name):
                logger.warning("SOC IP Blocker rules still present after deletion attempt on %s", self.host)
                raise PfSenseError(
                    f"Failed to remove floating rules on {self.host}: rules still present after deletion"
                )

            logger.info("Removed %d SOC IP Blocker floating rule(s) on %s", len(rule_ids), self.host)
            return True

        except PfSenseError:
            raise
        except requests.RequestException as e:
            raise PfSenseError(
                f"Failed to remove floating rules on {self.host}: {e}"
            ) from e

    def remove_alias(self, alias_name: str) -> bool:
        """Remove a pfSense alias by name.

        Args:
            alias_name: Name of the alias to remove.

        Returns:
            True if the alias was removed successfully.

        Raises:
            PfSenseError: If the operation fails or alias not found.
        """
        return self._relogin_once(lambda: self._remove_alias(alias_name))

    def _remove_alias(self, alias_name: str) -> bool:
        try:
            self._start_session()
            alias_id, pending = self._find_alias(alias_name)
            if alias_id is None:
                if pending:  # deleted earlier, not yet in effect
                    self._apply("/firewall_aliases.php")
                logger.info("Alias '%s' not found on %s, nothing to remove", alias_name, self.host)
                return True

            logger.info("Found alias '%s' with ID %s on %s, removing", alias_name, alias_id, self.host)
            # pfSense 16.0+ requires POST for deletions (usepost attribute)
            self._post_page("/firewall_aliases.php", {"act": "del", "tab": "ip", "id": alias_id})
            if self._find_alias(alias_name)[0] is not None:
                raise PfSenseError(
                    f"Failed to remove alias '{alias_name}' on {self.host}: alias still present after deletion"
                )
            self._apply("/firewall_aliases.php")

            logger.info("Removed alias '%s' on %s", alias_name, self.host)
            return True

        except requests.RequestException as e:
            raise PfSenseError(
                f"Failed to remove alias '{alias_name}' on {self.host}: {e}"
            ) from e

    def probe(self) -> ProbeResult:
        """Log in with a new session and say why that failed, if it did."""
        def check():
            self.session = None
            try:
                self.login(timeout=10)
            except PfSenseError as e:
                self.session = None
                raise _device_error(e, f"Health check failed on {self.host}") from e

        return probe_call(check, f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Return True if the web interface is reachable and accepts the login."""
        return self.probe().kind is None

    def get_alias_entries(self, alias_name: str) -> set:
        """Retrieve current entries from a pfSense alias for reconciliation.

        Args:
            alias_name: Name of the alias to query.

        Returns:
            Set of IP/CIDR strings currently in the alias.

        Raises:
            PfSenseError: If the alias is not found or cannot be read.
        """
        try:
            self._start_session()

            def read():
                alias_id, _ = self._find_alias(alias_name)
                if alias_id is None:
                    raise PfSenseError(f"Alias '{alias_name}' not found on {self.host}")
                return self._read_alias(alias_name, alias_id)[0]

            entries = self._relogin_once(read)
        except (requests.RequestException, DeviceError) as e:
            raise PfSenseError(
                f"Failed to get alias entries for '{alias_name}' on {self.host}: {e}"
            ) from e
        logger.debug("Retrieved %d entries from alias '%s' on %s",
                     len(entries), alias_name, self.host)
        return {entry for entry, _ in entries}

    def get_route_table(self) -> RouteTable:
        """Read the static routes, telling owned routes from manual ones.

        Raises:
            PfSenseError: If the page cannot be read or parsed.
        """
        try:
            table, _ = self._relogin_once(self._read_routes)
        except requests.RequestException as e:
            raise PfSenseError(
                f"Failed to get static routes from {self.host}: {e}"
            ) from e
        return table

    def read_block_state(self) -> tuple:
        """Read both places a block can be: the static routes and the alias.

        Returns:
            ``(route table, alias entries, unapplied)``. A missing alias has no
            entries. *unapplied* is True while either page still waits for
            "Apply Changes", so what it lacks may still be in force.

        Raises:
            DeviceError: If either cannot be read completely.
        """
        def read():
            table, page = self._read_routes()
            alias_id, pending = self._find_alias(self.alias_name)
            entries = []
            if alias_id is not None:
                entries, _ = self._read_alias(self.alias_name, alias_id)
            return table, page, pending, entries

        try:
            table, page, pending, entries = self._relogin_once(read)
        except (requests.RequestException, PfSenseError) as e:
            raise _device_error(e, f"Reading blocks failed on {self.host}") from e
        return table, {entry for entry, _ in entries}, page.pending or pending

    def get_static_routes(self) -> set:
        """Retrieve current null routes for reconciliation.

        Returns the destinations of all enabled Null4 and Null6 routes,
        manual ones included.

        Returns:
            Set of CIDR strings that have null routes.

        Raises:
            PfSenseError: If the page cannot be read or parsed.
        """
        try:
            table, _ = self._relogin_once(self._read_routes)
        except requests.RequestException as e:
            raise PfSenseError(
                f"Failed to get static routes from {self.host}: {e}"
            ) from e
        routes = {str(r.network) for r in table.routes() if r.null and not r.disabled}
        logger.debug("Retrieved %d null routes from %s", len(routes), self.host)
        return routes

    # --- BaseDeviceClient adapter methods ---

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Adapter for BaseDeviceClient interface.

        Routes to alias-based or null-route methods based on self.block_method.
        """
        if self.block_method == "floating_rule":
            return self._add_via_alias(ip_addresses)
        return self.add_null_routes_bulk(ip_addresses)

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Adapter for BaseDeviceClient interface.

        Routes to alias-based or null-route methods based on self.block_method.
        """
        if self.block_method == "floating_rule":
            return self._remove_via_alias(ip_addresses)
        return self.remove_null_routes_bulk(ip_addresses)

    def _add_via_alias(self, ip_addresses: list) -> dict:
        """Add IPs to the alias and make sure the floating rules use it.

        Raises:
            DeviceError: If the alias cannot be read, saved or applied, or the
                rules cannot be ensured. Nothing is written after a failed read.
        """
        try:
            results = self._merge_alias(self.alias_name, ip_addresses, "add")
            self.create_floating_rule(self.alias_name)
        except (requests.RequestException, PfSenseError) as e:
            raise _device_error(e, f"Alias add failed on {self.host}") from e
        return results

    def _remove_via_alias(self, ip_addresses: list) -> dict:
        """Remove IPs from the alias. A missing alias leaves nothing to remove.

        Raises:
            DeviceError: As for ``_add_via_alias``.
        """
        try:
            return self._merge_alias(self.alias_name, ip_addresses, "remove")
        except (requests.RequestException, PfSenseError) as e:
            raise _device_error(e, f"Alias remove failed on {self.host}") from e
