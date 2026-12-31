"""Check Point firewall client for managing IP blocks via Management API.

Uses the Check Point Management API (HTTPS REST) with session-based
authentication.  Host objects are created with a ``SOC_`` prefix and
added to a network group.  All changes must be followed by a
``publish`` call to commit the session.

On publish failure, ``discard`` is called to roll back uncommitted
changes.
"""

import logging
import time
from typing import Optional

import requests
import urllib3

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.errors import DeviceError
from clients.http_errors import AUTH_STATUSES, error_kind, probe_call

# Suppress InsecureRequestWarning for self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

BATCH_SIZE = 200
MAX_GROUP_OBJECTS = 10000
PUBLISH_TIMEOUT = 120  # seconds
PUBLISH_POLL = 1  # seconds


class CheckPointError(Exception):
    """Custom exception for Check Point client operations."""
    pass


class CheckPointClient(BaseDeviceClient):
    """Client for managing IP blocks on Check Point firewalls via HTTPS.

    Uses the Check Point Management API with session-based auth.  Each
    session begins with a ``/web_api/login`` call that returns a session
    ID (``sid``).  The ``sid`` is included in the ``X-chkp-sid`` header
    for all subsequent API calls.

    Host objects are named with a ``SOC_`` prefix where dots are
    replaced by underscores (e.g. ``SOC_192_168_1_1`` for IP
    ``192.168.1.1``) so they can be identified and cleaned up.

    When the number of objects in a single network group exceeds
    ``MAX_GROUP_OBJECTS`` (10,000), entries are split across multiple
    groups with numeric suffixes.
    """

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, api_port: int, username: str,
                 password: str,
                 object_group_name: str = "SOC_BLOCKLIST",
                 domain: str = ""):
        """Initialize HTTPS connection parameters for Check Point.

        Args:
            host: Hostname or IP of the Check Point management server.
            api_port: Management API port (typically 443).
            username: API username.
            password: API password.
            object_group_name: Name of the network group to manage
                (default: SOC_BLOCKLIST).
            domain: Optional domain name for multi-domain server (MDS)
                environments.
        """
        self.host = host
        self.api_port = api_port
        self.username = username
        self.password = password
        self.object_group_name = object_group_name
        self.domain = domain
        self.base_url = f"https://{self.host}:{self.api_port}/web_api"
        self.sid: Optional[str] = None
        self.session = requests.Session()

    # ------------------------------------------------------------------
    # Naming helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _host_object_name(ip: str) -> str:
        """Return the Check Point host object name for an IP.

        Dots and colons are replaced with underscores.  CIDR /32
        suffixes are stripped.

        Examples:
            '192.168.1.1'     -> 'SOC_192_168_1_1'
            '10.0.0.1/32'     -> 'SOC_10_0_0_1'

        Args:
            ip: IP address, optionally with CIDR notation.

        Returns:
            Name string like ``SOC_192_168_1_1``.
        """
        # An IPv6 /32 is a range; its name must not be that of the first host
        addr = ip if ":" in ip else ip.removesuffix("/32")
        addr = addr.replace("/", "_")
        return "SOC_" + addr.replace(".", "_").replace(":", "_")

    @staticmethod
    def _bare_ip(ip_str: str) -> str:
        """Strip the single-host suffix (/32, or /128 for IPv6) from an address.

        A range keeps its prefix, so an IPv6 /32 is never taken for a host.

        Args:
            ip_str: IP address, optionally with CIDR notation.

        Returns:
            Bare IP address string.
        """
        return ip_str.removesuffix("/128" if ":" in ip_str else "/32")

    # ------------------------------------------------------------------
    # Group splitting helpers
    # ------------------------------------------------------------------

    also_names = ()  # further groups to change (name change)

    def _group_name(self, index: int, base: str = None) -> str:
        """Return the network group name for a given split index.

        Index 0 uses the base name; subsequent indices get a numeric
        suffix starting at 2.

        Args:
            index: Zero-based split index.

        Returns:
            Group name, e.g. ``SOC_BLOCKLIST`` or ``SOC_BLOCKLIST_2``.
        """
        if index == 0:
            return base or self.object_group_name
        return f"{base or self.object_group_name}_{index + 1}"

    # ------------------------------------------------------------------
    # API helpers
    # ------------------------------------------------------------------

    def _api_call(self, endpoint: str, payload: dict) -> dict:
        """Make an authenticated API call to the Check Point Management API.

        Args:
            endpoint: API endpoint path (e.g. ``add-host``).
            payload: JSON request body.

        Returns:
            Parsed JSON response dict.

        Raises:
            DeviceError: If the server cannot be reached or refuses the session.
            CheckPointError: If the answer cannot be read.
        """
        url = f"{self.base_url}/{endpoint}"
        headers = {"Content-Type": "application/json"}
        if self.sid:
            headers["X-chkp-sid"] = self.sid

        try:
            resp = self.session.post(
                url, json=payload, headers=headers,
                verify=self.verify_tls, timeout=30,
            )
        except requests.RequestException as e:
            raise DeviceError(
                error_kind(e), f"API call to {endpoint} failed: {e}"
            ) from e
        if resp.status_code in AUTH_STATUSES:
            raise DeviceError(
                "auth", f"API call to {endpoint} was refused: HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as e:
            raise CheckPointError(
                f"API call to {endpoint} failed: HTTP {resp.status_code}, not JSON"
            ) from e
        if not isinstance(data, dict):
            raise CheckPointError(
                f"API call to {endpoint} failed: HTTP {resp.status_code}, unexpected reply")
        return data

    def _login(self) -> str:
        """Authenticate and obtain a session ID.

        Returns:
            Session ID string.

        Raises:
            DeviceError: If the server cannot be reached or the login is refused.
            CheckPointError: If login fails for another reason.
        """
        payload: dict = {
            "user": self.username,
            "password": self.password,
        }
        if self.domain:
            payload["domain"] = self.domain

        data = self._api_call("login", payload)
        sid = data.get("sid")
        if not sid:
            msg = data.get("message", "Unknown login error")
            if data.get("code") == "err_login_failed":
                raise DeviceError("auth", f"Login failed: {msg}")
            raise CheckPointError(f"Login failed: {msg}")
        self.sid = sid
        return sid

    def _publish(self) -> None:
        """Publish (commit) the current session and wait for the task to succeed.

        Raises:
            CheckPointError: If publish fails.
            DeviceError: ``timeout`` if the task does not finish.
        """
        data = self._api_call("publish", {})
        if "task-id" not in data:
            raise CheckPointError(
                f"Publish failed: {data.get('message', 'Unknown error')}"
            )
        deadline = time.monotonic() + PUBLISH_TIMEOUT
        while True:
            reply = self._api_call("show-task", {"task-id": data["task-id"]})
            tasks = reply.get("tasks")
            status = tasks[0].get("status") if tasks else None
            if status == "succeeded":
                return
            if status != "in progress":
                raise CheckPointError(
                    f"Publish failed: {status or reply.get('message', 'no task status')}")
            if time.monotonic() >= deadline:
                raise DeviceError(
                    "timeout", f"Publish did not finish within {PUBLISH_TIMEOUT} s")
            time.sleep(PUBLISH_POLL)

    def _discard(self) -> dict:
        """Discard (roll back) uncommitted changes in the current session.

        Returns:
            API response dict.
        """
        try:
            return self._api_call("discard", {})
        except (CheckPointError, DeviceError):
            logger.warning("Discard call failed on %s", self.host)
            return {}

    def _logout(self) -> None:
        """Log out and invalidate the session."""
        try:
            self._api_call("logout", {})
        except (CheckPointError, DeviceError):
            logger.warning("Logout call failed on %s", self.host)
        finally:
            self.sid = None

    @staticmethod
    def _already_exists(data: dict) -> bool:
        """True if ``add-host`` refused because the name is taken."""
        texts = [data.get("message", "")] + [
            e.get("message", "") for e in data.get("errors", [])]
        return any(phrase in text.lower() for text in texts
                   for phrase in ("already exists", "more than one object named"))

    # ------------------------------------------------------------------
    # add_rules_bulk
    # ------------------------------------------------------------------

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create host objects and add them to the network group.

        Creates host objects via ``add-host`` with ``SOC_`` prefix
        naming, then adds them to the configured network group via
        ``set-group``.  When objects exceed ``MAX_GROUP_OBJECTS``,
        splits across multiple groups with numeric suffixes.

        Calls ``publish`` after each batch.  If ``set-group`` or the publish
        fails, calls ``discard`` to roll back and returns the batch's IPs as
        failed.  Hosts that already exist are added to the group too.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the server cannot be reached or refuses the session.
        """
        results: dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            self._login()
            try:
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    batch_existing: list = []
                    batch_names: list = []

                    for ip in batch:
                        try:
                            obj_name = self._host_object_name(ip)
                            bare = self._bare_ip(ip)

                            # Create host object
                            data = self._api_call("add-host", {
                                "name": obj_name,
                                "ip-address": bare,
                            })

                            if "uid" in data:
                                batch_success.append(ip)
                                batch_names.append(obj_name)
                            elif self._already_exists(data):
                                # It may not be in the group yet
                                batch_existing.append(ip)
                                batch_names.append(obj_name)
                            else:
                                msg = data.get("message", "Unknown error")
                                results["failed"].append(
                                    {"ip": ip, "error": msg}
                                )
                        except CheckPointError as e:
                            results["failed"].append(
                                {"ip": ip, "error": str(e)}
                            )

                    if not batch_names:
                        continue
                    # Add the hosts to the group(s), then publish
                    try:
                        current_total = (len(results["success"])
                                         + len(results["skipped"])
                                         + len(batch_names))
                        self._add_to_groups(batch_names, current_total)
                        self._publish()
                        results["success"].extend(batch_success)
                        results["skipped"].extend(batch_existing)
                    except CheckPointError as pe:
                        self._discard()
                        for ip in batch_success + batch_existing:
                            results["failed"].append(
                                {"ip": ip, "error": str(pe)}
                            )
            except DeviceError as e:
                if e.kind != "unreachable":
                    self._discard()  # leave no unpublished changes behind
                raise
            finally:
                self._logout()
        except DeviceError as e:
            e.success = list(results["success"])
            e.skipped = list(results["skipped"])
            e.failed = list(results["failed"])
            raise
        except CheckPointError as e:
            processed = (
                set(results["success"])
                | {f["ip"] for f in results["failed"]}
                | set(results["skipped"])
            )
            for ip in ip_addresses:
                if ip not in processed:
                    results["failed"].append({"ip": ip, "error": str(e)})

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def _add_to_groups(self, obj_names: list, current_total: int) -> None:
        """Add host object names to the appropriate network group(s).

        Distributes objects across groups based on the current total
        count and ``MAX_GROUP_OBJECTS`` limit.

        Args:
            obj_names: List of host object names to add.
            current_total: Current total number of objects across all
                groups (used for split index calculation).

        Raises:
            CheckPointError: If a group does not take the members.
        """
        # Group the names by which split group they belong to
        groups: dict = {}
        base_count = current_total - len(obj_names)
        for idx, name in enumerate(obj_names):
            group_index = (base_count + idx) // MAX_GROUP_OBJECTS
            group_name = self._group_name(group_index)
            groups.setdefault(group_name, []).append(name)

        for group_name, members in groups.items():
            index = 0 if group_name == self.object_group_name else int(
                group_name.rsplit("_", 1)[1]) - 1
            for base in (self.object_group_name, *self.also_names):
                name = self._group_name(index, base)
                data = self._api_call("set-group", {
                    "name": name,
                    "members": {"add": members},
                })
                if "uid" in data:
                    continue
                # An old name's group that is gone needs no update
                if base in self.also_names and self._read_group(name) is None:
                    continue
                raise CheckPointError(
                    f"Could not add to group {name}: "
                    f"{data.get('message', 'no confirmation')}")

    # ------------------------------------------------------------------
    # remove_rules_bulk
    # ------------------------------------------------------------------

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove host objects from the network group and delete them.

        Removes host objects from the group via ``set-group``, then
        deletes them via ``delete-host``.  Calls ``publish`` after each
        batch.  If a group change or the publish fails, calls ``discard``.

        Missing objects are skipped gracefully.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the server cannot be reached or refuses the session.
        """
        results: dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            self._login()
            try:
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    batch_names = [(ip, self._host_object_name(ip))
                                   for ip in batch]

                    # A host cannot be deleted while a group holds it
                    try:
                        changed = self._remove_from_groups(
                            [n for _, n in batch_names])
                    except CheckPointError as e:
                        self._discard()
                        results["failed"].extend(
                            {"ip": ip, "error": str(e)} for ip in batch)
                        continue

                    # Delete host objects
                    for ip, obj_name in batch_names:
                        try:
                            data = self._api_call("delete-host", {
                                "name": obj_name,
                            })
                        except CheckPointError as e:
                            results["failed"].append(
                                {"ip": ip, "error": str(e)}
                            )
                            continue
                        if data.get("code") == "generic_err_object_not_found":
                            results["skipped"].append(ip)
                        elif data.get("message") == "OK" and "code" not in data:
                            batch_success.append(ip)
                        else:
                            results["failed"].append({
                                "ip": ip,
                                "error": data.get("message", "Delete not confirmed"),
                            })

                    # Publish after each batch
                    if changed or batch_success:
                        try:
                            self._publish()
                            results["success"].extend(batch_success)
                        except CheckPointError as pe:
                            self._discard()
                            for ip in batch_success:
                                results["failed"].append(
                                    {"ip": ip, "error": str(pe)}
                                )
            except DeviceError as e:
                if e.kind != "unreachable":
                    self._discard()  # leave no unpublished changes behind
                raise
            finally:
                self._logout()
        except DeviceError as e:
            e.success = list(results["success"])
            e.skipped = list(results["skipped"])
            e.failed = list(results["failed"])
            raise
        except CheckPointError as e:
            processed = (
                set(results["success"])
                | {f["ip"] for f in results["failed"]}
                | set(results["skipped"])
            )
            for ip in ip_addresses:
                if ip not in processed:
                    results["failed"].append({"ip": ip, "error": str(e)})

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def _read_group(self, name: str) -> Optional[dict]:
        """Return the group, or None if it does not exist.

        Raises:
            CheckPointError: If the group cannot be read.
        """
        data = self._api_call("show-group", {"name": name})
        if data.get("code") == "generic_err_object_not_found":
            return None
        if "uid" not in data:
            raise CheckPointError(
                f"Could not read group {name}: {data.get('message', 'no answer')}")
        return data

    def _remove_from_groups(self, obj_names: list) -> bool:
        """Remove host object names from all managed network groups.

        Tries the base group and numbered suffixes.  A group may refuse the
        whole list because some names are not members, so after a refusal the
        group is read and only the members it holds are removed.

        Args:
            obj_names: List of host object names to remove.

        Returns:
            True if a group was changed.

        Raises:
            CheckPointError: If a group cannot be read or keeps a member.
        """
        changed = False
        for base in (self.object_group_name, *self.also_names):
            for idx in range(10):
                name = self._group_name(idx, base)
                data = self._api_call("set-group", {
                    "name": name,
                    "members": {"remove": obj_names},
                })
                if "uid" in data:
                    changed = True
                    continue
                group = self._read_group(name)
                if group is None:
                    if idx:
                        break  # no further split groups
                    continue
                if "members" not in group:
                    raise CheckPointError(f"Could not read the members of {name}")
                members = {m.get("name") for m in group["members"]}
                present = [n for n in obj_names if n in members]
                if not present:
                    continue
                data = self._api_call("set-group", {
                    "name": name,
                    "members": {"remove": present},
                })
                if "uid" not in data:
                    raise CheckPointError(
                        f"Could not remove from group {name}: "
                        f"{data.get('message', 'no confirmation')}")
                changed = True
        return changed

    # ------------------------------------------------------------------
    # check_health
    # ------------------------------------------------------------------

    def probe(self) -> ProbeResult:
        """Log in and out, and say why that failed, if it did."""
        def check():
            self.sid = None
            self._login()
            self._logout()

        return probe_call(check, f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Return True if the Management API is reachable and accepts the login."""
        return self.probe().kind is None

    # ------------------------------------------------------------------
    # cleanup
    # ------------------------------------------------------------------

    def object_exists(self) -> bool:
        """True if the network group exists."""
        self._login()
        try:
            data = self._api_call("show-group", {"name": self.object_group_name})
        finally:
            self._logout()
        if "uid" in data:
            return True
        if data.get("code") == "generic_err_object_not_found":
            return False
        raise CheckPointError(data.get("message", "Could not read the group"))

    def build_object(self, ip_addresses: list) -> dict:
        """Create the group (and its splits) holding the hosts of *ip_addresses*.

        ``add_rules_bulk`` does not create groups or add hosts that already exist.
        """
        self._login()
        try:
            names = []
            for ip in ip_addresses:
                name = self._host_object_name(ip)
                data = self._api_call(
                    "add-host", {"name": name, "ip-address": self._bare_ip(ip)})
                if "uid" not in data and not self._already_exists(data):
                    raise CheckPointError(data.get("message", "Could not create a host"))
                names.append(name)
            for index, start in enumerate(range(0, len(names), MAX_GROUP_OBJECTS)):
                data = self._api_call("add-group", {
                    "name": self._group_name(index),
                    "members": names[start:start + MAX_GROUP_OBJECTS],
                })
                if "uid" not in data:
                    raise CheckPointError(data.get("message", "Could not create the group"))
            self._publish()
        except Exception:
            self._discard()
            raise
        finally:
            self._logout()
        return {"success": list(ip_addresses), "failed": []}

    def remove_object(self) -> None:
        """Delete the group and its splits; host objects stay."""
        self._login()
        try:
            for idx in range(10):
                data = self._api_call("delete-group", {"name": self._group_name(idx)})
                code = data.get("code")
                if code == "generic_err_object_not_found":
                    continue
                if code:
                    self._discard()
                    raise CheckPointError(data.get("message", "Could not delete the group"))
            self._publish()
        finally:
            self._logout()

    def cleanup(self) -> bool:
        """Remove all SOC-managed host objects and network groups.

        Deletes all ``SOC_`` prefixed host objects and the managed
        network group(s), then publishes.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            self._login()
            try:
                # Read first, so that a failed read changes nothing
                hosts = self._soc_hosts()

                # Delete managed network groups (base + numbered)
                for idx in range(10):
                    self._delete("delete-group", self._group_name(idx))
                for name in hosts:
                    self._delete("delete-host", name)

                # Publish cleanup
                self._publish()

                logger.info("Cleaned up SOC entries on %s", self.host)
                return True
            except Exception:
                self._discard()
                raise
            finally:
                self._logout()
        except Exception as e:
            logger.error("Failed to cleanup on %s: %s", self.host, e)
            return False

    def _delete(self, endpoint: str, name: str) -> None:
        """Delete one object; one that does not exist is done.

        Raises:
            CheckPointError: If the server does not confirm the deletion.
        """
        data = self._api_call(endpoint, {"name": name})
        if data.get("code") == "generic_err_object_not_found":
            return
        if data.get("message") != "OK" or "code" in data:
            raise CheckPointError(
                f"Could not delete {name}: {data.get('message', 'no confirmation')}")

    def _soc_hosts(self) -> list:
        """Names of all host objects with the SOC_ prefix.

        Raises:
            CheckPointError: If a page of the listing cannot be read.
        """
        names, offset, limit = [], 0, 500
        while True:
            data = self._api_call("show-hosts", {
                "limit": limit, "offset": offset, "details-level": "standard"})
            objects = data.get("objects")
            if not isinstance(objects, list):
                raise CheckPointError(
                    f"Could not list hosts: {data.get('message', 'no answer')}")
            names.extend(o["name"] for o in objects
                         if o.get("name", "").startswith("SOC_"))
            if len(objects) < limit:
                return names
            offset += limit
