"""Palo Alto Networks firewall client for managing IP blocks via SSH or HTTPS.

Uses Paramiko to connect via SSH (legacy) or the PAN-OS XML API via HTTPS
(preferred) and manages address objects and an address group containing
blocked IPs. Palo Alto requires an explicit ``commit`` command after
configuration changes to apply them.
No enable mode is needed — the CLI is available after SSH authentication.
"""

import logging
import re
import time
import xml.etree.ElementTree as ElementTree

import paramiko

from clients.base_client import ProbeResult
from clients.cli_batch import run_block
from clients.errors import DeviceError
from clients.http_errors import AUTH_STATUSES, error_kind, http_error, probe_call
from clients.net_security import apply_host_key_policy
from clients.ssh_errors import bulk_error, device_error, probe_session
import requests

logger = logging.getLogger(__name__)

BATCH_SIZE = 200
READ_TIMEOUT = 10
COMMIT_TIMEOUT = 60
API_COMMIT_TIMEOUT = 120  # seconds for the commit job to finish
API_COMMIT_POLL = 1  # seconds

# Pager off for block sending; wide lines so that echoes do not wrap
_SESSION_SETUP = ["set cli pager off", "set cli scripting-mode on",
                  "set cli terminal width 500", "configure"]
_EDIT_BANNER = re.compile(r"^\s*\[edit[^\]\n]*\]\s*$", re.M)
_ERROR = re.compile(
    r"unknown command|invalid syntax|server error|command fail|\berror\b", re.I)
_MISSING = re.compile(r"object doesn.t exist|no such node", re.I)
_COMMITTED = re.compile(
    r"configuration committed successfully|there are no changes to commit", re.I)


class PaloAltoError(Exception):
    """Custom exception for Palo Alto client operations."""
    pass


class PaloAltoClient:
    """Client for managing IP blocks on Palo Alto firewalls via SSH.

    Operates in alias-only mode: creates and maintains address objects
    and an address group. The administrator must manually reference
    the address group in security policies.

    Address objects are named with a ``SOC_`` prefix (e.g. ``SOC_10.0.0.1``)
    so they can be identified and cleaned up by the SOC IP Blocker.

    All configuration changes are followed by an explicit ``commit``
    command as required by Palo Alto (Requirement 4.11).
    """

    also_names = ()  # further groups to change (name change)

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, port: int = 22, username: str = "",
                 password: str = "",
                 address_group_name: str = "SOC_BLOCKLIST",
                 connection_protocol: str = "ssh",
                 api_key: str = "",
                 api_port: int = 443):
        """Initialize connection parameters for Palo Alto.

        Args:
            host: Hostname or IP of the Palo Alto firewall.
            port: SSH port number (used when connection_protocol is 'ssh').
            username: SSH username (used when connection_protocol is 'ssh').
            password: SSH password (used when connection_protocol is 'ssh').
            address_group_name: Name of the address group to manage
                (default: SOC_BLOCKLIST).
            connection_protocol: 'ssh' (existing) or 'https' (PAN-OS XML API).
            api_key: PAN-OS API key (required when protocol is 'https').
            api_port: HTTPS API port (default 443, used when protocol is 'https').
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.address_group_name = address_group_name
        self.connection_protocol = connection_protocol
        self.api_key = api_key
        self.api_port = api_port
        self._session = None

    @staticmethod
    def _address_object_name(ip: str) -> str:
        """Return the Palo Alto address object name for an IP.

        A single-host prefix is left out, and ``/`` and ``:`` are replaced,
        because PAN-OS object names cannot hold a colon.

        Args:
            ip: The IP address, optionally with CIDR notation.

        Returns:
            Name such as ``SOC_10.0.0.1``, ``SOC_10.0.3.0_24`` or
            ``SOC_2001-db8--1``.
        """
        address, _, prefix = ip.partition("/")
        if prefix == ("128" if ":" in address else "32"):
            prefix = ""
        name = f"SOC_{address.replace(':', '-')}"
        return f"{name}_{prefix}" if prefix else name

    @staticmethod
    def _ip_to_netmask(ip_str: str) -> str:
        """Convert an IP or CIDR string to Palo Alto ip-netmask notation.

        Examples:
            '10.0.0.1'      -> '10.0.0.1/32'
            '10.0.0.1/32'   -> '10.0.0.1/32'
            '10.0.3.0/24'   -> '10.0.3.0/24'

        Args:
            ip_str: IP address, optionally with CIDR prefix length.

        Returns:
            CIDR notation string suitable for Palo Alto ``ip-netmask``.
        """
        if "/" in ip_str:
            return ip_str
        return f"{ip_str}/{128 if ':' in ip_str else 32}"

    def _get_ssh_shell(self) -> tuple:
        """Create an SSH client and invoke an interactive shell.

        Palo Alto does not require an enable step — the CLI is available
        immediately after SSH authentication. Prompts end with ``>`` or
        ``#``.

        Returns:
            Tuple of (paramiko.SSHClient, paramiko.Channel).

        Raises:
            DeviceError: If the session cannot be opened.
        """
        client = paramiko.SSHClient()
        apply_host_key_policy(client, self.verify_identity, self.legacy_ssh)
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=10,
                look_for_keys=False,
                allow_agent=False,
            )
        except Exception as e:
            client.close()
            raise device_error(
                e, f"SSH connection to {self.host}:{self.port} failed",
                connecting=True) from e

        try:
            shell = client.invoke_shell()
            shell.settimeout(READ_TIMEOUT)
            # Wait for initial prompt
            self._read_until_prompt(shell)
        except Exception as e:
            client.close()
            raise device_error(e, f"Palo Alto session setup failed on {self.host}") from e

        return client, shell

    def _read_until_prompt(self, shell, timeout: float = READ_TIMEOUT) -> str:
        """Read from shell until a Palo Alto CLI prompt is detected.

        Palo Alto prompts end with ``>`` (operational mode) or ``#``
        (configuration mode).

        Args:
            shell: Paramiko channel.
            timeout: Maximum seconds to wait.

        Returns:
            All output read from the shell.
        """
        output = ""
        end_time = time.time() + timeout
        while time.time() < end_time:
            if shell.recv_ready():
                chunk = shell.recv(65535).decode("utf-8", errors="replace")
                output += chunk
                stripped = output.rstrip()
                if stripped.endswith(">") or stripped.endswith("#"):
                    break
            elif shell.closed:
                raise EOFError("connection closed by the device")
            else:
                time.sleep(0.1)
        return output

    def _configure(self, shell) -> None:
        """Turn paging off and enter configuration mode.

        Raises:
            DeviceError: If configuration mode is refused.
        """
        reply = run_block(shell, _SESSION_SETUP, READ_TIMEOUT)[-1]
        if _ERROR.search(reply):
            raise DeviceError(
                "rejected",
                f"Configuration mode refused on {self.host}: {reply.strip()[:200]}")

    @staticmethod
    def _refusal(command: str, reply: str):
        """The reply if it does not confirm a ``set`` or ``delete``, else None.

        Success prints nothing but the ``[edit]`` banner. Deleting something
        that is not there is success too.
        """
        text = _EDIT_BANNER.sub("", reply).strip()
        if not text or (command.startswith("delete ") and _MISSING.search(text)):
            return None
        return text

    def _commit(self, shell) -> None:
        """Commit, and require the device to say that it worked.

        Commits use a longer timeout since they can take time to apply.

        Args:
            shell: Paramiko channel in configuration mode.

        Raises:
            PaloAltoError: If the device does not report a successful commit.
            DeviceError: ``timeout`` if the commit does not finish.
        """
        output = run_block(shell, ["commit"], COMMIT_TIMEOUT)[0]
        if not _COMMITTED.search(output) or "commit failed" in output.lower():
            raise PaloAltoError(
                f"Commit failed on {self.host}: {output.strip()[-500:]}")
        logger.info("Commit successful on %s", self.host)

    # ------------------------------------------------------------------
    # HTTPS / PAN-OS XML API helpers
    # ------------------------------------------------------------------

    def _api_base_url(self) -> str:
        """Return the base URL for the PAN-OS XML API."""
        return f"https://{self.host}:{self.api_port}/api/"

    def _api_request(self, params: dict, timeout: int = 30):
        """Send one API request.

        Raises:
            DeviceError: If the device cannot be reached or refuses the API key.
        """
        try:
            if self._session is None:
                self._session = requests.Session()
                self._session.verify = self.verify_tls
            resp = self._session.get(
                self._api_base_url(), params=params, verify=self.verify_tls, timeout=timeout)
        except requests.RequestException as e:
            # The URL holds the API key, so the library's message is left out
            raise DeviceError(
                error_kind(e),
                f"PAN-OS API request failed on {self.host}: {type(e).__name__}") from None
        if resp.status_code in AUTH_STATUSES:
            raise DeviceError(
                "auth", f"PAN-OS API key refused by {self.host}: HTTP {resp.status_code}")
        return resp

    @staticmethod
    def _api_reply(resp) -> tuple:
        """``(status, root)`` of an XML API reply.

        ``status`` is "success", "missing" (the object is not there) or
        "error". An unparseable reply is an "error".
        """
        try:
            root = ElementTree.fromstring(resp.text)
        except ElementTree.ParseError:
            return "error", None
        if resp.status_code != 200 or root.tag != "response":
            return "error", root
        message = " ".join(root.itertext())
        if root.get("code") == "7" or _MISSING.search(message):
            return "missing", root
        return ("success" if root.get("status") == "success" else "error"), root

    def _api_add_address(self, ip: str) -> bool:
        """Create an address object via the PAN-OS XML API.

        Args:
            ip: IP address (optionally with CIDR notation).

        Returns:
            True if the address was created successfully.

        Raises:
            PaloAltoError: If the API call fails.
        """
        obj_name = self._address_object_name(ip)
        netmask = self._ip_to_netmask(ip)
        xpath = (
            "/config/devices/entry[@name='localhost.localdomain']"
            "/vsys/entry[@name='vsys1']"
            f"/address/entry[@name='{obj_name}']"
        )
        element = f"<ip-netmask>{netmask}</ip-netmask>"
        params = {
            "type": "config",
            "action": "set",
            "xpath": xpath,
            "element": element,
            "key": self.api_key,
        }
        resp = self._api_request(params)
        if self._api_reply(resp)[0] == "success":
            return True
        raise PaloAltoError(
            f"Failed to create address {obj_name}: HTTP {resp.status_code} {resp.text}"
        )

    def _api_add_to_group(self, ip_addresses: list, group_name: str) -> None:
        """Add address objects to the address group via the PAN-OS XML API.

        Args:
            ip_addresses: List of IP addresses whose SOC_ objects should
                be added to the group.

        Raises:
            PaloAltoError: If the API call fails.
        """
        xpath = (
            "/config/devices/entry[@name='localhost.localdomain']"
            "/vsys/entry[@name='vsys1']"
            f"/address-group/entry[@name='{group_name}']/static"
        )
        members_xml = "".join(
            f"<member>{self._address_object_name(ip)}</member>"
            for ip in ip_addresses
        )
        params = {
            "type": "config",
            "action": "set",
            "xpath": xpath,
            "element": members_xml,
            "key": self.api_key,
        }
        resp = self._api_request(params)
        if self._api_reply(resp)[0] == "success":
            return
        raise PaloAltoError(
            f"Failed to update group {group_name}: HTTP {resp.status_code} {resp.text}"
        )

    def _api_remove_from_group(self, ip_addresses: list, group_name: str) -> None:
        """Remove address objects from the address group via the PAN-OS XML API.

        Deletes each member entry from the address group's static list.

        Args:
            ip_addresses: List of IP addresses whose SOC_ objects should
                be removed from the group.

        Raises:
            PaloAltoError: If the API call fails.
        """
        for ip in ip_addresses:
            obj_name = self._address_object_name(ip)
            xpath = (
                "/config/devices/entry[@name='localhost.localdomain']"
                "/vsys/entry[@name='vsys1']"
                f"/address-group/entry[@name='{group_name}']"
                f"/static/member[text()='{obj_name}']"
            )
            params = {
                "type": "config",
                "action": "delete",
                "xpath": xpath,
                "key": self.api_key,
            }
            resp = self._api_request(params)
            if self._api_reply(resp)[0] != "error":
                continue
            raise PaloAltoError(
                f"Failed to remove {obj_name} from group {group_name}: "
                f"HTTP {resp.status_code} {resp.text}"
            )

    def _api_remove_address(self, ip: str) -> bool:
        """Delete an address object via the PAN-OS XML API.

        Args:
            ip: IP address (optionally with CIDR notation).

        Returns:
            True if the address was deleted successfully.

        Raises:
            PaloAltoError: If the API call fails.
        """
        obj_name = self._address_object_name(ip)
        xpath = (
            "/config/devices/entry[@name='localhost.localdomain']"
            "/vsys/entry[@name='vsys1']"
            f"/address/entry[@name='{obj_name}']"
        )
        params = {
            "type": "config",
            "action": "delete",
            "xpath": xpath,
            "key": self.api_key,
        }
        resp = self._api_request(params)
        if self._api_reply(resp)[0] != "error":
            return True
        raise PaloAltoError(
            f"Failed to delete address {obj_name}: HTTP {resp.status_code} {resp.text}"
        )

    def _api_commit(self) -> None:
        """Commit via the PAN-OS XML API and wait for the commit job.

        The reply to the commit only says that a job was queued.

        Raises:
            PaloAltoError: If the commit fails.
            DeviceError: ``timeout`` if the job does not finish.
        """
        params = {
            "type": "commit",
            "cmd": "<commit></commit>",
            "key": self.api_key,
        }
        resp = self._api_request(params, timeout=120)
        status, root = self._api_reply(resp)
        job = root.findtext(".//job") if status == "success" else None
        if job and job.strip().isdigit():
            self._await_job(job.strip())
        elif not (status == "success" and _COMMITTED.search(" ".join(root.itertext()))):
            raise PaloAltoError(
                f"HTTPS API commit failed on {self.host}: HTTP {resp.status_code} {resp.text}"
            )
        logger.info("HTTPS API commit successful on %s", self.host)

    def _await_job(self, job: str) -> None:
        """Poll a commit job until it finishes; raise unless its result is OK."""
        deadline = time.monotonic() + API_COMMIT_TIMEOUT
        while True:
            resp = self._api_request({
                "type": "op", "cmd": f"<show><jobs><id>{job}</id></jobs></show>",
                "key": self.api_key})
            status, root = self._api_reply(resp)
            state = root.findtext(".//job/status") if status == "success" else None
            if state == "FIN" and root.findtext(".//job/result") == "OK":
                return
            if state is None or state == "FIN":
                raise PaloAltoError(
                    f"HTTPS API commit job {job} failed on {self.host}: {resp.text[-500:]}")
            if time.monotonic() >= deadline:
                raise DeviceError(
                    "timeout", f"Commit job {job} on {self.host} did not finish "
                               f"within {API_COMMIT_TIMEOUT} s")
            time.sleep(API_COMMIT_POLL)

    # ------------------------------------------------------------------
    # HTTPS bulk operations
    # ------------------------------------------------------------------

    def _api_add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create address objects and add them to the group via HTTPS API.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            for i in range(0, len(ip_addresses), BATCH_SIZE):
                batch = ip_addresses[i:i + BATCH_SIZE]
                created_ips = []
                for ip in batch:
                    try:
                        self._api_add_address(ip)
                        created_ips.append(ip)
                    except DeviceError:
                        raise
                    except Exception as e:
                        results["failed"].append({"ip": ip, "error": str(e)})

                if created_ips:
                    try:
                        for group in (self.address_group_name, *self.also_names):
                            self._api_add_to_group(created_ips, group)
                        results["success"].extend(created_ips)
                    except DeviceError:
                        raise
                    except Exception as e:
                        for ip in created_ips:
                            results["failed"].append({"ip": ip, "error": str(e)})

            # Commit after all changes
            if results["success"]:
                try:
                    self._api_commit()
                except DeviceError:
                    raise
                except Exception as e:
                    # Move all success to failed since commit failed
                    for ip in results["success"]:
                        results["failed"].append({"ip": ip, "error": str(e)})
                    results["success"] = []
        except DeviceError as e:  # nothing is confirmed before the commit
            raise http_error(e, "", dict(results, success=[]))

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "HTTPS bulk add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def _api_remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove address objects from the group and delete them via HTTPS API.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            for i in range(0, len(ip_addresses), BATCH_SIZE):
                batch = ip_addresses[i:i + BATCH_SIZE]
                try:
                    for group in (self.address_group_name, *self.also_names):
                        self._api_remove_from_group(batch, group)
                except DeviceError:
                    raise
                except Exception as e:
                    for ip in batch:
                        results["failed"].append({"ip": ip, "error": str(e)})
                    continue

                for ip in batch:
                    try:
                        self._api_remove_address(ip)
                        results["success"].append(ip)
                    except DeviceError:
                        raise
                    except Exception as e:
                        results["failed"].append({"ip": ip, "error": str(e)})

            # Commit after all changes
            if results["success"]:
                try:
                    self._api_commit()
                except DeviceError:
                    raise
                except Exception as e:
                    for ip in results["success"]:
                        results["failed"].append({"ip": ip, "error": str(e)})
                    results["success"] = []
        except DeviceError as e:  # nothing is confirmed before the commit
            raise http_error(e, "", dict(results, success=[]))

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "HTTPS bulk remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create address objects, add to group, and commit.

        Routes to HTTPS API or SSH implementation based on connection_protocol.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        if self.connection_protocol == "https":
            return self._api_add_rules_bulk(ip_addresses)
        return self._ssh_add_rules_bulk(ip_addresses)

    def _ssh_add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create address objects, add to group, and commit via SSH.

        For each IP, creates an address object named ``SOC_<ip>`` with
        ip-netmask ``<ip>/32``, then adds it to the address group.
        Issues a ``commit`` after all changes are made.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        def commands(ip):
            name = self._address_object_name(ip)
            return [f"set address {name} ip-netmask {self._ip_to_netmask(ip)}",
                    *(f"set address-group {group} static {name}"
                      for group in (self.address_group_name, *self.also_names))]

        return self._ssh_change(ip_addresses, commands, "add")

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove address objects from group, delete them, and commit.

        Routes to HTTPS API or SSH implementation based on connection_protocol.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        if self.connection_protocol == "https":
            return self._api_remove_rules_bulk(ip_addresses)
        return self._ssh_remove_rules_bulk(ip_addresses)

    def _ssh_remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove address objects from group, delete them, and commit via SSH.

        For each IP, removes the address object from the address group,
        then deletes the address object. Issues a ``commit`` after all
        changes are made.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        def commands(ip):
            name = self._address_object_name(ip)
            return [*(f"delete address-group {group} static {name}"
                      for group in (self.address_group_name, *self.also_names)),
                    f"delete address {name}"]  # refused while still a member

        return self._ssh_change(ip_addresses, commands, "remove")

    def _ssh_change(self, ip_addresses: list, commands, action: str) -> dict:
        """Send the commands of each IP in blocks, then commit once.

        Args:
            ip_addresses: IPs to change.
            commands: Returns the CLI lines for one IP.
            action: "add" or "remove", for messages.

        Returns:
            Dict with 'success' and 'failed' lists.

        Raises:
            DeviceError: If the session or the commit fails. A refused commit
                lists every staged IP in ``failed``.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            client, shell = self._get_ssh_shell()
            try:
                self._configure(shell)
                uncommitted = []
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    items = [(ip, commands(ip))
                             for ip in ip_addresses[i:i + BATCH_SIZE]]
                    replies = iter(run_block(
                        shell, [c for _, lines in items for c in lines], READ_TIMEOUT))
                    for ip, lines in items:
                        errors = [self._refusal(c, next(replies)) for c in lines]
                        error = next((e for e in errors if e), None)
                        if error:
                            results["failed"].append({"ip": ip, "error": error})
                        else:
                            uncommitted.append(ip)

                # Commit after all changes (Requirement 4.11)
                if uncommitted:
                    try:
                        self._commit(shell)
                    except PaloAltoError as e:
                        results["failed"] += [
                            {"ip": ip, "error": str(e)} for ip in uncommitted]
                        raise
                    results["success"] = uncommitted
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(
                e, f"Palo Alto {action} failed on {self.host}", results) from e

        logger.info(
            "Bulk address group %s on %s: %d done, %d failed",
            action, self.host, len(results["success"]), len(results["failed"]),
        )
        return results

    def probe(self) -> ProbeResult:
        """Log in and say why that failed, if it did."""
        if self.connection_protocol == "https":
            return probe_call(self._api_check, f"Health check failed on {self.host}")
        return probe_session(lambda: self._get_ssh_shell()[0].close(),
                             f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Verify connectivity to the Palo Alto firewall.

        When connection_protocol is 'ssh': connects via SSH and verifies
        the CLI prompt is available.
        When connection_protocol is 'https': makes a GET request to the
        PAN-OS XML API to verify connectivity.

        Returns:
            True if connection succeeds, False otherwise.
        """
        return self.probe().kind is None

    def _api_check(self) -> None:
        """Run "show system info"; raise unless the API answers it."""
        resp = self._api_request({
            "type": "op",
            "cmd": "<show><system><info></info></system></show>",
            "key": self.api_key,
        }, timeout=10)
        if self._api_reply(resp)[0] != "success":
            raise PaloAltoError(f"HTTP {resp.status_code}")

    def _group_xpath(self) -> str:
        return ("/config/devices/entry[@name='localhost.localdomain']"
                "/vsys/entry[@name='vsys1']"
                f"/address-group/entry[@name='{self.address_group_name}']")

    def object_exists(self) -> bool:
        """True if the address group is configured.

        Raises:
            DeviceError: If the configuration cannot be read.
        """
        if self.connection_protocol == "https":
            resp = self._api_request({"type": "config", "action": "get",
                                      "xpath": self._group_xpath(), "key": self.api_key})
            status, root = self._api_reply(resp)
            if status == "error":
                raise DeviceError(
                    "rejected", f"Failed to read the group: HTTP {resp.status_code}")
            return root.find(".//entry") is not None
        client, shell = self._get_ssh_shell()
        try:
            self._configure(shell)
            output = run_block(
                shell, [f"show address-group {self.address_group_name}"], READ_TIMEOUT)[0]
        finally:
            client.close()
        name = re.escape(self.address_group_name)
        if re.search(rf"^\s*(?:(?:set )?address-group )?{name}(\s|\{{|$)", output, re.M):
            return True
        text = _EDIT_BANNER.sub("", output).strip()
        if not text or _MISSING.search(text):
            return False
        raise DeviceError(
            "rejected", f"Failed to read the group on {self.host}: {text[:200]}")

    def remove_object(self) -> None:
        """Delete the group only; its address objects may be in another group."""
        if self.connection_protocol == "https":
            resp = self._api_request({"type": "config", "action": "delete",
                                      "xpath": self._group_xpath(), "key": self.api_key})
            if self._api_reply(resp)[0] == "error":
                raise PaloAltoError(f"Failed to delete the group: HTTP {resp.status_code}")
            self._api_commit()
            return
        client, shell = self._get_ssh_shell()
        try:
            self._configure(shell)
            command = f"delete address-group {self.address_group_name}"
            error = self._refusal(command, run_block(shell, [command], READ_TIMEOUT)[0])
            if error:
                raise PaloAltoError(f"Failed to delete the group: {error[:200]}")
            self._commit(shell)
        finally:
            client.close()

    def cleanup(self) -> bool:
        """Remove all SOC-managed address objects, the group, and commit.

        Reads the address objects first, so a failed read changes nothing.
        Then deletes the group and every object with the ``SOC_`` prefix.

        Returns:
            True if the device confirmed every deletion and the commit.
        """
        try:
            client, shell = self._get_ssh_shell()
            try:
                self._configure(shell)
                output = run_block(shell, ["show address"], COMMIT_TIMEOUT)[0]
                if _ERROR.search(output):
                    raise PaloAltoError(f"Failed to read addresses: {output.strip()[:200]}")
                # "SOC_x {" or "set address SOC_x ip-netmask ..."
                names = dict.fromkeys(
                    re.findall(r"^\s*(?:set address )?(SOC_[\w.:-]+)", output, re.M))
                lines = [f"delete address-group {self.address_group_name}",
                         *(f"delete address {name}" for name in names)]
                errors = [e for e in map(self._refusal, lines,
                                         run_block(shell, lines, READ_TIMEOUT)) if e]
                self._commit(shell)
                if errors:
                    raise PaloAltoError(
                        f"{len(errors)} deletions refused: {errors[0][:200]}")

                logger.info(
                    "Cleaned up address group '%s' and SOC_ objects on %s",
                    self.address_group_name, self.host,
                )
                return True
            finally:
                client.close()
        except Exception as e:
            logger.error(
                "Failed to cleanup address group '%s' on %s: %s",
                self.address_group_name, self.host, e,
            )
            return False
