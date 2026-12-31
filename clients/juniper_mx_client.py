"""Juniper MX router client for managing IP blocks via SSH.

Uses Paramiko to connect via SSH and manages prefix-list entries under
``policy-options`` (address_group mode) or static routes to ``discard``
(null_route mode) via the Junos CLI.

Junos requires entering ``cli`` from the shell, then ``configure`` to
enter configuration mode. All changes must be followed by a ``commit``.
"""

import ipaddress
import logging
import re
import time

import paramiko

from clients import junos_cli
from clients.net_security import apply_host_key_policy
from clients.ssh_errors import bulk_error, device_error, probe_session

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.errors import DeviceError

logger = logging.getLogger(__name__)

BATCH_SIZE = 200
MAX_PREFIX_LIST_ENTRIES = 85325
COMMAND_DELAY = 0.5
READ_TIMEOUT = 10
COMMIT_TIMEOUT = 60


class JuniperMxError(Exception):
    """Custom exception for Juniper MX client operations."""
    pass


class JuniperMxClient(BaseDeviceClient):
    """Client for managing IP blocks on Juniper MX routers via SSH.

    Supports two block methods:

    - ``address_group``: Creates prefix-list entries under
      ``policy-options`` with the configured group name. The
      administrator must reference the prefix-list in a Junos
      firewall filter.
    - ``null_route``: Creates static routes pointing blocked IPs to
      the ``discard`` next-hop.

    Unlike the SRX client, the MX prefix-list mode is simpler — IPs
    are added directly to the prefix-list without creating separate
    address objects.

    When the number of entries in a single prefix-list exceeds
    ``MAX_PREFIX_LIST_ENTRIES`` (85,325), entries are split across
    multiple prefix-lists with numeric suffixes.
    """

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, port: int, username: str,
                 password: str,
                 address_group_name: str = "SOC_BLOCKLIST",
                 block_method: str = "address_group"):
        """Initialize SSH connection parameters for Juniper MX.

        Args:
            host: Hostname or IP of the MX router.
            port: SSH port number.
            username: SSH username.
            password: SSH password.
            address_group_name: Name of the prefix-list or route tag
                (default: SOC_BLOCKLIST).
            block_method: ``'address_group'`` to manage prefix-list
                entries, or ``'null_route'`` to create discard routes.
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.address_group_name = address_group_name
        self.block_method = block_method

    # ------------------------------------------------------------------
    # Naming helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ip_to_cidr(ip_str: str) -> str:
        """Ensure an IP string has CIDR notation.

        Examples:
            '192.168.1.1'    -> '192.168.1.1/32'
            '10.0.3.0/24'    -> '10.0.3.0/24'

        Args:
            ip_str: IP address, optionally with CIDR prefix length.

        Returns:
            CIDR notation string.
        """
        if "/" in ip_str:
            return ip_str
        return f"{ip_str}/{128 if ':' in ip_str else 32}"

    # ------------------------------------------------------------------
    # SSH / shell helpers
    # ------------------------------------------------------------------

    def _get_ssh_shell(self) -> tuple:
        """Create an SSH client, invoke an interactive shell, and enter
        Junos configuration mode (``cli`` then ``configure``).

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
            # Enter CLI mode (in case we land in a shell)
            self._send_command(shell, "cli")
            # Enter configuration mode
            junos_cli.open_config(shell, READ_TIMEOUT)
        except Exception as e:
            client.close()
            raise device_error(e, f"Juniper MX session setup failed on {self.host}") from e

        return client, shell

    def _read_until_prompt(self, shell, timeout: float = READ_TIMEOUT) -> str:
        """Read from shell until a Junos CLI prompt is detected.

        Junos prompts typically end with ``>``, ``#``, or ``%``.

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
                if (stripped.endswith(">") or stripped.endswith("#")
                        or stripped.endswith("%")):
                    break
            elif shell.closed:
                raise EOFError("connection closed by the device")
            else:
                time.sleep(0.1)
        return output

    def _send_command(self, shell, command: str,
                      timeout: float = READ_TIMEOUT) -> str:
        """Send a command and read the output until the next prompt.

        Args:
            shell: Paramiko channel.
            command: CLI command to send.
            timeout: Maximum seconds to wait for prompt.

        Returns:
            Command output.
        """
        shell.send(command + "\n")
        time.sleep(COMMAND_DELAY)
        output = self._read_until_prompt(shell, timeout=timeout)
        return output

    def _commit(self, shell) -> None:
        """Commit, which counts only if the device says it completed.

        Raises:
            JuniperMxError: If the commit is not confirmed.
        """
        error = junos_cli.commit(shell, COMMIT_TIMEOUT)
        if error:
            raise JuniperMxError(f"Commit failed on {self.host}: {error}")
        logger.info("Commit successful on %s", self.host)

    # ------------------------------------------------------------------
    # Group splitting helpers
    # ------------------------------------------------------------------

    def _prefix_list_name(self, index: int) -> str:
        """Return the prefix-list name for a given split index.

        Index 0 uses the base name; subsequent indices get a numeric
        suffix starting at 2.

        Args:
            index: Zero-based split index.

        Returns:
            Prefix-list name, e.g. ``SOC_BLOCKLIST`` or
            ``SOC_BLOCKLIST_2``.
        """
        if index == 0:
            return self.address_group_name
        return f"{self.address_group_name}_{index + 1}"

    @staticmethod
    def _entry_key(cidr: str) -> str:
        """One spelling per address, for comparing with the device's entries."""
        try:
            return ipaddress.ip_interface(cidr).with_prefixlen
        except ValueError:
            return cidr

    def _current_lists(self, shell) -> dict:
        """Read the prefix-list and its splits from the device.

        Returns:
            ``{list name: {entry key: entry as the device writes it}}``.

        Raises:
            DeviceError: If the read fails or cannot be parsed.
        """
        output = junos_cli.show(
            shell, "show policy-options | display set | match prefix-list",
            COMMIT_TIMEOUT)
        entry = re.compile(
            r"set policy-options prefix-list "
            rf"({re.escape(self.address_group_name)}(?:_\d+)?) ([0-9A-Fa-f:.]+/\d+)")
        lists: dict = {}
        for line in map(str.strip, output.splitlines()):
            if line and not line.startswith(
                    ("set ", "deactivate ", "activate ", "protect ", "warning:")):
                raise DeviceError(
                    "rejected", f"Cannot read the prefix-lists on {self.host}: {line[:200]}")
            found = entry.fullmatch(line)
            if found:
                name, cidr = found.groups()
                lists.setdefault(name, {})[self._entry_key(cidr)] = cidr
        return lists

    # ------------------------------------------------------------------
    # add_rules_bulk
    # ------------------------------------------------------------------

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create prefix-list entries / static routes and commit.

        In ``address_group`` mode, creates prefix-list entries under
        ``policy-options`` with the configured group name. When entries
        exceed ``MAX_PREFIX_LIST_ENTRIES``, splits across multiple
        prefix-lists with numeric suffixes.

        In ``null_route`` mode, creates static routes to ``discard``.

        Processes IPs in batches of ``BATCH_SIZE`` and issues a
        ``commit`` after each batch.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.
        """
        results: dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            client, shell = self._get_ssh_shell()
            try:
                lists = (self._current_lists(shell)
                         if self.block_method == "address_group" else {})
                routes = (junos_cli.static_routes(shell, COMMIT_TIMEOUT)
                          if self.block_method == "null_route" else {})
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    if self.block_method == "address_group":
                        self._add_batch_address_group(
                            shell, batch, batch_success, results, lists,
                        )
                    else:
                        self._add_batch_null_route(
                            shell, batch, batch_success, results, routes,
                        )

                    # Commit after each batch
                    if batch_success:
                        try:
                            self._commit(shell)
                            results["success"].extend(batch_success)
                        except JuniperMxError as ce:
                            for ip in batch_success:
                                results["failed"].append(
                                    {"ip": ip, "error": str(ce)}
                                )
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Juniper MX add failed on {self.host}", results) from e

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def _add_batch_address_group(self, shell, batch: list,
                                  batch_success: list,
                                  results: dict, lists: dict) -> None:
        """Stage a prefix-list entry for each IP.

        An IP already on the device stays in its list. A new one goes to the
        first list with room, counting the entries already there.
        """
        items = []
        index = 0
        for ip in batch:
            cidr = self._ip_to_cidr(ip)
            key = self._entry_key(cidr)
            name = next((n for n, entries in lists.items() if key in entries), None)
            if name is None:
                while len(lists.get(self._prefix_list_name(index), ())) >= MAX_PREFIX_LIST_ENTRIES:
                    index += 1
                name = self._prefix_list_name(index)
                lists.setdefault(name, {})[key] = cidr
            items.append((ip, [f"set policy-options prefix-list {name} {cidr}"]))
        junos_cli.sort_additions(
            junos_cli.run_each(shell, items, READ_TIMEOUT), batch_success, results)

    def _add_batch_null_route(self, shell, batch: list,
                               batch_success: list,
                               results: dict, routes: dict) -> None:
        """Stage a tagged ``discard`` route for each IP."""
        junos_cli.add_discard_routes(
            shell, [(ip, self._ip_to_cidr(ip)) for ip in batch], routes,
            READ_TIMEOUT, batch_success, results)

    # ------------------------------------------------------------------
    # remove_rules_bulk
    # ------------------------------------------------------------------

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove prefix-list entries / static routes and commit.

        In ``address_group`` mode, removes prefix-list entries.

        In ``null_route`` mode, deletes the static routes.

        Missing entries are skipped gracefully.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.
        """
        results: dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            client, shell = self._get_ssh_shell()
            try:
                lists = (self._current_lists(shell)
                         if self.block_method == "address_group" else {})
                routes = (junos_cli.static_routes(shell, COMMIT_TIMEOUT)
                          if self.block_method == "null_route" else {})
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    absent: list = []
                    if self.block_method == "address_group":
                        self._remove_batch_address_group(
                            shell, batch, batch_success, absent, results, lists,
                        )
                    else:
                        self._remove_batch_null_route(
                            shell, batch, batch_success, absent, results, routes,
                        )

                    # Commit after each batch
                    if batch_success or absent:
                        try:
                            self._commit(shell)
                            results["success"].extend(batch_success)
                            results["skipped"].extend(absent)
                        except JuniperMxError as ce:
                            for ip in batch_success + absent:
                                results["failed"].append(
                                    {"ip": ip, "error": str(ce)}
                                )
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Juniper MX remove failed on {self.host}", results) from e

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def _remove_batch_address_group(self, shell, batch: list,
                                     batch_success: list, absent: list,
                                     results: dict, lists: dict) -> None:
        """Stage the removal of each IP from every split list that holds it."""
        items = []
        for ip in batch:
            key = self._entry_key(self._ip_to_cidr(ip))
            items.append((ip, [
                f"delete policy-options prefix-list {name} {entries.pop(key)}"
                for name, entries in lists.items() if key in entries]))
        junos_cli.sort_removals(
            junos_cli.run_each(shell, items, READ_TIMEOUT),
            batch_success, absent, results)

    def _remove_batch_null_route(self, shell, batch: list,
                                  batch_success: list, absent: list,
                                  results: dict, routes: dict) -> None:
        """Stage the removal of each IP's static route."""
        junos_cli.remove_discard_routes(
            shell, [(ip, self._ip_to_cidr(ip)) for ip in batch], routes,
            READ_TIMEOUT, batch_success, absent, results)

    # ------------------------------------------------------------------
    # check_health
    # ------------------------------------------------------------------

    def probe(self) -> ProbeResult:
        """Log in and say why that failed, if it did."""
        return probe_session(self._show_version, f"Health check failed on {self.host}")

    def _show_version(self) -> None:
        ssh_client = paramiko.SSHClient()
        apply_host_key_policy(ssh_client, self.verify_identity, self.legacy_ssh)
        try:
            try:
                ssh_client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password,
                    timeout=10,
                    look_for_keys=False,
                    allow_agent=False,
                )
            except Exception as e:
                raise device_error(
                    e, f"SSH connection to {self.host}:{self.port} failed",
                    connecting=True) from e
            shell = ssh_client.invoke_shell()
            shell.settimeout(READ_TIMEOUT)
            self._read_until_prompt(shell)
            self._send_command(shell, "cli")
            if not self._send_command(shell, "show version").strip():
                raise DeviceError("timeout", f"No reply from {self.host}")
        finally:
            ssh_client.close()

    def check_health(self) -> bool:
        """Verify SSH connectivity to the Juniper MX.

        Connects via SSH, enters CLI mode, and runs ``show version``
        to confirm the device is responsive.

        Returns:
            True if the device responds, False otherwise.
        """
        return self.probe().kind is None

    # ------------------------------------------------------------------
    # cleanup
    # ------------------------------------------------------------------

    def object_exists(self) -> bool:
        """True if the prefix-list or one of its splits has entries."""
        client, shell = self._get_ssh_shell()
        try:
            return bool(self._current_lists(shell))
        finally:
            client.close()

    def remove_object(self) -> None:
        """Delete the prefix-list and its splits."""
        client, shell = self._get_ssh_shell()
        try:
            self._cleanup_address_group(shell)
            self._commit(shell)
        finally:
            client.close()

    def cleanup(self) -> bool:
        """Remove all SOC-managed entries and commit.

        In ``address_group`` mode, deletes all managed prefix-lists.

        In ``null_route`` mode, deletes the static routes tagged as the
        application's.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            client, shell = self._get_ssh_shell()
            try:
                if self.block_method == "address_group":
                    self._cleanup_address_group(shell)
                else:
                    self._cleanup_null_route(shell)

                # Commit after cleanup
                self._commit(shell)

                logger.info(
                    "Cleaned up SOC entries (%s mode) on %s",
                    self.block_method, self.host,
                )
                return True
            finally:
                client.close()
        except Exception as e:
            logger.error(
                "Failed to cleanup on %s: %s", self.host, e,
            )
            return False

    def _cleanup_address_group(self, shell) -> None:
        """Delete the prefix-list and every split of it found on the device."""
        junos_cli.configure(shell, [
            f"delete policy-options prefix-list {name}"
            for name in self._current_lists(shell)], READ_TIMEOUT)

    def _cleanup_null_route(self, shell) -> None:
        """Delete the static routes tagged as the application's.

        Untagged ``discard`` routes are left in place and logged.
        """
        junos_cli.delete_owned_routes(shell, COMMIT_TIMEOUT, READ_TIMEOUT)
