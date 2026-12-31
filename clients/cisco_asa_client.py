"""Cisco ASA firewall client for managing IP blocks via SSH.

Uses Paramiko to connect via SSH, enters privileged EXEC mode using the
enable password, and manages a named network object group with host entries
for blocked IPs.
"""

import ipaddress
import logging
import re
import time

import paramiko

from clients.cisco_cli import change_entries, configure, show
from clients.cli_batch import run_block
from clients.errors import DeviceError
from clients.net_security import apply_host_key_policy
from clients.ssh_errors import bulk_error, device_error, probe_session
from clients.base_client import ProbeResult

logger = logging.getLogger(__name__)

BATCH_SIZE = 200
COMMAND_DELAY = 0.5
READ_TIMEOUT = 10

# Replies meaning the entry is already as requested
ALREADY_ADDED = r"object already exists"
ALREADY_REMOVED = r"object does not exist|not found"


class CiscoASAError(Exception):
    """Custom exception for Cisco ASA client operations."""
    pass


class CiscoASAClient:
    """Client for managing IP blocks on Cisco ASA firewalls via SSH.

    Operates in alias-only mode: creates and maintains a named network
    object group with host entries for blocked IPs. The administrator
    must manually reference the object group in access rules.
    """

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, port: int, username: str,
                 password: str, enable_password: str,
                 object_group_name: str = "SOC_BLOCKLIST"):
        """Initialize SSH connection parameters for Cisco ASA.

        Args:
            host: Hostname or IP of the Cisco ASA firewall.
            port: SSH port number.
            username: SSH username.
            password: SSH password.
            enable_password: Password for privileged EXEC mode.
            object_group_name: Name of the object group to manage
                (default: SOC_BLOCKLIST).
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.enable_password = enable_password
        self.object_group_name = object_group_name

    @staticmethod
    def _ip_to_network_object(ip_str: str) -> str:
        """Convert an IP or CIDR string to ASA network-object syntax.

        Examples:
            '10.0.0.1'      -> 'network-object host 10.0.0.1'
            '10.0.0.1/32'   -> 'network-object host 10.0.0.1'
            '10.0.3.0/24'   -> 'network-object 10.0.3.0 255.255.255.0'
            '2001:db8::/64' -> 'network-object 2001:db8::/64'

        Args:
            ip_str: IP address, optionally with CIDR prefix length.

        Returns:
            Full ASA network-object command string.
        """
        try:
            network = ipaddress.ip_network(ip_str, strict=False)
        except ValueError:
            bare_ip = ip_str.split("/")[0]
            return f"network-object host {bare_ip}"

        if network.prefixlen == network.max_prefixlen:
            return f"network-object host {network.network_address}"

        if network.version == 6:
            return f"network-object {network}"

        return f"network-object {network.network_address} {network.netmask}"

    def _get_ssh_shell(self) -> tuple:
        """Create an SSH client and invoke an interactive shell.

        Returns:
            Tuple of (paramiko.SSHClient, paramiko.Channel) in privileged
            EXEC mode.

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

            # Enter privileged EXEC mode
            shell.send("enable\n")
            time.sleep(COMMAND_DELAY)
            output = self._read_available(shell)
            if "assword" in output:
                shell.send(self.enable_password + "\n")
                time.sleep(COMMAND_DELAY)
                output = self._read_available(shell)

            if "#" not in output:
                if shell.closed:
                    raise EOFError("connection closed by the device")
                # No reply at all is a slow device, not a wrong password
                raise DeviceError(
                    "auth" if output.strip() else "timeout",
                    f"Failed to enter privileged EXEC mode on {self.host} "
                    "— check enable password")
        except Exception as e:
            client.close()
            raise device_error(e, f"Cisco ASA session setup failed on {self.host}") from e

        return client, shell

    def _read_available(self, shell) -> str:
        """Read all currently available data from the shell channel.

        Args:
            shell: Paramiko channel.

        Returns:
            Decoded string of available output.
        """
        output = ""
        while shell.recv_ready():
            output += shell.recv(65535).decode("utf-8", errors="replace")
        return output

    def _read_until_prompt(self, shell, timeout: float = READ_TIMEOUT) -> str:
        """Read from shell until a CLI prompt (> or #) is detected.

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
                if output.rstrip().endswith(">") or output.rstrip().endswith("#"):
                    break
            elif shell.closed:
                raise EOFError("connection closed by the device")
            else:
                time.sleep(0.1)
        return output

    def _open_session(self) -> tuple:
        """Return ``(client, shell)`` in privileged EXEC mode, paging off."""
        client, shell = self._get_ssh_shell()
        try:
            run_block(shell, ["terminal pager 0"], READ_TIMEOUT)
        except Exception:
            client.close()
            raise
        return client, shell

    def _change_objects(self, ip_addresses: list, prefix: str, present: str,
                        results: dict) -> None:
        """Add (*prefix* "") or remove ("no ") the group members for the IPs."""
        header = f"object-group network {self.object_group_name}"
        client, shell = self._open_session()
        try:
            for i in range(0, len(ip_addresses), BATCH_SIZE):
                entries = [(ip, prefix + self._ip_to_network_object(ip))
                           for ip in ip_addresses[i:i + BATCH_SIZE]]
                change_entries(shell, header, entries, present, results,
                               READ_TIMEOUT)
        finally:
            client.close()

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Add network object entries to the named object group.

        Enters config mode, then object group config mode, and adds a
        network-object host entry for each IP address. Processes in batches.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            self._change_objects(ip_addresses, "", ALREADY_ADDED, results)
        except Exception as e:
            raise bulk_error(e, f"Cisco ASA add failed on {self.host}", results) from e

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk object group add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove network object entries from the named object group.

        Enters config mode, then object group config mode, and removes the
        network-object host entry for each IP address.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            self._change_objects(ip_addresses, "no ", ALREADY_REMOVED, results)
        except Exception as e:
            raise bulk_error(e, f"Cisco ASA remove failed on {self.host}", results) from e

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk object group remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def probe(self) -> ProbeResult:
        """Log in and say why that failed, if it did."""
        return probe_session(lambda: self._get_ssh_shell()[0].close(),
                             f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Verify SSH connectivity and privileged EXEC access.

        Connects via SSH, enters enable mode, and verifies the prompt
        shows privileged EXEC (#).

        Returns:
            True if connection and enable mode succeed, False otherwise.
        """
        return self.probe().kind is None

    def object_exists(self) -> bool:
        """True if the object group is configured."""
        client, shell = self._open_session()
        try:
            output = show(
                shell,
                f"show running-config object-group id {self.object_group_name}",
                READ_TIMEOUT)
        finally:
            client.close()
        return bool(re.search(
            rf"^object-group \S+ {re.escape(self.object_group_name)}\s*$", output, re.M))

    def remove_object(self) -> None:
        self.cleanup()

    def cleanup(self) -> bool:
        """Remove all SOC-managed entries from the object group.

        Deletes the entire named network object group from the ASA
        configuration.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            client, shell = self._open_session()
            try:
                configure(
                    shell,
                    [f"no object-group network {self.object_group_name}"],
                    READ_TIMEOUT)
                logger.info(
                    "Cleaned up object group '%s' on %s",
                    self.object_group_name, self.host,
                )
                return True
            finally:
                client.close()
        except Exception as e:
            logger.error(
                "Failed to cleanup object group '%s' on %s: %s",
                self.object_group_name, self.host, e,
            )
            return False
