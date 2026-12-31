"""Cisco IOS router client for managing IP blocks via SSH.

Uses Paramiko to connect via SSH, enters privileged EXEC mode using the
enable password, and manages a named ACL with deny entries for blocked IPs.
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
ALREADY_ADDED = r"already exists"
ALREADY_REMOVED = r"does not exist|not found"


class CiscoIOSError(Exception):
    """Custom exception for Cisco IOS client operations."""
    pass


class CiscoIOSClient:
    """Client for managing IP blocks on Cisco IOS routers via SSH.

    Operates in alias-only mode: creates and maintains a named ACL with
    deny entries for blocked IPs. The administrator must manually apply
    the ACL to an interface or policy.
    """

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, port: int, username: str,
                 password: str, enable_password: str,
                 acl_name: str = "SOC_BLOCKLIST"):
        """Initialize SSH connection parameters for Cisco IOS.

        Args:
            host: Hostname or IP of the Cisco IOS router.
            port: SSH port number.
            username: SSH username.
            password: SSH password.
            enable_password: Password for privileged EXEC mode.
            acl_name: Name of the ACL to manage (default: SOC_BLOCKLIST).
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.enable_password = enable_password
        self.acl_name = acl_name

    @staticmethod
    def _is_ipv6(ip_str: str) -> bool:
        """Return True if *ip_str* is an IPv6 address or network."""
        try:
            return isinstance(
                ipaddress.ip_network(ip_str, strict=False),
                ipaddress.IPv6Network,
            )
        except ValueError:
            return ":" in ip_str

    @staticmethod
    def _ip_to_acl_entry(ip_str: str) -> str:
        """Convert an IP or CIDR string to IOS extended ACL deny syntax.

        IPv4 examples:
            '10.0.0.1'      -> 'deny ip host 10.0.0.1 any'
            '10.0.0.1/32'   -> 'deny ip host 10.0.0.1 any'
            '10.0.3.0/24'   -> 'deny ip 10.0.3.0 0.0.0.255 any'

        Args:
            ip_str: IPv4 address, optionally with CIDR prefix length.

        Returns:
            Full IOS ACL deny command string.
        """
        try:
            network = ipaddress.ip_network(ip_str, strict=False)
        except ValueError:
            bare_ip = ip_str.split("/")[0]
            return f"deny ip host {bare_ip} any"

        if network.prefixlen == 32:
            return f"deny ip host {network.network_address} any"

        wildcard = ipaddress.IPv4Address(int(network.hostmask))
        return f"deny ip {network.network_address} {wildcard} any"

    @staticmethod
    def _ipv6_to_acl_entry(ip_str: str) -> str:
        """Convert an IPv6 address/CIDR to IOS IPv6 ACL deny syntax.

        Examples:
            '2003::/64'         -> 'deny ipv6 2003::/64 any'
            '2001:db8::1'       -> 'deny ipv6 host 2001:db8::1 any'
            '2001:db8::1/128'   -> 'deny ipv6 host 2001:db8::1 any'

        Args:
            ip_str: IPv6 address, optionally with CIDR prefix length.

        Returns:
            Full IOS IPv6 ACL deny command string.
        """
        try:
            network = ipaddress.ip_network(ip_str, strict=False)
        except ValueError:
            bare_ip = ip_str.split("/")[0]
            return f"deny ipv6 host {bare_ip} any"

        if network.prefixlen == 128:
            return f"deny ipv6 host {network.network_address} any"

        return f"deny ipv6 {network} any"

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
            raise device_error(e, f"Cisco IOS session setup failed on {self.host}") from e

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
            run_block(shell, ["terminal length 0"], READ_TIMEOUT)
        except Exception:
            client.close()
            raise
        return client, shell

    def _change_rules(self, ip_addresses: list, prefix: str, present: str,
                      results: dict) -> None:
        """Add (*prefix* "") or remove ("no ") the ACL entries for the IPs."""
        ipv4 = [ip for ip in ip_addresses if not self._is_ipv6(ip)]
        ipv6 = [ip for ip in ip_addresses if self._is_ipv6(ip)]
        groups = (
            (f"ip access-list extended {self.acl_name}", ipv4,
             self._ip_to_acl_entry),
            (f"ipv6 access-list {self.acl_name}_V6", ipv6,
             self._ipv6_to_acl_entry),
        )
        client, shell = self._open_session()
        try:
            for header, ips, to_entry in groups:
                for i in range(0, len(ips), BATCH_SIZE):
                    entries = [(ip, prefix + to_entry(ip))
                               for ip in ips[i:i + BATCH_SIZE]]
                    change_entries(shell, header, entries, present, results,
                                   READ_TIMEOUT)
        finally:
            client.close()

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Add deny entries to the named ACL(s) for each IP.

        IPv4 addresses go into ``ip access-list extended {acl_name}``.
        IPv6 addresses go into ``ipv6 access-list {acl_name}_V6``.
        Processes in batches.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            self._change_rules(ip_addresses, "", ALREADY_ADDED, results)
        except Exception as e:
            raise bulk_error(e, f"Cisco IOS add failed on {self.host}", results) from e

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk ACL add on %s: %d added, %d failed", self.host, added, failed
        )
        return results

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove deny entries from the named ACL(s) for each IP.

        IPv4 entries are removed from ``ip access-list extended {acl_name}``.
        IPv6 entries are removed from ``ipv6 access-list {acl_name}_V6``.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            self._change_rules(ip_addresses, "no ", ALREADY_REMOVED, results)
        except Exception as e:
            raise bulk_error(e, f"Cisco IOS remove failed on {self.host}", results) from e

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk ACL remove on %s: %d removed, %d failed",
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
        """True if either ACL of this name is configured."""
        client, shell = self._open_session()
        try:
            output = show(shell, "show running-config | include access-list",
                          READ_TIMEOUT)
        finally:
            client.close()
        names = (rf"ip access-list extended {re.escape(self.acl_name)}",
                 rf"ipv6 access-list {re.escape(self.acl_name)}_V6")
        return any(re.search(rf"^{n}\s*$", output, re.M) for n in names)

    def remove_object(self) -> None:
        self.cleanup()

    def cleanup(self) -> bool:
        """Remove all SOC-managed entries from the ACL(s).

        Deletes both the IPv4 extended ACL and the IPv6 ACL from the
        router configuration.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            client, shell = self._open_session()
            try:
                configure(shell, [
                    f"no ip access-list extended {self.acl_name}",
                    f"no ipv6 access-list {self.acl_name}_V6",
                ], READ_TIMEOUT)
                logger.info(
                    "Cleaned up ACL '%s' (v4+v6) on %s",
                    self.acl_name, self.host,
                )
                return True
            finally:
                client.close()
        except Exception as e:
            logger.error(
                "Failed to cleanup ACL '%s' on %s: %s",
                self.acl_name, self.host, e,
            )
            return False
