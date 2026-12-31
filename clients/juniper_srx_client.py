"""Juniper SRX firewall client for managing IP blocks via SSH.

Uses Paramiko to connect via SSH and manages address-set entries under
``security address-book global`` (address_group mode) or static routes
to ``discard`` (null_route mode) via the Junos CLI.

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
MAX_ADDRESS_SET_ENTRIES = 7500
COMMAND_DELAY = 0.5
READ_TIMEOUT = 10
COMMIT_TIMEOUT = 60


class JuniperSrxError(Exception):
    """Custom exception for Juniper SRX client operations."""
    pass


class JuniperSrxClient(BaseDeviceClient):
    """Client for managing IP blocks on Juniper SRX firewalls via SSH.

    Supports two block methods:

    - ``address_group``: Creates address entries under
      ``security address-book global`` with ``SOC_`` prefix naming and
      adds them to an address-set. The administrator must reference the
      address-set in a Junos security policy.
    - ``null_route``: Creates static routes pointing blocked IPs to the
      ``discard`` next-hop.

    Address objects are named with a ``SOC_`` prefix where dots and
    colons are replaced by underscores (e.g. ``SOC_192_168_1_1`` for IP
    ``192.168.1.1``) so they can be identified and cleaned up.

    When the number of entries in a single address-set exceeds
    ``MAX_ADDRESS_SET_ENTRIES`` (7,500), entries are split across
    multiple address-sets with numeric suffixes.
    """

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    def __init__(self, host: str, port: int, username: str,
                 password: str,
                 address_group_name: str = "SOC_BLOCKLIST",
                 block_method: str = "address_group"):
        """Initialize SSH connection parameters for Juniper SRX.

        Args:
            host: Hostname or IP of the SRX firewall.
            port: SSH port number.
            username: SSH username.
            password: SSH password.
            address_group_name: Name of the address-set or route tag
                (default: SOC_BLOCKLIST).
            block_method: ``'address_group'`` to manage address-set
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
    def _address_object_name(ip: str) -> str:
        """Return the Junos address object name for an IP.

        Dots, colons and slashes are replaced so the name is safe for
        Junos configuration.  The host prefix is stripped. An IPv6
        address is written in its compressed form, and its prefix length
        follows a ``-`` so that it cannot be read as an address group.

        Examples:
            '192.168.1.1'     -> 'SOC_192_168_1_1'
            '10.0.3.0/24'     -> 'SOC_10_0_3_0_24'
            '10.0.0.1/32'     -> 'SOC_10_0_0_1'
            '2001:db8::1/128' -> 'SOC_2001_db8__1'
            '2001:db8::/32'   -> 'SOC_2001_db8__-32'

        Args:
            ip: IP address, optionally with CIDR notation.

        Returns:
            Name string like ``SOC_192_168_1_1``.
        """
        address, _, prefix = ip.partition("/")
        if ":" in address:
            address = ipaddress.ip_address(address).compressed
            name = "SOC_" + address.replace(":", "_").replace(".", "_")
            return name if prefix in ("", "128") else f"{name}-{prefix}"
        name = "SOC_" + address.replace(".", "_")
        return name if prefix in ("", "32") else f"{name}_{prefix}"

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
            raise device_error(e, f"Juniper SRX session setup failed on {self.host}") from e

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
            JuniperSrxError: If the commit is not confirmed.
        """
        error = junos_cli.commit(shell, COMMIT_TIMEOUT)
        if error:
            raise JuniperSrxError(f"Commit failed on {self.host}: {error}")
        logger.info("Commit successful on %s", self.host)

    # ------------------------------------------------------------------
    # Group splitting helpers
    # ------------------------------------------------------------------

    also_names = ()  # further address-sets to change (name change)

    def _address_set_name(self, index: int, base: str = None) -> str:
        """Return the address-set name for a given split index.

        Index 0 uses the base name; subsequent indices get a numeric
        suffix starting at 2.

        Args:
            index: Zero-based split index.

        Returns:
            Address-set name, e.g. ``SOC_BLOCKLIST`` or
            ``SOC_BLOCKLIST_2``.
        """
        if index == 0:
            return base or self.address_group_name
        return f"{base or self.address_group_name}_{index + 1}"

    @staticmethod
    def _splits(sets: dict, base: str) -> list:
        """The names in *sets* that are *base* or one of its splits."""
        return [n for n in sets if re.fullmatch(rf"{re.escape(base)}(?:_\d+)?", n)]

    def _current_sets(self, shell) -> dict:
        """Read the address-sets and their splits from the device.

        Returns:
            ``{address-set name: set of address object names}``, for the
            configured name and any in ``also_names``.

        Raises:
            DeviceError: If the read fails or cannot be parsed.
        """
        output = junos_cli.show(
            shell,
            "show security address-book global | display set | match address-set",
            COMMIT_TIMEOUT)
        bases = "|".join(map(re.escape, (self.address_group_name, *self.also_names)))
        member = re.compile(
            r"set security address-book global address-set "
            rf"((?:{bases})(?:_\d+)?) address (\S+)")
        sets: dict = {}
        for line in map(str.strip, output.splitlines()):
            if line and not line.startswith(
                    ("set ", "deactivate ", "activate ", "protect ", "warning:")):
                raise DeviceError(
                    "rejected", f"Cannot read the address-sets on {self.host}: {line[:200]}")
            found = member.fullmatch(line)
            if found:
                sets.setdefault(found[1], set()).add(found[2])
        return sets

    # ------------------------------------------------------------------
    # add_rules_bulk
    # ------------------------------------------------------------------

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create address entries / static routes and commit.

        In ``address_group`` mode, creates address objects under
        ``security address-book global`` with ``SOC_`` prefix naming
        and adds each to the address-set.  When entries exceed
        ``MAX_ADDRESS_SET_ENTRIES``, splits across multiple
        address-sets with numeric suffixes.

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
                sets = (self._current_sets(shell)
                        if self.block_method == "address_group" else {})
                routes = (junos_cli.static_routes(shell, COMMIT_TIMEOUT)
                          if self.block_method == "null_route" else {})
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    if self.block_method == "address_group":
                        self._add_batch_address_group(
                            shell, batch, batch_success, results, sets,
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
                        except JuniperSrxError as ce:
                            for ip in batch_success:
                                results["failed"].append(
                                    {"ip": ip, "error": str(ce)}
                                )
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Juniper SRX add failed on {self.host}", results) from e

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def _add_batch_address_group(self, shell, batch: list,
                                  batch_success: list,
                                  results: dict, sets: dict) -> None:
        """Stage an address object and its address-set membership per IP.

        An IP already on the device stays in its address-set. A new one goes
        to the first set with room, counting the members already there.
        """
        items, members, added = [], {}, {}
        for ip in batch:
            obj_name = self._address_object_name(ip)
            members[ip], added[ip] = [], []
            # The address-set, and that of a further name
            for base in (self.address_group_name, *self.also_names):
                name = next((n for n in self._splits(sets, base)
                             if obj_name in sets[n]), None)
                new = name is None
                if new:
                    index = 0
                    while (len(sets.get(self._address_set_name(index, base), ()))
                           >= MAX_ADDRESS_SET_ENTRIES):
                        index += 1
                    name = self._address_set_name(index, base)
                    sets.setdefault(name, set()).add(obj_name)
                member = (f"security address-book global address-set"
                          f" {name} address {obj_name}")
                members[ip].append(member)
                if new:
                    added[ip].append((name, obj_name, member))
            items.append((ip, [
                f"set security address-book global address"
                f" {obj_name} {self._ip_to_cidr(ip)}",
                *(f"set {m}" for m in members[ip])]))

        outcomes = junos_cli.run_each(shell, items, READ_TIMEOUT)
        orphans = []
        for ip, replies in outcomes:
            if not any(map(junos_cli.refusal, replies)):
                continue
            for name, obj_name, member in added[ip]:
                sets[name].discard(obj_name)
                # A member without its address object would fail the whole commit
                if junos_cli.refusal(replies[0]):
                    orphans.append(f"delete {member}")
        junos_cli.configure(shell, orphans, READ_TIMEOUT)
        junos_cli.sort_additions(outcomes, batch_success, results)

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
        """Remove address entries / static routes and commit.

        In ``address_group`` mode, removes address entries from the
        address-set and deletes the address objects.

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
                sets = (self._current_sets(shell)
                        if self.block_method == "address_group" else {})
                routes = (junos_cli.static_routes(shell, COMMIT_TIMEOUT)
                          if self.block_method == "null_route" else {})
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    batch = ip_addresses[i:i + BATCH_SIZE]
                    batch_success: list = []
                    absent: list = []
                    if self.block_method == "address_group":
                        self._remove_batch_address_group(
                            shell, batch, batch_success, absent, results, sets,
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
                        except JuniperSrxError as ce:
                            for ip in batch_success + absent:
                                results["failed"].append(
                                    {"ip": ip, "error": str(ce)}
                                )
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Juniper SRX remove failed on {self.host}", results) from e

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def _remove_batch_address_group(self, shell, batch: list,
                                     batch_success: list, absent: list,
                                     results: dict, sets: dict) -> None:
        """Stage the removal of each IP from every address-set that holds it
        (base name and splits) and of its address object.
        """
        items = []
        for ip in batch:
            names = [self._address_object_name(ip)]
            # IPv6 objects made by earlier versions kept the colons
            legacy = "SOC_" + ip.removesuffix("/32").replace(".", "_").replace("/", "_")
            if ":" in ip and any(legacy in members for members in sets.values()):
                names.append(legacy)
            commands = []
            for obj_name in dict.fromkeys(names):
                for set_name, members in sets.items():
                    if obj_name in members:
                        members.remove(obj_name)
                        commands.append(
                            f"delete security address-book global address-set"
                            f" {set_name} address {obj_name}")
                commands.append(f"delete security address-book global address {obj_name}")
            items.append((ip, commands))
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
        """Verify SSH connectivity to the Juniper SRX.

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
        """True if the address-set or one of its splits has entries."""
        client, shell = self._get_ssh_shell()
        try:
            return bool(self._splits(self._current_sets(shell), self.address_group_name))
        finally:
            client.close()

    def remove_object(self) -> None:
        """Delete the address-set and its splits; addresses stay."""
        client, shell = self._get_ssh_shell()
        try:
            junos_cli.configure(shell, [
                f"delete security address-book global address-set {name}"
                for name in self._splits(
                    self._current_sets(shell), self.address_group_name)], READ_TIMEOUT)
            self._commit(shell)
        finally:
            client.close()

    def cleanup(self) -> bool:
        """Remove all SOC-managed entries and commit.

        In ``address_group`` mode, deletes all ``SOC_`` prefixed
        addresses and address-sets from ``security address-book global``.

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
        """Delete the address-set, its splits and the SOC_ address objects."""
        # Address-sets first, then the address objects
        junos_cli.configure(shell, [
            f"delete security address-book global address-set {name}"
            for name in self._current_sets(shell)], READ_TIMEOUT)
        output = junos_cli.show(
            shell, "show security address-book global address", COMMIT_TIMEOUT)
        names = []
        for line in output.splitlines():
            name = next((token for token in line.split()
                         if token.startswith("SOC_")), None)
            if name:
                names.append(name.rstrip("{;}"))
        junos_cli.configure(shell, [
            f"delete security address-book global address {name}"
            for name in dict.fromkeys(names)], READ_TIMEOUT)

    def _cleanup_null_route(self, shell) -> None:
        """Delete the static routes tagged as the application's.

        Untagged ``discard`` routes are left in place and logged.
        """
        junos_cli.delete_owned_routes(shell, COMMIT_TIMEOUT, READ_TIMEOUT)
