"""Fortinet FortiGate firewall client for managing IP blocks via SSH or HTTPS.

Uses Paramiko to connect via SSH (legacy) or the FortiOS REST API via HTTPS
(preferred) and manages firewall address objects and an address group
containing blocked IPs. No enable mode is needed on FortiGate — the CLI
is available immediately after SSH authentication.
"""

import logging
import re
import time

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

# Device replies that mean a command was not applied
_ERROR = re.compile(
    r"command fail|parse error|unknown action|return code|not found|node_check"
    r"|\bfail(ed|ure)?\b|\berror\b", re.I)
_NOT_FOUND = re.compile(
    r"entry (is )?not found|not found in (the )?(table|datasource)", re.I)
# The prompt that ends the output of a read: "FGT # " or "FGT (global) $ "
_END_PROMPT = re.compile(r"\n[\w.@:~/-]+(?: ?\([^()\n]*\))* ?[#$] ?\Z")
_MORE = "--More--"

# FortiOS does not allow an empty address group. This member keeps a group that
# has no blocked address valid, so a policy can go on referencing it. It holds
# a documentation address and is never counted or reported as a blocked IP.
# Keys are IP versions.
PLACEHOLDERS = {4: ("SOC_PLACEHOLDER", "192.0.2.0/32"),
                6: ("SOC_PLACEHOLDER6", "2001:db8::/128")}
_PLACEHOLDER_NAMES = {name for name, _ in PLACEHOLDERS.values()}
# CMDB tables per IP version; IPv6 has its own, and its group its own name
_ADDRESS = {4: "address", 6: "address6"}
_GROUP = {4: "addrgrp", 6: "addrgrp6"}
_GROUP_SUFFIX = {4: "", 6: "_V6"}


def _version(ip: str) -> int:
    return 6 if ":" in ip else 4


def _by_version(ip_addresses: list) -> list:
    """``[(version, ips)]`` for the IP versions present."""
    split = [(v, [ip for ip in ip_addresses if _version(ip) == v]) for v in (4, 6)]
    return [(v, ips) for v, ips in split if ips]


class FortinetError(Exception):
    """Custom exception for Fortinet client operations."""
    pass


class FortinetClient:
    """Client for managing IP blocks on Fortinet FortiGate firewalls via SSH.

    Operates in alias-only mode: creates and maintains firewall address
    objects and an address group. The administrator must manually reference
    the address group in firewall policies.

    Address objects are named with a ``SOC_`` prefix (e.g. ``SOC_10.0.0.1``)
    so they can be identified and cleaned up by the SOC IP Blocker.

    IPv6 addresses are ``address6`` objects in a second group, named after the
    first with a ``_V6`` suffix. A policy must reference it as an IPv6 source
    or destination address; the app creates no policy for either group.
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
        """Initialize connection parameters for FortiGate.

        Args:
            host: Hostname or IP of the FortiGate firewall.
            port: SSH port number (used when connection_protocol is 'ssh').
            username: SSH username (used when connection_protocol is 'ssh').
            password: SSH password (used when connection_protocol is 'ssh').
            address_group_name: Name of the address group to manage
                (default: SOC_BLOCKLIST).
            connection_protocol: 'ssh' (existing) or 'https' (FortiOS REST API).
            api_key: FortiOS REST API key (required when protocol is 'https').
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
        """Return the FortiGate address object name for an IP.

        A single-host prefix is left out, and ``/`` and ``:`` are replaced.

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
    def _ip_to_subnet(ip_str: str) -> str:
        """Convert an IP or CIDR string to FortiGate subnet notation.

        Examples:
            '10.0.0.1'      -> '10.0.0.1/32'
            '10.0.0.1/32'   -> '10.0.0.1/32'
            '10.0.3.0/24'   -> '10.0.3.0/24'

        Args:
            ip_str: IP address, optionally with CIDR prefix length.

        Returns:
            CIDR notation string suitable for FortiGate ``set subnet``.
        """
        if "/" in ip_str:
            return ip_str
        return f"{ip_str}/{128 if ':' in ip_str else 32}"

    def _group_name(self, group: str, version: int) -> str:
        return group + _GROUP_SUFFIX[version]

    def _address_commands(self, name: str, ip: str) -> list:
        key = "ip6" if _version(ip) == 6 else "subnet"
        return [f'edit "{name}"', f"set {key} {self._ip_to_subnet(ip)}", "next"]

    def _get_ssh_shell(self) -> tuple:
        """Create an SSH client and invoke an interactive shell.

        FortiGate does not require an enable step — the CLI is available
        immediately after SSH authentication.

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
            raise device_error(e, f"Fortinet session setup failed on {self.host}") from e

        return client, shell

    def _read_until_prompt(self, shell, timeout: float = READ_TIMEOUT) -> str:
        """Read from shell until a FortiGate CLI prompt is detected.

        FortiGate prompts typically end with ``$`` or ``#``.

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
                if stripped.endswith("$") or stripped.endswith("#") or stripped.endswith(")"):
                    break
            elif shell.closed:
                raise EOFError("connection closed by the device")
            else:
                time.sleep(0.1)
        return output

    def _show(self, shell, command: str) -> str:
        """Run a read command and return its whole output, page by page.

        Raises:
            DeviceError: ``timeout`` if the prompt does not come back.
        """
        while shell.recv_ready():
            shell.recv(65535)
        shell.sendall(command + "\n")
        output = ""
        end_time = time.monotonic() + READ_TIMEOUT
        while time.monotonic() < end_time:
            if shell.recv_ready():
                output += shell.recv(65535).decode("utf-8", errors="replace").replace("\r", "")
                if output.rstrip().endswith(_MORE):
                    output = output.rstrip()[:-len(_MORE)]
                    shell.sendall(" ")
                    end_time = time.monotonic() + READ_TIMEOUT
                    continue
                prompt = _END_PROMPT.search(output)
                if prompt:
                    # Drop the echoed command and the prompt
                    return output[:prompt.start()].partition("\n")[2].strip()
            elif shell.closed:
                raise EOFError("connection closed by the device")
            else:
                time.sleep(0.05)
        raise DeviceError("timeout", f"No end of output for '{command}' on {self.host}")

    def _read_table(self, shell, table: str, name: str = None):
        """The ``show`` output of a table or of one entry; None if not found.

        Raises:
            DeviceError: If the output is not a complete configuration.
        """
        command = f"show firewall {table}" + (f' "{name}"' if name else "")
        output = self._show(shell, command)
        if (output.startswith(f"config firewall {table}")
                and output.splitlines()[-1].strip() == "end"):
            return output
        if name and _NOT_FOUND.search(output):
            return None
        raise DeviceError(
            "rejected", f"Could not read firewall {table} on {self.host}: {output[:200]}")

    def _read_members(self, shell, group: str, version: int = 4):
        """Member names of *group*, or None if the group does not exist.

        The placeholder is left out.
        """
        output = self._read_table(shell, _GROUP[version], group)
        if output is None:
            return None
        member = re.search(r"^\s*set member (.+)$", output, re.M)
        if f'edit "{group}"' not in output or member is None:
            raise DeviceError(
                "rejected", f"Could not read the members of {group} on {self.host}")
        return [m for m in re.findall(r'"([^"]*)"', member.group(1))
                if m not in _PLACEHOLDER_NAMES]

    def _config(self, shell, table: str, items: list, missing_ok: bool = False) -> tuple:
        """Send ``config firewall <table>``, the commands of *items*, ``end``.

        Args:
            items: One list of commands per item.
            missing_ok: Treat "entry not found" as done (deletes).

        Returns:
            ``(table_error, item_errors)``: the reply that rejects the whole
            block or None, and a reply or None for each item.
        """
        lines = [f"config firewall {table}", *(c for item in items for c in item), "end"]
        replies = iter(run_block(shell, lines, READ_TIMEOUT))

        def error(reply):
            if not _ERROR.search(reply) or (missing_ok and _NOT_FOUND.search(reply)):
                return None
            return reply.strip()

        first = error(next(replies))
        item_errors = []
        for item in items:
            errors = [error(next(replies)) for _ in item]
            item_errors.append(next((e for e in errors if e), None))
        return first or error(next(replies)), item_errors

    # ------------------------------------------------------------------
    # HTTPS / FortiOS REST API helpers
    # ------------------------------------------------------------------

    def _api_base_url(self) -> str:
        """Return the base URL for the FortiOS REST API."""
        return f"https://{self.host}:{self.api_port}"

    def _api_headers(self) -> dict:
        """Return authorization headers for the FortiOS REST API."""
        return {"Authorization": f"Bearer {self.api_key}"}

    def _api_request(self, method: str, url: str, timeout: int = 30, **kwargs):
        """Send one API request.

        Raises:
            DeviceError: If the device cannot be reached or refuses the API key.
        """
        try:
            if self._session is None:
                self._session = requests.Session()
                self._session.verify = self.verify_tls
            resp = getattr(self._session, method)(
                url, headers=self._api_headers(), verify=self.verify_tls,
                timeout=timeout, **kwargs)
        except requests.RequestException as e:
            raise DeviceError(
                error_kind(e), f"FortiOS API request failed on {self.host}: {e}") from e
        if resp.status_code in AUTH_STATUSES:
            raise DeviceError(
                "auth", f"FortiOS API key refused by {self.host}: HTTP {resp.status_code}")
        return resp

    def _cmdb_url(self, table: str, name: str = None) -> str:
        url = f"{self._api_base_url()}/api/v2/cmdb/firewall/{table}"
        return f"{url}/{name}" if name else url

    def _api_add_address(self, ip: str, name: str = None) -> bool:
        """Create a firewall address object via the FortiOS REST API.

        Args:
            ip: IP address (optionally with CIDR notation).
            name: Object name, if not the one derived from *ip*.

        Returns:
            True if the address was created successfully.

        Raises:
            FortinetError: If the API call fails.
        """
        obj_name = name or self._address_object_name(ip)
        version = _version(ip)
        url = self._cmdb_url(_ADDRESS[version])
        payload = {"name": obj_name}
        if version == 6:
            payload.update(type="ipprefix", ip6=self._ip_to_subnet(ip))
        else:
            payload.update(type="ipmask", subnet=self._ip_to_subnet(ip))
        resp = self._api_request("post", url, json=payload)
        if self._api_ok(resp):
            return True
        # Refused: success only if the object is in fact there
        if self._api_ok(self._api_request("get", f"{url}/{obj_name}")):
            return True
        raise FortinetError(
            f"Failed to create address {obj_name}: HTTP {resp.status_code} {resp.text}"
        )

    @staticmethod
    def _api_ok(resp) -> bool:
        """True for a 204, or a 2xx reply whose body reports success."""
        if resp.status_code == 204:
            return True
        if resp.status_code not in (200, 201):
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        return isinstance(body, dict) and body.get("status") == "success"

    def _api_members(self, group_name: str, version: int = 4):
        """Member names of the group, or None if the group does not exist.

        The placeholder is left out.

        Raises:
            DeviceError: If the group cannot be read.
        """
        resp = self._api_request("get", self._group_url(group_name, version))
        if resp.status_code == 404:
            return None
        try:
            if resp.status_code != 200:
                raise ValueError(f"HTTP {resp.status_code}")
            return [m["name"] for m in resp.json()["results"][0]["member"]
                    if m["name"] not in _PLACEHOLDER_NAMES]
        except (ValueError, KeyError, IndexError, TypeError) as e:
            raise DeviceError(
                "rejected", f"Could not read group {group_name}: {e!r}") from e

    def _api_put_members(self, group_name: str, members: list, version: int) -> None:
        resp = self._api_request(
            "put", self._group_url(group_name, version),
            json={"member": [{"name": m} for m in members]})
        if not self._api_ok(resp):
            raise FortinetError(
                f"Failed to update group {group_name}: HTTP {resp.status_code} {resp.text}")

    def _api_add_to_group(self, ip_addresses: list, group_name: str,
                          version: int) -> None:
        """Add the address objects of *ip_addresses* to the group.

        Raises:
            DeviceError: If the group cannot be read; nothing is written.
            FortinetError: If the device refuses the change.
        """
        current = self._api_members(group_name, version)
        names = [self._address_object_name(ip) for ip in ip_addresses]
        if current is None:
            created = self._api_request(
                "post", self._cmdb_url(_GROUP[version]),
                json={"name": group_name, "member": [{"name": n} for n in names]})
            if not self._api_ok(created):
                raise FortinetError(
                    f"Failed to create group {group_name}: HTTP {created.status_code}")
            return
        merged = list(dict.fromkeys(current + names))
        if merged != current:
            self._api_put_members(group_name, merged, version)

    def _api_remove_from_group(self, ip_addresses: list, group_name: str,
                               version: int) -> None:
        """Take the address objects of *ip_addresses* out of the group.

        A group that would lose its last member keeps the placeholder instead.

        Raises:
            DeviceError: If the group cannot be read; nothing is written.
            FortinetError: If the device refuses the change.
        """
        current = self._api_members(group_name, version)
        if current is None:
            return
        names = {self._address_object_name(ip) for ip in ip_addresses}
        remaining = [m for m in current if m not in names]
        if remaining == current:
            return
        if not remaining:
            name, address = PLACEHOLDERS[version]
            self._api_add_address(address, name)
            remaining = [name]
        self._api_put_members(group_name, remaining, version)

    def _api_remove_address(self, ip: str) -> bool:
        """Delete a firewall address object via the FortiOS REST API.

        Args:
            ip: IP address (optionally with CIDR notation).

        Returns:
            True if the address was deleted successfully.

        Raises:
            FortinetError: If the API call fails.
        """
        obj_name = self._address_object_name(ip)
        url = self._cmdb_url(_ADDRESS[_version(ip)], obj_name)
        resp = self._api_request("delete", url)
        if self._api_ok(resp):
            return True
        # 404 = already gone — treat as success
        if resp.status_code == 404:
            return True
        raise FortinetError(
            f"Failed to delete address {obj_name}: HTTP {resp.status_code} {resp.text}"
        )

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

                for version, ips in _by_version(created_ips):
                    try:
                        for group in (self.address_group_name, *self.also_names):
                            self._api_add_to_group(
                                ips, self._group_name(group, version), version)
                        results["success"].extend(ips)
                    except DeviceError:
                        raise
                    except Exception as e:
                        for ip in ips:
                            results["failed"].append({"ip": ip, "error": str(e)})
        except DeviceError as e:
            raise http_error(e, "", results)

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
                for version, batch in _by_version(ip_addresses[i:i + BATCH_SIZE]):
                    try:
                        for group in (self.address_group_name, *self.also_names):
                            self._api_remove_from_group(
                                batch, self._group_name(group, version), version)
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
        except DeviceError as e:
            raise http_error(e, "", results)

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "HTTPS bulk remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Create address objects and add them to the address group.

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
        """Create address objects and add them to the address group via SSH.

        For each IP, creates a firewall address (or address6) object, then
        appends it to the address group of its IP version. Processes in batches.

        Args:
            ip_addresses: List of IP addresses to block.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            client, shell = self._get_ssh_shell()
            try:
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    for version, batch in _by_version(ip_addresses[i:i + BATCH_SIZE]):
                        self._ssh_add_batch(shell, batch, version, results)
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Fortinet add failed on {self.host}", results) from e

        added = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk address group add on %s: %d added, %d failed",
            self.host, added, failed,
        )
        return results

    def _ssh_add_batch(self, shell, batch: list, version: int, results: dict) -> None:
        """Add one batch of addresses of one IP version; record into *results*."""
        # Step 1: Create address objects for the batch
        table_error, errors = self._config(shell, _ADDRESS[version], [
            self._address_commands(self._address_object_name(ip), ip)
            for ip in batch])
        created_ips = []
        for ip, error in zip(batch, errors):
            if table_error or error:
                results["failed"].append({"ip": ip, "error": table_error or error})
            else:
                created_ips.append(ip)
        if not created_ips:
            return

        # Step 2: Add created objects to the address group
        errors = {}
        for group in (self.address_group_name, *self.also_names):
            appends = [f'append member "{self._address_object_name(ip)}"'
                       for ip in created_ips]
            # The first item opens the group, so its error fails all
            table_error, (edit_error, *member_errors) = self._config(
                shell, _GROUP[version],
                [[f'edit "{self._group_name(group, version)}"'],
                 *([a] for a in appends)])
            for ip, error in zip(created_ips, member_errors):
                error = table_error or edit_error or error
                if error:
                    errors[ip] = error
        results["failed"].extend({"ip": ip, "error": e} for ip, e in errors.items())
        results["success"].extend(ip for ip in created_ips if ip not in errors)

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Remove address objects from the group and delete them.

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
        """Remove address objects from the group and delete them via SSH.

        For each IP, removes the address object from the address group
        using ``unselect member``, then deletes the address object.
        Processes in batches.

        Args:
            ip_addresses: List of IP addresses to unblock.

        Returns:
            Dict with 'success' and 'failed' lists.
        """
        results = {"success": [], "failed": []}
        if not ip_addresses:
            return results

        try:
            client, shell = self._get_ssh_shell()
            try:
                for i in range(0, len(ip_addresses), BATCH_SIZE):
                    for version, batch in _by_version(ip_addresses[i:i + BATCH_SIZE]):
                        self._ssh_remove_batch(shell, batch, version, results)
            finally:
                client.close()
        except Exception as e:
            raise bulk_error(e, f"Fortinet remove failed on {self.host}", results) from e

        removed = len(results["success"])
        failed = len(results["failed"])
        logger.info(
            "Bulk address group remove on %s: %d removed, %d failed",
            self.host, removed, failed,
        )
        return results

    def _ssh_remove_batch(self, shell, batch: list, version: int, results: dict) -> None:
        """Remove one batch of addresses of one IP version; record into *results*."""
        # Step 1: Remove objects from the address group
        try:
            for group in (self.address_group_name, *self.also_names):
                self._ssh_remove_from_group(
                    shell, batch, self._group_name(group, version), version)
        except FortinetError as e:
            results["failed"].extend({"ip": ip, "error": str(e)} for ip in batch)
            return

        # Step 2: Delete the address objects
        table_error, errors = self._config(shell, _ADDRESS[version], [
            [f'delete "{self._address_object_name(ip)}"'] for ip in batch
        ], missing_ok=True)
        for ip, error in zip(batch, errors):
            if table_error or error:
                results["failed"].append({"ip": ip, "error": table_error or error})
            else:
                results["success"].append(ip)

    def _ssh_remove_from_group(self, shell, ip_addresses: list, group: str,
                               version: int) -> None:
        """As :meth:`_api_remove_from_group`, over SSH."""
        current = self._read_members(shell, group, version)
        if current is None:
            return
        names = {self._address_object_name(ip) for ip in ip_addresses}
        present = [m for m in current if m in names]
        if not present:
            return
        commands = [f'unselect member "{m}"' for m in present]
        if len(present) == len(current):
            name, address = PLACEHOLDERS[version]
            table_error, (error,) = self._config(
                shell, _ADDRESS[version], [self._address_commands(name, address)])
            if table_error or error:
                raise FortinetError(
                    f"Failed to create {name}; {group} not changed: {table_error or error}")
            commands.insert(0, f'append member "{name}"')
        table_error, errors = self._config(
            shell, _GROUP[version], [[f'edit "{group}"'], *([c] for c in commands)])
        error = table_error or next((e for e in errors if e), None)
        if error:
            raise FortinetError(f"Failed to update group {group}: {error}")

    def probe(self) -> ProbeResult:
        """Log in and say why that failed, if it did."""
        if self.connection_protocol == "https":
            return probe_call(self._api_check, f"Health check failed on {self.host}")
        return probe_session(lambda: self._get_ssh_shell()[0].close(),
                             f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Verify connectivity to the FortiGate.

        When connection_protocol is 'ssh': connects via SSH and verifies
        the CLI prompt is available.
        When connection_protocol is 'https': makes a GET request to the
        FortiOS REST API system status endpoint.

        Returns:
            True if connection succeeds, False otherwise.
        """
        return self.probe().kind is None

    def _api_check(self) -> None:
        """Read the system status; raise unless the API answers it."""
        url = f"{self._api_base_url()}/api/v2/cmdb/system/status"
        resp = self._api_request("get", url, timeout=10)
        if resp.status_code != 200:
            raise FortinetError(f"HTTP {resp.status_code}")

    def object_exists(self) -> bool:
        """True if the IPv4 or the IPv6 address group is configured."""
        groups = [(v, self._group_name(self.address_group_name, v)) for v in (4, 6)]
        if self.connection_protocol == "https":
            for version, name in groups:
                resp = self._api_request("get", self._group_url(name, version))
                if resp.status_code == 200:
                    return True
                if resp.status_code != 404:
                    raise FortinetError(f"Failed to read the group: HTTP {resp.status_code}")
            return False
        client, shell = self._get_ssh_shell()
        try:
            return any(self._read_table(shell, _GROUP[version], name) is not None
                       for version, name in groups)
        finally:
            client.close()

    def remove_object(self) -> None:
        """Delete the groups and, if no other group uses them, the placeholders.

        The blocked address objects stay; they may be in another group.
        """
        if self.connection_protocol == "https":
            self._api_delete_groups()
            self._api_delete_placeholders()
            return
        client, shell = self._get_ssh_shell()
        try:
            self._ssh_delete_groups(shell)
            self._ssh_delete_placeholders(shell)
        finally:
            client.close()

    def _api_delete_groups(self) -> None:
        for version in (4, 6):
            name = self._group_name(self.address_group_name, version)
            resp = self._api_request("delete", self._group_url(name, version))
            if resp.status_code != 404 and not self._api_ok(resp):
                raise FortinetError(
                    f"Failed to delete the group {name}: HTTP {resp.status_code}")

    def _api_delete_placeholders(self) -> None:
        # A refusal means another group still uses it, so the reply is not checked
        for version, (name, _) in PLACEHOLDERS.items():
            self._api_request("delete", self._cmdb_url(_ADDRESS[version], name))

    def _ssh_delete_groups(self, shell) -> None:
        for version in (4, 6):
            name = self._group_name(self.address_group_name, version)
            table_error, (error,) = self._config(
                shell, _GROUP[version], [[f'delete "{name}"']], missing_ok=True)
            if table_error or error:
                raise FortinetError(
                    f"Failed to delete the group {name}: {table_error or error}")

    def _ssh_delete_placeholders(self, shell) -> None:
        # A refusal means another group still uses it, so the reply is not checked
        for version, (name, _) in PLACEHOLDERS.items():
            self._config(shell, _ADDRESS[version], [[f'delete "{name}"']])

    def _group_url(self, name: str, version: int = 4) -> str:
        return self._cmdb_url(_GROUP[version], name)

    def cleanup(self) -> bool:
        """Remove all SOC-managed address objects and the address groups.

        Deletes the address groups first, then removes all address objects
        with the ``SOC_`` prefix.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            if self.connection_protocol == "https":
                self._api_cleanup()
            else:
                self._ssh_cleanup()
            logger.info(
                "Cleaned up address group '%s' and SOC_ objects on %s",
                self.address_group_name, self.host,
            )
            return True
        except Exception as e:
            logger.error(
                "Failed to cleanup address group '%s' on %s: %s",
                self.address_group_name, self.host, e,
            )
            return False

    def _api_cleanup(self) -> None:
        # Read first, so that a failed read changes nothing
        found = []
        for table in _ADDRESS.values():
            resp = self._api_request("get", self._cmdb_url(table))
            if resp.status_code != 200:
                raise FortinetError(f"Failed to read {table}: HTTP {resp.status_code}")
            found += [(table, o["name"]) for o in resp.json()["results"]
                      if o["name"].startswith("SOC_")
                      and o["name"] not in _PLACEHOLDER_NAMES]
        self._api_delete_groups()
        for table, name in found:
            resp = self._api_request("delete", self._cmdb_url(table, name))
            if resp.status_code != 404 and not self._api_ok(resp):
                raise FortinetError(f"Failed to delete {name}: HTTP {resp.status_code}")
        self._api_delete_placeholders()

    def _ssh_cleanup(self) -> None:
        client, shell = self._get_ssh_shell()
        try:
            # Read first, so that a failed read changes nothing
            found = [
                (table, [n for n in re.findall(
                    r'^\s*edit "(SOC_[^"]*)"', self._read_table(shell, table), re.M)
                    if n not in _PLACEHOLDER_NAMES])
                for table in _ADDRESS.values()]
            self._ssh_delete_groups(shell)
            for table, names in found:
                if not names:
                    continue
                table_error, errors = self._config(
                    shell, table, [[f'delete "{n}"'] for n in names], missing_ok=True)
                error = table_error or next((e for e in errors if e), None)
                if error:
                    raise FortinetError(f"Failed to delete address objects: {error}")
            self._ssh_delete_placeholders(shell)
        finally:
            client.close()
