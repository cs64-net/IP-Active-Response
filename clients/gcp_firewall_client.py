"""GCP VPC Firewall device client for managing IP blocking via firewall deny rules.

Uses google-cloud-compute SDK to create/remove ingress deny rules on a GCP
VPC network. SOC-managed rules use the naming convention ``soc-block-<ip-hash>``.

Adding this client requires:
1. google-cloud-compute installed
2. Register the factory in CLIENT_REGISTRY in services/push_orchestrator.py
"""

import ipaddress
import json
import logging
import time
from concurrent import futures
from typing import Dict, List, Optional

import requests
from google.auth import exceptions as auth_exceptions
from google.cloud import compute_v1
from google.api_core import exceptions as gcp_exceptions
from google.oauth2 import service_account

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.cloud_errors import CALL_LEVEL, device_error, probe_cloud
from clients.errors import DeviceError
from clients.rule_names import SOC_RULE_PREFIX, rule_names, same_source

logger = logging.getLogger(__name__)

# GCP VPC firewall default rule limit (quota-based, configurable)
DEFAULT_RULE_LIMIT = 500

# Retry configuration for API throttling
MAX_RETRIES = 3
RETRY_DELAYS = [1, 2, 4]  # seconds

# Longest wait for one global operation to complete
OPERATION_TIMEOUT = 300  # seconds


def _kind(exc: Exception) -> str:
    """The failure kind of a Google SDK error."""
    if isinstance(exc, DeviceError):
        return exc.kind
    if isinstance(exc, gcp_exceptions.GoogleAPICallError):
        # A full firewall quota arrives as 403, so it is tested before auth
        text = str(exc).lower()
        if "quota" in text and "'firewalls'" in text:
            return "capacity"
        if "ratelimitexceeded" in text or "rate limit" in text:
            return "rejected"
        if isinstance(exc, (gcp_exceptions.Unauthorized,
                            gcp_exceptions.Forbidden)):
            return "auth"
        if isinstance(exc, gcp_exceptions.NotFound):
            return "config"
        if isinstance(exc, gcp_exceptions.GatewayTimeout):
            return "timeout"
        return "rejected"
    if isinstance(exc, auth_exceptions.RefreshError):
        return "auth"
    if isinstance(exc, auth_exceptions.TransportError):
        # google-auth wraps the requests errors of a token request
        cause = exc.__cause__
        if isinstance(cause, (requests.exceptions.ConnectionError,
                              requests.exceptions.Timeout)):
            return _kind(cause)
    # requests' SSLError is a ConnectionError, so it is tested first
    if isinstance(exc, requests.exceptions.SSLError):
        return "config"
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return "unreachable"
    if isinstance(exc, (requests.exceptions.ReadTimeout, TimeoutError,
                        gcp_exceptions.RetryError)):
        return "timeout"
    if isinstance(exc, (requests.exceptions.ConnectionError, ConnectionError,
                        auth_exceptions.TransportError)):
        return "unreachable"
    return "rejected"


class GcpFirewallClient(BaseDeviceClient):
    """Manage IP blocking via GCP VPC firewall deny rules.

    Creates ingress deny-all rules for each blocked IP address. Rules are
    named ``soc-block-<ip-hash>`` where the hash is a deterministic SHA-256
    truncation of the entry (see :mod:`clients.rule_names`). Supports both IPv4 and IPv6 addresses.
    """

    def __init__(self, service_account_json: str,
                 project_id: str, network_name: str,
                 capacity_limit: int = DEFAULT_RULE_LIMIT):
        """Initialise the GCP Firewall client.

        Args:
            service_account_json: GCP service account key as a JSON string.
            project_id: GCP project ID.
            network_name: VPC network name to manage firewall rules on.
            capacity_limit: Maximum number of firewall rules (default 500).
        """
        self.project_id = project_id
        self.network_name = network_name
        self.capacity_limit = capacity_limit

        try:
            sa_info = json.loads(service_account_json)
            credentials = service_account.Credentials.from_service_account_info(
                sa_info,
            )
            self.firewalls_client = compute_v1.FirewallsClient(
                credentials=credentials,
            )
        except (TypeError, ValueError, KeyError, AttributeError,
                auth_exceptions.GoogleAuthError) as exc:
            raise DeviceError(
                "config", "Invalid stored GCP service account: "
                          f"{type(exc).__name__}") from exc
        logger.info(
            "GcpFirewallClient initialised for project '%s', network '%s'",
            project_id, network_name,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _is_ipv6(ip_str: str) -> bool:
        """Return True if *ip_str* is an IPv6 address."""
        try:
            return isinstance(
                ipaddress.ip_address(ip_str.split("/")[0]),
                ipaddress.IPv6Address,
            )
        except ValueError:
            return ":" in ip_str

    @staticmethod
    def _to_cidr(ip_str: str) -> str:
        """Normalise an IP to a host CIDR (``/32`` or ``/128``)."""
        if "/" in ip_str:
            return ip_str
        try:
            addr = ipaddress.ip_address(ip_str)
            if isinstance(addr, ipaddress.IPv6Address):
                return f"{ip_str}/128"
            return f"{ip_str}/32"
        except ValueError:
            return f"{ip_str}/32"

    @staticmethod
    def rule_name_for_ip(ip_str: str) -> str:
        """The name a new rule for this entry gets if it is free.

        See :mod:`clients.rule_names`.

        Args:
            ip_str: The IP address or CIDR.

        Returns:
            Rule name like ``soc-block-a1b2c3d4``.
        """
        return rule_names(ip_str)[0]

    def _network_url(self) -> str:
        """Return the full network URL for the VPC."""
        return (
            f"projects/{self.project_id}/global/networks/{self.network_name}"
        )

    def _api_call_with_retry(self, func, *args, **kwargs):
        """Execute a GCP API call with exponential backoff on throttling.

        Args:
            func: The GCP SDK method to call.
            *args: Positional arguments forwarded to *func*.
            **kwargs: Keyword arguments forwarded to *func*.

        Returns:
            The API response.

        Raises:
            google.api_core.exceptions.GoogleAPIError: If all retries exhausted.
        """
        last_exc = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                return func(*args, **kwargs)
            except gcp_exceptions.TooManyRequests as exc:
                last_exc = exc
                if attempt < MAX_RETRIES:
                    delay = RETRY_DELAYS[attempt]
                    logger.warning(
                        "GCP API throttled (attempt %d/%d), "
                        "retrying in %ds …",
                        attempt + 1, MAX_RETRIES, delay,
                    )
                    time.sleep(delay)
                    continue
                raise
            except gcp_exceptions.ResourceExhausted as exc:
                last_exc = exc
                if attempt < MAX_RETRIES:
                    delay = RETRY_DELAYS[attempt]
                    logger.warning(
                        "GCP API resource exhausted (attempt %d/%d), "
                        "retrying in %ds …",
                        attempt + 1, MAX_RETRIES, delay,
                    )
                    time.sleep(delay)
                    continue
                raise
        raise last_exc  # pragma: no cover

    def _list_firewall_rules(self) -> List:
        """Fetch all firewall rules for the project.

        Returns:
            List of firewall rule objects.
        """
        request = compute_v1.ListFirewallsRequest(project=self.project_id)
        rules = []
        for rule in self._api_call_with_retry(
            self.firewalls_client.list, request=request,
        ):
            rules.append(rule)
        return rules

    def _soc_managed_rules(self, rules: List) -> List:
        """Filter rules to only SOC-managed rules (by name prefix)."""
        return [
            r for r in rules
            if r.name and r.name.startswith(SOC_RULE_PREFIX)
        ]

    def _find_rules_for_ip(self, rules: List, ip_str: str) -> List:
        """The SOC-managed rules that block exactly *ip_str*."""
        names = rule_names(ip_str)
        return [
            r for r in rules
            if r.name in names and same_source(getattr(r, "source_ranges", None) or [], ip_str)
        ]

    def _count_soc_rules(self, rules: List) -> int:
        """Count SOC-managed firewall rules."""
        return len(self._soc_managed_rules(rules))

    def _wait_for_operation(self, operation):
        """Wait for a GCP global operation, at most ``OPERATION_TIMEOUT`` s.

        Raises:
            DeviceError: If the operation is still running after that.
        """
        if operation is None:
            return
        # The compute_v1 insert/delete methods return an ExtendedOperation
        # that supports .result() to block until completion.
        try:
            operation.result(timeout=OPERATION_TIMEOUT)
        except futures.TimeoutError as exc:
            raise DeviceError(
                "timeout", "GCP did not complete the operation within "
                           f"{OPERATION_TIMEOUT} s") from exc
        except Exception as exc:
            logger.warning("Operation wait error: %s", exc)
            raise

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def add_rules_bulk(self, ip_addresses: List[str]) -> Dict:
        """Create VPC firewall ingress deny rules for each IP address.

        Each rule is named ``soc-block-<ip-hash>`` and denies all ingress
        traffic from the source IP. Skips IPs that already have a deny
        rule. Respects the configurable capacity limit.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses to block.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the call as a whole failed, or a limit is reached.
        """
        results: Dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            rules = self._list_firewall_rules()
        except Exception as exc:
            logger.error("Failed to list firewall rules for project '%s': %s",
                         self.project_id, exc)
            raise device_error(
                _kind(exc), f"Failed to list firewall rules: {exc}",
                results) from exc

        soc_count = self._count_soc_rules(rules)
        full = None  # why no more rules can be added

        for ip in ip_addresses:
            cidr = self._to_cidr(ip)

            # Skip already-blocked
            if self._find_rules_for_ip(rules, ip):
                results["skipped"].append(ip)
                continue

            # Capacity check
            if full is None and soc_count >= self.capacity_limit:
                full = (f"Capacity limit reached: "
                        f"{soc_count}/{self.capacity_limit} rules")
            if full is not None:
                logger.warning("GCP project '%s': %s", self.project_id, full)
                results["failed"].append({"ip": ip, "error": full})
                continue

            used = {r.name for r in rules}
            rule_name = next(
                (n for n in rule_names(ip) if n not in used), None)
            if rule_name is None:
                results["failed"].append({
                    "ip": ip,
                    "error": "Rule name is used by a rule with another source",
                })
                continue

            try:
                firewall_rule = compute_v1.Firewall(
                    name=rule_name,
                    network=self._network_url(),
                    direction="INGRESS",
                    priority=1000,
                    source_ranges=[cidr],
                    denied=[compute_v1.Denied(
                        I_p_protocol="all",
                    )],
                    description=f"SOC IP Blocker - block {ip}",
                )

                operation = self._api_call_with_retry(
                    self.firewalls_client.insert,
                    project=self.project_id,
                    firewall_resource=firewall_rule,
                )
                self._wait_for_operation(operation)

                results["success"].append(ip)
                soc_count += 1
                # Add synthetic rule so subsequent IPs see updated state
                synthetic = type("Rule", (), {
                    "name": rule_name, "source_ranges": [cidr]})()
                rules.append(synthetic)

            except Exception as exc:
                logger.error(
                    "Failed to add GCP firewall deny rule for %s: %s",
                    ip, exc,
                )
                if isinstance(exc, gcp_exceptions.Conflict):  # already there
                    results["skipped"].append(ip)
                    continue
                kind = _kind(exc)
                if kind in CALL_LEVEL:
                    raise device_error(
                        kind, f"Failed to add GCP firewall deny rule: {exc}",
                        results) from exc
                if kind == "capacity":
                    full = str(exc)
                results["failed"].append({"ip": ip, "error": str(exc)})

        added = len(results["success"])
        skipped = len(results["skipped"])
        failed = len(results["failed"])
        logger.info(
            "Bulk GCP firewall add on project '%s': "
            "%d added, %d skipped, %d failed",
            self.project_id, added, skipped, failed,
        )
        if full is not None:
            raise device_error("capacity", full, results)
        return results

    def remove_rules_bulk(self, ip_addresses: List[str]) -> Dict:
        """Remove VPC firewall deny rules for each IP address.

        Skips IPs that do not have a matching deny rule.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses to unblock.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the call as a whole failed, or a limit is reached.
        """
        results: Dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        try:
            rules = self._list_firewall_rules()
        except Exception as exc:
            logger.error("Failed to list firewall rules for project '%s': %s",
                         self.project_id, exc)
            raise device_error(
                _kind(exc), f"Failed to list firewall rules: {exc}",
                results) from exc

        for ip in ip_addresses:
            existing = self._find_rules_for_ip(rules, ip)
            if not existing:
                results["skipped"].append(ip)
                continue

            try:
                for rule in existing:
                    operation = self._api_call_with_retry(
                        self.firewalls_client.delete,
                        project=self.project_id,
                        firewall=rule.name,
                    )
                    self._wait_for_operation(operation)
                    rules.remove(rule)

                results["success"].append(ip)

            except Exception as exc:
                logger.error(
                    "Failed to remove GCP firewall deny rule for %s: %s",
                    ip, exc,
                )
                if isinstance(exc, gcp_exceptions.NotFound):  # already gone
                    results["skipped"].append(ip)
                    continue
                kind = _kind(exc)
                if kind in CALL_LEVEL:
                    raise device_error(
                        kind, f"Failed to remove GCP firewall deny rule: {exc}",
                        results) from exc
                results["failed"].append({"ip": ip, "error": str(exc)})

        removed = len(results["success"])
        skipped = len(results["skipped"])
        failed = len(results["failed"])
        logger.info(
            "Bulk GCP firewall remove on project '%s': "
            "%d removed, %d skipped, %d failed",
            self.project_id, removed, skipped, failed,
        )
        return results

    def check_health(self) -> bool:
        """Verify GCP Compute API connectivity and project access.

        Returns:
            True if the project's firewall rules can be listed, False otherwise.
        """
        try:
            self._list_firewall_rules()
            return True
        except Exception:
            return False

    def probe(self) -> ProbeResult:
        """List the rules and say why that failed, if it did."""
        return probe_cloud(self._list_firewall_rules, _kind)

    def cleanup(self) -> bool:
        """Remove all SOC-managed VPC firewall deny rules.

        Deletes every rule whose name starts with ``soc-block-``.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            rules = self._list_firewall_rules()
            soc_rules = self._soc_managed_rules(rules)

            for rule in soc_rules:
                try:
                    operation = self._api_call_with_retry(
                        self.firewalls_client.delete,
                        project=self.project_id,
                        firewall=rule.name,
                    )
                    self._wait_for_operation(operation)
                except Exception as exc:
                    logger.error(
                        "Failed to delete GCP firewall rule '%s': %s",
                        rule.name, exc,
                    )
                    return False

            logger.info(
                "Cleaned up %d SOC-managed rules from project '%s'",
                len(soc_rules), self.project_id,
            )
            return True

        except Exception as exc:
            logger.error(
                "Failed to cleanup GCP firewall rules for project '%s': %s",
                self.project_id, exc,
            )
            return False
