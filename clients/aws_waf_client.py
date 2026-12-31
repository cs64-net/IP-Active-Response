"""AWS WAF device client for managing IP blocking via WAFv2 IP sets.

Uses boto3 WAFv2 client to add/remove IPs from WAF IP sets. Manages
separate IPv4 and IPv6 IP sets named ``{name}-ipv4`` and ``{name}-ipv6``.

Adding this client requires:
1. boto3 installed (``pip install boto3``)
2. Register the factory in CLIENT_REGISTRY in services/push_orchestrator.py
"""

import ipaddress
import logging
import time
from typing import Dict, List, Optional, Tuple

import boto3
from botocore import exceptions as boto_exceptions
from botocore.exceptions import ClientError

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.cloud_errors import CALL_LEVEL, device_error, probe_cloud
from clients.errors import DeviceError

logger = logging.getLogger(__name__)

# AWS WAF IP set capacity limit (addresses per set)
IP_SET_CAPACITY = 10_000

# Retry configuration for API throttling
MAX_RETRIES = 3
RETRY_DELAYS = [1, 2, 4]  # seconds

# The LockToken is out of date: repeating the same call cannot succeed
_LOCK_CONFLICT = "WAFOptimisticLockException"


_AUTH_CODES = {
    "AccessDenied", "AccessDeniedException", "AuthFailure", "ExpiredToken",
    "ExpiredTokenException", "IncompleteSignature", "InvalidClientTokenId",
    "InvalidSignatureException", "MissingAuthenticationToken",
    "SignatureDoesNotMatch", "UnrecognizedClientException",
}


def _kind(exc: Exception) -> str:
    """The failure kind of a boto3 error."""
    if isinstance(exc, DeviceError):
        return exc.kind
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if code in _AUTH_CODES or status in (401, 403):
            return "auth"
        if code == "WAFLimitsExceededException":
            return "capacity"
        if code == "WAFNonexistentItemException":
            return "config"
        return "rejected"
    # botocore's SSLError is a ConnectionError, so it is tested first
    if isinstance(exc, (boto_exceptions.SSLError,
                        boto_exceptions.InvalidRegionError,
                        boto_exceptions.NoRegionError)):
        return "config"
    if isinstance(exc, (boto_exceptions.NoCredentialsError,
                        boto_exceptions.PartialCredentialsError)):
        return "auth"
    if isinstance(exc, boto_exceptions.ReadTimeoutError):
        return "timeout"
    if isinstance(exc, (boto_exceptions.ConnectionError,
                        boto_exceptions.ConnectionClosedError)):
        return "unreachable"
    return "rejected"


def _is_lock_conflict(exc: Exception) -> bool:
    return (isinstance(exc, ClientError)
            and exc.response.get("Error", {}).get("Code") == _LOCK_CONFLICT)


def _wait_after_conflict(attempt: int) -> None:
    logger.warning(
        "AWS WAF lock conflict (attempt %d/%d), reading again in %ds",
        attempt + 1, MAX_RETRIES, RETRY_DELAYS[attempt],
    )
    time.sleep(RETRY_DELAYS[attempt])


class AwsWafClient(BaseDeviceClient):
    """Manage IP blocking via AWS WAFv2 IP sets.

    Maintains separate IPv4 (``IPAddressVersion='IPV4'``) and IPv6
    (``IPAddressVersion='IPV6'``) IP sets. IPs are stored as CIDR
    notation (``/32`` for IPv4, ``/128`` for IPv6).
    """

    def __init__(self, access_key: str, secret_key: str,
                 region: str, ip_set_name: str,
                 ip_set_scope: str = "REGIONAL",
                 ipv4_ip_set_name: str = "",
                 ipv6_ip_set_name: str = ""):
        """Initialise the AWS WAF client.

        Args:
            access_key: AWS Access Key ID.
            secret_key: AWS Secret Access Key.
            region: AWS region (e.g. ``us-east-1``).
            ip_set_name: Base name for the IP sets.
            ip_set_scope: ``REGIONAL`` or ``CLOUDFRONT``.
            ipv4_ip_set_name: Explicit IPv4 IP set name. When provided,
                overrides the auto-generated ``<ip_set_name>-ipv4`` name.
            ipv6_ip_set_name: Explicit IPv6 IP set name. When provided,
                overrides the auto-generated ``<ip_set_name>-ipv6`` name.
        """
        self.ip_set_name = ip_set_name
        self.ip_set_scope = ip_set_scope
        self.region = region
        self._ipv4_ip_set_name = ipv4_ip_set_name.strip() if ipv4_ip_set_name else ""
        self._ipv6_ip_set_name = ipv6_ip_set_name.strip() if ipv6_ip_set_name else ""
        try:
            self.wafv2 = boto3.client(
                "wafv2",
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                region_name=region,
            )
        except (ValueError, boto_exceptions.BotoCoreError) as exc:
            raise DeviceError(
                "config", "Invalid stored AWS credentials or region: "
                          f"{type(exc).__name__}") from exc
        # Cached IP set metadata: {version: {"id": ..., "lock_token": ...}}
        self._ip_set_cache: Dict[str, Dict] = {}
        logger.info(
            "AwsWafClient initialised for IP set '%s' (%s) in %s",
            ip_set_name, ip_set_scope, region,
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

    def _api_call_with_retry(self, func, **kwargs):
        """Execute an AWS API call with exponential backoff on throttling.

        Args:
            func: The boto3 method to call.
            **kwargs: Arguments forwarded to *func*.

        Returns:
            The API response.

        Raises:
            ClientError: If all retries are exhausted.
        """
        last_exc = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                return func(**kwargs)
            except ClientError as exc:
                error_code = exc.response["Error"]["Code"]
                if error_code in (
                    "WAFLimitsExceededException",
                    "ThrottlingException",
                    "Throttling",
                ):
                    last_exc = exc
                    if attempt < MAX_RETRIES:
                        delay = RETRY_DELAYS[attempt]
                        logger.warning(
                            "AWS WAF API throttled (attempt %d/%d), "
                            "retrying in %ds …",
                            attempt + 1, MAX_RETRIES, delay,
                        )
                        time.sleep(delay)
                        continue
                raise
        raise last_exc  # pragma: no cover

    def _ip_set_versioned_name(self, version: str) -> str:
        """Return the IP set name for a given address version.

        Uses the explicit IPv4/IPv6 name when provided, otherwise
        falls back to auto-generating from the base ``ip_set_name``.

        Args:
            version: ``IPV4`` or ``IPV6``.
        """
        if version == "IPV4" and self._ipv4_ip_set_name:
            return self._ipv4_ip_set_name
        if version == "IPV6" and self._ipv6_ip_set_name:
            return self._ipv6_ip_set_name
        suffix = "ipv4" if version == "IPV4" else "ipv6"
        return f"{self.ip_set_name}-{suffix}"

    def _find_ip_set(self, version: str) -> Optional[Dict]:
        """Find an existing IP set by name and version.

        Args:
            version: ``IPV4`` or ``IPV6``.

        Returns:
            Dict with ``Id`` and ``LockToken``, or None.

        A failed listing raises, so it is never taken for a missing set.
        """
        name = self._ip_set_versioned_name(version)
        kwargs = {"Scope": self.ip_set_scope}
        while True:
            resp = self._api_call_with_retry(self.wafv2.list_ip_sets, **kwargs)
            for ip_set in resp.get("IPSets", []):
                if ip_set["Name"] == name:
                    return {"Id": ip_set["Id"],
                            "LockToken": ip_set["LockToken"]}
            marker = resp.get("NextMarker")
            # A repeated marker would never end the listing
            if not marker or marker == kwargs.get("NextMarker"):
                return None
            kwargs["NextMarker"] = marker

    def _get_or_create_ip_set(self, version: str) -> Dict:
        """Get or create the IP set for a given address version.

        Returns:
            Dict with ``Id``, ``LockToken``, and ``Addresses``.

        Raises:
            ClientError, BotoCoreError: If the IP set cannot be read or created.
        """
        if version in self._ip_set_cache:
            cached = self._ip_set_cache[version]
            try:
                resp = self._api_call_with_retry(
                    self.wafv2.get_ip_set,
                    Name=self._ip_set_versioned_name(version),
                    Scope=self.ip_set_scope,
                    Id=cached["id"],
                )
                ip_set = resp["IPSet"]
                lock_token = resp["LockToken"]
                self._ip_set_cache[version] = {
                    "id": ip_set["Id"],
                    "lock_token": lock_token,
                }
                return {
                    "Id": ip_set["Id"],
                    "LockToken": lock_token,
                    "Addresses": ip_set.get("Addresses", []),
                }
            except Exception:
                self._ip_set_cache.pop(version, None)

        # Try to find existing
        found = self._find_ip_set(version)
        if found:
            resp = self._api_call_with_retry(
                self.wafv2.get_ip_set,
                Name=self._ip_set_versioned_name(version),
                Scope=self.ip_set_scope,
                Id=found["Id"],
            )
            ip_set = resp["IPSet"]
            lock_token = resp["LockToken"]
            self._ip_set_cache[version] = {
                "id": ip_set["Id"],
                "lock_token": lock_token,
            }
            return {
                "Id": ip_set["Id"],
                "LockToken": lock_token,
                "Addresses": ip_set.get("Addresses", []),
            }

        # Create new IP set
        name = self._ip_set_versioned_name(version)
        resp = self._api_call_with_retry(
            self.wafv2.create_ip_set,
            Name=name,
            Scope=self.ip_set_scope,
            IPAddressVersion=version,
            Addresses=[],
            Description=f"SOC IP Blocker managed {version} IP set",
        )
        summary = resp["Summary"]
        self._ip_set_cache[version] = {
            "id": summary["Id"],
            "lock_token": summary["LockToken"],
        }
        logger.info("Created WAF IP set '%s' (%s)", name, version)
        return {
            "Id": summary["Id"],
            "LockToken": summary["LockToken"],
            "Addresses": [],
        }

    def _update_ip_set(self, version: str, ip_set_id: str,
                       lock_token: str, addresses: List[str]) -> str:
        """Update the IP set with a new address list.

        Returns:
            The new lock token.
        """
        resp = self._api_call_with_retry(
            self.wafv2.update_ip_set,
            Name=self._ip_set_versioned_name(version),
            Scope=self.ip_set_scope,
            Id=ip_set_id,
            Addresses=addresses,
            LockToken=lock_token,
            Description=f"SOC IP Blocker managed {version} IP set",
        )
        new_token = resp["NextLockToken"]
        self._ip_set_cache[version] = {
            "id": ip_set_id,
            "lock_token": new_token,
        }
        return new_token

    def _change_ip_set(self, version: str, plan) -> Tuple[object, Optional[Exception]]:
        """Read the IP set and write the change planned from its addresses.

        ``plan(addresses)`` returns ``(new_addresses, outcome)``, with
        ``new_addresses`` None when nothing has to be written. A lock
        conflict means someone else changed the set, so it is read again
        for a fresh ``LockToken`` and the change is planned again.

        Returns:
            The outcome and the write error, if the write failed.

        Raises:
            ClientError, BotoCoreError: If the IP set cannot be read or created.
        """
        for attempt in range(MAX_RETRIES + 1):
            ip_set = self._get_or_create_ip_set(version)
            new_addresses, outcome = plan(ip_set["Addresses"])
            if new_addresses is None:
                return outcome, None
            try:
                self._update_ip_set(version, ip_set["Id"],
                                    ip_set["LockToken"], new_addresses)
                return outcome, None
            except Exception as exc:
                if attempt == MAX_RETRIES or not _is_lock_conflict(exc):
                    return outcome, exc
                _wait_after_conflict(attempt)

    def _partition_ips(self, ip_addresses: List[str]) -> Tuple[List[str], List[str]]:
        """Split IPs into IPv4 and IPv6 lists (as CIDRs)."""
        ipv4, ipv6 = [], []
        for ip in ip_addresses:
            cidr = self._to_cidr(ip)
            if self._is_ipv6(ip):
                ipv6.append((ip, cidr))
            else:
                ipv4.append((ip, cidr))
        return ipv4, ipv6

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def add_rules_bulk(self, ip_addresses: List[str]) -> Dict:
        """Add IPs to the WAF IP sets (separate IPv4/IPv6 sets).

        Skips IPs already present in the set. Respects the AWS WAF IP
        set capacity limit (10,000 addresses per set).

        Args:
            ip_addresses: List of IPv4/IPv6 addresses to block.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the call as a whole failed, or a set is full.
        """
        results: Dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        full = None
        ipv4_ips, ipv6_ips = self._partition_ips(ip_addresses)

        for version, ip_list in [("IPV4", ipv4_ips), ("IPV6", ipv6_ips)]:
            if not ip_list:
                continue

            def plan(addresses, version=version, ip_list=ip_list):
                present = set(addresses)
                new_addresses = list(addresses)
                to_add, skipped, over = [], [], []
                for ip, cidr in ip_list:
                    if cidr in present:
                        skipped.append(ip)
                    elif len(new_addresses) >= IP_SET_CAPACITY:
                        over.append(ip)
                    else:
                        new_addresses.append(cidr)
                        present.add(cidr)
                        to_add.append(ip)
                return (new_addresses if to_add else None), (to_add, skipped, over)

            try:
                (to_add, skipped, over), error = self._change_ip_set(version, plan)
            except Exception as exc:
                logger.error("Failed to get/create %s IP set: %s", version, exc)
                raise device_error(
                    _kind(exc), f"Failed to get/create {version} IP set: {exc}",
                    results) from exc

            results["skipped"].extend(skipped)
            if over:
                # Only a full set leaves addresses over
                full = (f"Capacity limit reached: "
                        f"{IP_SET_CAPACITY}/{IP_SET_CAPACITY} IPs")
                logger.warning("WAF IP set '%s': %s",
                               self._ip_set_versioned_name(version), full)
                results["failed"].extend({"ip": ip, "error": full} for ip in over)

            if error is None:
                results["success"].extend(to_add)
                continue

            logger.error("Failed to update %s IP set: %s", version, error)
            kind = _kind(error)
            if kind in CALL_LEVEL:
                raise device_error(
                    kind, f"Failed to update {version} IP set: {error}",
                    results) from error
            if kind == "capacity":
                full = str(error)
            results["failed"].extend(
                {"ip": ip, "error": str(error)} for ip in to_add)

        added = len(results["success"])
        skipped = len(results["skipped"])
        failed = len(results["failed"])
        logger.info(
            "Bulk WAF add on '%s': %d added, %d skipped, %d failed",
            self.ip_set_name, added, skipped, failed,
        )
        if full:
            raise device_error("capacity", full, results)
        return results

    def remove_rules_bulk(self, ip_addresses: List[str]) -> Dict:
        """Remove IPs from the WAF IP sets.

        Skips IPs that are not present in the set.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses to unblock.

        Returns:
            Dict with ``success``, ``failed``, and ``skipped`` lists.

        Raises:
            DeviceError: If the call as a whole failed, or a set is full.
        """
        results: Dict = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        full = None
        ipv4_ips, ipv6_ips = self._partition_ips(ip_addresses)

        for version, ip_list in [("IPV4", ipv4_ips), ("IPV6", ipv6_ips)]:
            if not ip_list:
                continue

            def plan(addresses, ip_list=ip_list):
                present = set(addresses)
                new_addresses = list(addresses)
                to_remove, skipped = [], []
                for ip, cidr in ip_list:
                    if cidr not in present:
                        skipped.append(ip)
                        continue
                    new_addresses.remove(cidr)
                    present.discard(cidr)
                    to_remove.append(ip)
                return (new_addresses if to_remove else None), (to_remove, skipped)

            try:
                (to_remove, skipped), error = self._change_ip_set(version, plan)
            except Exception as exc:
                logger.error("Failed to get %s IP set: %s", version, exc)
                raise device_error(
                    _kind(exc), f"Failed to get {version} IP set: {exc}",
                    results) from exc

            results["skipped"].extend(skipped)
            if error is None:
                results["success"].extend(to_remove)
                continue

            logger.error("Failed to update %s IP set: %s", version, error)
            kind = _kind(error)
            if kind in CALL_LEVEL:
                raise device_error(
                    kind, f"Failed to update {version} IP set: {error}",
                    results) from error
            results["failed"].extend(
                {"ip": ip, "error": str(error)} for ip in to_remove)

        removed = len(results["success"])
        skipped = len(results["skipped"])
        failed = len(results["failed"])
        logger.info(
            "Bulk WAF remove on '%s': %d removed, %d skipped, %d failed",
            self.ip_set_name, removed, skipped, failed,
        )
        return results

    def check_health(self) -> bool:
        """Verify WAFv2 API connectivity and IP set accessibility.

        Attempts to list IP sets and, if existing sets are found,
        verifies they can be retrieved.

        Returns:
            True if the API is reachable and IP sets are accessible,
            False otherwise.
        """
        try:
            self._check()
            return True
        except Exception:
            return False

    def probe(self) -> ProbeResult:
        """Check the API and say why that failed, if it did."""
        return probe_cloud(self._check, _kind)

    def _check(self) -> None:
        """List the IP sets and read the existing ones; raise on failure."""
        # Verify API connectivity by listing IP sets
        self._api_call_with_retry(
            self.wafv2.list_ip_sets,
            Scope=self.ip_set_scope,
        )
        # If we have cached sets, verify they're still accessible
        for version in ("IPV4", "IPV6"):
            found = self._find_ip_set(version)
            if found:
                self._api_call_with_retry(
                    self.wafv2.get_ip_set,
                    Name=self._ip_set_versioned_name(version),
                    Scope=self.ip_set_scope,
                    Id=found["Id"],
                )

    # The IP sets a name change concerns
    versions = ("IPV4", "IPV6")

    def object_exists(self) -> bool:
        return any(self._find_ip_set(v) is not None for v in self.versions)

    def remove_object(self) -> None:
        """Delete the IP sets. WAF refuses while a web ACL refers to one."""
        for version in self.versions:
            self._delete_ip_set(version)

    def _delete_ip_set(self, version: str) -> None:
        for attempt in range(MAX_RETRIES + 1):
            found = self._find_ip_set(version)
            if not found:
                return
            try:
                self._api_call_with_retry(
                    self.wafv2.delete_ip_set,
                    Name=self._ip_set_versioned_name(version),
                    Scope=self.ip_set_scope,
                    Id=found["Id"],
                    LockToken=found["LockToken"],
                )
                return
            except ClientError as exc:
                if attempt == MAX_RETRIES or not _is_lock_conflict(exc):
                    raise
                _wait_after_conflict(attempt)

    def cleanup(self) -> bool:
        """Remove all SOC-managed IPs from the WAF IP sets.

        Empties both the IPv4 and IPv6 IP sets (does not delete the
        sets themselves).

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        try:
            for version in ("IPV4", "IPV6"):
                if not self._find_ip_set(version):
                    continue

                count, error = self._change_ip_set(
                    version,
                    lambda addresses: ([] if addresses else None,
                                       len(addresses)))
                if error is not None:
                    logger.error(
                        "Failed to cleanup WAF IP set '%s': %s",
                        self._ip_set_versioned_name(version), error,
                    )
                    return False
                if count:
                    logger.info(
                        "Cleaned up %d IPs from WAF IP set '%s'",
                        count, self._ip_set_versioned_name(version),
                    )

            return True

        except Exception as exc:
            logger.error(
                "Failed to cleanup WAF IP sets for '%s': %s",
                self.ip_set_name, exc,
            )
            return False
