"""Push orchestrator for queue-driven batch operations across managed devices.

Replaces the fire-and-forget PushEngine with a persistent queue-based approach
that supports batching, per-device locking, controlled concurrency, and retries.
"""

from clients import vendors
from clients.errors import DeviceError
from clients.net_security import apply_security
import json
import logging
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Dict, List

from database import get_db, reuse_connections
from services import (clock, connectivity, device_records, lockout, op_queue,
                      route_tagging, seed_cleanup, settings, object_rename,
                      stored_secrets, vendor_devices)
from services.ip_validation import canonical_ip, ip_variants
from services.redaction import reason, redact
from services.rules_engine import _UNFINISHED, _write_audit_log

logger = logging.getLogger(__name__)

# Operations sitting in 'in_progress' longer than this are considered stale
STALE_THRESHOLD_MINUTES = 10

# Failure kinds that end a row at once, without using an attempt
TERMINAL_KINDS = ("auth", "config", "capacity")
MAX_RETRY_DELAY = 3600

# Threads kept for device workers; the top of the concurrency_limit range
POOL_SIZE = settings.SETTINGS["concurrency_limit"].maximum

# Rows that may be dispatched now; takes the current timestamp. A failed row
# without a retry time is terminal.
_RUNNABLE = """(status = 'pending'
    OR (status = 'failed' AND attempt_count < max_attempts
        AND next_retry_at <= ?))"""


def _timestamp(offset: timedelta = timedelta()) -> str:
    """The engine's current UTC time plus *offset*, as stored in the queue."""
    return (clock.now() + offset).strftime("%Y-%m-%d %H:%M:%S")


def _create_pfsense_client(device: dict):
    """Factory function for PfSenseClient."""
    from clients.pfsense_client import PfSenseClient
    return PfSenseClient(
        host=device["hostname"],
        username=device["web_username"],
        password=device["web_password"],
        block_method=device.get("block_method", "null_route"),
        alias_name=device.get("group_name"),
    )


def _create_linux_client(device: dict):
    """Factory function for LinuxClient."""
    from clients.linux_client import LinuxClient
    return LinuxClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22) or 22,
        username=device.get("ssh_username", ""),
        password=device.get("ssh_password"),
        key_path=device.get("ssh_key_path"),
        key_content=device.get("ssh_key"),
        sudo_password=device.get("sudo_password"),
    )


def _create_cisco_ios_client(device: dict):
    """Factory function for CiscoIOSClient."""
    from clients.cisco_ios_client import CiscoIOSClient
    return CiscoIOSClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        enable_password=device.get("enable_password", ""),
        acl_name=device.get("group_name", "SOC_BLOCKLIST"),
    )


def _create_cisco_asa_client(device: dict):
    """Factory function for CiscoASAClient."""
    from clients.cisco_asa_client import CiscoASAClient
    return CiscoASAClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        enable_password=device.get("enable_password", ""),
        object_group_name=device.get("group_name", "SOC_BLOCKLIST"),
    )


def _create_fortinet_client(device: dict):
    """Factory function for FortinetClient."""
    from clients.fortinet_client import FortinetClient
    connection_protocol = device.get("connection_protocol", "ssh")
    if connection_protocol == "https":
        creds = json.loads(device.get("cloud_credentials", "{}"))
        return FortinetClient(
            host=device["hostname"],
            address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
            connection_protocol="https",
            api_key=creds.get("api_key", ""),
            api_port=device.get("api_port", 443),
        )
    return FortinetClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
    )


def _create_palo_alto_client(device: dict):
    """Factory function for PaloAltoClient."""
    from clients.palo_alto_client import PaloAltoClient
    connection_protocol = device.get("connection_protocol", "ssh")
    if connection_protocol == "https":
        creds = json.loads(device.get("cloud_credentials", "{}"))
        return PaloAltoClient(
            host=device["hostname"],
            address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
            connection_protocol="https",
            api_key=creds.get("api_key", ""),
            api_port=device.get("api_port", 443),
        )
    return PaloAltoClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
    )


def _create_unifi_client(device: dict):
    """Factory function for UniFiClient."""
    from clients.unifi_client import UniFiClient
    return UniFiClient(
        host=device["hostname"],
        api_port=device.get("api_port", 443),
        username=device["ssh_username"],
        password=device["ssh_password"],
        network_list_name=device.get("group_name", "SOC_BLOCKLIST"),
    )


def _create_aws_waf_client(device: dict):
    """Factory function for AwsWafClient."""
    from clients.aws_waf_client import AwsWafClient
    creds = json.loads(device.get("cloud_credentials", "{}"))
    return AwsWafClient(
        access_key=creds["access_key"],
        secret_key=creds["secret_key"],
        region=device["cloud_region"],
        ip_set_name=device["cloud_resource_id"],
        ip_set_scope=creds.get("ip_set_scope", "REGIONAL"),
        ipv4_ip_set_name=device.get("ipv4_group_name", ""),
        ipv6_ip_set_name=device.get("ipv6_group_name", ""),
    )


def _create_azure_nsg_client(device: dict):
    """Factory function for AzureNsgClient."""
    from clients.azure_nsg_client import AzureNsgClient
    creds = json.loads(device.get("cloud_credentials", "{}"))
    return AzureNsgClient(
        tenant_id=creds["tenant_id"],
        client_id=creds["client_id"],
        client_secret=creds["client_secret"],
        subscription_id=creds["subscription_id"],
        resource_group=creds["resource_group"],
        nsg_name=device["cloud_resource_id"],
    )


def _create_gcp_firewall_client(device: dict):
    """Factory function for GcpFirewallClient."""
    from clients.gcp_firewall_client import GcpFirewallClient
    creds = json.loads(device.get("cloud_credentials", "{}"))
    return GcpFirewallClient(
        service_account_json=creds["service_account_json"],
        project_id=device["cloud_resource_id"],
        network_name=creds.get("network_name", "default"),
    )


def _create_oci_nsg_client(device: dict):
    """Factory function for OciNsgClient."""
    from clients.oci_nsg_client import OciNsgClient
    creds = json.loads(device.get("cloud_credentials", "{}"))
    return OciNsgClient(
        tenancy_ocid=creds["tenancy_ocid"],
        user_ocid=creds["user_ocid"],
        api_key_pem=creds["api_key_pem"],
        fingerprint=creds["fingerprint"],
        region=device["cloud_region"],
        nsg_ocid=device["cloud_resource_id"],
    )

def _create_juniper_srx_client(device: dict):
    """Factory function for JuniperSrxClient."""
    from clients.juniper_srx_client import JuniperSrxClient
    return JuniperSrxClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
        block_method=device.get("block_method", "address_group"),
    )


def _create_juniper_mx_client(device: dict):
    """Factory function for JuniperMxClient."""
    from clients.juniper_mx_client import JuniperMxClient
    return JuniperMxClient(
        host=device["hostname"],
        port=device.get("ssh_port", 22),
        username=device["ssh_username"],
        password=device["ssh_password"],
        address_group_name=device.get("group_name", "SOC_BLOCKLIST"),
        block_method=device.get("block_method", "address_group"),
    )


def _create_checkpoint_client(device: dict):
    """Factory function for CheckPointClient."""
    from clients.checkpoint_client import CheckPointClient
    # Stored as "" when the device has no domain
    creds = json.loads(device.get("cloud_credentials") or "{}")
    return CheckPointClient(
        host=device["hostname"],
        api_port=device.get("api_port", 443),
        username=device["ssh_username"],
        password=device["ssh_password"],
        object_group_name=device.get("group_name", "SOC_BLOCKLIST"),
        domain=creds.get("domain", ""),
    )




def _with_tls_setting(factory):
    """Apply the device's certificate verification setting to its client."""
    def build(device: dict):
        return apply_security(factory(device), device)
    return build


# Registry mapping device_type strings to client factory functions.
# New vendors are modules in clients/vendors and are not listed here.
CLIENT_REGISTRY = {
    "pfsense": _create_pfsense_client,
    "linux": _create_linux_client,
    "cisco_ios": _create_cisco_ios_client,
    "cisco_asa": _create_cisco_asa_client,
    "fortinet": _create_fortinet_client,
    "palo_alto": _create_palo_alto_client,
    "unifi": _create_unifi_client,
    "aws_waf": _create_aws_waf_client,
    "azure_nsg": _create_azure_nsg_client,
    "gcp_firewall": _create_gcp_firewall_client,
    "oci_nsg": _create_oci_nsg_client,
    "juniper_srx": _create_juniper_srx_client,
    "juniper_mx": _create_juniper_mx_client,
    "checkpoint": _create_checkpoint_client,
}
CLIENT_REGISTRY = {name: _with_tls_setting(f) for name, f in CLIENT_REGISTRY.items()}

def client_factory(device_type: str, db_path):
    """The registry factory for a stored device row, which opens its credentials.

    The factory raises ``stored_secrets.SecretError``, an ``auth`` DeviceError,
    if a credential cannot be decrypted. Returns None for an unknown type.
    """
    if device_type in CLIENT_REGISTRY:
        return lambda device: CLIENT_REGISTRY[device_type](
            stored_secrets.reveal(device, db_path))
    spec = vendors.get(device_type)
    if spec is None:
        return None
    return lambda device: vendor_devices.build_client(
        spec, stored_secrets.reveal(device, db_path))


# IPs per add_rules_bulk / remove_rules_bulk call for types with a lower limit
# than op_queue.CHUNK_SIZE. These are cloud types with hard capacity limits, so a
# chunk that fails completely also fails the rest of its row without more calls.
DEVICE_BATCH_SIZE = {
    "aws_waf": 500,
    "azure_nsg": 200,
    "gcp_firewall": 200,
    "oci_nsg": 50,
}


def _marks(values) -> str:
    """SQL placeholders for *values*."""
    return ",".join("?" for _ in values)


def _entry_ids(conn, ips) -> dict:
    """Map each listed IP of one chunk to its ``block_entries`` ids.

    An IP that is not on the blocklist under any spelling has no key.
    """
    spellings = {ip: ip_variants(ip) for ip in ips}
    values = list({v for variants in spellings.values() for v in variants})
    found = {row["ip_address"]: row["id"] for row in conn.execute(
        f"SELECT id, ip_address FROM block_entries WHERE ip_address IN ({_marks(values)})",
        values,
    )}
    entries = {ip: [found[v] for v in variants if v in found]
               for ip, variants in spellings.items()}
    return {ip: ids for ip, ids in entries.items() if ids}


def _failures_detail(op: dict) -> dict:
    """The audit entries for a row's failed IPs, grouped by their reason, and
    for the earlier failures its successes resolved."""
    grouped = {}
    for ip, text in op.get("failures", {}).items():
        grouped.setdefault(text, []).append(ip)
    detail = {"failures": grouped} if grouped else {}
    if op.get("resolved"):
        detail["resolved"] = op["resolved"]
    return detail


def _still_needed(op: dict, ips, entries: dict) -> list:
    """The IPs of *ips* that the blocklist still wants the row's action for.

    *entries* is ``_entry_ids`` of those IPs. An add needs a listed IP, a remove
    an unlisted one. A decommission removes either way.
    """
    if op["action"] == "add":
        return [ip for ip in ips if ip in entries]
    if op["source"] == "decommission":
        return list(ips)
    return [ip for ip in ips if ip not in entries]


def _retry_delay(conn, failures: int) -> int:
    """Seconds to wait after the *failures*-th failed attempt."""
    base = settings.read_setting(conn, "retry_backoff_base")
    return min(base * 2 ** min(failures - 1, 20), MAX_RETRY_DELAY)


def _classify(exc: Exception, device: dict, context: str, db_path=None):
    """Log a failed device call and return ``(message, kind)``.

    An exception that is not a ``DeviceError`` is ``rejected``, so the retry
    limit bounds it, and is logged with its traceback.
    """
    message = reason(exc, device, db_path)
    if isinstance(exc, DeviceError):
        logger.warning("%s on device %d: %s: %s", context, device["id"],
                       exc.kind, message)
        return message, exc.kind
    logger.error("%s on device %d\n%s", context, device["id"],
                 redact(traceback.format_exc(), device, db_path))
    return message, "rejected"


def _save_ip_errors(conn, row_id: int, errors: dict, done=()):
    """Keep the per-IP messages of a removal, which has no push status."""
    row = conn.execute(
        "SELECT ip_errors FROM operation_queue WHERE id = ?", (row_id,)
    ).fetchone()
    stored = json.loads((row and row["ip_errors"]) or "{}")
    merged = {ip: text for ip, text in stored.items() if ip not in done}
    merged.update(errors)
    if merged != stored:
        conn.execute(
            "UPDATE operation_queue SET ip_errors = ? "
            "WHERE id = ? AND status = 'in_progress'",
            (json.dumps(merged) if merged else None, row_id),
        )


def _passes(conn, device: dict, action: str, ips: list) -> list:
    """Split the IPs of one chunk into ``(method, ips)`` device calls.

    *method* is a pfSense block method, and None for every other device type.
    A pfSense add uses the current method. A remove runs under every method an
    IP's record names, or the current one if it names none.
    """
    if device["device_type"] != "pfsense":
        return [(None, ips)]
    current = device.get("block_method") or "null_route"
    if action == "add":
        return [(current, ips)]
    listed = device_records.methods_of(conn, device["id"], ips)
    calls = {}
    for ip in ips:
        for method in listed.get(canonical_ip(ip)) or [current]:
            calls.setdefault(method, []).append(ip)
    return list(calls.items())


def _call_device(device: dict, action: str, client, send: list, db_path=None):
    """Make one bulk call.

    Returns:
        ``(result, message, kind, responded)``. After a call-level failure the
        result holds what the client confirmed before it, the other IPs are
        failed, and *message* and *kind* are set. *responded* is True if the
        device answered. An unclassified exception says nothing about that.
    """
    try:
        call = client.add_rules_bulk if action == "add" else client.remove_rules_bulk
        return call(send), None, None, True
    except Exception as exc:
        message, kind = _classify(exc, device, f"Error executing {action}", db_path)
        ok = set(getattr(exc, "success", ())) & set(send)
        present = set(getattr(exc, "skipped", ())) & set(send)
        known = list(getattr(exc, "failed", ()))
        named = {f["ip"] if isinstance(f, dict) else f for f in known}
        return {
            "success": list(ok), "skipped": list(present),
            "failed": known + [ip for ip in send if ip not in ok | present | named],
        }, message, kind, isinstance(exc, DeviceError) and kind != "unreachable"


def _save_pending(conn, row_id: int, pending: list):
    """Checkpoint the IPs a claimed row still has to apply or remove."""
    conn.execute(
        """UPDATE operation_queue SET pending_ips = ?, remaining_count = ?
           WHERE id = ? AND status = 'in_progress'""",
        (json.dumps(pending), len(pending), row_id),
    )


# Shared by every orchestrator and by the state reads of the sweep and Recovery
_device_locks = {}  # type: Dict[int, threading.Lock]
_locks_guard = threading.Lock()


def device_lock(device_id: int) -> threading.Lock:
    """Return (and lazily create) the lock that serialises work on a device."""
    with _locks_guard:
        if device_id not in _device_locks:
            _device_locks[device_id] = threading.Lock()
        return _device_locks[device_id]


def read_before_removals(db_path, device: dict, wait: bool = True):
    """Read a device and settle its pending removals, before they are queued.

    Old Linux routes are tagged first, as they cannot be read correctly before.

    Args:
        db_path: Path to the database.
        device: ``managed_devices`` row of a readable device.
        wait: False to give up if the device is in use.

    Returns:
        None if the removals left may be queued. Otherwise the failure kind, or
        ``"busy"``; nothing has then changed.
    """
    lock = device_lock(device["id"])
    if not lock.acquire(blocking=wait):
        return "busy"
    try:
        return settle_removals(db_path, device)
    finally:
        lock.release()


def settle_removals(db_path, device: dict):
    """``read_before_removals`` for a caller that holds the device lock."""
    try:
        factory = client_factory(device["device_type"], db_path)
        if device["device_type"] == "linux" and route_tagging.backlog(db_path, device["id"]):
            route_tagging.tag_device(db_path, device, factory)
        seed_cleanup.settle(db_path, device, factory, seeded_only=False)
    except Exception as exc:
        return _classify(exc, device, "Reading the device state failed", db_path)[1]
    return None


def _reusing(factory):
    """*factory*, building one client per block method and object names."""
    if factory is None:
        return None
    built = {}

    def build(device):
        key = tuple(device.get(name) for name in
                    ("block_method", "group_name", "ipv4_group_name", "ipv6_group_name"))
        if key not in built:
            built[key] = factory(device)
        return built[key]

    return build


class PushOrchestrator:
    """Reads from the operation queue, groups by device, and dispatches batches."""

    def __init__(self, db_path=None, max_concurrency: int = 10):
        self.db_path = db_path
        self.max_concurrency = max_concurrency
        self._pool = ThreadPoolExecutor(
            max_workers=POOL_SIZE, thread_name_prefix="device-worker")
        self._state = threading.Condition()  # guards the two sets below
        self._running_devices = set()
        self._running_rows = set()
        self._stopping = threading.Event()
        self._tag_failures = {}  # device id -> (failures, earliest idle retry)
        self._seed_failures = {}  # device id -> (failures, earliest next read)

    def _tag_routes(self, device: dict, idle: bool):
        """Tag the device's legacy routes before anything else changes them.

        A failure with no queued work has no row to carry a retry time, so the
        delay before the next idle attempt is kept here.

        An unreachable device goes offline, which cancels its rows, and keeps
        its backlog.

        Returns:
            None if route changes may go ahead, otherwise ``(message, kind)``.
        """
        device_id = device["id"]
        failures, retry_at = self._tag_failures.get(device_id, (0, None))
        if idle and retry_at and clock.now() < retry_at:
            return None  # nothing is queued, so there is nothing to block
        try:
            if route_tagging.tag_device(
                    self.db_path, device,
                    client_factory(device["device_type"], self.db_path)):
                connectivity.record_reached(device_id, by_call=True, db_path=self.db_path)
        except Exception as exc:
            message, kind = _classify(exc, device, "Route tagging failed", self.db_path)
            if kind == "unreachable":
                connectivity.record_unreachable(device_id, db_path=self.db_path)
                self._tag_failures.pop(device_id, None)
                return f"Route tagging failed: {message}", kind
            if isinstance(exc, DeviceError):
                connectivity.record_reached(device_id, by_call=True, db_path=self.db_path)
            with get_db(self.db_path) as conn:
                delay = _retry_delay(conn, failures + 1)
            if kind in TERMINAL_KINDS:
                delay = MAX_RETRY_DELAY  # retrying soon cannot help
            self._tag_failures[device_id] = (
                failures + 1, clock.now() + timedelta(seconds=delay))
            return f"Route tagging failed: {message}", kind
        self._tag_failures.pop(device_id, None)
        return None

    def _settle_seeded(self, device: dict) -> list:
        """Read the device and settle its seeded removals, if it has any.

        A failed read changes nothing and is repeated after a delay; rows naming
        seeded removals stay queued meanwhile and other rows are dispatched. An
        unreachable device goes offline and is read when it is back.

        Returns:
            Ids of the rows queued for IPs found on the device.
        """
        device_id = device["id"]
        with get_db(self.db_path) as conn:
            if not seed_cleanup.seeded_removals(conn, device_id):
                self._seed_failures.pop(device_id, None)
                return []
        failures, retry_at = self._seed_failures.get(device_id, (0, None))
        if retry_at and clock.now() < retry_at:
            return []
        readable = device["device_type"] in seed_cleanup.READABLE
        # The device cannot be read until its old routes are tagged
        if device["device_type"] == "linux" and route_tagging.backlog(self.db_path, device_id):
            return []
        try:
            row_ids = seed_cleanup.run(
                self.db_path, device, client_factory(device["device_type"], self.db_path))
        except Exception as exc:
            _, kind = _classify(
                exc, device, "Reading the device state failed", self.db_path)
            if kind == "unreachable":
                connectivity.record_unreachable(device_id, db_path=self.db_path)
                self._seed_failures.pop(device_id, None)
                return []
            if isinstance(exc, DeviceError):
                connectivity.record_reached(device_id, by_call=True, db_path=self.db_path)
            with get_db(self.db_path) as conn:
                delay = _retry_delay(conn, failures + 1)
            if kind in TERMINAL_KINDS:
                delay = MAX_RETRY_DELAY  # retrying soon cannot help
            self._seed_failures[device_id] = (
                failures + 1, clock.now() + timedelta(seconds=delay))
            return []
        self._seed_failures.pop(device_id, None)
        if readable:
            connectivity.record_reached(device_id, by_call=True, db_path=self.db_path)
        return row_ids

    def _runnable_rows(self, device_id: int) -> list:
        with get_db(self.db_path) as conn:
            return [r["id"] for r in conn.execute(
                f"""SELECT id FROM operation_queue
                    WHERE device_id = ? AND {_RUNNABLE}
                    ORDER BY created_at, id""",
                (device_id, _timestamp()),
            )]

    def _unheld(self, device: dict, row_ids: list) -> list:
        """The rows of *row_ids* that need not wait for the device to be read."""
        with get_db(self.db_path) as conn:
            held = seed_cleanup.held_rows(conn, device, row_ids)
        return [row_id for row_id in row_ids if row_id not in held]

    def _waiting(self, device_id: int) -> bool:
        """True if a worker could do nothing until a failed read or tagging is due.

        Such a device must not take a concurrency slot on every poll.
        """
        now = clock.now()
        if not any(now < failures.get(device_id, (0, now))[1]
                   for failures in (self._seed_failures, self._tag_failures)):
            return False
        with get_db(self.db_path) as conn:
            device = conn.execute(
                "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone()
        return device is not None and not self._unheld(
            dict(device), self._runnable_rows(device_id))

    def _get_device_lock(self, device_id: int) -> threading.Lock:
        """Return the per-device lock."""
        return device_lock(device_id)

    def _read_concurrency_limit(self) -> int:
        """Read concurrency_limit from app_settings, fall back to self.max_concurrency."""
        try:
            with get_db(self.db_path) as conn:
                return settings.read_setting(conn, "concurrency_limit")
        except Exception:
            logger.debug("Could not read concurrency_limit from app_settings, using default")
        return self.max_concurrency


    def process_pending_operations(self, tag_only=()) -> None:
        """Start a worker for each device with runnable rows, then return.

        A device has at most one worker, and no more than ``concurrency_limit``
        workers run at once. Devices left over wait for a later poll.

        Args:
            tag_only: Ids of devices to visit even without queued work: routes to
                tag or seeded removals to settle.
        """
        if self._stopping.is_set():
            return
        self._reset_stale_operations()

        with get_db(self.db_path) as conn:
            device_ids = [r["device_id"] for r in conn.execute(
                f"""SELECT device_id FROM operation_queue WHERE {_RUNNABLE}
                    GROUP BY device_id ORDER BY MIN(created_at), MIN(id)""",
                (_timestamp(),),
            )]
        device_ids = [d for d in dict.fromkeys([*device_ids, *tag_only])
                      if not self._waiting(d)]
        if not device_ids:
            return

        limit = self._read_concurrency_limit()
        for device_id in device_ids:
            self.start_worker(device_id, limit=limit)

    def start_worker(self, device_id: int, task=None, limit=None) -> None:
        """Dispatch the device's rows on a pool thread, after *task* if given.

        Rows are not dispatched if *task* returns False. Does nothing while the device has a worker or the limit is reached; the
        caller tries again on a later poll.
        """
        if limit is None:
            limit = self._read_concurrency_limit()
        with self._state:
            if (self._stopping.is_set() or device_id in self._running_devices
                    or len(self._running_devices) >= limit):
                return
            try:
                self._pool.submit(self._run_worker, device_id, task)
            except RuntimeError as e:
                if "shutdown" not in str(e):
                    raise
                # The interpreter is exiting; atexit calls stop() only later
                self._stopping.set()
                return
            self._running_devices.add(device_id)

    def _run_worker(self, device_id: int, task=None) -> None:
        """Do one device's work on a pool thread."""
        try:
            if task is None or task():
                self.dispatch_batch(device_id)
        except Exception:
            logger.exception("Unhandled error dispatching to device %d", device_id)
        finally:
            with self._state:
                self._running_devices.discard(device_id)
                self._state.notify_all()

    def wait_idle(self, timeout: float) -> bool:
        """Wait until no worker is running. Returns False after *timeout* seconds."""
        with self._state:
            return self._state.wait_for(lambda: not self._running_devices, timeout)

    def start(self) -> None:
        """Allow dispatch again after ``stop``."""
        self._stopping.clear()

    def stop(self) -> None:
        """Claim no more rows. Does not wait for running device calls."""
        self._stopping.set()

    def reset_in_progress(self) -> None:
        """Return every ``in_progress`` row to ``pending``.

        Only for startup, when no worker of this process is running.
        """
        with get_db(self.db_path) as conn:
            conn.execute(
                """UPDATE operation_queue SET status = 'pending', started_at = NULL
                   WHERE status = 'in_progress'""")

    def _reset_stale_operations(self) -> None:
        """Reset stale 'in_progress' rows that no worker here is running."""
        cutoff_str = _timestamp(-timedelta(minutes=STALE_THRESHOLD_MINUTES))
        with self._state:
            running = list(self._running_rows)

        with get_db(self.db_path) as conn:
            updated = conn.execute(
                f"""UPDATE operation_queue
                    SET status = 'pending', started_at = NULL
                    WHERE status = 'in_progress'
                      AND started_at <= ?
                      AND id NOT IN ({",".join("?" for _ in running)})""",
                [cutoff_str, *running],
            ).rowcount
            if updated:
                logger.info("Reset %d stale in_progress operations to pending", updated)

    def _claim_rows(self, device_id: int, row_ids: List[int]):
        """Claim the rows one at a time and yield each claimed row.

        A row that was cancelled, or is otherwise no longer runnable when its
        turn comes, is skipped. A claimed row counts as running until the
        caller asks for the next one.
        """
        for row_id in row_ids:
            if self._stopping.is_set():
                return
            with self._state:
                self._running_rows.add(row_id)
            try:
                op = self._claim(device_id, row_id)
                if op:
                    yield op
            finally:
                with self._state:
                    self._running_rows.discard(row_id)

    def _claim(self, device_id: int, row_id: int):
        """Mark one runnable row in_progress.

        Returns:
            The row, or None if it could not be claimed.
        """
        now_str = _timestamp()
        with get_db(self.db_path) as conn:
            claimed = conn.execute(
                f"""UPDATE operation_queue SET status = 'in_progress', started_at = ?
                    WHERE id = ? AND {_RUNNABLE}""",
                (now_str, row_id, now_str),
            ).rowcount
            if not claimed:
                return None
            return dict(conn.execute(
                """SELECT id, operation_id, action, ip_addresses, pending_ips, source
                   FROM operation_queue WHERE id = ?""",
                (row_id,),
            ).fetchone())

    def dispatch_batch(self, device_id: int) -> List[dict]:
        """Execute the runnable operations of a single device, oldest first.

        Holds the per-device lock, claims each row just before sending it chunk
        by chunk, and records the outcome.

        Returns one result dict from _send_chunks per claimed row.
        """
        lock = self._get_device_lock(device_id)
        results = []

        with lock, reuse_connections(self.db_path):
            # Look up the device
            with get_db(self.db_path) as conn:
                device = conn.execute(
                    "SELECT * FROM managed_devices WHERE id = ?", (device_id,)
                ).fetchone()

            if not device:
                logger.error("Device %d not found, skipping batch", device_id)
                return results

            # A name change cut off by a restart is undone before anything is sent
            device = object_rename.recover(self.db_path, dict(device))
            row_ids = self._runnable_rows(device_id)
            # (message, kind) while nothing more may be sent in this batch
            blocked = self._tag_routes(
                device, idle=not self._unheld(device, row_ids))
            # No seeded removal is sent before the device has been read
            if blocked is None:
                row_ids += self._settle_seeded(device)
            row_ids = self._unheld(device, row_ids)
            if not row_ids:
                # Settling may have removed the last thing a decommission waited for
                self._maybe_delete_device_after_cleanup(device_id, device)
                return results

            # Read before the first chunk is filtered. A refused login is not
            # repeated, here or by the chunks
            factory = _reusing(client_factory(device["device_type"], self.db_path))
            failure = lockout.refresh(
                self.db_path, device, None if blocked else factory)
            if failure is not None and failure.kind == "auth":
                blocked = (reason(str(failure), device, self.db_path), failure.kind)

            # Execute each operation
            for op in self._claim_rows(device_id, row_ids):
                action = op["action"]

                try:
                    result = self._send_chunks(device, op, blocked, factory)
                    results.append(result)
                    kind = result["failure_kind"]
                    if kind == "auth":
                        # Another login would only be refused again
                        blocked = (result["error_message"], kind)

                    completed_str = _timestamp()
                    succeeded = len(result["succeeded_ips"])
                    skipped = len(result["skipped_ips"])
                    failed = len(result["failed_ips"])
                    error_msg = result["error_message"]
                    cancelled = result["cancelled"]

                    if kind == "unreachable":
                        # The row is already cancelled: no attempt, no retry
                        done = succeeded + skipped
                        log_action = f"push {action} {'partial' if done else 'failed'}"
                        details = {"success": False, "error": error_msg,
                                   "ip_count": result["ip_count"],
                                   "succeeded": succeeded, "skipped": skipped,
                                   "failed": result["ip_count"] - done}
                    elif failed and not succeeded and not skipped:
                        # Total failure: no IPs succeeded at all
                        self.handle_failure(op["id"], error_msg, kind)
                        log_action = f"push {action} failed"
                        details = {"success": False, "error": error_msg,
                                   "ip_count": result["ip_count"]}
                    else:
                        if failed:
                            # The row is marked failed so the dashboard does not
                            # show "completed" when IPs were rejected
                            self.handle_failure(op["id"], (
                                f"Partial: {succeeded} succeeded, "
                                f"{skipped} skipped, "
                                f"{failed} failed — {error_msg}"
                            ), kind)
                            log_action = f"push {action} partial"
                        elif cancelled:
                            if not succeeded and not skipped:
                                continue  # nothing was sent
                            log_action = f"push {action} partial"
                        else:
                            with get_db(self.db_path) as conn:
                                conn.execute(
                                    """UPDATE operation_queue
                                       SET status = 'completed', completed_at = ?,
                                           pending_ips = '[]', remaining_count = 0,
                                           failure_kind = NULL, ip_errors = NULL
                                       WHERE id = ? AND status = 'in_progress'""",
                                    (completed_str, op["id"]),
                                )
                            log_action = f"push {action} completed"

                        details = {
                            "success": not failed and not cancelled,
                            "ip_count": result["ip_count"],
                            "succeeded": succeeded,
                            "skipped": skipped,
                            "failed": failed,
                        }

                    _write_audit_log(
                        self.db_path,
                        event_type="push",
                        action=log_action,
                        device_id=device_id,
                        operation_id=op.get("operation_id"),
                        details={**details, **_failures_detail(op),
                                 "device_id": device_id},
                    )

                except Exception as exc:
                    error_msg, kind = _classify(
                        exc, device, f"Unexpected error executing operation {op['id']}")

                    # What was checkpointed is done; only the rest has failed
                    with get_db(self.db_path) as conn:
                        row = conn.execute(
                            """SELECT COALESCE(pending_ips, ip_addresses) AS ips
                               FROM operation_queue WHERE id = ?""",
                            (op["id"],),
                        ).fetchone()
                    ip_list = json.loads(row["ips"]) if row else []
                    for chunk in op_queue.chunked(ip_list):
                        self._fail_unsent(device, op, chunk, error_msg, kind)
                    self.handle_failure(op["id"], error_msg, kind)

                    _write_audit_log(
                        self.db_path,
                        event_type="push",
                        action=f"push {action} error",
                        device_id=device_id,
                        operation_id=op.get("operation_id"),
                        details={"success": False, "error": error_msg,
                                 "ip_count": len(ip_list), "device_id": device_id,
                                 **_failures_detail(op)},
                    )

                    results.append({
                        "device_id": device_id,
                        "success": False,
                        "failed_ips": ip_list,
                        "error_message": error_msg,
                        "failure_kind": kind,
                    })

            # Any row may have been the last thing a decommission waited for
            self._maybe_delete_device_after_cleanup(device_id, device)

        return results

    def _send_chunks(self, device: dict, op: dict, blocked, factory) -> dict:
        """Send a claimed row to its device in chunks, checkpointing each one.

        The row resumes from ``pending_ips``. One client per block method serves
        all chunks. The row is checked before every chunk, so a cancel stops the
        remaining ones. Device records are committed before each device call and
        changed afterwards only for the IPs the device confirmed.

        Args:
            device: ``managed_devices`` row.
            op: The claimed queue row.
            blocked: ``(message, kind)`` of a route tagging or login failure.
                Nothing is sent when set.

        Returns:
            dict with keys: device_id, success, cancelled, ip_count,
            succeeded_ips, skipped_ips, failed_ips, error_message,
            failure_kind.
        """
        device_id, device_type = device["id"], device["device_type"]
        action = op["action"]
        stored = op["pending_ips"]
        pending = list(dict.fromkeys(
            json.loads(op["ip_addresses"] if stored is None else stored)))
        chunks = list(op_queue.chunked(
            pending, DEVICE_BATCH_SIZE.get(device_type)
            or op_queue.chunk_size(device_type)))
        ip_count = len(pending)
        succeeded, skipped, failed = set(), set(), set()
        clients = {}  # pfSense block method, or None -> client
        error_msg = failure_kind = None
        cancelled = False

        for index, chunk in enumerate(chunks):
            started = self._start_chunk(device, op, chunk, pending)
            if started is None:
                cancelled = True
                break
            send, entries, recorded, pending, covered = started
            skipped |= set(covered)
            if not send:
                continue

            aborted = False
            chunk_error = kind = None
            calls, replies = [], []
            if blocked:
                # No route may change until tagging succeeds: an untagged route
                # looks manual, so a remove would skip it. A refused login is
                # likewise not repeated
                chunk_error, kind = blocked
                replies = [(None, send, {"failed": send})]
            else:
                try:
                    with get_db(self.db_path) as conn:
                        calls = _passes(conn, device, action, send)
                    for method, _ in calls:
                        if method not in clients:
                            if factory is None:
                                raise DeviceError(
                                    "config", f"Unsupported device type: {device_type}")
                            clients[method] = object_rename.writer(
                                device if method is None
                                else {**device, "block_method": method}, factory)
                except Exception as exc:
                    chunk_error, kind = _classify(
                        exc, device, f"Error executing {action}")
                    calls, replies = [], [(None, send, {"failed": send})]
                    aborted = True

            if calls:
                # Committed before anything is sent: a crash from here on leaves
                # a record saying the IP may be on the device
                with get_db(self.db_path) as conn:
                    if action == "add":
                        for method, ips in calls:
                            device_records.add_unconfirmed(conn, device_id, ips, method)
                    else:
                        device_records.unconfirm(conn, device_id, send)
                for method, ips in calls:
                    if kind in ("auth", "unreachable"):
                        replies.append((method, ips, {"failed": ips}))
                        continue
                    result, call_error, call_kind, responded = _call_device(
                        device, action, clients[method], ips)
                    replies.append((method, ips, result))
                    if responded:
                        connectivity.record_reached(
                            device_id, by_call=True, db_path=self.db_path)
                    if call_kind:
                        chunk_error, kind, aborted = call_error, call_kind, True

            # An IP is done only if every call that carried it says so. Each
            # failed IP keeps the reason the client gave for it
            errors, notes, answered = {}, {}, []
            done, noop, unanswered = set(), set(), set()
            for method, ips, result in replies:
                wrong = set()
                for item in result.get("failed", []):
                    if isinstance(item, dict):
                        ip, own = item["ip"], item.get("error")
                        errors[ip] = reason(own, device, self.db_path) if own else chunk_error
                    else:
                        ip = item
                        errors[ip] = chunk_error
                    wrong.add(ip)
                ok = set(result.get("success", []))
                present = set(result.get("skipped", []))
                # Only IPs the device named change its records
                answered.append((method, [
                    ip for ip in ips if ip in ok | present and ip not in wrong]))
                # Old clients report neither list when everything succeeded
                if not ok and not present and not wrong:
                    ok = set(ips)
                done |= ok
                noop |= present
                unanswered.update(set(ips) - ok - present)
                notes.update(result.get("notes") or {})
            bad = set(errors)
            done -= unanswered
            noop -= unanswered | done
            # A lost connection is not a failure of any IP: the rest waits
            lost = kind == "unreachable"
            unsent = []
            if lost:
                unsent = [ip for ip in send if ip not in done | noop]
                errors, bad = {}, set()
            if bad and not chunk_error:
                kind = "rejected"
                chunk_error = f"{len(bad)} IPs failed on {device_type} device"
                reasons = list(dict.fromkeys(
                    errors[ip] for ip in send if errors.get(ip)))
                silent = f"The {device_type} device gave no reason for rejecting this IP"
                errors = {ip: text or silent for ip, text in errors.items()}
                if reasons:
                    chunk_error = reason(f"{chunk_error}: {reasons[0]}", device, self.db_path)
            else:
                errors = {ip: text or chunk_error for ip, text in errors.items()}

            pending = [ip for ip in pending if ip not in done and ip not in noop]
            # A limited `ip` cannot tell its own route from a manual one, so a
            # recorded IP keeps its old note. So does one skipped by a failed call
            limited = any(getattr(c, "limited", None) is True for c in clients.values())
            keep = recorded & noop if aborted or limited else set()
            self._record_chunk(device_id, op, entries, done | noop, errors,
                               notes, keep, pending, answered, kind,
                               unsent, recorded)
            succeeded |= done
            skipped |= noop
            failed |= bad
            error_msg = chunk_error or error_msg
            failure_kind = kind or failure_kind

            if lost:
                # After the checkpoint, so the confirmed IPs are kept
                connectivity.record_unreachable(device_id, db_path=self.db_path)
                break

            at_capacity = (device_type in DEVICE_BATCH_SIZE
                           and len(bad) == len(send))
            if (aborted or at_capacity) and index + 1 < len(chunks):
                skip_reason = chunk_error if aborted else reason(
                    f"Skipped — device at capacity: {next(iter(errors.values()))}",
                    device)
                for rest in chunks[index + 1:]:
                    covered = set(self._fail_unsent(
                        device, op, rest, skip_reason, kind))
                    failed |= set(rest) - covered
                    skipped |= covered
                break

        return {
            "device_id": device_id,
            "success": not failed and not cancelled and failure_kind != "unreachable",
            "cancelled": cancelled,
            "ip_count": ip_count,
            "succeeded_ips": list(succeeded),
            "skipped_ips": list(skipped),
            "failed_ips": list(failed),
            "error_message": error_msg,
            "failure_kind": failure_kind,
        }

    @staticmethod
    def _in_progress(conn, row_id: int) -> bool:
        return conn.execute(
            "SELECT 1 FROM operation_queue WHERE id = ? AND status = 'in_progress'",
            (row_id,),
        ).fetchone() is not None

    def _fail_unsent(self, device: dict, op: dict, ips: list, message: str, kind: str):
        """Record one chunk of IPs that failed without a result of their own.

        Returns the adds that would not have been sent anyway, because they
        cover a protected address. They are skipped, not failed.
        """
        device_id, covered = device["id"], []
        with get_db(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")  # a cancel cannot slip in below
            if op["action"] == "add":
                ips, covered = lockout.skip_covering(conn, device, ips)
            entries = _entry_ids(conn, ips)
            self._mark_failed(conn, device_id, {
                i: message for found in entries.values() for i in found})
            if op["action"] == "remove":
                _save_ip_errors(conn, op["id"], dict.fromkeys(ips, message))
            if self._in_progress(conn, op["id"]):
                # Only what would have been sent has failed
                ips = _still_needed(op, ips, entries)
                device_records.record_failures(
                    conn, device_id, op["action"], ips, kind, message,
                    op.get("operation_id"))
                op.setdefault("failures", {}).update(dict.fromkeys(ips, message))
        return covered

    def _start_chunk(self, device: dict, op: dict, chunk: list, pending: list):
        """Filter one chunk against the blocklist and mark it in_progress.

        An add keeps the IPs still listed that cover no protected address. A remove keeps the IPs not listed
        again, except for a decommission. Dropped IPs leave ``pending_ips``.

        Returns:
            None if the row is no longer in progress, otherwise the IPs to send,
            their ``block_entries`` ids, those of them already applied here,
            the new pending list and the adds skipped to prevent a lockout.
        """
        device_id, covered = device["id"], []
        with get_db(self.db_path) as conn:
            if not self._in_progress(conn, op["id"]):
                return None

            entries = _entry_ids(conn, chunk)
            send = _still_needed(op, chunk, entries)
            if op["action"] == "add":  # a dismissed add is not retried
                dismissed = device_records.dismissed_adds(conn, device_id)
                send = [ip for ip in send if canonical_ip(ip) not in dismissed]
                # Before any device record is written for them
                send, covered = lockout.skip_covering(conn, device, send)

            if len(send) < len(chunk):
                dropped = set(chunk).difference(send)
                pending = [ip for ip in pending if ip not in dropped]
                _save_pending(conn, op["id"], pending)

            ids = [i for ip in send for i in entries.get(ip, ())]
            # "+status": else SQLite scans every success row of the device
            applied = {r["block_entry_id"] for r in conn.execute(
                f"""SELECT block_entry_id FROM push_statuses
                    WHERE device_id = ? AND +status = 'success'
                      AND block_entry_id IN ({_marks(ids)})""",
                (device_id, *ids),
            )}
            conn.execute(
                f"""UPDATE push_statuses SET status = 'in_progress', pushed_at = ?
                    WHERE device_id = ? AND block_entry_id IN ({_marks(ids)})""",
                (_timestamp(), device_id, *ids),
            )
        recorded = {ip for ip in send if applied.intersection(entries.get(ip, ()))}
        return send, entries, recorded, pending, covered

    def _record_chunk(self, device_id, op, entries, ok, errors, notes, keep,
                      pending, answered, kind, unsent, recorded):
        """Store the outcome of one chunk in a single transaction.

        Push statuses, device records and resolved failed items reflect what the
        device did, even if the row has since been cancelled. The row and new
        failed items change only while it is in progress, so a late failure does
        not replace the exclusion a cancel wrote. *answered* lists ``(method, ips)`` the device confirmed: an
        add confirms those records, a remove deletes them. The push statuses of
        *unsent* IPs return to ``success`` if *recorded*, else to ``pending``.
        """
        def ids_of(ips):
            return [i for ip in ips for i in entries.get(ip, ())]

        ok_ids, keep_ids = ids_of(ok), ids_of(keep)
        unsent_ids, applied_ids = ids_of(unsent), ids_of(recorded)
        note_by_id = {str(i): notes[ip] for ip in ok if ip in notes
                      for i in entries.get(ip, ())}
        with get_db(self.db_path) as conn:
            for method, ips in answered:
                if op["action"] == "add":
                    device_records.confirm(conn, device_id, ips)
                else:
                    device_records.delete_records(conn, device_id, ips, method)
            conn.execute(
                f"""UPDATE push_statuses
                    SET status = 'success', pushed_at = ?, error_message = NULL,
                        note = CASE WHEN ? OR block_entry_id IN ({_marks(keep_ids)})
                               THEN note
                               ELSE json_extract(?, '$."' || block_entry_id || '"') END
                    WHERE device_id = ? AND block_entry_id IN ({_marks(ok_ids)})""",
                (_timestamp(), op["action"] != "add", *keep_ids,
                 json.dumps(note_by_id), device_id, *ok_ids),
            )
            self._mark_failed(conn, device_id, {
                i: text for ip, text in errors.items() for i in entries.get(ip, ())})
            if unsent_ids:
                conn.execute(
                    f"""UPDATE push_statuses
                        SET status = CASE WHEN block_entry_id IN ({_marks(applied_ids)})
                                          THEN 'success' ELSE 'pending' END
                        WHERE device_id = ? AND block_entry_id IN ({_marks(unsent_ids)})""",
                    (*applied_ids, device_id, *unsent_ids),
                )
            if op["action"] == "remove":
                _save_ip_errors(conn, op["id"], errors, done=ok)
            if op["action"] == "remove" and notes:
                row = conn.execute(
                    "SELECT ip_notes FROM operation_queue WHERE id = ?", (op["id"],)
                ).fetchone()
                merged = {**json.loads((row and row["ip_notes"]) or "{}"), **notes}
                conn.execute(
                    "UPDATE operation_queue SET ip_notes = ? "
                    "WHERE id = ? AND status = 'in_progress'",
                    (json.dumps(merged), op["id"]),
                )
            _save_pending(conn, op["id"], pending)
            op.setdefault("failures", {}).update(errors)
            op.setdefault("resolved", []).extend(
                item[3] for item in device_records.resolve_failures(
                    conn, device_id, op["action"], ok))
            if errors and self._in_progress(conn, op["id"]):
                # The blocklist may have changed while the device was called
                current = _still_needed(op, errors, _entry_ids(conn, errors))
                device_records.record_failures(
                    conn, device_id, op["action"], current, kind, errors,
                    op.get("operation_id"))

    @staticmethod
    def _mark_failed(conn, device_id, errors: dict):
        """Set the push statuses of one chunk to failed.

        Args:
            errors: ``{block_entry_id: message}``.
        """
        if errors:
            conn.execute(
                f"""UPDATE push_statuses
                    SET status = 'failed', pushed_at = ?,
                        error_message = json_extract(?, '$."' || block_entry_id || '"')
                    WHERE device_id = ? AND block_entry_id IN ({_marks(errors)})""",
                (_timestamp(), json.dumps({str(i): t for i, t in errors.items()}),
                 device_id, *errors),
            )

    def handle_failure(self, operation_id: int, message: str, kind: str) -> None:
        """Record a failed attempt of a row according to its failure kind.

        ``auth``, ``config`` and ``capacity`` end the row without using an
        attempt. The failed items the chunk checkpoints wrote with these kinds
        exclude the IPs from automatic queueing. Other kinds use an attempt and are retried with a doubling
        delay until ``max_attempts`` is reached. A terminal row has no
        ``next_retry_at``.

        Args:
            operation_id: The row id (integer) from operation_queue table.
            message: The error message, without credentials.
            kind: One of ``clients.errors.KINDS``.
        """
        with get_db(self.db_path) as conn:
            # A row cancelled during its dispatch stays cancelled
            row = conn.execute(
                """SELECT attempt_count, max_attempts
                   FROM operation_queue WHERE id = ? AND status = 'in_progress'""",
                (operation_id,),
            ).fetchone()

            if not row:
                logger.info("Operation %d is no longer in progress", operation_id)
                return

            attempts = row["attempt_count"]
            next_retry = None
            if kind not in TERMINAL_KINDS:
                attempts += 1
                if attempts < row["max_attempts"]:
                    next_retry = _timestamp(
                        timedelta(seconds=_retry_delay(conn, attempts)))

            conn.execute(
                """UPDATE operation_queue
                   SET status = 'failed', attempt_count = ?, error_message = ?,
                       failure_kind = ?, next_retry_at = ?, completed_at = ?
                   WHERE id = ? AND status = 'in_progress'""",
                (attempts, message, kind, next_retry,
                 None if next_retry else _timestamp(), operation_id),
            )


        logger.info("Operation %d failed (%s, attempt %d/%d), %s", operation_id, kind,
                    attempts, row["max_attempts"],
                    f"retry at {next_retry}" if next_retry else "no retry")

    def _maybe_delete_device_after_cleanup(self, device_id: int, device: dict) -> None:
        """Delete a decommissioned device once nothing is left to remove.

        It must have no device record and no row in progress.
        For floating_rule pfSense devices, also removes the floating rules and alias.
        """
        try:
            with get_db(self.db_path) as conn:
                ready = conn.execute(
                    """SELECT 1 FROM managed_devices m
                       WHERE m.id = ? AND m.decommissioning = 1
                         AND NOT EXISTS (SELECT 1 FROM device_records
                                         WHERE device_id = m.id)
                         AND NOT EXISTS (SELECT 1 FROM operation_queue
                                         WHERE device_id = m.id
                                           AND status = 'in_progress')""",
                    (device_id,),
                ).fetchone()
            if not ready:
                return

            # For floating_rule pfSense devices, remove the floating rules and alias
            device_type = device.get("device_type")
            block_method = device.get("block_method")
            if device_type == "pfsense" and block_method == "floating_rule":
                try:
                    from clients.pfsense_client import PfSenseClient
                    password = stored_secrets.reveal(device, self.db_path).get("web_password")
                    client = PfSenseClient(
                        host=device["hostname"],
                        username=device.get("web_username", ""),
                        password=password or "",
                        block_method=block_method,
                        alias_name=device.get("group_name"),
                    )
                    apply_security(client, device)
                    client.remove_floating_rules(client.alias_name)
                    client.remove_alias(client.alias_name)
                    logger.info("Removed floating rules and alias for device %d", device_id)
                except Exception as exc:
                    logger.warning(
                        "Failed to remove floating rules/alias for device %d: %s",
                        device_id, exc,
                    )

            # Delete the device record and associated data
            with get_db(self.db_path) as conn:
                conn.execute("DELETE FROM operation_queue WHERE device_id = ?", (device_id,))
                conn.execute("DELETE FROM push_statuses WHERE device_id = ?", (device_id,))
                conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))

            logger.info("Device %d deleted after successful decommission cleanup", device_id)

            _write_audit_log(
                self.db_path,
                event_type="device_remove",
                action="device deleted after cleanup",
                details={"device_id": device_id},
            )

        except Exception:
            logger.exception("Error in post-cleanup device deletion for device %d", device_id)

