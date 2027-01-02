"""Background status monitor for device reachability checks.

An APScheduler job ticks every few seconds and checks the devices whose next
check is due. Results are reported to ``services.connectivity``, which stores
the status and schedules the next check.
"""

from clients import vendors
from clients.net_security import tls_verify
import logging
import socket
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

import requests
from apscheduler.schedulers.background import BackgroundScheduler

from database import get_db
from services import clock, connectivity, settings
from services.stored_secrets import SecretError

logger = logging.getLogger(__name__)

MAX_CHECK_THREADS = 50
TICK_SECONDS = 5


class StatusMonitor:
    """Periodically checks connectivity of all managed devices."""

    # Checks in progress, shared by every instance (routes create their own)
    _running: Dict[tuple, Future] = {}
    _running_lock = threading.Lock()

    def __init__(self, db_path=None):
        """Initialize with the database path.

        Args:
            db_path: Path to the SQLite database file.
        """
        self.db_path = db_path
        self.scheduler: Optional[BackgroundScheduler] = None
        self._pool: Optional[ThreadPoolExecutor] = None
        self._due: set = set()  # ids with a scheduled check queued or running
        self._due_lock = threading.Lock()

    def start(self) -> None:
        """Start the background scheduler for scheduled checks."""
        self.scheduler = BackgroundScheduler()
        self.scheduler.add_job(
            self.check_due_devices,
            "interval",
            seconds=TICK_SECONDS,
            id="device_health_check",
        )
        self.scheduler.start()
        logger.info("StatusMonitor started with %ds tick", TICK_SECONDS)

    def stop(self) -> None:
        """Stop the background scheduler gracefully."""
        if self.scheduler is not None:
            self.scheduler.shutdown(wait=False)
            self.scheduler = None
            logger.info("StatusMonitor stopped")
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)
            self._pool = None

    def check_due_devices(self) -> List[Future]:
        """Start a check for each device whose next check is due.

        Returns without waiting, so a slow device does not delay the next tick.
        A device with no next check time is due.

        Returns:
            The futures of the checks started by this call.
        """
        connectivity.reschedule_checks(db_path=self.db_path)
        now = clock.now().strftime("%Y-%m-%d %H:%M:%S")
        with get_db(self.db_path) as conn:
            devices = [dict(r) for r in conn.execute(
                """SELECT * FROM managed_devices
                   WHERE next_check_at IS NULL OR next_check_at <= ?
                   ORDER BY next_check_at, id""",
                (now,),
            )]

        started = []
        with self._due_lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=MAX_CHECK_THREADS, thread_name_prefix="status-check")
            for device in devices:
                if device["id"] not in self._due:
                    self._due.add(device["id"])
                    started.append(self._pool.submit(self._run_due_check, device))
        return started

    def _run_due_check(self, device: Dict) -> None:
        try:
            self.check_and_record(device, scheduled=True)
        except Exception:  # still due, so a later tick repeats it
            logger.exception("Could not record the check of device %s", device["id"])
        finally:
            with self._due_lock:
                self._due.discard(device["id"])

    def check_and_record(self, device: Dict, scheduled: bool = False) -> str:
        """Check one device now and report the result to ``connectivity``.

        Args:
            device: Device dict with keys from managed_devices table.
            scheduled: True only for the monitor's own due check. A manual check
                leaves the schedule of a still-offline device unchanged.

        Returns:
            "online" if reachable, "offline" otherwise.
        """
        status = self.check_device(device)
        if status == "online":
            connectivity.record_reached(
                device["id"], by_call=False, scheduled_check=scheduled,
                db_path=self.db_path)
        else:
            connectivity.record_unreachable(
                device["id"], by_call=False, scheduled_check=scheduled,
                db_path=self.db_path)
        return status

    def check_all_devices(self) -> Dict[int, str]:
        """Check all devices now, in parallel, as a manual check.

        Each result is stored as soon as its check ends, so a slow device does
        not delay the others.

        Returns:
            Dict mapping device_id to status string ("online" or "offline").
        """
        with get_db(self.db_path) as conn:
            devices = [dict(r) for r in conn.execute(
                "SELECT * FROM managed_devices ORDER BY id")]
        if not devices:
            return {}

        with ThreadPoolExecutor(max_workers=min(MAX_CHECK_THREADS, len(devices))) as pool:
            checks = {pool.submit(self.check_and_record, d): d["id"] for d in devices}
            results = {checks[c]: c.result() for c in as_completed(checks)}

        logger.info("Health check complete: %s", results)
        return results

    CLOUD_DEVICE_TYPES = {"aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg"}
    SSH_DEVICE_TYPES = {"linux", "cisco_ios", "cisco_asa", "fortinet", "palo_alto",
                        "juniper_srx", "juniper_mx"}

    def check_device(self, device: Dict) -> str:
        """Check whether a device is reachable, without logging in to on-prem ones.

        Only one check per device runs at a time; a second caller waits for the
        running check and gets its result.

        Args:
            device: Device dict with keys from managed_devices table.

        Returns:
            "online" if reachable, "offline" otherwise.
        """
        # Outside the try below: a database error must not count as a failed check
        with get_db(self.db_path) as conn:
            timeout = settings.read_setting(conn, "check_timeout")
        key = (self.db_path, device.get("id"))
        with self._running_lock:
            running = self._running.get(key)
            if running is None:
                check = self._running[key] = Future()
        if running is not None:
            return running.result()

        status = "offline"
        try:
            status = "online" if self._is_reachable(device, timeout) else "offline"
        except Exception as e:
            logger.debug("Health check failed for %s: %s", device.get("hostname"), e)
        finally:
            with self._running_lock:
                del self._running[key]
            check.set_result(status)
        return status

    def _is_reachable(self, device: Dict, timeout: int) -> bool:
        """SSH: TCP connect. API: any response. Cloud: the client's probe."""
        hostname = device.get("hostname", "")
        device_type = device.get("device_type", "")
        https_mode = (device_type in ("fortinet", "palo_alto")
                      and device.get("connection_protocol") == "https")

        spec = vendors.get(device_type)
        if spec and not spec.cloud:
            host = f"[{hostname}]" if ":" in hostname and "[" not in hostname else hostname
            port = f":{device.get('api_port') or spec.port}" if spec.port else ""
            return self._answers(f"https://{host}{port}/", device, timeout)

        if spec or device_type in self.CLOUD_DEVICE_TYPES:
            from services.push_orchestrator import client_factory
            try:
                return client_factory(device_type, self.db_path)(device).probe().reachable
            except SecretError:
                return True  # as for a refused login: the device is not offline
        if device_type == "pfsense":
            url = hostname if hostname.startswith(("http://", "https://")) else f"https://{hostname}"
            return self._answers(f"{url.rstrip('/')}/index.php", device, timeout)
        if device_type in ("unifi", "checkpoint") or https_mode:
            return self._answers(
                f"https://{hostname}:{device.get('api_port') or 443}/", device, timeout)
        if device_type in self.SSH_DEVICE_TYPES:
            return self._connects(hostname, device.get("ssh_port") or 22, timeout)
        return False

    @staticmethod
    def _connects(hostname: str, port: int, timeout: int) -> bool:
        """True if one address of *hostname* accepts a TCP connection.

        All attempts together wait at most *timeout* seconds. Each gets an equal
        share of the time left, so a silent address leaves time for the others.
        """
        addresses = [info[4] for info in
                     socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)]
        deadline = time.monotonic() + timeout
        error = OSError("no address to connect to")
        for index, address in enumerate(addresses):
            host = address[0]
            if len(address) == 4 and address[3] and "%" not in host:
                host = f"{host}%{address[3]}"  # keep the zone of a link-local address
            share = (deadline - time.monotonic()) / (len(addresses) - index)
            if share <= 0:
                break
            try:
                with socket.create_connection((host, address[1]), timeout=share):
                    return True
            except OSError as exc:
                error = exc
        raise error

    @staticmethod
    def _answers(url: str, device: Dict, timeout: int) -> bool:
        """True for any HTTP response, certificate error or slow reply."""
        try:
            # A redirect is already a response; its target is not the device check
            requests.get(url, timeout=timeout, verify=tls_verify(device),
                         allow_redirects=False)
        except (requests.exceptions.SSLError, requests.exceptions.ReadTimeout):
            pass  # SSLError subclasses ConnectionError, so it is caught first
        return True
