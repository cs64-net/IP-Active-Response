"""Reconciliation engine for detecting and correcting drift between desired and actual device state."""

from clients import vendors
from clients.net_security import apply_security
from clients.null_routes import RouteTable, parse_destination
import json
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

from database import get_db
from services import (
    device_records, lockout, pending_work, route_tagging, seed_cleanup, settings,
    stored_secrets)
from services.ip_validation import canonical_ip
from services.push_orchestrator import (
    PushOrchestrator, client_factory, device_lock, settle_removals)
from services.rules_engine import _write_audit_log

logger = logging.getLogger(__name__)



# Online devices that are not awaiting recovery
_SWEPT = "status = 'online' AND IFNULL(recovery_pending, 0) = 0"


class UnsupportedState(ValueError):
    """The device type or block method has no way to read its state."""


class ReconciliationEngine:
    """Compares desired blocklist state against actual device state and enqueues corrections."""

    def __init__(self, db_path=None):
        self.db_path = db_path

    def get_desired_state(self) -> set:
        """Read block_entries table and return the set of IP strings.

        Returns:
            Set of IP address strings from the blocklist.
        """
        with get_db(self.db_path) as conn:
            rows = conn.execute("SELECT ip_address FROM block_entries").fetchall()
            return {row["ip_address"] for row in rows}

    def get_actual_state(self, device: dict):
        """Query a device for its currently applied rules.

        Routes to the appropriate client method based on device_type and block_method.

        Args:
            device: Device dict with keys including device_type, block_method,
                    hostname, and connection credentials.

        Returns:
            For ``null_route``, the device's ``RouteTable``, which tells owned
            routes from manual ones. For a pfSense alias, the set of entries.

        Raises:
            UnsupportedState: If device_type or block_method is unsupported.
        """
        device_type = device.get("device_type")
        block_method = device.get("block_method")
        if device_type in ("linux", "pfsense"):
            device = stored_secrets.reveal(device, self.db_path)

        if device_type == "linux" and block_method == "null_route":
            from clients.linux_client import LinuxClient

            client = LinuxClient(
                host=device["hostname"],
                port=device.get("ssh_port", 22) or 22,
                username=device.get("ssh_username", ""),
                password=device.get("ssh_password"),
                key_path=device.get("ssh_key_path"),
                key_content=device.get("ssh_key"),
                sudo_password=device.get("sudo_password"),
            )
            apply_security(client, device)
            return client.get_route_table()

        elif device_type == "pfsense" and block_method == "null_route":
            from clients.pfsense_client import PfSenseClient

            client = PfSenseClient(
                host=device["hostname"],
                username=device.get("web_username", ""),
                password=device.get("web_password", ""),
            )
            apply_security(client, device)
            return client.get_route_table()

        elif device_type == "pfsense" and block_method == "floating_rule":
            from clients.pfsense_client import PfSenseClient

            client = PfSenseClient(
                host=device["hostname"],
                username=device.get("web_username", ""),
                password=device.get("web_password", ""),
                alias_name=device.get("group_name"),
            )
            apply_security(client, device)
            return client.get_alias_entries(client.alias_name)

        elif getattr(vendors.get(device_type), "supports_reconcile", False):
            from services.push_orchestrator import client_factory

            # The entries the application manages; raises if the read is incomplete
            return set(client_factory(device_type, self.db_path)(device).list_entries())

        else:
            raise UnsupportedState(
                f"Unsupported device_type/block_method combination: "
                f"{device_type}/{block_method}"
            )

    def compute_drift(self, desired: set, actual) -> dict:
        """Compute the drift between desired and actual state.

        Args:
            desired: Set of IP strings that should be on the device.
            actual: Set of IP strings currently on the device, or its
                    ``RouteTable``.

        Returns:
            Dict with "missing" (IPs in desired but not actual) and
            "extraneous" (IPs in actual but not desired) as sets. Addresses are
            compared in canonical form; the sets hold the original strings.

            With a route table, a desired IP is present if an owned route has
            that destination or a manual null route covers it, and only owned
            routes can be extraneous.
        """
        covered = set()
        if isinstance(actual, RouteTable):
            covered = {ip for ip in desired if self._manually_blocked(ip, actual)}
            routes = actual.routes()
            present = {str(r.network) for r in routes if r.owned and not r.disabled}
            # A disabled owned route blocks nothing, but is still ours to remove
            actual = {str(r.network) for r in routes if r.owned}
        else:
            present = actual
        desired_keys = {canonical_ip(ip) for ip in desired}
        present_keys = {canonical_ip(ip) for ip in present}
        return {
            "missing": {ip for ip in desired - covered
                        if canonical_ip(ip) not in present_keys},
            "extraneous": {ip for ip in actual if canonical_ip(ip) not in desired_keys},
        }

    @staticmethod
    def _manually_blocked(ip: str, table: RouteTable) -> bool:
        """True if a manual null route already covers *ip*."""
        try:
            network = parse_destination(ip)
        except ValueError:
            return False
        return any(not r.owned for r in table.covering(network))

    @staticmethod
    def _adjust_records(conn, device: dict, desired: set, drift: dict):
        """Make the device records match what the device reported.

        A missing IP becomes unconfirmed, an extraneous one gets a record and a
        listed IP that is present is confirmed.
        """
        method = ((device.get("block_method") or "null_route")
                  if device["device_type"] == "pfsense" else None)
        present = desired - drift["missing"]
        device_records.unconfirm(conn, device["id"], drift["missing"])
        device_records.add_unconfirmed(
            conn, device["id"], [*present, *drift["extraneous"]], method)
        device_records.confirm(conn, device["id"], present)
        device_records.resolve_present_adds(conn, device["id"], present)

    def run_reconciliation(self) -> dict:
        """Sweep every online device that is not awaiting recovery.

        A device whose state can be read is compared with block_entries first,
        and its device records are brought in line with what it reports. Every
        swept device then gets the Pending_Work that no unfinished row covers,
        which picks up work whose attempts ran out, cancelled and dismissed
        removals and anything a crash left behind. Excluded work stays out.
        A device whose state cannot be read, including a Linux device whose old
        routes are not yet tagged, gets the Pending_Work only.

        Before removals are queued for a readable device, the ones it no longer
        holds are settled from a read of it. If that read fails, only adds are
        queued and the next sweep tries again. A device in use is not read, so
        it gets adds only too.

        A decommissioned device with nothing left to remove is deleted.

        Devices are read in up to ``concurrency_limit`` threads, and each result
        is stored on the calling thread as soon as it arrives. The settle step
        and the Protected_Addresses refresh commit on the reading thread.

        Returns:
            Summary dict with devices_checked, drift_events, and corrective_ops counts.
        """
        devices_checked = 0
        drift_events = 0
        corrective_ops = 0

        with get_db(self.db_path) as conn:
            self._canonicalise_blocklist(conn)
            devices = [dict(row) for row in conn.execute(
                f"SELECT * FROM managed_devices WHERE {_SWEPT}")]
            limit = settings.read_setting(conn, "concurrency_limit")

        with ThreadPoolExecutor(
                max_workers=limit, thread_name_prefix="reconcile-read") as pool:
            reads = {pool.submit(self._read_device, d): d["id"] for d in devices}
            for read in as_completed(reads):
                devices_checked += 1
                try:
                    drifted, queued = self._store_result(read.result())
                except Exception:
                    # Carry on: this loop frees the other devices' locks
                    logger.exception("Reconciliation failed for device %s", reads[read])
                    continue
                drift_events += drifted
                corrective_ops += queued

        logger.info(
            "Reconciliation complete: %d devices checked, %d drift events, %d corrective ops",
            devices_checked,
            drift_events,
            corrective_ops,
        )

        _write_audit_log(
            self.db_path,
            event_type="reconciliation",
            action="reconciliation completed",
            details={
                "devices_checked": devices_checked,
                "drift_events": drift_events,
                "corrective_ops": corrective_ops,
            },
        )

        return {
            "devices_checked": devices_checked,
            "drift_events": drift_events,
            "corrective_ops": corrective_ops,
        }

    @staticmethod
    def _canonicalise_blocklist(conn):
        """Rewrite listed IPs that are not in ``canonical_ip`` form.

        Pending_Work matches by equality with the device records, which are
        canonical, so a listed ``1.2.3.4`` would have its record removed. The
        application always stores the canonical form; this covers rows written
        by anything else. A row whose canonical form is already listed stays.
        """
        conn.executemany(
            "UPDATE OR IGNORE block_entries SET ip_address = ? WHERE id = ?",
            [(canonical_ip(ip), entry_id) for entry_id, ip in
             conn.execute("SELECT id, ip_address FROM block_entries")
             if canonical_ip(ip) != ip])

    def _read_device(self, listed: dict):
        """Make the device calls for one device, on a pool thread.

        The device lock is held from the read until ``_store_result`` has stored
        it, so no worker call or name change runs meanwhile. Never waits: a
        device in use would hold up the rest of the sweep.

        Returns:
            ``(device, lock, removals, actual)``, where *lock* is None if the
            device is in use, or None if the device is no longer swept.
        """
        lock = device_lock(listed["id"])
        if not lock.acquire(blocking=False):
            removals = listed["device_type"] not in seed_cleanup.READABLE
            return listed, None, removals, None
        try:
            # Read again under the lock: it may have been renamed or gone offline
            with get_db(self.db_path) as conn:
                row = conn.execute(
                    f"SELECT * FROM managed_devices WHERE id = ? AND {_SWEPT}",
                    (listed["id"],)).fetchone()
                if row is None:
                    lock.release()
                    return None
                device = dict(row)
                check = seed_cleanup.needs_read(conn, device)
            failure = actual = None
            if check:
                failure = settle_removals(self.db_path, device)
            # No second timeout for a device that just did not answer
            if failure != "unreachable":
                actual = self._read_state(device)
                # Skipped IPs get no row, so no worker would notice that the
                # protected addresses changed
                with get_db(self.db_path) as conn:
                    skips = lockout.has_skips(conn, device["id"])
                if skips:
                    lockout.refresh(self.db_path, device, client_factory(
                        device["device_type"], self.db_path))
            # A readable device gets removals only after it has been read
            removals = (device["device_type"] not in seed_cleanup.READABLE
                        or (failure is None and bool(check or actual is not None)))
        except BaseException:
            lock.release()
            raise
        return device, lock, removals, actual

    def _store_result(self, result):
        """Store what ``_read_device`` found, queue the work and free the device.

        Returns:
            ``(drift events, corrective operations)`` for this device.
        """
        if result is None:
            return 0, 0
        device, lock, removals, actual = result
        device_id = device["id"]
        drifted = queued = 0
        try:
            with get_db(self.db_path) as conn:
                # The blocklist is read after the device, under the write lock,
                # so an IP blocked during a slow read is never queued for removal
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT decommissioning FROM managed_devices WHERE id = ?",
                    (device_id,)).fetchone()
                if row is None:
                    return 0, 0  # deleted while it was being read
                decommissioning = bool(row[0])

                missing = extraneous = set()
                if actual is not None:
                    missing, extraneous = self._apply_state(
                        conn, device, decommissioning, actual)

                operation_id = str(uuid.uuid4())
                # A cleanup row also removes IPs that are still listed
                if pending_work.queue_pending(
                        conn, device_id,
                        "decommission" if decommissioning else "reconciliation",
                        operation_id, removals=removals):
                    queued = conn.execute(
                        "SELECT COUNT(DISTINCT action) FROM operation_queue "
                        "WHERE operation_id = ?", (operation_id,)).fetchone()[0]

                if missing or extraneous:
                    drifted = 1
                    conn.execute(
                        "INSERT INTO audit_log "
                        "(event_type, action, device_id, details) "
                        "VALUES ('reconciliation', 'drift detected', ?, ?)",
                        (
                            device_id,
                            json.dumps({
                                "missing_count": len(missing),
                                "extraneous_count": len(extraneous),
                            }),
                        ),
                    )
        finally:
            if lock is not None:
                lock.release()

        if decommissioning:
            PushOrchestrator(self.db_path)._maybe_delete_device_after_cleanup(
                device_id, device)
        return drifted, queued

    def _read_state(self, device: dict):
        """Return the device's state, or None if it cannot be read now."""
        # Untagged routes look manual until the device has been tagged
        if device["device_type"] == "linux" and route_tagging.backlog(self.db_path, device["id"]):
            return None
        try:
            return self.get_actual_state(device)
        except UnsupportedState:
            return None
        except Exception as exc:
            logger.warning(
                "Reconciliation: unable to query device %s (%s): %s",
                device["id"],
                device.get("hostname", "unknown"),
                exc,
            )
            return None

    def _apply_state(self, conn, device: dict, decommissioning: bool, actual):
        """Bring the device records in line with *actual*.

        Returns:
            The ``(missing, extraneous)`` drift that is not excluded.
        """
        # Nothing is wanted on a device that is being decommissioned
        desired = set() if decommissioning else {
            row["ip_address"] for row in
            conn.execute("SELECT ip_address FROM block_entries")}
        drift = self.compute_drift(desired, actual)
        spec = vendors.get(device["device_type"])
        if spec and spec.deploy:
            # A read can show a change that the deploy step never put in force, so
            # it confirms nothing new: only the client's own call does
            confirmed = {canonical_ip(row["ip"]) for row in conn.execute(
                "SELECT ip FROM device_records WHERE device_id = ? AND confirmed = 1",
                (device["id"],))}
            drift["missing"] |= {ip for ip in desired if canonical_ip(ip) not in confirmed}
        self._adjust_records(conn, device, desired, drift)
        # Excluded IPs wait for a new block, unblock or manual retry
        excluded = {(row["action"], row["ip"]) for row in conn.execute(
            """SELECT action, ip FROM failed_items
               WHERE device_id = ? AND resolved_at IS NULL
                 AND (kind IN ('auth', 'config', 'capacity')
                      OR (action = 'add' AND (kind = 'cancelled'
                                              OR dismissed_at IS NOT NULL)))""",
            (device["id"],))}
        excluded |= {("add", canonical_ip(row["ip"])) for row in conn.execute(
            "SELECT ip FROM lockout_skips WHERE device_id = ?", (device["id"],))}
        return tuple(
            {ip for ip in drift[key] if (action, canonical_ip(ip)) not in excluded}
            for action, key in (("add", "missing"), ("remove", "extraneous")))
